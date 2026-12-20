"""Stolen-data register: what was exposed in an incident, kept only as SHA-256 fingerprints.

For each case the firm records what was taken or exposed (passwords, email addresses, card numbers, phone numbers,
ID numbers, usernames, API keys, files) without ever storing the item itself. The register holds:

- a fingerprint, so the same item can be recognised later ("was this password in the leak?", "did the card from
  last month's case turn up again?");
- a masked label a person can read (r***@acme.in, card ending 4417, password of 8-11 characters);
- the data type, how many people it affects, which evidence it came from, who recorded it and when.

Two kinds of fingerprint:

- Text items: HMAC-SHA256(organisation key, "<type>:<normalised value>"). A plain SHA-256 of a phone or card number
  can be reversed by hashing every possible number, so a secret key per organisation is mixed in. The key is read from
  VERITRACE_EXPOSURE_KEY (64 hex characters) or created once in the organisation's data directory with owner-only
  permissions. Keep the key out of database backups: with the database alone, the fingerprints cannot be reversed.
  If the key is lost, new checks cannot match old fingerprints.
- Files: plain SHA-256 of the bytes, the same value `sha256sum` prints, so it can be compared with other tools and
  shared as an indicator. The bytes are read once to compute the hash and are never written to disk.

Raw values never reach the database, the audit log, an event, an error message or a response.
"""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone

from . import audit, config

TYPES = {
    "email": "Email address",
    "password": "Password",
    "card": "Payment card number",
    "phone": "Phone number",
    "government_id": "ID number (Aadhaar, PAN, passport)",
    "username": "Username",
    "api_key": "API key or token",
    "file": "File",
    "other": "Other personal data",
}
MAX_VALUE = 512
MAX_BULK = 2000
MAX_FILE = 20 * 1024 * 1024          # under the 25 MB request limit
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")


class ExposureError(Exception):
    def __init__(self, msg: str, status: int = 422):
        super().__init__(msg)
        self.status = status


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ------------------------------------------------------------------ key
def _key() -> bytes:
    env = os.environ.get("VERITRACE_EXPOSURE_KEY", "").strip()
    if env:
        try:
            k = bytes.fromhex(env)
        except ValueError:
            k = b""
        if len(k) < 32:
            raise ExposureError("VERITRACE_EXPOSURE_KEY must be at least 64 hexadecimal characters.", 500)
        return k
    path = config.data_dir() / "exposure.key"
    if not path.exists():
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
        try:
            os.link(tmp, path)          # first writer wins if two requests race
        except FileExistsError:
            pass
        finally:
            tmp.unlink(missing_ok=True)
    return path.read_bytes()


def key_source() -> str:
    return "environment (VERITRACE_EXPOSURE_KEY)" if os.environ.get("VERITRACE_EXPOSURE_KEY", "").strip() else "key file in the organisation's data directory"


# ------------------------------------------------------------------ normalising and labelling
def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def normalise(data_type: str, value: str) -> str:
    """The canonical form that is fingerprinted. Raises ExposureError, never echoing the value."""
    if data_type not in TYPES or data_type == "file":
        raise ExposureError("Unknown data type.")
    if not isinstance(value, str):
        raise ExposureError("The value must be text.")
    v = value.strip("\r\n") if data_type in ("password", "api_key") else value.strip()
    if not v:
        raise ExposureError("The value is empty.")
    if len(v) > MAX_VALUE:
        raise ExposureError(f"The value is longer than {MAX_VALUE} characters.")
    if data_type == "email":
        v = v.lower()
        if not EMAIL_RE.match(v):
            raise ExposureError("That is not an email address.")
    elif data_type == "card":
        v = re.sub(r"[\s-]", "", v)
        if not v.isdigit() or not 12 <= len(v) <= 19 or not _luhn(v):
            raise ExposureError("That is not a valid card number (12 to 19 digits that pass the card checksum).")
    elif data_type == "phone":
        v = re.sub(r"[\s()+.-]", "", v)
        if not v.isdigit() or not 7 <= len(v) <= 15:
            raise ExposureError("That is not a phone number (7 to 15 digits).")
        v = v[-10:] if len(v) > 10 else v          # +91 98765 43210 and 9876543210 match
    elif data_type == "government_id":
        v = re.sub(r"[\s-]", "", v).upper()
        if not v.isalnum() or not 6 <= len(v) <= 20:
            raise ExposureError("That is not an ID number (6 to 20 letters and digits).")
    elif data_type == "username":
        v = v.lower()
    return v


def label(data_type: str, norm: str) -> str:
    """A masked label that is safe to show and to put in a report."""
    if data_type == "email":
        local, _, domain = norm.partition("@")
        return f"{local[0]}***@{domain}"
    if data_type == "card":
        return f"card ending {norm[-4:]}"
    if data_type == "phone":
        return f"phone ending {norm[-2:]}"
    if data_type == "government_id":
        return f"ID ending {norm[-2:]}"
    if data_type == "username":
        return f"{norm[:2]}***" if len(norm) > 3 else "***"
    n = len(norm)
    band = "fewer than 8" if n < 8 else "8-11" if n < 12 else "12-15" if n < 16 else "16 or more"
    noun = {"password": "password", "api_key": "API key or token", "other": "item"}[data_type]
    return f"{noun} of {band} characters"


def fingerprint(data_type: str, norm: str) -> str:
    return hmac.new(_key(), f"{data_type}:{norm}".encode(), hashlib.sha256).hexdigest()


def detect(value: str) -> list[str]:
    """Data types a pasted value could be, most specific first. Used when checking without a type."""
    out = []
    for t in ("email", "card", "phone", "government_id", "username", "password", "api_key", "other"):
        try:
            normalise(t, value)
            out.append(t)
        except ExposureError:
            pass
    return out


# ------------------------------------------------------------------ store
def _incident(conn, incident_id: str) -> dict:
    row = conn.execute("SELECT id, title FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not row:
        raise ExposureError(f"Incident {incident_id} not found.", 404)
    return dict(row)


def _next_id(conn) -> str:
    row = conn.execute("SELECT id FROM exposures ORDER BY CAST(substr(id, 5) AS INTEGER) DESC LIMIT 1").fetchone()
    n = int(row["id"][4:]) + 1 if row else 1
    return f"EXP-{n:03d}"


def _public(r, other: dict[str, list[str]] | None = None) -> dict:
    r = dict(r)
    return {"id": r["id"], "incident_id": r["incident_id"], "data_type": r["data_type"],
            "type_label": TYPES.get(r["data_type"], r["data_type"]), "label": r["label"],
            "fingerprint": r["fingerprint"], "method": r["method"], "people_affected": r["people_affected"],
            "evidence_id": r["evidence_id"], "recorded_by": r["recorded_by"], "recorded_at": r["recorded_at"],
            "also_in": (other or {}).get(r["fingerprint"], [])}


def _also_in(conn, fps: list[str], incident_id: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for i in range(0, len(fps), 500):
        chunk = fps[i:i + 500]
        marks = ",".join("?" * len(chunk))
        for r in conn.execute(f"SELECT DISTINCT fingerprint, incident_id FROM exposures WHERE fingerprint IN ({marks}) "
                              "AND incident_id != ? ORDER BY incident_id", (*chunk, incident_id)):
            out.setdefault(r["fingerprint"], []).append(r["incident_id"])
    return out


def _check_evidence(conn, incident_id: str, evidence_id: str | None) -> None:
    if evidence_id and not conn.execute("SELECT 1 FROM evidence WHERE id = ? AND incident_id = ?",
                                        (evidence_id, incident_id)).fetchone():
        raise ExposureError(f"Evidence {evidence_id} is not part of this incident.")


def _insert(conn, incident_id, data_type, lab, fp, method, people, evidence_id, actor) -> tuple[str, bool]:
    dup = conn.execute("SELECT id FROM exposures WHERE incident_id = ? AND fingerprint = ?", (incident_id, fp)).fetchone()
    if dup:
        return dup["id"], False
    eid = _next_id(conn)
    conn.execute("INSERT INTO exposures (id, incident_id, data_type, label, fingerprint, method, people_affected, "
                 "evidence_id, recorded_by, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (eid, incident_id, data_type, lab, fp, method, people, evidence_id, actor, _now()))
    return eid, True


def _people(n) -> int:
    try:
        n = int(n)
    except (TypeError, ValueError):
        raise ExposureError("People affected must be a whole number.") from None
    if not 0 <= n <= 100_000_000:
        raise ExposureError("People affected must be between 0 and 100 million.")
    return n


def record(conn: sqlite3.Connection, incident_id: str, data_type: str, values: list, actor: str,
           people_affected=1, evidence_id: str | None = None) -> dict:
    """Fingerprint and record one or many values of one type. Invalid values are reported by position only."""
    _incident(conn, incident_id)
    if data_type not in TYPES or data_type == "file":
        raise ExposureError("Unknown data type.")
    if not isinstance(values, list) or not values:
        raise ExposureError("Give at least one value.")
    if len(values) > MAX_BULK:
        raise ExposureError(f"At most {MAX_BULK} values at a time.")
    people = _people(people_affected)
    _check_evidence(conn, incident_id, evidence_id)
    added, dups, invalid = [], 0, []
    for i, v in enumerate(values, 1):
        try:
            norm = normalise(data_type, v)
        except ExposureError as e:
            invalid.append({"position": i, "reason": str(e)})
            continue
        eid, new = _insert(conn, incident_id, data_type, label(data_type, norm), fingerprint(data_type, norm),
                           "hmac-sha256", people, evidence_id, actor)
        if new:
            added.append(eid)
        else:
            dups += 1
    if added:
        audit.record(conn, incident_id, actor, "exposure_recorded",
                     {"data_type": data_type, "count": len(added), "ids": added[:50], "method": "hmac-sha256",
                      "note": "Only fingerprints and masked labels were stored."})
    rows = [conn.execute("SELECT * FROM exposures WHERE id = ?", (i,)).fetchone() for i in added]
    other = _also_in(conn, [r["fingerprint"] for r in rows], incident_id)
    return {"added": [_public(r, other) for r in rows], "duplicates": dups, "invalid": invalid,
            "seen_elsewhere": sum(1 for r in rows if other.get(r["fingerprint"]))}


def record_file(conn, incident_id: str, filename: str, data: bytes, actor: str, people_affected=1,
                evidence_id: str | None = None) -> dict:
    """Fingerprint a stolen file with plain SHA-256. The bytes are not kept."""
    _incident(conn, incident_id)
    if not data:
        raise ExposureError("The file is empty.")
    people = _people(people_affected)
    _check_evidence(conn, incident_id, evidence_id)
    fp = hashlib.sha256(data).hexdigest()
    name = re.sub(r"[^\w.\- ]", "_", (filename or "file").rsplit("/", 1)[-1].rsplit("\\", 1)[-1])[:80] or "file"
    lab = f"{name} ({len(data):,} bytes)"
    eid, new = _insert(conn, incident_id, "file", lab, fp, "sha256", people, evidence_id, actor)
    if new:
        audit.record(conn, incident_id, actor, "exposure_recorded",
                     {"data_type": "file", "count": 1, "ids": [eid], "method": "sha256", "sha256": fp,
                      "note": "The file was hashed and not stored."})
    row = conn.execute("SELECT * FROM exposures WHERE id = ?", (eid,)).fetchone()
    return {"added": [_public(row, _also_in(conn, [fp], incident_id))] if new else [], "duplicates": 0 if new else 1,
            "invalid": [], "existing": None if new else eid}


def record_from_evidence(conn, incident_id: str, evidence_id: str, actor: str, people_affected=1) -> dict:
    """Mark an uploaded evidence file as stolen data, reusing the SHA-256 taken at intake."""
    _incident(conn, incident_id)
    ev = conn.execute("SELECT id, filename, sha256, size_bytes FROM evidence WHERE id = ? AND incident_id = ?",
                      (evidence_id, incident_id)).fetchone()
    if not ev:
        raise ExposureError(f"Evidence {evidence_id} is not part of this incident.")
    people = _people(people_affected)
    eid, new = _insert(conn, incident_id, "file", f"{ev['filename']} ({ev['size_bytes']:,} bytes)", ev["sha256"], "sha256",
                       people, evidence_id, actor)
    if new:
        audit.record(conn, incident_id, actor, "exposure_recorded",
                     {"data_type": "file", "count": 1, "ids": [eid], "method": "sha256", "sha256": ev["sha256"],
                      "evidence_id": evidence_id})
    row = conn.execute("SELECT * FROM exposures WHERE id = ?", (eid,)).fetchone()
    return {"added": [_public(row, _also_in(conn, [ev["sha256"]], incident_id))] if new else [],
            "duplicates": 0 if new else 1, "invalid": []}


def remove(conn, exposure_id: str, actor: str, reason: str) -> dict:
    row = conn.execute("SELECT * FROM exposures WHERE id = ?", (exposure_id,)).fetchone()
    if not row:
        raise ExposureError(f"Exposure {exposure_id} not found.", 404)
    reason = (reason or "").strip()
    if len(reason) < 10:
        raise ExposureError("Give a reason of at least 10 characters for removing an entry.")
    conn.execute("DELETE FROM exposures WHERE id = ?", (exposure_id,))
    audit.record(conn, row["incident_id"], actor, "exposure_removed",
                 {"id": exposure_id, "data_type": row["data_type"], "label": row["label"], "reason": reason[:300]})
    return {"removed": exposure_id}


def summary(conn, incident_id: str) -> dict:
    rows = [dict(r) for r in conn.execute("SELECT * FROM exposures WHERE incident_id = ? ORDER BY CAST(substr(id, 5) AS INTEGER)",
                                          (incident_id,))]
    by_type: dict[str, dict] = {}
    for r in rows:
        t = by_type.setdefault(r["data_type"], {"data_type": r["data_type"], "type_label": TYPES.get(r["data_type"], r["data_type"]),
                                                  "items": 0, "people_affected": 0})
        t["items"] += 1
        t["people_affected"] = max(t["people_affected"], r["people_affected"]) if r["data_type"] == "file" else t["people_affected"] + r["people_affected"]
    return {"items": len(rows), "by_type": list(by_type.values()),
            "people_affected_max": max([t["people_affected"] for t in by_type.values()] or [0]), "rows": rows}


def list_for(conn, incident_id: str) -> dict:
    _incident(conn, incident_id)
    s = summary(conn, incident_id)
    other = _also_in(conn, [r["fingerprint"] for r in s["rows"]], incident_id)
    return {"incident_id": incident_id, "items": [_public(r, other) for r in s["rows"]], "by_type": s["by_type"],
            "people_affected_max": s["people_affected_max"], "key_source": key_source(),
            "types": [{"id": k, "label": v} for k, v in TYPES.items()]}


def check(conn, value: str, data_type: str | None = None) -> dict:
    """Is this value in any incident's register? The value is fingerprinted the same way and never stored."""
    types = [data_type] if data_type and data_type != "auto" else detect(value if isinstance(value, str) else "")
    if data_type and data_type != "auto" and data_type not in TYPES:
        raise ExposureError("Unknown data type.")
    fps: dict[str, str] = {}
    for t in types:
        try:
            fps[fingerprint(t, normalise(t, value))] = t
        except ExposureError as e:
            if data_type and data_type != "auto":
                raise e
    if not fps:
        raise ExposureError("That value is empty or too long to check.")
    marks = ",".join("?" * len(fps))
    rows = conn.execute(f"SELECT e.*, i.title FROM exposures e JOIN incidents i ON i.id = e.incident_id "
                        f"WHERE e.fingerprint IN ({marks}) ORDER BY e.recorded_at", list(fps)).fetchall()
    return {"found": bool(rows), "checked_as": sorted(set(fps.values())),
            "matches": [{"exposure_id": r["id"], "incident_id": r["incident_id"], "incident_title": r["title"],
                         "data_type": r["data_type"], "label": r["label"], "recorded_at": r["recorded_at"]} for r in rows],
            "note": "The value was fingerprinted to compare and was not stored or logged."}


def check_file(conn, data: bytes) -> dict:
    fp = hashlib.sha256(data).hexdigest()
    rows = conn.execute("SELECT e.*, i.title FROM exposures e JOIN incidents i ON i.id = e.incident_id "
                        "WHERE e.fingerprint = ? AND e.method = 'sha256' ORDER BY e.recorded_at", (fp,)).fetchall()
    return {"found": bool(rows), "sha256": fp, "checked_as": ["file"],
            "matches": [{"exposure_id": r["id"], "incident_id": r["incident_id"], "incident_title": r["title"],
                         "data_type": "file", "label": r["label"], "recorded_at": r["recorded_at"]} for r in rows],
            "note": "The file was hashed with SHA-256 to compare and was not stored."}


def report_lines(conn, incident_id: str) -> list[str]:
    """Plain-language lines for reports and regulatory drafts: types, counts and masked labels only."""
    s = summary(conn, incident_id)
    out = []
    for t in s["by_type"]:
        labels = [r["label"] for r in s["rows"] if r["data_type"] == t["data_type"]]
        shown = ", ".join(labels[:6]) + (f" and {len(labels) - 6} more" if len(labels) > 6 else "")
        out.append(f"{t['type_label']}: {t['items']} item(s), about {t['people_affected']} person(s) affected ({shown}).")
    return out
