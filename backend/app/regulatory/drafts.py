"""Draft filings. Every sentence comes from a stored finding, observation or evidence record, and carries its IDs.
Anything the records cannot supply is listed as an open field for the organisation, never invented. Each draft is
then run through the same text guard the language-model output goes through (unknown record IDs, certainty words)."""
import re

from .. import guard

# Quoted data (evidence values, file names, what the organisation typed) sits between these marks. The text check
# looks at what VERITRACE itself claims, not at words inside a sender address or a company name, so an attacker
# cannot block a filing by putting "confirmed" in an email address.
S, E = "\x1e", "\x1f"
SPAN = re.compile(S + r".*?" + E, re.S)
CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def clean(v) -> str:
    """One line, no control characters. Stops a typed value from posing as a new section of the filing."""
    return " ".join(CTRL.sub("", str(v)).split())


def data(v) -> str:
    return f"{S}{clean(v)}{E}"

CERT_IN_TO = "CERT-In (incident@cert-in.org.in). Check CERT-In's current reporting instructions before sending."
DPDP_TO = "Data Protection Board of India (channel to be confirmed once the Board's reporting portal is open)."

SEV_WORD = {"high": "high", "medium": "medium", "low": "low", "info": "informational"}


def _facts(ctx, case_inputs: dict) -> dict:
    obs = lambda *kinds: sorted({o["value"] for o in ctx.obs if o["kind"] in kinds})
    return {
        "findings": [{"id": f["id"], "title": f["title"], "severity": f["severity"], "evidence": f["evidence_ids"]} for f in ctx.findings
                     if f["severity"] in ("medium", "high")],
        "evidence": [{"id": e["id"], "file": e["filename"], "sha256": e["sha256"], "received": e["received_at"]} for e in ctx.evidence],
        "ips": obs("ip"), "domains": obs("domain"), "hashes": obs("file_hash"), "senders": obs("email_address"), "users": obs("user"),
        "inputs": case_inputs,
    }


def _fill(value, open_fields: list[str], label: str) -> str:
    """The value, or a visible marker naming what the organisation still has to supply. Never a guess."""
    if value and clean(value):
        return data(value)
    if label not in open_fields:
        open_fields.append(label)
    return f"[TO COMPLETE: {label}]"


def _list(items: list[str], limit: int = 12) -> str:
    if not items:
        return "none recorded"
    return data(", ".join(items[:limit])) + (f" (and {len(items) - limit} more)" if len(items) > limit else "")


def _finding_lines(facts: dict) -> list[str]:
    return [f"- {f['id']} ({SEV_WORD[f['severity']]}): {f['title']}. Evidence: {', '.join(f['evidence']) or 'none'}." for f in facts["findings"]]


def _actions(conn, incident_id: str) -> list[str]:
    rows = conn.execute("SELECT id, template, target, status FROM actions WHERE incident_id = ? AND execution IS NOT NULL ORDER BY id",
                        (incident_id,)).fetchall()
    return [f"- {r['id']}: {r['template'].replace('_', ' ')} on {data(r['target'])} ({r['status']}; run in the VERITRACE sandbox, so the organisation must confirm what was applied in its real systems)" for r in rows]


def _register(lines: list[str]) -> str:
    if not lines:
        return ""
    return ("\nRecorded in the stolen-data register (masked; the firm holds only one-way hash fingerprints, never the data):\n"
            + "\n".join(f"- {data(l)}" for l in lines))


REGULATORS = {"cert_in": "CERT-In", "dpdp_board": "the Data Protection Board of India"}
# A notice to affected people must not tell them the authorities were informed unless a filing is recorded.
REPORTED_RE = re.compile(r"\b(?:reported|notified|informed|told|intimated)\b[^.\n]{0,60}\b(?:authorit|regulator|cert-in|board|government|police)",
                         re.I)


def build(conn, incident: dict, ctx, cls: dict, inputs: dict, noticed_at: str, filings: dict | None = None,
          only: tuple[str, ...] | None = None) -> dict:
    from ..exposure import report_lines
    facts = _facts(ctx, inputs)
    facts["exposed"] = report_lines(conn, incident["id"])
    filings = filings or {}
    out = {}
    if cls["cert_in"]["applies"] != "not_established" and (not only or "cert_in" in only):
        out["cert_in"] = _cert_in(conn, incident, cls, inputs, noticed_at, facts)
    if cls["dpdp"]["applies"] != "not_established":
        if not only or "dpdp_board" in only:
            out["dpdp_board"] = _dpdp_board(conn, incident, cls, inputs, noticed_at, facts)
        if not only or "dpdp_principals" in only:
            out["dpdp_principals"] = _principals(incident, cls, inputs, noticed_at, facts, filings)
    for d in out.values():
        marked = d.pop("_marked")
        reason = guard.check(SPAN.sub(" ", marked), facts)
        said = re.sub(r"\[TO COMPLETE:[^\]]*\]", " ", SPAN.sub(" ", marked))   # what the notice states, not its to-do markers
        if reason is None and d["kind"] == "dpdp_principals" and REPORTED_RE.search(said):
            told = [k for k, f in filings.items() if k in REGULATORS and f.get("status") == "submitted"]
            if not told:
                reason = "it tells people the authorities were informed, but no report to CERT-In or the Board is recorded as submitted"
        d["verification"] = {"passed": reason is None, "reason": reason,
                             "checks": "record IDs exist in the case; no certainty wording (quoted data is exempt); "
                                       "the notice to people claims a report to the authorities only once one is recorded as submitted"}
    return out


def reported_line(filings: dict) -> str:
    """What the notice may say about reporting, from the filings actually recorded as submitted."""
    done = [(REGULATORS[k], f) for k, f in sorted(filings.items()) if k in REGULATORS and f.get("status") == "submitted"]
    if not done:
        return ""
    parts = [f"{who} on {f['submitted_at'][:10]}" + (f" (reference {data(f['reference'])})" if f.get("reference") else "")
             for who, f in done]
    return "We reported the incident to " + " and ".join(parts) + "."


def _wrap(kind, title, to, sections, open_fields, cls_block):
    marked = "\n\n".join(f"{h}\n{t}" for h, t in sections)
    strip = lambda t: t.replace(S, "").replace(E, "")
    return {"kind": kind, "title": title, "to": to, "sections": [{"heading": h, "text": strip(t)} for h, t in sections],
            "body": strip(marked), "_marked": marked, "open_fields": open_fields, "basis": cls_block.get("basis", [])}


def _cert_in(conn, inc, cls, inp, noticed_at, facts):
    of: list[str] = []
    c = cls["cert_in"]
    sections = [
        ("1. Reporting organisation", f"Name: {_fill(inp.get('org_name'), of, 'organisation name')}\n"
         f"Contact: {_fill(inp.get('contact_name'), of, 'contact person')}, {_fill(inp.get('contact_email'), of, 'contact email')}, {_fill(inp.get('contact_phone'), of, 'contact phone')}"),
        ("2. Type of incident (CERT-In list)", "; ".join(c["types"]) + f"\nBasis in this case: {', '.join(c['basis'])}. Rated '{c['applies']}', which is a proposal for a person to decide."),
        ("3. When it was noticed", f"{noticed_at} (UTC). The 6-hour reporting period runs from this time."),
        ("4. Systems and people affected", _fill(inc.get("affected"), of, "affected systems and users") + f"\nUsers seen in the records: {_list(facts['users'])}."),
        ("5. What the records show", "\n".join(_finding_lines(facts)) or "No medium or high findings."),
        ("6. Indicators", f"IP addresses: {_list(facts['ips'])}\nDomains: {_list(facts['domains'])}\nFile hashes (SHA256): {_list(facts['hashes'])}\nSender addresses: {_list(facts['senders'])}"),
        ("7. Evidence held", "\n".join(f"- {e['id']}: {data(e['file'])} (SHA256 {e['sha256']}, received {e['received']})" for e in facts["evidence"]) +
         "\nThe case's audit ledger is hash-chained; the evidence pack is attached."),
        ("8. Actions taken", "\n".join(_actions(conn, inc["id"])) or "No action has been run through VERITRACE."),
        ("9. Impact", _fill(None, of, "business impact (systems down, data affected)") + _register(facts["exposed"])),
    ]
    return _wrap("cert_in", "CERT-In incident report (draft)", CERT_IN_TO, sections, of, c)


def _dpdp_board(conn, inc, cls, inp, noticed_at, facts):
    of: list[str] = []
    c = cls["dpdp"]
    sections = [
        ("1. Data Fiduciary", f"Name: {_fill(inp.get('org_name'), of, 'organisation name')}\nContact: {_fill(inp.get('contact_name'), of, 'contact person')}, {_fill(inp.get('contact_email'), of, 'contact email')}"),
        ("2. Nature of the breach", f"{c['reason']} Basis: {', '.join(c['basis']) or 'none'}.\n" + "\n".join(_finding_lines(facts))),
        ("3. Extent", _fill(inp.get("extent"), of, "number of Data Principals and kinds of personal data affected") + _register(facts["exposed"])),
        ("4. Timing", f"Became aware: {noticed_at} (UTC). The 72-hour detailed report is due 72 hours after this time."),
        ("5. Location", "Affected systems: " + _fill(inc.get("affected"), of, "affected systems")),
        ("6. Likely impact", _fill(inp.get("impact"), of, "likely impact on Data Principals")),
        ("7. Events and circumstances (for the 72-hour report)", "\n".join(_finding_lines(facts)) or "none recorded"),
        ("8. Measures taken or proposed", "\n".join(_actions(conn, inc["id"])) or "No action has been run through VERITRACE."),
        ("9. Person who caused the breach", f"Indicators recorded: IP addresses {_list(facts['ips'])}; domains {_list(facts['domains'])}. The records do not identify a person."),
        ("10. Intimation to Data Principals", "See the separate notice to affected people. Record when and how it was sent."),
    ]
    return _wrap("dpdp_board", "Data Protection Board intimation and 72-hour report (draft)", DPDP_TO, sections, of, c)


def _principals(inc, cls, inp, noticed_at, facts, filings=None):
    of: list[str] = []
    told = reported_line(filings or {})
    done = "We are investigating and working to stop it happening again." + (
        f" {told}" if told else
        " " + _fill(None, of, "whether and when the incident was reported to CERT-In and the Data Protection Board; "
                              "say it only after the report has been sent"))
    org = _fill(inp.get("org_name"), of, "organisation name")
    what = "; ".join(sorted({f["title"].lower() for f in facts["findings"]})) or "unusual activity"
    sections = [
        ("Subject", f"A security incident at {org} that may involve your personal data"),
        ("What happened", f"On {noticed_at} (UTC) we noticed a security incident. Our review recorded: {what}."),
        ("What information may be involved", _fill(inp.get("extent"), of, "kinds of personal data involved")
         + ("\nOur records show these kinds of information: " + data("; ".join(sorted({l.split(':')[0] for l in facts["exposed"]}))) + "." if facts["exposed"] else "")),
        ("What we have done", done),
        ("What you can do", "Change your password for our service and for any account that uses the same password. Turn on two-step sign-in. Do not share one-time codes. Be careful with messages that ask you to click a link or pay money."),
        ("Who to contact", f"{_fill(inp.get('contact_name'), of, 'contact person')}, {_fill(inp.get('contact_email'), of, 'contact email')}, {_fill(inp.get('contact_phone'), of, 'contact phone')}"),
    ]
    return _wrap("dpdp_principals", "Notice to affected people (draft)", "Each affected Data Principal, by a channel you normally use with them.", sections, of, cls["dpdp"])
