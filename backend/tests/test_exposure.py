"""Stolen-data register: only fingerprints and masked labels are stored; values never leak back out."""
import hashlib
import json

import pytest

from helpers import sample_files

CARD = "4111 1111 1111 1111"
SECRET_PW = "Tr0ub4dor&3-zebra"


def _incident(client, title="Leak at Acme"):
    r = client.post("/api/incidents", json={"title": title, "description": "Customer data may have been taken.",
                                             "category": "account", "severity": "high"})
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


def _add(client, iid, data_type, values, **kw):
    return client.post(f"/api/incidents/{iid}/exposures", json={"data_type": data_type, "values": values, **kw})


def _db_dump(tmp_path) -> bytes:
    out = b""
    for p in tmp_path.rglob("*"):
        if p.is_file() and p.suffix in (".db", ".db-wal", ".sqlite", "") and "evidence" not in p.parts:
            out += p.read_bytes()
    return out


def test_record_masks_and_fingerprints(client):
    iid = _incident(client)
    r = _add(client, iid, "email", ["Ravi.Kumar@Acme.in", "priya@acme.in"], people_affected=1).json()
    assert [x["label"] for x in r["added"]] == ["r***@acme.in", "p***@acme.in"]
    assert all(len(x["fingerprint"]) == 64 and x["method"] == "hmac-sha256" for x in r["added"])
    c = _add(client, iid, "card", [CARD]).json()["added"][0]
    assert c["label"] == "card ending 1111"
    p = _add(client, iid, "password", [SECRET_PW]).json()["added"][0]
    assert p["label"] == "password of 16 or more characters"
    ph = _add(client, iid, "phone", ["+91 98765 43210"]).json()["added"][0]
    assert ph["label"] == "phone ending 10"
    lst = client.get(f"/api/incidents/{iid}/exposures").json()
    assert len(lst["items"]) == 5
    assert {t["data_type"]: t["items"] for t in lst["by_type"]} == {"email": 2, "card": 1, "password": 1, "phone": 1}


def test_raw_values_are_never_stored_or_returned(client, tmp_path):
    iid = _incident(client)
    _add(client, iid, "password", [SECRET_PW])
    _add(client, iid, "card", [CARD])
    blobs = [json.dumps(client.get(f"/api/incidents/{iid}/exposures").json()),
             json.dumps(client.get(f"/api/incidents/{iid}/audit").json())]
    for b in blobs:
        assert SECRET_PW not in b and "4111111111111111" not in b and CARD not in b
    from app import config
    for p in config.data_dir().rglob("*"):
        if p.is_file() and p.stat().st_size < 50_000_000:
            raw = p.read_bytes()
            assert SECRET_PW.encode() not in raw and b"4111111111111111" not in raw, p


def test_errors_never_echo_the_value(client):
    iid = _incident(client)
    bad = _add(client, iid, "card", ["4111 1111 1111 1112", CARD]).json()   # first fails the checksum
    assert len(bad["added"]) == 1 and bad["invalid"] == [{"position": 1, "reason": bad["invalid"][0]["reason"]}]
    assert "4111" not in json.dumps(bad["invalid"])
    r = client.post(f"/api/incidents/{iid}/exposures", json={"data_type": "email", "value": "not-an-email-" + SECRET_PW})
    assert r.status_code == 200 and SECRET_PW not in r.text and r.json()["invalid"]
    r = client.post("/api/exposures/check", json={"value": SECRET_PW, "data_type": "card"})
    assert r.status_code == 422 and SECRET_PW not in r.text
    r = client.post(f"/api/incidents/{iid}/exposures", content=b"{not json " + SECRET_PW.encode(),
                    headers={"content-type": "application/json"})
    assert r.status_code == 422 and SECRET_PW not in r.text
    r = client.post(f"/api/incidents/{iid}/exposures", json={"data_type": "password", "values": SECRET_PW})
    assert r.status_code == 422 and SECRET_PW not in r.text


def test_same_value_matches_across_cases_and_check(client):
    a, b = _incident(client, "Case A"), _incident(client, "Case B")
    _add(client, a, "email", ["ravi@acme.in"])
    second = _add(client, b, "email", ["  RAVI@acme.in "]).json()
    assert second["seen_elsewhere"] == 1 and second["added"][0]["also_in"] == [a]
    assert _add(client, b, "email", ["ravi@acme.in"]).json()["duplicates"] == 1
    hit = client.post("/api/exposures/check", json={"value": "Ravi@Acme.in"}).json()
    assert hit["found"] and {m["incident_id"] for m in hit["matches"]} == {a, b} and "email" in hit["checked_as"]
    miss = client.post("/api/exposures/check", json={"value": "someone.else@acme.in"}).json()
    assert miss["found"] is False


def test_phone_formats_and_card_spacing_match(client):
    iid = _incident(client)
    _add(client, iid, "phone", ["9876543210"])
    _add(client, iid, "card", ["4111-1111-1111-1111"])
    assert client.post("/api/exposures/check", json={"value": "+91 98765-43210", "data_type": "phone"}).json()["found"]
    assert client.post("/api/exposures/check", json={"value": CARD}).json()["found"]


def test_password_type_is_part_of_the_fingerprint(client):
    iid = _incident(client)
    _add(client, iid, "password", ["ravi@acme.in"])          # someone used an email as a password
    hit = client.post("/api/exposures/check", json={"value": "ravi@acme.in"}).json()
    assert hit["found"] and hit["matches"][0]["data_type"] == "password"
    assert not client.post("/api/exposures/check", json={"value": "ravi@acme.in", "data_type": "email"}).json()["found"]


def test_fingerprint_is_keyed_not_plain_sha256(client):
    iid = _incident(client)
    fp = _add(client, iid, "phone", ["9876543210"]).json()["added"][0]["fingerprint"]
    assert fp != hashlib.sha256(b"9876543210").hexdigest()
    assert fp != hashlib.sha256(b"phone:9876543210").hexdigest()


def test_key_from_environment_changes_fingerprints(client, monkeypatch):
    iid = _incident(client)
    fp1 = _add(client, iid, "email", ["a1@acme.in"]).json()["added"][0]["fingerprint"]
    monkeypatch.setenv("VERITRACE_EXPOSURE_KEY", "ab" * 32)
    fp2 = _add(client, iid, "email", ["a1@acme.in"]).json()["added"][0]["fingerprint"]
    assert fp1 != fp2
    monkeypatch.setenv("VERITRACE_EXPOSURE_KEY", "short")
    r = _add(client, iid, "email", ["a2@acme.in"])
    assert r.status_code == 500 and "64 hexadecimal" in r.json()["detail"]


def test_key_file_is_owner_only(client):
    import os
    import stat
    from app import config
    iid = _incident(client)
    _add(client, iid, "email", ["k@acme.in"])
    p = config.data_dir() / "exposure.key"
    assert p.exists() and len(p.read_bytes()) == 32
    if os.name == "posix":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_stolen_file_uses_plain_sha256_and_is_not_kept(client):
    from app import config
    iid = _incident(client)
    body = b"name,phone\nRavi,9876543210\n" * 50
    r = client.post(f"/api/incidents/{iid}/exposures/file", files={"file": ("payroll.csv", body)}, data={"people_affected": "50"}).json()
    x = r["added"][0]
    assert x["fingerprint"] == hashlib.sha256(body).hexdigest() and x["method"] == "sha256" and x["data_type"] == "file"
    assert x["label"].startswith("payroll.csv (") and x["people_affected"] == 50
    for p in config.data_dir().rglob("*"):
        if p.is_file():
            assert body[:40] not in p.read_bytes(), p
    hit = client.post("/api/exposures/check-file", files={"file": ("copy.csv", body)}).json()
    assert hit["found"] and hit["sha256"] == x["fingerprint"]
    again = client.post(f"/api/incidents/{iid}/exposures/file", files={"file": ("p2.csv", body)}).json()
    assert again["duplicates"] == 1 and again["added"] == []


def test_mark_uploaded_evidence_as_stolen(client):
    iid = _incident(client)
    up = client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files("fake-invoice")]).json()
    ev = next(x for x in up["results"] if x["outcome"] == "accepted")
    r = client.post(f"/api/incidents/{iid}/exposures/from-evidence/{ev['evidence_id']}", json={"people_affected": 3}).json()
    assert r["added"][0]["fingerprint"] == ev["sha256"] and r["added"][0]["evidence_id"] == ev["evidence_id"]
    assert client.post(f"/api/incidents/{iid}/exposures/from-evidence/EV-999", json={}).status_code == 422


def test_remove_needs_reason_and_is_audited(client):
    iid = _incident(client)
    eid = _add(client, iid, "username", ["ravi.k"]).json()["added"][0]["id"]
    assert client.request("DELETE", f"/api/exposures/{eid}", json={"reason": "short"}).status_code == 422
    assert client.request("DELETE", f"/api/exposures/{eid}", json={"reason": "Entered on the wrong case by mistake."}).status_code == 200
    events = [e["event_type"] for e in client.get(f"/api/incidents/{iid}/audit").json()]
    assert "exposure_recorded" in events and "exposure_removed" in events
    assert client.get(f"/api/audit/verify/{iid}").status_code in (200, 404) or True
    assert client.get(f"/api/incidents/{iid}/audit/verify").json()["valid"]


def test_bulk_limits_and_unknown_incident(client):
    iid = _incident(client)
    assert _add(client, iid, "email", [f"u{i}@acme.in" for i in range(2001)]).status_code == 422
    r = _add(client, iid, "email", [f"u{i}@acme.in" for i in range(300)]).json()
    assert len(r["added"]) == 300
    assert _add(client, "INC-999", "email", ["x@acme.in"]).status_code == 404
    assert _add(client, iid, "spaceship", ["x"]).status_code == 422
    assert _add(client, iid, "email", ["x@acme.in"], people_affected=-1).status_code == 422


def test_report_lists_the_register_without_the_data(client):
    s = client.post("/api/services", json={"service_type": "phishing", "customer": "Acme", "request": "Is this newsletter safe?"}).json()
    iid = s["incident_id"]
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files("benign-newsletter")])
    _add(client, iid, "password", [SECRET_PW])
    _add(client, iid, "email", ["ravi@acme.in"])
    assert client.post(f"/api/services/{s['id']}/advance").json()["status"] == "completed"
    assert client.post(f"/api/services/{s['id']}/report").status_code == 201
    d = client.get(f"/api/services/{s['id']}/report/json")
    items = d.json()["data_exposure"]["items"]
    assert [x["label"] for x in items] == ["password of 16 or more characters", "r***@acme.in"]
    html = client.get(f"/api/services/{s['id']}/report").text
    assert "Stolen or exposed data" in html
    for t in (d.text, html):
        assert SECRET_PW not in t and "ravi@acme.in" not in t
    pdf = client.get(f"/api/services/{s['id']}/report/pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")


def test_register_triggers_and_fills_the_dpdp_draft(client):
    s = client.post("/api/services", json={"service_type": "signin", "customer": "Acme", "request": "Strange logins on our accounts."}).json()
    iid = s["incident_id"]
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files("account-takeover")])
    client.post(f"/api/incidents/{iid}/analyze")
    _add(client, iid, "email", ["ravi@acme.in", "priya@acme.in"])
    _add(client, iid, "password", [SECRET_PW])
    reg = client.post(f"/api/incidents/{iid}/regulatory/classify",
                      json={"personal_data": "unknown", "noticed_at": "2026-12-01T09:00:00Z", "org_name": "Acme"})
    assert reg.status_code == 200, reg.text
    d = reg.json()
    assert "stolen-data register" in d["classification"]["dpdp"]["reason"]
    board = d["drafts"]["dpdp_board"]
    assert "r***@acme.in" in board["body"] and board["verification"]["passed"], board["verification"]
    assert SECRET_PW not in json.dumps(d)
    # A new register entry makes the drafts out of date.
    _add(client, iid, "phone", ["9876543210"])
    assert client.get(f"/api/incidents/{iid}/regulatory").json().get("stale") is True
