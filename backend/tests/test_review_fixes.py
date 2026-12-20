"""Regression tests for the hackathon review findings (December 2026). Each test failed before its fix.

1. The verifier checked that cited records exist, not that they support the claim.
2. The advertised live evaluation (run_corpus --live) crashed at its final step; the Python lockfile was missing.
3. Two-person approval could be bypassed: whoever started the agent run could approve its proposals alone.
4. Read-only staff (viewer) could write through the customer portal.
5. The notice to affected people said the authorities were informed without checking any filing.
"""
import json
from pathlib import Path

import pytest

from helpers import sample_files
from test_security import login, make, secure  # noqa: F401  (fixtures)

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ 1. claims must be supported by what they cite
@pytest.fixture()
def known(client):
    from app.agent import verifier
    from app.db import session
    iid = client.post("/api/incidents", json={"title": "Fake invoice", "category": "phishing", "severity": "high"}).json()["id"]
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files("fake-invoice")])
    client.post(f"/api/incidents/{iid}/analyze")
    client.post(f"/api/incidents/{iid}/reason")
    with session() as conn:
        return verifier.build_known(conn, iid)


def _about(k, word):
    return next(i for i in sorted(k.finding_ids) if word in k.texts[i])


def _not_about(k, word):
    return next(i for i in sorted(k.finding_ids) if word not in k.texts[i])


def test_claim_citing_the_right_record_passes(known):
    from app.agent import verifier
    f = _about(known, "acme-invoices.test")
    assert verifier.check_claim(known, {"text": "The domain acme-invoices.test is on the indicator list.", "cites": [f]}) == []


def test_claim_citing_an_existing_but_unrelated_record_is_rejected(known):
    from app.agent import verifier
    other = _not_about(known, "acme-invoices.test")
    why = verifier.check_claim(known, {"text": "The domain acme-invoices.test is on the indicator list.", "cites": [other]})
    assert any("acme-invoices.test" in w and other in w for w in why), why


def test_claim_with_no_topic_in_common_is_rejected(known):
    from app.agent import verifier
    f = _about(known, "acme-invoices.test")
    why = verifier.check_claim(known, {"text": "Ransomware encrypted the payroll server overnight.", "cites": [f]})
    assert any("shares no topic" in w for w in why), why


def test_claim_with_the_wrong_severity_is_rejected(known):
    from app.agent import verifier
    f = next(i for i in sorted(known.finding_ids) if known.severity[i] != "high")
    title = known.texts[f].split(" severity")[0][:60]
    why = verifier.check_claim(known, {"text": f"High severity: {title}.", "cites": [f]})
    assert any("high severity" in w for w in why), why


def test_hypothesis_label_must_cite_the_hypothesis(known):
    from app.agent import verifier
    hid, label = next(iter(known.hyp_labels.items()))
    f = sorted(known.finding_ids)[0]
    why = verifier.check_claim(known, {"text": "The rule engine rates this explanation.", "cites": [f], "hypothesis_id": hid, "label": label})
    assert any(f"does not cite {hid}" in w for w in why), why


def test_model_claims_with_unrelated_citations_never_reach_the_report(client):
    """End to end: a scripted model cites a real but unrelated finding; the claim is rejected, not verified."""
    from app.agent import runner
    from app.db import session
    iid = client.post("/api/incidents", json={"title": "Fake invoice", "category": "phishing", "severity": "high"}).json()["id"]
    client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files("fake-invoice")])
    client.post(f"/api/incidents/{iid}/analyze")
    findings = client.get(f"/api/incidents/{iid}/findings").json()
    unrelated = next(f["id"] for f in findings if "acme-invoices" not in (f["title"] + f["description"]).lower())
    n = {"i": 0}

    def model(system, messages, tools):
        n["i"] += 1
        u = lambda name, **inp: {"type": "tool_use", "id": f"t{n['i']}", "name": name, "input": inp}  # noqa: E731
        if n["i"] == 1:
            return {"content": [u("get_case_overview")], "usage": {}}
        return {"content": [u("finish_case", headline="Phishing indicators recorded.",
                              claims=[{"text": "The sender domain acme-invoices.test is a listed indicator.", "cites": [unrelated]}])],
                "usage": {}}
    with session() as conn:
        run = runner.run(conn, iid, llm=model)
    assert run["stats"]["claims_rejected"] == 1 and run["stats"]["claims_verified"] == 0


# ------------------------------------------------------------------ 2. live evaluation and lockfile
def _scripted_model():
    n = {"i": 0}

    def call(system, messages, tools):
        n["i"] += 1
        u = lambda name, **inp: {"type": "tool_use", "id": f"t{n['i']}", "name": name, "input": inp}  # noqa: E731
        if n["i"] == 1:
            return {"content": [u("get_case_overview")], "usage": {"input_tokens": 10, "output_tokens": 5}}
        return {"content": [u("finish_case", headline="Findings recorded for a person to review.", claims=[])],
                "usage": {"input_tokens": 10, "output_tokens": 5}}
    return call


def test_live_corpus_runs_to_the_end_and_renders(monkeypatch, tmp_path):
    monkeypatch.setenv("VERITRACE_DATA", str(tmp_path / "d"))
    monkeypatch.setenv("VERITRACE_AUTH", "off")
    from app.agent import providers
    from app.evaluation import report_corpus, run_corpus
    monkeypatch.setattr(providers, "available", lambda: True)
    monkeypatch.setattr(providers, "make_call", _scripted_model)
    out = run_corpus.main(live=True, limit=4)
    live = out["summary"]["live_model"]
    assert live["cases"] == 4 and live["model_runs"] == [4, 4]
    assert live["input_tokens"] > 0 and "flagged_by_findings" in live
    md = report_corpus.render(out)
    assert "## Live model" in md and "Runs that used the model: 4 of 4" in md


def test_live_corpus_refuses_without_a_model(monkeypatch, tmp_path):
    monkeypatch.setenv("VERITRACE_DATA", str(tmp_path / "d"))
    from app.agent import providers
    from app.evaluation import run_corpus
    monkeypatch.setattr(providers, "available", lambda: False)
    with pytest.raises(SystemExit) as e:
        run_corpus.main(live=True, limit=1)
    assert "needs a configured model" in str(e.value)


def test_python_lockfile_pins_every_requirement_with_hashes():
    lock = (ROOT / "requirements.lock").read_text()
    reqs = [ln.split(">=")[0].split("[")[0].strip().lower() for ln in (ROOT / "requirements.txt").read_text().splitlines()
            if ln.strip() and not ln.startswith("#")]
    pinned = {ln.split("==")[0].strip().lower() for ln in lock.splitlines() if "==" in ln and not ln.startswith(" ")}
    assert set(reqs) <= pinned, set(reqs) - pinned
    assert "--hash=sha256:" in lock
    assert "requirements.lock" in (ROOT / "Dockerfile").read_text()
    assert "--require-hashes -r backend/requirements.lock" in (ROOT.parent / ".github/workflows/ci.yml").read_text()
    assert (ROOT.parent / "frontend/package-lock.json").exists()


# ------------------------------------------------------------------ 3. two-person approval
def _case_with_agent_proposals(c):
    iid = c.post("/api/incidents", json={"title": "Fake invoice", "category": "phishing", "severity": "high"}).json()["id"]
    c.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files("fake-invoice")])
    run = c.post(f"/api/incidents/{iid}/agent/run")
    assert run.status_code == 201, run.text
    acts = [a for a in c.get(f"/api/incidents/{iid}/actions").json() if a["status"] == "pending_approval"]
    assert acts, "the agent proposed nothing to approve"
    return iid, acts


def test_person_who_ran_the_agent_cannot_approve_its_proposals(secure):
    make(secure, "alice", "approver"); make(secure, "bob", "approver")
    alice, bob = login(secure, "alice"), login(secure, "bob")
    iid, acts = _case_with_agent_proposals(alice)
    a = acts[0]
    assert a["proposed_by"] in ("service_manager", "ai_agent") and a["requested_by"] == "alice"
    r = alice.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "alice", "note": "Looks right."})
    assert r.status_code == 422 and "started the run" in r.json()["detail"]
    ok = bob.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "bob", "note": "Checked the finding."})
    assert ok.status_code == 200 and ok.json()["status"] == "approved"


def test_approver_name_in_the_body_cannot_be_spoofed(secure):
    make(secure, "alice", "approver"); make(secure, "bob", "approver")
    alice = login(secure, "alice")
    iid, acts = _case_with_agent_proposals(alice)
    r = alice.post(f"/api/incidents/{iid}/actions/{acts[0]['id']}/approve", json={"approver": "bob", "note": "Pretending to be Bob."})
    assert r.status_code == 422                                        # rewritten to alice, then refused
    body = json.dumps({"approver": "bob", "note": "x"}).encode()
    for ct in ("", "text/plain", "application/x-www-form-urlencoded"):
        r = alice.post(f"/api/incidents/{iid}/actions/{acts[0]['id']}/approve", content=body, headers={"content-type": ct})
        assert r.status_code == 422, (ct, r.status_code)              # never parsed as an approval
    assert all(a["status"] != "approved" for a in alice.get(f"/api/incidents/{iid}/actions").json())


def test_service_advance_counts_as_requesting(secure):
    make(secure, "alice", "approver"); make(secure, "bob", "approver")
    alice, bob = login(secure, "alice"), login(secure, "bob")
    s = alice.post("/api/services", json={"service_type": "phishing", "customer": "Acme", "request": "Check this invoice email."}).json()
    alice.post(f"/api/incidents/{s['incident_id']}/evidence", files=[("files", f) for f in sample_files("fake-invoice")])
    alice.post(f"/api/services/{s['id']}/advance")
    alice.post(f"/api/services/{s['id']}/continue-without-evidence", json={"reason": "The customer has no sign-in logs for that day."})
    alice.post(f"/api/services/{s['id']}/advance")
    acts = [a for a in alice.get(f"/api/incidents/{s['incident_id']}/actions").json() if a["status"] == "pending_approval"]
    assert acts and all(a["requested_by"] == "alice" for a in acts)
    assert alice.post(f"/api/incidents/{s['incident_id']}/actions/{acts[0]['id']}/approve", json={"note": "ok"}).status_code == 422
    assert bob.post(f"/api/incidents/{s['incident_id']}/actions/{acts[0]['id']}/approve", json={"note": "ok"}).status_code == 200


# ------------------------------------------------------------------ 4. viewers are read-only everywhere
def test_viewer_cannot_write_through_the_portal(secure):
    make(secure, "vic", "viewer"); make(secure, "ana", "analyst")
    vic, ana = login(secure, "vic"), login(secure, "ana")
    body = {"service_type": "phishing", "request": "A viewer must not be able to open this case."}
    r = vic.post("/api/portal/cases?customer=Acme", json=body)
    assert r.status_code == 403 and "needs analyst" in r.json()["detail"]
    assert vic.get("/api/portal/cases?customer=Acme").status_code == 200        # reading is still allowed
    made = ana.post("/api/portal/cases?customer=Acme", json=body)
    assert made.status_code == 201
    sid = made.json()["id"]
    assert vic.post(f"/api/portal/cases/{sid}/evidence?customer=Acme", files=[("files", ("a.txt", b"x"))]).status_code == 403
    assert vic.post(f"/api/portal/cases/{sid}/continue?customer=Acme", json={"reason": "A viewer trying to continue."}).status_code == 403


def test_viewer_is_refused_on_every_write_route(secure):
    """Every non-GET API route refuses a viewer before it runs, whatever the body."""
    from app.main import app
    make(secure, "vic", "viewer")
    vic = login(secure, "vic")
    for route in app.routes:
        path = getattr(route, "path", "")
        for method in sorted(getattr(route, "methods", set()) - {"GET", "HEAD", "OPTIONS"}):
            if not path.startswith("/api/") or path.startswith(("/api/auth/", "/api/public/")):
                continue
            url = path.replace("{", "").replace("}", "")
            r = vic.request(method, url, json={})
            assert r.status_code == 403, (method, path, r.status_code)


def test_client_login_still_uses_its_own_portal(secure):
    secure.store.create_user("acme-client", "client", "default", "correct-horse-9", display="Acme")
    cl = login(secure, "acme-client")
    r = cl.post("/api/portal/cases", json={"service_type": "phishing", "request": "Our receptionist got a strange invoice."})
    assert r.status_code == 201, r.text


# ------------------------------------------------------------------ 5. the notice to people does not invent a report
def _reg_case(c):
    s = c.post("/api/services", json={"service_type": "signin", "customer": "Acme", "request": "Strange logins."}).json()
    c.post(f"/api/incidents/{s['incident_id']}/evidence", files=[("files", f) for f in sample_files("account-takeover")])
    c.post(f"/api/services/{s['id']}/advance")
    return s["incident_id"]


def _notice(g):
    d = g["drafts"]["dpdp_principals"]
    return next(x["text"] for x in d["sections"] if x["heading"] == "What we have done"), d


def test_notice_does_not_claim_a_report_before_one_is_filed(client):
    iid = _reg_case(client)
    g = client.post(f"/api/incidents/{iid}/regulatory/classify", json={"actor": "ana", "personal_data": "yes"}).json()
    text, d = _notice(g)
    import re
    stated = re.sub(r"\[TO COMPLETE:[^\]]*\]", "", text).lower()
    assert "reported" not in stated and "authorities" not in stated
    assert "TO COMPLETE" in text and any("reported to CERT-In" in f for f in d["open_fields"])
    assert d["verification"]["passed"], d["verification"]


def test_notice_names_the_recorded_report_after_filing(secure):
    make(secure, "pat", "approver"); make(secure, "pia", "approver")
    pat, pia = login(secure, "pat"), login(secure, "pia")
    iid = _reg_case(pat)
    pat.post(f"/api/incidents/{iid}/regulatory/classify", json={"personal_data": "yes"})
    pia.post(f"/api/incidents/{iid}/regulatory/approve",
             json={"note": "Reviewed the drafts.", "file": ["cert_in", "dpdp_board", "dpdp_principals"]})
    r = pat.post(f"/api/incidents/{iid}/regulatory/filings/cert_in/submitted",
                 json={"reference": "CERTIN-2026-0042", "acknowledge_open_fields": True})
    assert r.status_code == 200, r.text
    text, d = _notice(r.json())
    assert "We reported the incident to CERT-In on" in text and "CERTIN-2026-0042" in text
    assert "Data Protection Board" not in text                             # not filed yet, so not claimed
    assert d["verification"]["passed"]
    events = [e["event_type"] for e in pat.get(f"/api/incidents/{iid}/audit").json()]
    assert "regulatory_notice_updated" in events


def test_a_notice_that_claims_an_unfiled_report_fails_verification():
    from app.regulatory import drafts
    assert drafts.REPORTED_RE.search("We have reported the incident to the authorities as the law requires.")
    assert drafts.REPORTED_RE.search("We informed CERT-In yesterday.")
    assert not drafts.REPORTED_RE.search("We are investigating and working to stop it happening again.")
    assert drafts.reported_line({}) == ""
