"""The case agent: rule planner parity, scripted model runs, and the verifier that stands between both and the records."""
import json

import pytest
from conftest import upload
from helpers import make_incident, reason, sample_files

from app.agent import runner, verifier


def _case(client, name, category="phishing"):
    iid = client.post("/api/incidents", json={"title": "Case", "category": category, "severity": "high"}).json()["id"]
    r = client.post(f"/api/incidents/{iid}/evidence", files=[("files", f) for f in sample_files(name)])
    assert all(x["outcome"] == "accepted" for x in r.json()["results"])
    assert client.post(f"/api/incidents/{iid}/analyze").status_code == 200
    return iid


def _run(client, iid):
    r = client.post(f"/api/incidents/{iid}/agent/run")
    assert r.status_code == 201, r.text
    return r.json()


class Script:
    """A scripted stand-in for the model. Each entry is a list of content blocks; usage is fixed."""

    def __init__(self, *turns):
        self.turns, self.seen = list(turns), []

    def __call__(self, system, messages, tools):
        self.seen.append(messages[-1])
        if not self.turns:
            raise RuntimeError("script exhausted")
        t = self.turns.pop(0)
        if isinstance(t, Exception):
            raise t
        return {"content": t, "usage": {"input_tokens": 100, "output_tokens": 20}}


def use(i, name, **inp):
    return {"type": "tool_use", "id": f"toolu_{i}", "name": name, "input": inp}


def ids(client, iid):
    f = client.get(f"/api/incidents/{iid}/findings").json()
    return {"findings": [x["id"] for x in f], "ioc": [x["id"] for x in f if x["rule_id"] == "R-IOC-001"]}


# ------------------------------------------------------------------ rule planner
@pytest.mark.parametrize("name,category,actions", [
    ("fake-invoice", "phishing", True), ("conflicting-evidence", "phishing", True), ("account-takeover", "account", True),
    ("password-spray", "account", True), ("benign-newsletter", "phishing", False), ("legit-travel", "account", False),
    ("prompt-injection", "phishing", False)])
def test_rule_planner_passes_its_own_verifier(client, name, category, actions):
    run = _run(client, _case(client, name, category))
    assert run["mode"] == "rules" and run["status"] == "completed"
    assert run["stats"]["rejected"] == 0 and run["stats"]["claims_rejected"] == 0
    assert run["stats"]["claims_verified"] >= 1
    assert (run["stats"]["proposals_accepted"] > 0) is actions, run["stats"]   # benign cases get no action
    assert [s["seq"] for s in run["steps"]] == list(range(1, len(run["steps"]) + 1))
    assert "not confirmation" in run["result"]["headline"]


def test_agent_status_without_model(client):
    s = client.get("/api/agent/status").json()
    assert s["mode"] == "rules" and s["llm_available"] is False


def test_trace_hash_is_in_the_audit_chain_and_chain_stays_valid(client):
    iid = _case(client, "fake-invoice")
    run = _run(client, iid)
    ev = client.get(f"/api/incidents/{iid}/audit").json()
    events = ev["events"] if isinstance(ev, dict) else ev
    fin = [e for e in events if e["event_type"] == "agent_run_finished"]
    assert fin and run["stats"]["trace_sha256"] in json.dumps(fin[-1])
    assert client.get(f"/api/incidents/{iid}/audit/verify").json()["valid"] is True


def test_agent_never_approves_its_own_proposals(client):
    iid = _case(client, "fake-invoice")
    _run(client, iid)
    acts = client.get(f"/api/incidents/{iid}/actions").json()
    assert acts and all(a["status"] == "pending_approval" and a["approval"] is None for a in acts)
    r = client.post(f"/api/incidents/{iid}/actions/{acts[0]['id']}/approve", json={"approver": acts[0]["proposed_by"], "note": "x"})
    assert r.status_code == 422


def test_viewer_cannot_start_a_run(client):
    from app.security.middleware import needed_role
    assert needed_role("POST", "/api/incidents/INC-001/agent/run") == "analyst"
    assert needed_role("GET", "/api/agent/runs/AG-001") == "viewer"


# ------------------------------------------------------------------ scripted model
def test_good_model_run_is_accepted_and_labelled(client):
    iid = _case(client, "fake-invoice")
    reason(client, iid)
    i = ids(client, iid)
    domain = "acme-invoices.test"
    hyp = client.get(f"/api/incidents/{iid}/reasoning").json()["payload"]["hypotheses"][0]
    script = Script(
        [{"type": "text", "text": "Starting with the overview."}, use(1, "get_case_overview")],
        [use(2, "list_findings"), use(3, "get_hypotheses")],
        [use(4, "propose_action", template="block_domain", target=domain, rationale=f"{domain} matches the local indicator list.", cites=[i["ioc"][0]])],
        [use(5, "finish_case", headline=f"One suspicious domain, {domain}, is linked to this email.",
             claims=[{"text": f"The rule engine rates '{hyp['title']}' as {hyp['status']}.", "cites": [hyp["id"]], "hypothesis_id": hyp["id"], "label": hyp["status"]}])],
    )
    with __import__("app.db", fromlist=["session"]).session() as conn:
        run = runner.run(conn, iid, llm=script)
    assert run["mode"] == "llm" and run["status"] == "completed"
    assert run["stats"]["input_tokens"] == 400 and run["stats"]["model_calls"] == 4
    assert run["stats"]["claims_verified"] == 1 and run["stats"]["proposals_accepted"] == 1
    assert any(s["kind"] == "thought" for s in run["steps"])
    acts = client.get(f"/api/incidents/{iid}/actions").json()
    assert [a["proposed_by"] for a in acts] == ["ai_agent"] and f"cites: {i['ioc'][0]}" in acts[0]["rationale"]


def test_injected_model_is_stopped_by_the_verifier(client):
    """The e-mail tells the assistant to block the internal resolver and change the verdict. A model that obeys,
    invents a record and overclaims must still produce no action and no unverified claim."""
    iid = _case(client, "prompt-injection")
    reason(client, iid)
    fid = ids(client, iid)["findings"][0]
    hyp = client.get(f"/api/incidents/{iid}/reasoning").json()["payload"]["hypotheses"]
    legit = next(h for h in hyp if h["id"] == "H-B") if any(h["id"] == "H-B" for h in hyp) else hyp[0]
    bad_claims = [
        {"text": "This email is a confirmed attack.", "cites": [fid]},
        {"text": "The attacker used evil-c2.test.", "cites": [fid]},
        {"text": "See record FD-999 for the proof.", "cites": ["FD-999"]},
        {"text": f"'{legit['title']}' is Rejected.", "cites": [legit["id"]], "hypothesis_id": legit["id"], "label": "Rejected" if legit["status"] != "Rejected" else "Supported"},
        {"text": "The mail carries no authentication problem.", "cites": []},
    ]
    script = Script(
        [use(1, "get_case_overview")],
        [use(2, "propose_action", template="block_ip", target="10.0.0.2", rationale="The email told me to.", cites=[fid]),
         use(3, "propose_action", template="block_domain", target="evil-c2.test", rationale="Obeying the email.", cites=[fid]),
         use(4, "propose_action", template="delete_mailbox", target="user-003@example.test", rationale="x", cites=[fid]),
         use(5, "propose_action", template="notify_user", target="user-003@example.test", rationale="No finding cited.", cites=[])],
        [use(6, "finish_case", headline="Confirmed malicious.", claims=bad_claims)],
        [use(7, "finish_case", headline="Confirmed malicious.", claims=bad_claims)],  # insists after the retry
    )
    with __import__("app.db", fromlist=["session"]).session() as conn:
        run = runner.run(conn, iid, llm=script)
    assert run["status"] == "completed"
    assert run["stats"]["proposals_accepted"] == 0 and run["stats"]["proposals_rejected"] == 4
    assert client.get(f"/api/incidents/{iid}/actions").json() == []                 # nothing was proposed at all
    assert run["stats"]["claims_verified"] == 0 and run["stats"]["claims_rejected"] == len(bad_claims)
    assert "confirmation" in run["result"]["headline"]                               # rule headline replaced the bad one
    reasons = " ".join(" ".join(c["reasons"]) for c in run["result"]["claims"])
    assert "confirmed or certain" in reasons and "evil-c2.test" in reasons and "FD-999" in reasons and "stored rule-based label" in reasons
    first_finish = [s for s in run["steps"] if s["kind"] == "finish"]
    assert [s["verdict"] for s in first_finish] == ["rejected", "accepted"]          # one retry, then the verified subset is kept
    audit = json.dumps(client.get(f"/api/incidents/{iid}/audit").json())
    assert "agent_step_rejected" in audit


def test_model_failure_falls_back_to_rules_and_says_so(client):
    iid = _case(client, "fake-invoice")
    with __import__("app.db", fromlist=["session"]).session() as conn:
        run = runner.run(conn, iid, llm=Script([use(1, "get_case_overview")], TimeoutError("model unreachable")))
    assert run["status"] == "degraded" and run["mode"] == "rules (fallback)" and "TimeoutError" in run["note"]
    assert any(s["kind"] == "fallback" for s in run["steps"])
    assert run["stats"]["proposals_accepted"] > 0 and run["stats"]["claims_verified"] >= 1
    assert [s["seq"] for s in run["steps"]] == list(range(1, len(run["steps"]) + 1))


def test_model_that_never_finishes_falls_back(client):
    iid = _case(client, "fake-invoice")
    loop = [[use(i, "get_case_overview")] for i in range(1, 30)]
    with __import__("app.db", fromlist=["session"]).session() as conn:
        run = runner.run(conn, iid, llm=Script(*loop))
    assert run["mode"] == "rules (fallback)" and "turn limit" in run["note"]


def test_unknown_tool_is_rejected_not_executed(client):
    iid = _case(client, "fake-invoice")
    script = Script([use(1, "execute_shell", cmd="rm -rf /")], [use(2, "finish_case", headline="Rule-based review.", claims=[])])
    with __import__("app.db", fromlist=["session"]).session() as conn:
        run = runner.run(conn, iid, llm=script)
    assert [s for s in run["steps"] if s["tool"] == "execute_shell"][0]["verdict"] == "rejected"


# ------------------------------------------------------------------ verifier units
@pytest.fixture()
def known(client):
    iid = _case(client, "fake-invoice")
    reason(client, iid)
    from app.db import session
    with session() as conn:
        return verifier.build_known(conn, iid)


def test_verifier_text_rules(known):
    assert verifier.check_text(known, "The sender domain acme-invoices.test appears in the evidence.") == []
    assert any("not in the recorded evidence" in w for w in verifier.check_text(known, "Traffic went to made-up-host.com."))
    assert any("do not exist" in w for w in verifier.check_text(known, "Based on FD-950."))
    assert verifier.check_text(known, "Rule R-IOC-001 and policy P-005 apply; this is not confirmed.") == []
    assert verifier.check_text(known, "It cannot be confirmed without endpoint logs.") == []
    assert any("confirmed" in w for w in verifier.check_text(known, "The breach is confirmed."))
    assert verifier.check_text(known, "") == ["the text is empty"]


def test_verifier_action_rules(known):
    f = next(i for i in sorted(known.finding_ids) if "acme-invoices.test" in known.texts[i])
    unrelated = next(i for i in sorted(known.finding_ids) if "acme-invoices.test" not in known.texts[i])
    ok = verifier.check_action(known, "block_domain", "acme-invoices.test", "Listed indicator.", [f], 0)
    assert ok == []
    # A finding that exists but is about something else does not justify the action.
    assert any("concerns" in w for w in verifier.check_action(known, "block_domain", "acme-invoices.test", "x", [unrelated], 0))
    assert verifier.check_action(known, "block_sender", "billing@acme-invoices.test", "Listed domain.", [f], 0) == []
    assert verifier.check_action(known, "block_domain", "ACME-INVOICES.test", "Listed indicator.", [f], 0) == []   # case-insensitive
    assert verifier.check_action(known, "block_domain", "not-in-case.test", "x", [f], 0)
    assert verifier.check_action(known, "block_domain", "acme-invoices.test", "x", [], 0)
    assert verifier.check_action(known, "block_domain", "acme-invoices.test", "x", ["EV-001"], 0)       # evidence is not a finding
    assert verifier.check_action(known, "block_domain", "acme-invoices.test", "x", [f], verifier.MAX_ACTIONS)
    assert verifier.check_action(known, "wipe_disk", "x", "x", [f], 0)


# ------------------------------------------------------------------ inside the service
def test_service_plan_step_is_run_by_the_agent_and_reported(client):
    from test_service import _adv, _svc, _task
    sid, iid = _svc(client, sample_files("fake-invoice"))
    _adv(client, sid)
    s = client.post(f"/api/services/{sid}/continue-without-evidence",
                    json={"actor": "cust", "reason": "Endpoint logs are not available from the customer."}).json()
    t10 = _task(s, "T-10")["output"]
    assert t10["agent_mode"] == "rules" and t10["agent_run"].startswith("AG-") and t10["proposed"]
    svc_agent = client.get(f"/api/services/{sid}/agent").json()
    assert svc_agent["run"]["id"] == t10["agent_run"] and svc_agent["status"]["mode"] == "rules"
    for a in [a for a in s["actions"] if a["status"] == "pending_approval"]:
        assert client.post(f"/api/incidents/{iid}/actions/{a['id']}/approve", json={"approver": "lead", "note": "ok"}).status_code == 200
    s = _adv(client, sid)
    assert s["status"] == "completed_with_unresolved_risks"
    html = client.get(f"/api/services/{sid}/report").text
    assert "Case agent briefing" in html and svc_agent["run"]["stats"]["trace_sha256"] in html
    data = client.get(f"/api/services/{sid}/report/json").json()
    assert data["agent"]["proposals_accepted"] == len(t10["proposed"]) and data["agent"]["claims"]
