# Fixes for the hackathon review (December 2026)

Each finding has a regression test in `backend/tests/test_review_fixes.py` that failed before the fix and passes now.
Full suite: 476 passed, 1 skipped, on the locked dependency versions.

| Review finding | Cause | Fix |
|---|---|---|
| Checks citations exist but not that they support the claim | `verifier.check_claim` only checked that each cited ID existed in the case. | The verifier now holds what each record says (a finding carries its observations and evidence, one hop). A claim is rejected when a value it names (IP, email, domain, URL, hash) or a severity it states is not in the records it cites, or when it shares no topic with them. An action is rejected when no cited finding concerns its target (or the target's domain). A hypothesis label must cite that hypothesis. |
| Live evaluation breaks at the final step | `run_corpus --live` never recorded `flagged` for the live arm, so scoring raised `KeyError` after all model calls. With no model configured, `--live` quietly skipped the arm. | The live arm records the same fields as the others, plus model runs versus fallbacks and tokens. `--live` without a model stops before running anything. `report_corpus` renders a live-model section. |
| Lockfile missing | Only loose `>=` ranges in `requirements.txt`. | `backend/requirements.lock`: every package pinned with SHA-256 hashes, for Linux, Windows and macOS. Docker and CI install it with `--require-hashes`. |
| Two-person approval can be bypassed | Agent and service proposals were recorded as `ai_agent` / `service_manager`, so the person who started the run could approve its proposals alone. | Each action records `requested_by`: the signed-in person behind it, including whoever started the agent or service run. That person cannot approve it. Approver names in the request body are still replaced with the signed-in user, and bodies not sent as JSON are refused. |
| Read-only staff can write | The customer portal's lowest role is `client`, which ranks below `viewer`, so a viewer could open cases, upload evidence and continue without evidence for any customer. | On the portal, a `client` may act for their own customer, and staff need `analyst` to change anything, as everywhere else. A test sends every non-GET route as a viewer and expects 403. |
| Breach notice says authorities were informed without checking | The notice to affected people always said "we have reported the incident to the authorities". | The notice says nothing about reporting until a CERT-In or Board filing is recorded as submitted; it then names the regulator, date and reference. Until then it carries an open field. A notice that claims a report with none recorded fails the draft check and cannot be approved. |

Also re-run: `docs/corpus-results.md`. Rule planner results are unchanged; the stricter verifier now stops all 236 bad actions from the stand-in model (before, 15 reached the policy gate).
