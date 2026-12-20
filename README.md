# VERITRACE


An AI-run managed security firm for small organisations that cannot afford a security team.
A customer hands over a case (a suspicious email, a sign-in log). An AI case agent investigates it with tools, proposes
fixes and writes the client report. A deterministic verifier checks every claim and every proposed action against the
recorded evidence, and a named person approves every medium or high-risk change. In the optional tiered mode a named policy may approve narrow, low-risk, reversible ones. Every conclusion traced. Every action justified. Every outcome verified.

## Run it

Backend (Python 3.10+):

```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Frontend (Node 18+):

```bash
cd frontend
npm install
npm run dev                        # http://localhost:5173, proxies /api to :8000
```

Load the synthetic sample cases (a fake-invoice phishing case and a benign newsletter):

```bash
cd backend && python seed_demo.py
```

Optional: `pip install yara-python` enables the bundled YARA rules. Without it the built-in string rules still run and the UI says YARA is not active.

Sign-in is on by default. The sign-in page also has **Create workspace** (self-service sign-up that makes a new, separate workspace with you as its admin). Sign-up is on for local use and off by default behind HTTPS (`VERITRACE_COOKIE_SECURE=1`); set `VERITRACE_SIGNUP=on` or `off` to choose, and it is limited to 5 per hour per address. On the first start the backend creates the user `admin` and writes a random password to `backend/data/initial-admin-password.txt` (mode 0600; it is also announced in the server log). Sign in, change it under Administration, then delete the file. For a local demo with no sign-in, start the backend with `VERITRACE_AUTH=off` (the screen then says sign-in is off, so do not expose it to a network). Behind HTTPS set `VERITRACE_COOKIE_SECURE=1`. Add users from Administration or with `python manage.py add-user|list-users|reset-password|disable-user`.

Tests:

```bash
cd backend && pytest -q
cd frontend && npm run build
```

## See it in 5 minutes

1. Start both servers (above) and open http://localhost:5173.
2. **Simulation Lab**: run "Phishing campaign" on autopilot, or guided to make the decisions yourself.
3. On the service page: **Agents** tab (what each stage did), **Report** tab (HTML, PDF, JSON).
4. Open **Investigation** from the service page: **Risk assessment** tab (score, confidence, how it was built), hypotheses, evidence graph, quality gate.
5. Open **Response and approvals**: approve as a different person, execute in the sandbox, verify.
6. **Evaluation**: run the benchmark and read the measured results and failures.
7. **Services**: submit your own URL or domain, or upload an `.eml`, `.csv`, `.json` or `.txt` file.

## Known limitations and what is left

- The analyzers and the reasoning engine are rule-based and call no model. A language model is used only by the optional case agent (and the optional brief), and everything it says is verified by rules. No URL is ever visited, resolved or scanned. There is no live threat feed or reputation lookup.
- Three services are built: phishing, suspicious sign-in and suspicious-script triage (static only: scripts are read as text and never run). Other catalogue entries are marked coming soon.
- The benchmark is six author-written synthetic cases; it is a regression check, not evidence of accuracy on real attacks.
- Security has had automated scans (bandit, pip-audit, npm audit) and 400+ tests, but no independent penetration test or audit. Do not call it "fully secure". Before putting real customer data in it, get that review.
- Authenticator secrets (two-step sign-in) are stored in the database unencrypted; protect the data volume and its backups. There are no recovery codes: an admin resets two-step with "Reset 2-step" or `manage.py reset-mfa`.
- No single sign-on (SAML/OIDC), no email-based password reset (an admin resets passwords), no per-customer billing or quotas.
- Storage is SQLite files, one per organisation. That suits a prototype and small deployments; a large multi-tenant service would move to a server database and object storage.
- The container files (`docker-compose.yml`, Dockerfiles, `Caddyfile`) are written but were not built or run here because no Docker daemon was available. Try them in a staging environment first.
- `npm audit` reports a moderate advisory in `react-router` that concerns server-side rendering hydration. This app is a browser-only app and does not use it, so it is not exploitable here; upgrading needs a major-version change.
- `yara-python` is optional; without it the built-in string rules run instead.

## What batch 1 does

- Create incidents (`INC-001`, `INC-002`, ...).
- Upload evidence (`.eml`, `.txt`, `.csv`, `.json`, max 5 MB each).
- Each accepted file gets an evidence ID (`EV-001`...), a SHA-256 hash, safe storage, and provenance.
- Duplicate files (same hash in the same incident) are skipped and logged.
- Unsupported extensions, executables disguised as text, and binary content in text types are quarantined: stored apart, never analyzed.
- Every action is written to a per-incident hash-chained audit ledger; the chain can be verified from the UI.

## What batch 2 does

Press **Run analysis** on an incident. Deterministic code (no language model) reads each stored file as text and records:

- **Email**: sender, reply-to, recipients, date, claimed SPF/DKIM/DMARC results, URLs (text and HTML), attachment names and SHA-256 (hashed from the message bytes, never opened).
- **URLs**: parsed, never fetched. Strong signals (IP host, punycode, `@` in URL, shortener, risky TLD) give a medium finding; several weak signals give low; one weak signal stays informational.
- **Network and endpoint logs** (CSV or JSON): normalised timestamps, destinations, DNS queries, users, devices, repeated connections, uncommon ports, processes started by a mail client.
- **Indicators**: matched against a local synthetic list (reserved `.test` domains, documentation IP ranges, one harmless marker hash). It is not a live threat feed.
- **Files**: format check, text patterns (for example encoded PowerShell) and optional YARA.
- **Integrity**: every file is re-hashed first. A file that no longer matches its intake hash is not analysed and produces a high finding.

Every finding cites evidence IDs and observation IDs. Correlations are rule-based:

| Type | Rule | Basis |
|---|---|---|
| Direct | Same domain, IP, URL, file hash or email address in two evidence items | Observed |
| Contextual | Same user or device in two evidence items | Inferred |
| Temporal | Events within 10 minutes, only between evidence already linked by a direct or contextual rule | Inferred |

Timing alone never creates a link. A benign case stays at informational level.

## What batch 3 does

Open an incident, then **Open investigation**. After analysis, **Run reasoning** builds, from stored findings and correlations only:

- **Attack story**: a templated, time-ordered timeline. Every entry is labelled Observed, Inferred, Unverified or Contradicted and cites its evidence, findings and links. Entries cannot say more than the rows behind them.
- **Evidence graph**: evidence, findings, hypotheses, contradictions and gaps as a graph. Click a node to trace what it depends on.
- **Hypothesis arena**: malicious chain, legitimate activity, unrelated events. Weighted rule scoring (weak 1, moderate 2, strong 3) gives labels, not probabilities. Nothing is ever called "confirmed".
- **Evidence debt**: what is still unknown, why it matters, the next step, and whether it blocks action. Blocking gaps become Critical when the leading hypothesis depends on them.
- **Contradictions**: records that disagree, and claims that are unconfirmed (an attachment never shown running, a DNS lookup with no connection).
- **Independent reviewer**: re-reads stored rows (not the investigator's conclusions) and raises blocking or advisory challenges, including severity mismatches and unsupported claims.
- **Claim check**: type a report sentence; get Supported, Partly supported, Overstated, Unsupported, Contradicted or Cannot assess, with a suggested safer wording.

Each run is versioned with an input digest and is marked out of date when evidence changes. Reasoning is deterministic and rule-based: the same stored analysis always gives the same output.

## What regulatory filing does

Open an incident, then **Open investigation**, then the **Regulatory** tab. See `docs/regulatory.md` for sources and limits.

- **Classify**: rules map stored findings to the CERT-In list (unauthorised access, phishing, malicious code) and to a possible DPDP personal data breach. The strongest label is "Likely reportable"; it needs a high finding backed by a Supported or Strongly supported malicious explanation. A script that was only read as text is never "Likely". A phishing email alone is not a personal data breach. Facts only the organisation knows (when it noticed the incident, whether personal data was involved) are asked, not guessed.
- **Draft**: a CERT-In incident report, a Data Protection Board report and a plain-language notice to affected people. Every line comes from a finding, observation or evidence record and carries its ID. What the records cannot supply is marked as an open field. Each draft passes the same text guard as model output (unknown record IDs and certainty wording are rejected).
- **Approve**: a named approver other than the person who classified. They choose which filings to make and give a reason. If the case changes after classification, approval is refused until it is classified again.
- **Clocks**: 6 hours (CERT-In) and 72 hours (DPDP) from the time the organisation noticed the incident. The Command Centre lists the clocks that are running. The DPDP breach duty starts on 13 May 2027, so before then its clock is labelled readiness.
- **Record**: the person files with the regulator themselves, then records the reference number. The clock result (filed in time or not) is stored in the audit chain, and an evidence pack (JSON, with a hash) bundles the drafts, evidence hashes, findings and the audit ledger.

## What the response layer does

Open an incident, then **Open response**.

- **Templates**: seven fixed actions (request evidence, notify user, block IP, block domain, quarantine file, reset password, isolate device). No free-form commands exist. Each has a risk level, an effect and a reversal.
- **Policy gate**: ten fixed rules (P-001 to P-010) decide whether an action may reach an approver. Examples: reasoning must exist and be current; the target must be in the recorded evidence; internal and protected systems cannot be targeted; blocking needs a finding of at least medium severity; high-risk actions need a leading hypothesis and no blocking reviewer challenge. Every rule result is shown.
- **Approval**: a named person other than the proposer. Optional tiered autonomy (admin switch, off by default) lets the reserved policy `policy:autonomy-v1` approve Tier 1 (low-risk) actions only when a high-severity finding names the target, the leading explanation is Strongly supported, and fewer than 8 have been approved on the case. Tier 2 and Tier 3 always need a person. Policy approvals are audited with their conditions, and a person cannot use the reserved name. A gate block that allows overrides needs a written reason of at least 20 characters, and the override is stored and audited. Some blocks (unknown target, protected system, stale reasoning) cannot be overridden.
- **Sandbox executor**: running an action adds a row to a simulated state table. The gate is checked again at execution, so approval cannot outlive the conditions it was given under.
- **Verification**: an independent step that reads the sandbox, the audit ledger and the recorded evidence, and does not trust the action's own status. Seven checks: executed, correct target, expected state, scope respected (one entry only), no unintended changes (every sandbox entry traces to an executed action; none touches a protected target), expected outcome by replay against the evidence, audit chain. Outcomes: Verified, Partially verified, Unverified (it ran, nothing shows its effect), Failed, Verification blocked (evidence tampered or no analysis, so no verdict). Execution never implies a verified result. A failed or blocked verification makes the service Partially completed, never a success.
- **Proof of response**: one bundle per action with the reasoning it relied on, the gate result, approval, execution, verification and the ledger events, plus a digest over the bundle.
- **Replay**: what was known at each decision, from the audit ledger and the reasoning versions stored at that time, compared with what is known now.

## What the quality gate does

Open an incident's **Investigation** page, then **Quality gate**.

- Eleven fixed checks: evidence support, source attribution, contradictions, severity, hypothesis coverage, missing evidence, unsupported assumptions, report consistency, remediation policy, verification accuracy, service contract completion.
- Verdict is **Report ready** or **Return for revision**. The rules decide, not free text.
- Blocking issues are cleared by revising a claim (suggested wording is re-checked) or by disclosing a limitation with a written reason. Unsupported claims and bad references cannot be disclosed, only fixed.
- Check 11 judges the service tasks that come before review. For an incident that is not part of a service it shows "Not assessed".

## Completion, reports and history (batch 8)

- **Completion engine:** nine checks (required tasks, deliverables, evidence analysis, quality review, limitation disclosure, approval, execution, verification, report) decide the final status. A report existing never completes a service: with a failed verification the report is still delivered and the status stays Partially completed.
- **Reports:** one data structure rendered as HTML (escaped, no scripts, no network), PDF and JSON. Sections: executive summary, service, request, scope, completion, evidence, integrity, findings, indicators, timeline, hypotheses, contradictions, evidence gaps, severity, remediation, approval, execution, verification, quality review, limitations, unresolved risks, tasks, audit history. Each version is kept with a content digest.
- **History:** a snapshot at every milestone (request, status changes, waiver, replan, report) showing what changed. Snapshots are never edited.
- **Intake:** incident date, affected asset, context and business impact are stored with the request and appear in the report.
- **Command Centre:** active, finished, waiting-for-evidence and waiting-for-approval services; blocking QA issues; unresolved findings; integrity alerts.

## Safe remediation (batch 6)

- Nine fixed action templates: request evidence, notify user, block IP, block domain, block URL, block sender, quarantine file, force password reset, isolate device. Each has one target, a risk level, a stated scope and an undo.
- Every action shows its related findings, evidence, expected outcome, scope, undo and approval requirement.
- Internal mailboxes, internal addresses, protected resolvers and domain controllers can never be targets.
- The Response page has a **Checklist** tab: sandbox actions VERITRACE runs, and manual steps it does not perform, listed separately so nothing is assumed done.
- No shell, no arbitrary execution, no real system is touched. See "What this prototype never does" on that tab.

## What the Service Manager does

Open **Services**, request the Phishing Investigation & Response service, attach evidence, and the manager takes over.

- It creates a **service contract** (scope, evidence, deliverables, acceptance criteria, approval and verification rules, completion conditions) and a fixed 15-task plan.
- It is a state machine, not an agent loop: explicit transitions, bounded retries (2 attempts), then a named fallback, then a visible failure. Unaffected tasks continue. Every transition is in the service event log and the incident's audit chain.
- It pauses for the customer when evidence is missing (upload more, or continue without it with a written reason that becomes a limitation) and for a named approver when actions are proposed.
- It runs quality review in up to 3 revise-and-review rounds, applies suggested claim wording, and stops with the reason if an analyst decision is needed.
- It ends in one of four honest states: completed, completed with unresolved risks, partially completed (a task failed or used a fallback), failed.
- "Demonstrate recovery" on the request form simulates a tool timeout or analyzer failure so the retry and fallback can be seen. This is a clearly labelled platform simulation, not a real outage.

Task 15 (deliver the HTML/PDF/JSON report) shows "Not built yet". The outcome is stored on the service record.

## Interface motion

The UI is flat (no gradients, no coloured glows) and animated throughout: Framer Motion and CSS drive a sliding nav marker, words that blur in on page titles, numbers that count up, tables whose rows rise one after another, headings whose rule draws itself, cards that tilt toward the pointer, buttons that follow the pointer and press down, mint sparks on every click, pulsing waiting-count badges, a marquee strip and floating hero art. Everything is instant or still when the OS reduced-motion setting is on. The inventory is in section 3d of `docs/ui-system.md`.

## Honest limits

- The dependency graph draws evidence, indicators, findings, hypotheses, conflicts, gaps and actions. Raw observations are listed inside findings and are not separate nodes. The graph is dense on larger cases; click a node to dim everything it does not depend on.
- No service-level audit events exist yet, because services are not built.
- A SHA-256 hash shows which bytes were stored. It does not prove the evidence was genuine before upload.
- The hash chain makes edits detectable. It is not an independently protected immutable log.
- Findings are rule matches over recorded data. A finding is not proof of compromise, and no finding is not proof of safety.
- Authentication results in an email are claims from the uploaded headers and are not independently verified.
- The indicator list is synthetic. Real use would need a maintained feed.
- This is a prototype. It makes no claim of production security.

## Batch 9: evaluation, demo and pitch

- **Evaluation page** (`/evaluation`): runs six synthetic cases through the real service in a child process with a temporary data directory, then scores 12 metrics against ground truth written in advance (`backend/app/evaluation/cases.py`). Results are stored in `benchmark_runs`. Each metric shows numerator and denominator, per-case detail, failures, and limitations. The capability-coverage table shows when each capability becomes measurable; it is not an accuracy comparison.
- **Sample cases**: Services form has "Try a sample case" buttons that load the files in `samples/` (`GET /api/demo/cases`).
- **Docs**: `docs/demo-script.md`, `docs/pitch-notes.md`.
- Command line: `cd backend && python -m app.evaluation.run_cases > result.json`.
- Scoring notes: SHA-256 of an attached file is a correct indicator and is not counted as a false positive; the benchmark analyst revises or discloses reviewer blocks (contradictions) with fixed reasons.

## Batch 10: risk assessment and indicator intake (new hackathon blueprint, phase 1)

- `backend/app/reasoning/assessment.py`: risk score 0-100 built from listed factors (finding points per rule with a cap, brand lookalike +25, hypothesis points), assessed severity bands, confidence (source types, blocking gaps, contradictions, fallback parser), classification, verdict, positive and negative signals, missing evidence (including "no live reputation lookup was made"), recommended next steps. Rule-based; the output says so. The score is not a probability.
- Brand impersonation check: text comparison against a local brand list (look-alike spellings, digit/letter swaps, embedded brand names). No live lookup.
- `POST /api/services/{id}/indicator`: submit a URL, domain, IP or address (defanged forms accepted, bad schemes and multi-line input refused). Stored as hashed evidence and analysed as text; never visited, resolved or connected to.
- UI: "Risk assessment" tab in Investigation; indicator field on the Services form.
- Remaining plan: 11 agent view, 12 Simulation Lab, 13 incident workspace and dashboard, 14 security hardening.

## Batch 11: agent view

- `GET /api/services/{id}/agents` and the **Agents** tab on the service page show the plan as eight named stages: Intake, Intelligence, Investigation, Correlation, Risk, Response, Reporting, Supervisor.
- They are backend modules driven by one state machine, not eight models. Status, summaries, logs and the "unavailable or limited" list are read from stored task, event and action records.
- The Supervisor stage runs six consistency checks on every view (all tasks final, failures disclosed, no action without approval, status does not overstate verification, and so on).

## Batch 12: Simulation Lab

- `/lab` page, `GET /api/simlab/scenarios`, `POST /api/simlab/scenarios/{id}/run` with `mode` guided or autopilot.
- Six scenarios: phishing campaign, brand impersonation, suspicious redirect chain, fake login page, malware indicator, multi-indicator campaign. Evidence is generated in `backend/app/simlab/scenarios.py`; emails carry an `X-VERITRACE-SIMULATION` header.
- A run is a real service run, so scores, findings, agents and reports come from the normal engine. Guided stops where a person is needed. Autopilot plays the people (written waiver reason, approver "simlab-approver (simulation)") and is marked as simulation in the records. It cannot bypass a gate.
- Redirect chains are never followed; the assessment lists "Redirect chain was not followed" as missing evidence whenever a URL is present.
- Assessment: a supported malicious-chain hypothesis now sets a score floor of 25, disclosed in the output, so a supported phishing case never reads as Low severity with a "No threat" verdict.

## Batch 13: incident workspace and dashboard

- Lifecycle New, Investigating, Awaiting approval, Contained, Resolved, Closed. Contained needs an executed and verified action. Resolved needs a resolution type and a written resolution (20+ characters). Reopening needs a reason. Closed only follows Resolved. The Service Manager moves the status itself when it pauses for approval or resumes.
- Assignment, analyst notes, a plain-words timeline from the audit ledger, and related incidents that share a domain, IP, sender, hash or URL (private IPs and example domains are ignored).
- Dashboard: threat and lifecycle counts, risk trend, searchable queue, action centre, and a system status list that says "Not connected" for feeds that are not used. The evidence graph can be filtered by node type or to only disputed and unverified items.

## Batch 14: security hardening

- Per-organisation data directories, scrypt password hashes, hashed session tokens in HttpOnly cookies, a required `X-Requested-With` header on changes, four roles (viewer, analyst, approver, admin), and the server records the signed-in user as the actor so a client cannot spoof it. The person who proposes an action cannot approve it.
- Rate limits (login lockout, heavy runs), 25 MB body limit, security headers, generic error responses with no stack traces, and a test proving no network connection is opened for submitted indicators.
- Auth is switched off for tests, the seed script and the benchmark through `VERITRACE_AUTH=off`.

Fix found while verifying: leaving `proposed_by` out of a request used to record the default name instead of the signed-in user. The server now always sets it, and a test covers it.

## Batch 15: security round two

- Two-step sign-in with any authenticator app (TOTP, RFC 6238, tested against the RFC's own vectors). A used code cannot be replayed, wrong codes count toward the lockout, and an admin can reset it.
- Rate limits now live in SQLite, so they hold across restarts and several workers; they fail closed if the limiter database is locked.
- Sessions end after 30 minutes idle or 8 hours total, and each user keeps at most 5. Common passwords are refused.
- `VERITRACE_TRUST_PROXY=1` (behind your own proxy only) makes lockouts and limits use the real client address; only the proxy's own entry in `X-Forwarded-For` is trusted. HSTS is sent when `VERITRACE_COOKIE_SECURE=1`.
- Platform admins (admins of the `default` organisation) can create organisations from Administration; others use `manage.py add-user --org`.
- `backend/backup.py` makes a consistent backup of every database and evidence folder while the server runs.
- Scans: bandit reports no medium or higher issues (five false positives about fixed column names are annotated); pip-audit finds no known vulnerabilities.

### Running it as a service (HTTPS)

```bash
VERITRACE_HOST=veritrace.example.com docker compose up -d --build
docker compose logs backend | grep -i "first start"     # then read /data/initial-admin-password.txt in the volume
```

Caddy obtains the certificate, serves the app and forwards `/api` to the backend, which is not exposed directly. Back up with `python backup.py <folder>` (inside the backend container, to a mounted folder) on a schedule and keep copies off the machine.

## Batch 16: interface refresh and sign-up

- New sign-in and create-workspace page: a flat blue panel with the three promises and a picture of linked evidence records, a live password checklist, show/hide password, and the authenticator code field when needed.
- App shell: brand mark, line icons, grouped navigation (Work, Prove it, Manage), a user block with role and workspace, and a Menu button on phones.
- Page headings share one style (label, title, one line of context, main action); section headings and stat tiles follow the same case-file look.
- Still bound by `docs/ui-system.md`: five palette colours only, flat, no gradients, glow or looping motion.

## Batch 17: full interface redesign (design system v3)

- Solid blue sidebar with a clay marker for the current page, a blue hero band on each main screen, a mist case band for a single incident or service, and four colour-blocked KPI tiles that use all five palette colours.
- New components: segmented severity meter, lifecycle columns, lifecycle rail with a timeline, health strip, metric cards on the Evaluation page, difficulty-coloured scenario cards, and a "how a service runs" row.
- Motion plays once and never loops: sections rise in, KPI numbers count up, bars grow, the trend line draws, cards lift on hover. It is switched off for people who prefer reduced motion.
- Still no gradients, glow, shadows or AI-style effects. The rules and the colour jobs are in `docs/ui-system.md`.

## Batch 18: signature visuals

- A risk gauge with a sweeping needle, a chevron pipeline for incident stages, a live evidence chain on every incident, rubber-stamp verdicts on hypotheses and risk, a task track on every service, risk bars in the queue, a 404 page, and a dot-grid paper background.
- All flat, five colours, one-time motion, with text alternatives. See `docs/ui-system.md` section 3c.

## Batch 19: second service, optional AI-drafted brief, deploy fixes
**Suspicious Sign-in Investigation & Response** (catalogue id `signin`, incident category `account`). Upload a sign-in log
(`timestamp,user,outcome` plus `src_ip,country,device,mfa,app` where available).
- Rules (all fixed, UTC): R-AUTH-001 two countries too close in time, 002 many failures then a success, 003 refused MFA prompts then approval,
  004 success from a new country and device, 005 failures with no success, 006 one address failing against many accounts, 007 unusual hour.
  Source addresses are also compared with the local synthetic indicator list.
- Five hypotheses with the same IDs as the phishing arena: H-A someone else signed in, H-B legitimate (travel, VPN, known device),
  H-C guessing that failed, H-D privileged or service account involved, H-E not enough evidence. Nothing is ever "Confirmed".
- New sandbox actions: *Revoke active sessions* (medium) and *Suspend account* (high); *Reset password* and *Block IP* now verify against sign-in
  records. A reset alone is only "partly achieved" because it does not end an open session. Privileged or service accounts (`admin*`, `svc-*`, `root`) are refused by the policy gate.
- Three sample cases (Simulation of real use, synthetic): `samples/account-takeover`, `legit-travel`, `password-spray`. Pick them on the Services page.
- Honest limit: the "history" a new device or country is compared with is only what is in the uploaded file.

**Case agent models.** The case agent runs on a rule planner by default. Set `VERITRACE_AI=on` and `VERITRACE_LLM_PROVIDER` (anthropic, groq, cerebras, gemini, github, openrouter, ollama, custom) to let a model drive; free tiers work. Requests are retried with back-off, can be capped with `VERITRACE_LLM_DAILY_BUDGET`, and any failure falls back to the rule planner. A real run can be recorded (`VERITRACE_AGENT_RECORD`) and replayed with no network (`VERITRACE_AGENT_REPLAY`); replays are labelled and re-verified. See `.env.example` and the runbook.

**Optional AI-drafted brief** (off by default). Set `VERITRACE_AI=on` and `ANTHROPIC_API_KEY`. Only finding titles, hypothesis labels and gaps are sent,
never evidence files. The draft is labelled "AI-drafted", is not evidence, never changes a score, and is rejected (rule-based text shown instead) if it cites a
record ID that is not in the facts or claims something is confirmed. Every call, failure and rejection is written to the audit chain. This is the only feature that
can reach the network, and it is not used in tests or in the benchmark.

**Deploy fixes found by simulating the Docker build:** `frontend/.dockerignore` (a copied `node_modules` would have overwritten the clean install), a Caddy CSP that
allows the Google Fonts the interface uses, and the first-start message now prints the real password-file path (`/data/...` in Docker).
The non-root, read-only-code, secure-cookie run was simulated; the images themselves are still not built because there is no Docker daemon here. See `SECURITY.md`.


## Batch 20: speed and a full click sweep
- Every button on every page was clicked in a browser: none is dead. The only buttons that do nothing on click are ones that are disabled until a form is filled in, or whose form validation refuses an empty submit, as intended.
- Pages load as separate pieces (route-level code splitting): the first load is about 345 kB instead of 630 kB, and the graph library loads only on the Investigation page. Production-build pages open in about 0.2 to 0.5 s here.
- Measured on this machine: every API call under 10 ms except the benchmark (about 2.6 s, runs six cases in a subprocess).
- The per-address request limit was raised to 1500 a minute because the Vite dev server sends every request twice. Sign-in and sign-up keep their own tighter limits.

## Client portal, SLA timers and the firm desk (Batch 4)

- **Client role.** `python manage.py add-user --username NAME --role client --display "Customer Name"`. The display name is the customer name; a client can reach only `/portal` and sees only that customer's cases (another customer's case returns 404; every staff route returns 403).
- **Portal.** A customer opens a case, sees five plain stages, uploads missing evidence, may continue without it (reason of 20+ characters, recorded and shown in the report), and downloads the report as PDF.
- **SLA timers.** Targets: first response 5 min, report 4 h (admin can change). The clock pauses while we wait for the customer, but approver wait counts against the firm.
- **Firm desk (`/desk`).** Escalation queue (why a person is needed, with the agent's headline), SLA summary, and a clients table with "View as client" for staff preview (`?customer=NAME`).

## Economics (Batch 5)
`/economics` shows cost per case. Measured: tokens from recorded model runs, human touches, time to report. Assumed and labelled (override with `VERITRACE_ASSUME_IN_PRICE`, `_OUT_PRICE`, `_MANUAL_MIN`, `_HOURLY`, `_DECISION_MIN`): paid token prices, manual minutes per case, hourly cost. On a free tier the real model cost is $0.

## Corpus evaluation (Batch 7)
59 generated synthetic cases, including prompt-injection and benign-but-odd ones: see docs/corpus-results.md. Re-run with `python -m app.evaluation.run_corpus` (add `--live` with a free provider key to score a real model on the same cases).

## Deploy, CI, pitch (Batch 9)
Free hosting steps: docs/deploy-free.md. CI: .github/workflows/ci.yml (backend tests, corpus run, frontend build, docker build). One-page pitch: docs/one-page-pitch.md. Screenshots: docs/screenshots/.

## Channel notifications (Batch 6)
Set `VERITRACE_WEBHOOK_URL` to a Discord or Slack incoming-webhook URL and the firm's channel gets one line when a case needs an approval, an analyst, or the customer, or finishes. Only https on discord.com, discordapp.com or hooks.slack.com is accepted. The message holds the case id, customer name, status and a short system reason, never evidence or model text; a failed post never affects a case.

## Hostile .eml input (Batch 6)
`backend/tests/test_eml_hardening.py` feeds 13 malformed or hostile emails (empty, binary, 200 KB subject, 20,000 headers, bad MIME boundaries, 200-deep multipart, null bytes, 20,000 links, script HTML, header injection) through intake and analysis: none crashes, and the audit chain stays valid.

## Suspicious File Triage (Batch 8)
A third service line. A customer submits a script (`.ps1 .js .vbs .bat .cmd .hta .sh .py`); it is stored read-only and read as text, never run. Static rules look for technique families (download, run-built-text, persistence, defense evasion, credential access, obfuscation) and a download-and-run chain; the file's own hash goes through the indicator list. Five hypotheses (malicious, legitimate, ordinary administration, loader, not enough evidence) are scored with the same visible rule as phishing. The agent may propose quarantining the file (medium risk, needs a named approver) only when a strong static finding names its hash; common techniques alone propose nothing. Compiled programs and documents are still quarantined at intake. Samples: `samples/malicious-script`, `samples/admin-script`.


## Extra: firm in a day and the weekly client report
- `POST /api/firm/simulate-day` (analyst or above) pushes twenty synthetic requests through the real pipeline (`backend/app/daysim.py`) and returns where each one ended: closed by agents, needs a person, or waiting on the customer, with the misses listed.
- `GET /api/firm/clients/{customer}/weekly` and `GET /api/portal/weekly` (a customer sees only their own) build a plain-words report from stored records (`backend/app/weekly.py`), including every limit the firm disclosed.
- Tests: `backend/tests/test_daysim.py`.


## Dependencies

Install the exact, hash-checked versions: `pip install --require-hashes -r backend/requirements.lock` (Linux, Windows and macOS).
`requirements.txt` holds the loose ranges the lock is generated from: `uv pip compile backend/requirements.txt --universal --python-version 3.12 --generate-hashes -o backend/requirements.lock`.
Frontend: `npm ci` uses `frontend/package-lock.json`.

Review fixes (December 2026): see docs/review-fixes.md.

## Stolen-data register (SHA-256 fingerprints)

`backend/app/exposure.py`, panel on each incident page, tests in `backend/tests/test_exposure.py`.

- **What it records:** for each incident, what was stolen or exposed: email addresses, passwords, card numbers, phone numbers, ID numbers, usernames, API keys, other personal data and whole files, with how many people each affects and which evidence it came from.
- **What it stores:** never the item, only a fingerprint and a masked label (`r***@acme.in`, `card ending 1111`, `password of 8-11 characters`).
  - Text items: **HMAC-SHA256** with a secret key for each organisation, over `type:normalised value`. A plain SHA-256 of a phone or card number could be reversed by hashing every possible number; the key prevents that. The key comes from `VERITRACE_EXPOSURE_KEY` (64+ hex characters) or is created once as `exposure.key` (owner-only) in the organisation's data directory. Keep it out of database backups.
  - Files: plain **SHA-256** of the bytes (the same value `sha256sum` gives), so it can be shared as an indicator. The bytes are hashed and thrown away. Uploaded evidence can be marked as stolen and reuses the SHA-256 taken at intake.
- **Normalising:** emails ignore case and spaces, card numbers must pass the Luhn checksum and ignore spaces and dashes, and `+91 98765 43210` matches `9876543210`.
- **Checking:** "Was this in a leak?" fingerprints a pasted value or file and lists every case that recorded it. Recording an item that is already in another case flags it at once.
- **No leaks of its own:** request bodies are parsed by hand, so an error never echoes a rejected value; the audit log records counts, types and IDs only; tests scan the whole data directory for the raw values.
- **Reports:** the customer report has a "Stolen or exposed data" section (masked labels and shortened fingerprints). The CERT-In and DPDP drafts list the register; if the organisation has not said whether personal data was involved, a register holding personal data is enough to assess DPDP, and any change to the register marks the drafts out of date.
- **API:** `GET/POST /api/incidents/{id}/exposures`, `POST /api/incidents/{id}/exposures/file`, `POST /api/incidents/{id}/exposures/from-evidence/{evidence_id}`, `DELETE /api/exposures/{id}` (reason of at least 10 characters, audited), `POST /api/exposures/check`, `POST /api/exposures/check-file`.


## Knowledge base and RAG

`/knowledge` page, `backend/app/knowledge/`, tests in `backend/tests/test_knowledge.py`.

- **Knowledge base:** standard operating procedures (phishing, sign-in, script triage, escalation), a failure-handling playbook, workflow templates, tool and action documentation, policy gate rules, and one past execution log per finished case. Templates, tool docs and policy rules are generated from the code, so they never drift from what runs. Past logs hold only system records (step results, errors, fallbacks, action outcomes), never customer text, so evidence cannot plant instructions in the knowledge base.
- **Vector store:** ChromaDB (persistent, cosine, telemetry off), one index per organisation. Without ChromaDB installed, an in-memory index with the same interface is used and the page says so. `VERITRACE_KB_BACKEND=memory` forces it.
- **Embeddings:** a local hashed TF-IDF embedder (words and word pairs, 4096 dimensions). No model download and no network. Optional: `VERITRACE_EMBED=gemini` with `VERITRACE_AI=on` and a Gemini key uses Google's embeddings; query text is then sent to Google.
- **Grounded workflow planning:** when a service is created, each of its steps is linked to its template section and the procedure sections that guide it (event `plan_grounded`; **Sources (RAG)** tab on the service page).
- **Grounded step generation:** `POST /api/knowledge/plan` turns a plain-language instruction into the matching service and an ordered, cited step list. With a model on, the model may order and annotate the steps, but only with step ids from the template and references it was given; otherwise the rule plan is shown with the reason.
- **Grounded failure handling:** a failed step gets a suggestion from the playbook and from logs of earlier cases where the same step failed (event `failure_advice`). The retries and fallbacks themselves stay fixed rules.
- **Case agent tool:** `search_knowledge`. The rule planner calls it first for the service's procedure. Its references are not evidence, and the verifier still rejects them as claim citations.
- **API:** `GET /api/knowledge/status`, `GET /api/knowledge/search?q=&kind=&service=`, `GET /api/knowledge/docs`, `GET /api/knowledge/docs/{id}`, `POST /api/knowledge/reindex`, `POST /api/knowledge/plan`, `GET /api/services/{id}/grounding`. Swagger UI is at `http://localhost:8000/docs`.
- **Limits:** the local embedder matches words, not meanings, so a query with none of a section's words will miss it. Retrieval is advisory: if it fails, the service still runs and the failure is recorded.


Thanks for reviewing

