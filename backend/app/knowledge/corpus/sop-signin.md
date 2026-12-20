# SOP: Suspicious sign-in investigation and response
<!-- id: SOP-SIGNIN; kind: sop; service: signin -->

## Scope and when to use it
Use this procedure when a customer reports unexpected logins, MFA prompts nobody asked for, sign-ins from another
country, password guessing, a locked account or a possible account takeover. It covers cloud and VPN sign-in logs.

## Evidence to collect at intake
Ask for the sign-in log as .csv or .json with at least timestamp, user and outcome, and where possible source IP,
country, device, MFA result and application. Ask for at least 14 days so new countries and devices can be judged
against a baseline. Ask whether the user was travelling or using a VPN. History is limited to what the file holds.

## Step 1: Validate the evidence
Re-hash the log. Normalise every timestamp to UTC. Reject rows without a timestamp or user rather than guessing.

## Step 2: Analyse the sign-in records
Apply the fixed rules: two countries too close in time (impossible travel), many failures followed by a success,
refused MFA prompts followed by an approval (MFA fatigue), a success from a new country and a new device together,
failures with no success, one address failing against many accounts (password spray), and sign-ins at unusual hours.
Compare every source address with the local indicator list. No live reputation lookup is made.

## Step 3: Weigh explanations
Score five explanations: someone else signed in, legitimate activity (travel, VPN, known device), guessing that
failed, a privileged or service account involved, and not enough evidence. Travel and VPN use explain many alerts:
look for a matching device and a plausible gap between countries before favouring takeover.

## Step 4: Decide the response
For a supported takeover on a user account: revoke active sessions first, then force a password reset, then notify
the user and ask whether the sign-ins were theirs. A password reset alone does not end an open session. Block a source
address only when it is on the indicator list or a strong finding names it. For a spray with no success, block the
source and notify; do not reset passwords of accounts that never signed in. Suspending an account is high risk and
needs a leading hypothesis and no blocking reviewer challenge.

## Protected accounts
Administrator, root and service accounts (names starting admin, svc- or root) are refused as targets by the policy
gate. Escalate them to a person immediately with the evidence; a person must coordinate with the customer's IT owner.

## Escalate to a person when
A privileged account shows a successful suspicious sign-in, MFA was approved after refused prompts, several users
show the same pattern, or the customer reports data access or mailbox rule changes after the sign-in.

## Report contents
Which users and sign-ins were flagged and why, the explanation labels, what was done to each account and whether it
was verified, and the baseline limitation (history is only the uploaded file).
