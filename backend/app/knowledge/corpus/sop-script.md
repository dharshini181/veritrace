# SOP: Suspicious script triage and response
<!-- id: SOP-SCRIPT; kind: sop; service: file_triage -->

## Scope and when to use it
Use this procedure when a customer submits a script or command line they found or received: PowerShell, JavaScript,
VBScript, batch, HTA, shell or Python. Compiled programs and office documents are not accepted; ask for their SHA-256
hash instead and check it as an indicator.

## Evidence to collect at intake
The script file itself, stored read-only. Where it came from (email attachment, download, USB, found on a server).
Endpoint process and network records from the device that received it, if available. Whether it was run.

## Step 1: Validate and store safely
Hash the file, store it read-only and read it only as text. Never run, open, render or emulate it. A file that is
actually a compiled program goes to quarantine at intake.

## Step 2: Static inspection
Look for technique families: downloading content, running text it built (Invoke-Expression, eval), persistence
(scheduled tasks, run keys, startup folders), defence evasion (disabling protection, hidden windows), credential
access, and obfuscation (long base64, string concatenation, character codes). A download followed by running the
downloaded text is a strong chain. Check the file's own hash and any domains or addresses inside it against the
local indicator list.

## Step 3: Weigh explanations
Score five explanations: malicious, legitimate software, ordinary administration, a loader for something else, and not
enough evidence. Administrators use many of the same commands; an admin script that installs software or sets a
scheduled backup can match patterns without being harmful. A static match shows a pattern in the text, not harm.

## Step 4: Decide the response
Propose quarantining the file only when a strong static finding names its hash (medium risk, needs a named approver).
Propose blocking a domain or URL found inside the script only when a finding names it. Common techniques alone
propose nothing: raise findings for a person.

## Escalate to a person when
The script was run, it contains credential access or persistence, it was found on a server, or the explanation stays
unresolved between ordinary administration and malicious.

## Report contents
What the script tries to do in plain words, which lines matched which technique family, the explanation labels, the
limitation that it was never run, and the actions with approval and verification status.
