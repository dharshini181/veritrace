# SOP: Phishing investigation and response
<!-- id: SOP-PHISH; kind: sop; service: phishing -->

## Scope and when to use it
Use this procedure when a customer reports a suspicious email, link, attachment, fake invoice, payment request or
login page. The service ends with a client report, sandboxed actions that a named person approved, and a verification
result for every executed action. It does not cover a confirmed malware outbreak on many devices.

## Evidence to collect at intake
Ask for the original message as an .eml file with full headers, not a screenshot or a forwarded copy. Forwarding
replaces the sender and authentication headers. Useful extras: proxy or DNS logs for the hour after delivery (.csv or
.json), endpoint process records for the recipient's device, and a short note saying who received it and whether
anyone clicked, replied or paid. If only a screenshot exists, record a blocking evidence gap and request the .eml.

## Step 1: Validate the evidence
Re-hash every stored file before any analysis. A file whose hash no longer matches its intake hash is not analysed
and raises a high finding. Duplicate files with the same hash are skipped. Executables disguised as text go to
quarantine and are never opened.

## Step 2: Analyse the email
Read the sender, reply-to, return path, display name and the claimed SPF, DKIM and DMARC results. A reply-to on a
different domain from the sender, a display name that imitates a brand, or failed DMARC are moderate signals. The
authentication results are claims written in the headers by the receiving server; they are not verified again.
Extract every URL from text and HTML parts and hash attachments from the message bytes without opening them.

## Step 3: Analyse links without visiting them
Parse every URL offline. Never visit, resolve or follow a link or a redirect chain. Strong signals: an IP address as
host, punycode, an @ inside the URL, a link shortener, a risky top-level domain, a brand name embedded in an unrelated
domain. Compare domains and hosts with the local indicator list. Record "redirect chain was not followed" as missing
evidence whenever a URL is present.

## Step 4: Correlate and weigh explanations
Link records only by shared values (domain, IP, URL, hash, address) or shared user and device. Timing alone never
creates a link. Score the competing explanations: malicious chain, legitimate activity, unrelated events, and not
enough evidence. Never call an explanation confirmed. A newsletter from a known sender with passing authentication
and no risky links should stay informational.

## Step 5: Decide the response
Propose only actions the findings justify. Block the sender or domain when a medium or high finding names it. Block
an exact URL when a strong URL finding names it. Notify the recipient when a malicious explanation is supported.
Quarantine an attachment hash only when a static finding names that hash. Request missing evidence for every
blocking gap. If indicators are not on the local list and no strong signal names them, raise findings for a person
instead of proposing blocks.

## Step 6: Approval, execution and verification
Every medium or high-risk action needs a named approver who did not propose it. Low-risk reversible actions may be
approved by policy only when tiered autonomy is switched on. Execute in the sandbox, then verify independently against
the sandbox state, the evidence and the audit chain. Execution never means verified.

## Escalate to a person when
Someone paid money or entered a password, the message targeted finance or an executive, the same campaign reached
several customers, the evidence is tampered, or the quality review returns the case for revision three times.

## Report contents
Executive summary in plain words, what was observed versus inferred, the explanations with their labels, actions with
approval and verification status, evidence gaps and every limitation the firm disclosed, including evidence the
customer chose not to provide.
