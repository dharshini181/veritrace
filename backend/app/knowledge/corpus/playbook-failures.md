# Playbook: Handling failed workflow steps
<!-- id: PB-FAIL; kind: playbook; service: any -->

## General rule for any failed step
Every step gets two attempts. After the second failure the named fallback runs if the step has one; otherwise the step
is recorded as failed and the steps that depend on it are skipped while unaffected steps continue. Never hide a
failure: a fallback marks the step degraded and the service can end at best as partially completed. Record the error
text in the service event log and the audit chain.

## Tool timeout
Cause: a component did not answer in time. Do: retry once; timeouts are usually transient. If the retry also times
out, run the fallback or fail the step. Do not loop retries beyond the limit. Check whether the same component timed
out in other recent cases, which points to a platform problem rather than this case.

## Email analyzer failure
Cause: a malformed or hostile message (broken MIME, huge headers, binary content). Do: fall back to the text extractor,
which reads the raw text without parsing structure. Disclose in the report that header, sender and authentication
checks did not run, so missing findings are not evidence of safety. Ask the customer for a fresh .eml export if the
original looks truncated.

## Log analyzer failure
Cause: a log in an unexpected format (wrong delimiter, missing header row, nested JSON). Do: fall back to the text
extractor so indicators in the text are still matched. Ask the customer for a .csv export with a header row and the
columns timestamp, user, src_ip and outcome. Disclose that field-level checks did not run.

## Sign-in analyzer failure
Cause: missing required columns or unparseable timestamps. Do: fall back to the text extractor for indicator matching,
then request a corrected export. Do not guess time zones; a takeover judgement depends on timing.

## File analyzer failure
Cause: an unreadable or oversized script, or a file that is not text. Do: keep the file quarantined, check its hash
against the indicator list, and ask the customer for the original file or its SHA-256. Never try to run it to see
what it does.

## Evidence integrity mismatch
Cause: a stored file no longer matches its intake hash. Do: stop analysis of that file, raise a high finding, and block
verification. Ask the customer to upload the original again through the portal. Do not repair or replace the file
yourself.

## Sandbox state drift during verification
Cause: the sandbox shows a change no approved action explains, or an expected change is missing. Do: mark verification
failed or unverified, never verified. Re-run verification once after re-reading the sandbox; if it still disagrees,
send the case to a person with the verification checks that failed.

## Quality review keeps returning the case
Cause: claims in the draft are not supported by stored records. Do: apply the suggested safer wording and review again,
at most three rounds. Unsupported claims and wrong record references cannot be disclosed away; they must be fixed.
After three rounds, stop and ask an analyst.

## Missing evidence blocks completion
Cause: a blocking evidence gap that the leading explanation depends on. Do: pause and ask the customer through the
portal. The customer can upload the evidence or continue without it with a written reason of at least 20 characters,
which becomes a limitation in the report. The response-time clock pauses while waiting for the customer.

## Language model failure
Cause: the model provider is unreachable, over budget or returned an unusable answer. Do: the rule planner finishes the
case with the same tools and verifier, and the run is marked degraded with the reason. Nothing the model proposed is
kept unless the verifier accepted it.

## Approval waiting too long
Cause: no named approver has decided. Do: the approver wait counts against the firm's response-time target. Send the
case to the firm desk escalation queue and post to the firm's channel if a webhook is set.
