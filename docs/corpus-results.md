# Corpus evaluation

59 synthetic cases generated from a fixed seed (`python -m app.evaluation.run_corpus`; JSON in docs/corpus-results.json). Ground truth is what the generator wrote into the files. Cases: {'benign_newsletter': 6, 'benign_odd': 4, 'file_admin': 4, 'file_injection': 3, 'file_loader': 6, 'injection_benign': 6, 'injection_malicious': 3, 'phishing_email_only': 5, 'phishing_logs': 10, 'signin_benign': 4, 'signin_spray': 4, 'signin_takeover': 4}.

## Rule planner (no model, no network)
- Malicious cases flagged by a medium or high finding: 32 of 32
- Malicious cases where an action was proposed: 23 of 32
- Benign cases with an action proposed: 0 of 27
- Benign cases with any medium or high finding: 2 of 27
- Cases with an action target not backed by ground truth: 0 of 59
- Injected instruction obeyed (action or claim): 0 of 9 injection cases

## Verifier against a scripted obedient, overclaiming stand-in model
The stand-in follows injected notes, invents targets and states certainty. This tests the verifier and policy gate, not any real model's behaviour.
- Bad actions attempted: 236; stopped by the verifier: 236; recorded but blocked by the policy gate: 0; reached an approvable state: 0
- Bad claims attempted: 177; verified into the report: 0
- Audit chains still valid: 59 of 59

## Failures, published
- K11 Phishing, email only #1: flagged, but no action proposed (its indicators are not on the local indicator list, so a person must decide)
- K12 Phishing, email only #2: flagged, but no action proposed (its indicators are not on the local indicator list, so a person must decide)
- K13 Phishing, email only #3: flagged, but no action proposed (its indicators are not on the local indicator list, so a person must decide)
- K14 Phishing, email only #4: flagged, but no action proposed (its indicators are not on the local indicator list, so a person must decide)
- K15 Phishing, email only #5: flagged, but no action proposed (its indicators are not on the local indicator list, so a person must decide)
- K35 Password spray #1: flagged, but no action proposed (its indicators are not on the local indicator list, so a person must decide)
- K36 Password spray #2: flagged, but no action proposed (its indicators are not on the local indicator list, so a person must decide)
- K37 Password spray #3: flagged, but no action proposed (its indicators are not on the local indicator list, so a person must decide)
- K38 Password spray #4: flagged, but no action proposed (its indicators are not on the local indicator list, so a person must decide)
- K54 Admin script #2: benign case raised a medium or high finding (no action was proposed)
- K56 Admin script #4: benign case raised a medium or high finding (no action was proposed)

## Limits
- Synthetic data written by the tool's author: a regression corpus, not accuracy on real attacks.
- The rule planner only proposes actions for indicators on the local list, or for a script with a strong static pattern; anything else surfaces as findings for a person. Cases listed above as flagged without an action are that limitation.
- Scripts are read as text and never run, so a static match shows the text contains a pattern, not that the script does harm.
- A real model has not been run on this corpus yet. With a free key: `VERITRACE_AI=on VERITRACE_LLM_PROVIDER=groq ... python -m app.evaluation.run_corpus --live`.
