# Troubleshooting log (Lab 4, Tasks 6 and 7)

Each scenario follows the 7-step method: Read, Reproduce, Isolate, Hypothesize, Change one thing,
Verify, Document. Rule: never fix a failed security pipeline by disabling the gate.

Local outputs are in `evidence/`. GitHub run links are added after the branches are pushed.

## Scenario A: true positive (branch `scenario-a-policy-violation`)

1. **Read.** The OPA Policy Gate job failed at "Validate Kubernetes policies". The first meaningful lines are:
   `Container payment-container must run as non-root` and `... must not run in privileged mode`.
2. **Reproduce.** `conftest test k8s/deployment.yaml --policy policy/` fails locally the same way
   (`evidence/06-scenario-a-violation.txt`).
3. **Isolate.** It is the Kubernetes manifest, not the policy or the tool: `conftest verify` still passes.
4. **Hypothesize.** The commit set `runAsNonRoot: false` and `privileged: true`.
5. **Change one thing.** Restore `runAsNonRoot: true` and `privileged: false`, and nothing else.
6. **Verify.** The local `conftest test` passes, and the PR re-run is green.
7. **Document.** Root cause: an insecure securityContext. Prevention: the policy gate is a required check, so this cannot merge.

## Scenario B: possible false positive (branch `scenario-b-false-positive`)

1. **Read.** The handout's file (`password = "example-not-a-real-password"` in a comment) produced **no finding**:
   Gitleaks and Trivy both skip it because the value has low entropy. A value that looks random
   (`docs/examples/fake_credential_example.py`) **is** reported by Gitleaks.
2. **Reproduce.** `gitleaks git .` finds it locally (`evidence/07-scenario-b-stage1.txt` to `stage3.txt`).
3. **Isolate.** The scanner is behaving correctly: it cannot know the value is fake.
4. **Hypothesize.** It is a test fixture. Check the four questions:
   - Is it a real credential? No. It was written for this exercise and was never issued by any system.
   - Is it in Git history? Yes, once it is committed. So removing the line alone would not clear the history finding.
   - Is it an active secret? No. Nothing accepts it.
   - Can the scanner exclude a verified fixture? Yes, by its fingerprint in `.gitleaksignore`.
5. **Change one thing.** Add that single fingerprint to `.gitleaksignore`, with a comment naming the file and the reason.
   The reviewer who approves the PR confirms the exception.
   Do not disable Gitleaks, and do not ignore the whole file or rule.
6. **Verify.** Gitleaks passes again. Any *other* secret in the same file would still be reported.
7. **Document.** It is recorded here and in the `.gitleaksignore` comment. If a real credential had been committed,
   removing it would not be enough: revoke or rotate it and assess its exposure.

## Scenario C: configuration / tool error (branch `scenario-c-tool-error`)

1. **Read.** The first meaningful error is `nonexistent-security-tool: command not found`, exit code 127.
2. **Reproduce.** `bash -c nonexistent-security-tool` gives the same error, exit 127 (`evidence/08-scenario-c-tool-error.txt`).
3. **Isolate.** This is the pipeline configuration, not the application: no scan ran at all, so there is no vulnerability result.
4. **Hypothesize.** The step calls a tool that was never installed.
5. **Change one thing.** Remove the bogus step. A real tool would need an install step before it is called.
6. **Verify.** Re-run the workflow and confirm it is green.
7. **Document.** Exit 127 means the command was not found, which is different from a scanner's "findings" exit code 1. Treat it as a tool error, not a security pass.

## Scenario D: threshold tuning (local only)

`python security/anomaly_detector.py --multiplier 1` raises 5 alerts instead of 4: build 102 (5 min, against a 4 min baseline)
is now flagged as well (`evidence/05-anomaly-thresholds.txt`). Build 102 is normal, so this is a **false positive**.
The opposite experiment, `--baseline 15`, drops build 105's duration alert. That is a **false negative**, if the long
build was malicious. A threshold that is too low causes alert fatigue; one that is too high misses activity. An attacker
who stays inside every threshold (business hours, internal runner, one secret) is not detected by this rule set at all.

## Scenario E: a policy rule that never fires (found while building this repo)

1. **Read.** There was no error at all. In `evidence/04` the insecure deployment had **no** runAsUser message,
   although it sets no `runAsUser`. A silent pass is the most dangerous kind of gate failure.
2. **Reproduce.** `opa eval` on a two-line policy shows that `not input.x.runAsUser >= 10000` is **not** true when
   `runAsUser` is missing, while `not input.x.runAsNonRoot == true` is.
3. **Isolate.** The YAML, Conftest and the other rules were fine. The cause is Rego's handling of an undefined
   value inside a negated comparison.
4. **Hypothesize.** The comparison with an undefined operand makes the expression undefined, so the rule body
   fails before `not` can turn it into a violation.
5. **Change one thing.** Move the positive check into a helper rule, `specific_non_root_uid(container)`, and deny
   `not specific_non_root_uid(container)`.
6. **Verify.** The bad deployment now reports the UID message (10 failures). Two new policy tests pass:
   `test_missing_uid_denied`, and `test_bare_container_fails_every_container_rule` (exactly 9 messages).
7. **Document.** Prevention:
   - Every rule needs a test for the field being **missing**, not only for a wrong value.
   - The gate also asserts that `deployment-bad.yaml` is still rejected.

## Scenario F: a gate that cannot fail (found while building this repo)

1. **Read.** There was no error. The workflow ran `python security/anomaly_detector.py ... | tee reports/anomalies.txt`.
2. **Reproduce.** `bash -e -c 'python security/anomaly_detector.py --fail-on HIGH | tee /dev/null'` exits **0**.
   The same command under `bash -eo pipefail` exits **1**.
3. **Isolate.** The cause is the shell, not the script. A GitHub Actions `run:` step without `shell:` uses `bash -e`
   with no `pipefail`, so a pipeline returns the exit code of its last command (`tee`).
4. **Hypothesize.** Any piped scanner step could turn a real failure, or a crash, into a green check.
5. **Change one thing.** Set `defaults: run: shell: bash` for the whole workflow; GitHub then runs `bash -eo pipefail`.
6. **Verify.** actionlint is clean. `--fail-on HIGH` now fails the step, and the default run (no `--fail-on`) still passes.
7. **Document.** Prevention: name the shell (or `set -o pipefail`) in every workflow that pipes a check into `tee`, `grep` or `sed`.
