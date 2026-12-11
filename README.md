# DevSecOps Lab 4: Intelligent Security Gate

Policy as Code (OPA, Rego, Conftest), pipeline anomaly detection, vulnerability prioritisation and
AI-assisted triage, all wired into one GitHub Actions gate that runs on every pull request to `main`.

## Layout

```
app/app.py                       payment app (handout)
tests/                           app tests (handout) + tests for the security scripts and prompt sanitizer
k8s/deployment.yaml              compliant Deployment
k8s/deployment-bad.yaml          deliberately insecure Deployment (negative example)
policy/security.rego             9 deny rules (5 handout + 4 challenge), Rego v1
policy/security_test.rego        18 policy unit tests (conftest verify)
security/anomaly_detector.py     baseline/threshold detector with severities
security/triage.py               severity + context prioritisation (handout scoring, unchanged)
security/ai_triage_prompt.py     sanitizer + structured prompt builder (never calls an LLM)
data/                            sample pipeline events, findings, raw scanner finding with injection text
docs/ai-triage-report.md         Task 4 report: human verification and decision
docs/troubleshooting.md          Tasks 6-7: six scenarios, 7-step method
evidence/                        01-16: local run outputs with real exit codes; 17-23 and screenshots/: GitHub runs
LAB 4 - Security Gate - Report.docx   lab report (all tasks, local and GitHub results)
.github/workflows/security-gate.yml
```

## Run it locally

Python 3.12 and Docker are enough. The handout's commands, run from the repo root:

```bash
python -m pip install -r requirements.txt
python -m pytest -v
python security/anomaly_detector.py
python security/triage.py
docker run --rm -v "$PWD:/p" -w /p openpolicyagent/conftest:v0.71.1 verify --policy policy/
docker run --rm -v "$PWD:/p" -w /p openpolicyagent/conftest:v0.71.1 test k8s/deployment.yaml --policy policy/
docker run --rm -v "$PWD:/p" -w /p openpolicyagent/conftest:v0.71.1 test k8s/deployment-bad.yaml --policy policy/
```

Threshold experiments (Step 7.5, Scenario D) need no code edits:

```bash
python security/anomaly_detector.py --baseline 15
python security/anomaly_detector.py --multiplier 1
```

## Local results

All the checks below were run locally before the first push; outputs are in `evidence/`.

| Check | Result |
|---|---|
| pytest | 21 passed: 4 handout app tests + 11 detector/triage tests + 6 sanitizer tests |
| Conftest verify | 18 policy tests passed |
| Conftest, `deployment.yaml` | 9 tests, 9 passed, exit 0 |
| Conftest, `deployment-bad.yaml` | 10 failures, exit 1: the handout's 5 messages + 5 from the 4 challenge rules (requests report cpu and memory separately) |
| Anomaly detector | 4 alerts, all on build 105 (HIGH, LOW, MEDIUM, HIGH); decision INVESTIGATE, exit 0 |
| Triage | CVE-DEMO-001 CRITICAL 105, CVE-DEMO-003 HIGH 60, CVE-DEMO-002 LOW 25 |
| Semgrep `p/python` on `app/` and `security/` | 0 findings |
| Trivy filesystem, HIGH/CRITICAL | 0 |
| Gitleaks | no leaks found |
| Docker image | builds, runs as uid 10001; Trivy image scan (fixable HIGH/CRITICAL) 0 |
| actionlint | clean |

## Changes from the handout, and why

1. **Conftest 0.71.1 with Rego v1 syntax (an upgrade, not a repair).** The handout's pin, Conftest 0.56.0
   (October 2024, OPA 0.69), still works with its `deny[msg] { ... }` (Rego v0) policy: `evidence/16`.
   That syntax does not load on any current Conftest (0.71.1, OPA 1.x): `rego_parse_error: 'if' keyword is
   required before rule body`. The repo moves to the current release, writes the policy as
   `deny contains msg if { ... }`, and verifies the download's SHA-256 before installing it.
2. **Policy false negatives fixed.** I tested the handout's rules against a Deployment with no
   `securityContext` and an untagged image (`nginx`). That passed 4 of the 5 rules, because
   `runAsNonRoot != true` is *undefined*, not true, when the field is missing. Each rule now fails closed:
   - A missing `runAsNonRoot` is denied.
   - `allowPrivilegeEscalation` must be explicitly `false` (Kubernetes defaults it to true).
   - An untagged image counts as `latest`; a registry port such as `registry:5000/nginx` is not mistaken for a tag.
   - Limits need both `cpu` and `memory`, so `limits: {}` no longer passes.

   The handout's five messages are unchanged.
3. **Step 6.7 challenge rules added:** `readOnlyRootFilesystem: true`, at least 2 replicas,
   CPU and memory requests, and `runAsUser` of 10000 or above. `deployment.yaml` already met all four.
   The UID rule goes through a helper rule: written as `not x >= 10000`, it never fires when `runAsUser` is
   missing (see Scenario E in `docs/troubleshooting.md`).
4. **Policy unit tests.** `policy/security_test.rego` holds 18 tests, run by `conftest verify` in the gate.
   The gate also asserts that `deployment-bad.yaml` is still **rejected**, so a policy that silently stops
   matching fails the build.
5. **Triage expected output corrected (code unchanged).** The handout's formula gives
   CVE-DEMO-003 **60** (HIGH), not 75, and CVE-DEMO-002 **25** (LOW), not 30 (MEDIUM).
   CVE-DEMO-003 scores 20 + 10 + 10 + 10 + 10 (no fix, so no +5). CVE-DEMO-002 scores 20 + 5.
   A test pins these values.
6. **Anomaly detector.**
   - Step 7.6 challenge: each alert has a severity. More than 3× the baseline is HIGH, more than 2× is MEDIUM,
     outside hours is LOW, an external IP is MEDIUM, and more than one secret is HIGH.
   - `--baseline` and `--multiplier` flags run the experiments without editing code.
   - The job exits 0 and reports alerts as annotations plus a job summary (decision INVESTIGATE). The sample data
     contains build 105 on purpose, so failing on any alert would keep `main` red forever, and the handout calls
     an anomaly "a signal for investigation". `--fail-on HIGH` makes it a hard gate.
7. **Actions pinned to full commit SHAs**, as the handout's instructor note recommends:
   checkout v7.0.1, setup-python v7.1.0, trivy-action v0.36.0, gitleaks-action v3.0.0, upload-artifact v7.0.2.
   - The handout's `trivy-action@0.28.0` tag no longer exists.
   - `gitleaks-action@v2` stopped working after GitHub removed Node 20 (September 2026).

   Dependabot proposes pin updates.
8. **Semgrep `p/python --metrics off`** instead of `--config auto`, which refuses to run with metrics off.
   The scan also covers `security/`, not only `app/`.
9. **Dockerfile** adds `apt-get upgrade`, so the base image's fixable Debian CVEs are patched.
10. **Two extension jobs**, not part of the required checks:
    - **Container Image Scan (extension):** the "image scan" the handout suggests as an advanced step.
    - **Vulnerability Prioritization (extension):** runs the triage and builds the sanitized AI prompt as an artifact.
      **No LLM is called from CI.**
11. `requirements.txt` pins `pytest==9.2.0`, so the Trivy and Dependabot results are reproducible.
12. **`defaults: run: shell: bash`** gives every step `pipefail`. Without it the `... | tee` steps report tee's exit
    code, so `--fail-on HIGH` or a crashing script would still show green (Scenario F in `docs/troubleshooting.md`).

## Branches (Task 6 scenarios)

| Branch | Commits | Expected on its PR |
|---|---|---|
| `scenario-a-policy-violation` | 1: `runAsNonRoot: false`, `privileged: true`; 2: fix | 1st run: **OPA Policy Gate fails**. 2nd run: green |
| `scenario-b-false-positive` | 1: handout dummy file; 2: random-looking fake value; 3: documented `.gitleaksignore` entry | 1st: green (low-entropy value not detected). 2nd: **Gitleaks fails**. 3rd: green |
| `scenario-c-tool-error` | 1: step running `nonexistent-security-tool`; 2: step removed | 1st: **fails with exit 127**. 2nd: green |

Scenario D (threshold tuning) is a local experiment: see `docs/troubleshooting.md`.

On GitHub all three behaved as expected: PR #1 (runs #2 fail, #3 pass), PR #2 (#4 pass, #5 Gitleaks fail, #6 pass),
PR #3 (#10 fail with exit 127 while the ruleset reported the PR as BLOCKED, #11 pass). Final main run #12: all 8 jobs
green. Evidence 17-22 was captured with `gh`.

Push each branch **one commit at a time**, so every stage gets its own run, and **wait for each run to finish**
before pushing the next commit: the workflow's `cancel-in-progress` cancels a running check when a newer
commit arrives on the same branch, which would erase the failing run you need as evidence.

## GitHub runbook (in order)

1. **Create the repo empty.** GitHub, then New repository, named `devsecops-lab4-security-gate`, with **no** README,
   **no** .gitignore and **no** licence. The local history already has them, and a GitHub-created README commit
   would make the first push fail.
2. **Push `main`** and watch Actions, then DevSecOps Security Gate. All 8 jobs should be green; the anomaly job
   shows 4 warnings by design.
3. **Scenario PRs A and B.** Push each branch one commit at a time and open a PR for each. Check the expected
   failure, then the fix.
   - Merge A once its fix run is green.
   - For B, either merge it **with a merge commit** (not squash or rebase: the `.gitleaksignore` entry contains
     the fixture commit's SHA) or close it unmerged. Both are valid outcomes for the lab.
4. **Ruleset, last.** Settings, then Rules, then Rulesets, then New branch ruleset:
   - Name: `production-security-protection`. Target: default branch (`main`). Enforcement: Active.
   - Turn on:
     - Restrict deletions.
     - Block force pushes.
     - Require a pull request before merging.
     - Require status checks to pass, with these **six** checks added **one entry each**:
       `Application Tests`, `OPA Policy Gate`, `Pipeline Anomaly Detection`, `Trivy Vulnerability Scan`,
       `Gitleaks Secret Detection`, `Semgrep SAST Scan`.
   - Approvals: the handout asks for 1. On a solo repo GitHub never lets the author approve their own PR,
     so 1 approval blocks every merge. Use 0 (the PR and the checks still gate the merge), or keep 1 and add
     yourself to the bypass list. Record which you chose.
5. **Test the ruleset with Scenario C**, kept back for this:
   - Push only its break commit and open the PR. With Semgrep SAST Scan failing, the merge button is blocked.
     That is the Task 8 proof.
   - Push the fix, then merge once it is green.
   - A direct `git push origin main` is rejected too (GH013).
6. **Task 4.** Paste `reports/ai-triage-prompt.txt` (from the extension job's artifact, or run the script)
   into an approved LLM, then fill in sections 3-5 of `docs/ai-triage-report.md`.
