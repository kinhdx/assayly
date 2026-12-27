# Audit report: demo / shop

2 December 2026. Automatic check of the project's files.

**2 confirmed findings, 1 critical. They take 2 fixes.**

**Do now**

- F-01 Title of x-secret (critical, this week)

| Confirmed findings | Questions to review | Fixes to make |
|---|---|---|
| 2 | 1 | 2 |

| Severity | Confirmed | To review |
|---|---|---|
| Critical | 1 | 0 |
| Medium | 1 | 1 |

| Area | Score | Confirmed | To review |
|---|---|---|---|
| Security | 1/5 (partly checked) | 2 | 0 |
| Permissions | not assessed | 0 | 0 |
| Cost | not assessed (partly checked) | 0 | 0 |
| Reliability | not assessed | 0 | 0 |
| Eval coverage | 4/5 (partly checked) | 0 | 1 |
| Governance | not assessed | 0 | 0 |
| Maintainability | not assessed | 0 | 0 |

5/5 means the checks that ran reported nothing in that area; it does not mean that nothing is there.
"Confirmed" means the pattern is in the files; nobody tried to exploit it. "To review" means a
person must decide whether it is real.

Made with Assayly 0.0.0, automatic checks. Not reviewed by a person. 1 of 20 known AI risks were looked at (section 5).

## 1. What to do first

1. **F-01 Title of x-secret** (critical; suggested: this week; usually hours of work)
   Fix: Fix x-secret.
   Where: src/app.py:1
2. **F-02 Title of x-cors** (medium; suggested: 60 days; usually hours of work)
   Fix: Fix x-cors.
   Where: api/server.py:2

## 2. All fixes and open questions

### Confirmed: fix

| Ref | What | Where | Severity | Findings | Effort | Suggested |
|---|---|---|---|---|---|---|
| F-01 | Title of x-secret | src/app.py:1 | critical | 1 | hours | this week |
| F-02 | Title of x-cors | api/server.py:2 | medium | 1 | hours | 60 days |

### To review: decide whether it is real

| Ref | What | Where | If real | Findings | Effort | Suggested |
|---|---|---|---|---|---|---|
| R-01 | Title of eval-missing | src/app.py:3 | medium | 1 | weeks | 90 days |

These have no reproducible evidence yet and are never counted as confirmed.

## 3. What was and was not checked

- This report covers only the rules its checks implement, and it is no guarantee that other issues are absent.
- Network access was not allowed: only the files were read, and no running system or third-party service was contacted.
- y did not run (skipped)
- Not fully analysed by x: Title of x-gap. broken.py:4

| Area | What it covers | Checked by |
|---|---|---|
| Security | Secrets, vulnerable or unknown dependencies, unsafe network exposure, injection. | partial: x could not analyse every file; checked by x |
| Permissions | Who and what may read, change or run things - data access rules, agent tools. | no check for this area ran |
| Cost | Scheduled model usage - frequency, model tier, overlapping jobs. | no check for this area ran (y did not run) |
| Reliability | Rate limits, pinned versions and other guards against unexpected change or load. | no check for this area ran |
| Eval coverage | Evaluations, datasets and CI runs for the code that calls models. | partial: x could not analyse every file; checked by x |
| Governance | Versioned prompts, suppressed alerts and other traceability of decisions. | no check for this area ran |
| Maintainability | Maintained, current components. | no check for this area ran |

### If you order a manual security test

This report does not replace a test of the running system by a person. It can save that person time:

- Try these first: F-01. They concern security or access and would be critical or high.
- Hand over this section too: what was not read or not checked here needs their attention most.
- Give them a copy of the system with test data, an account for each role, and written permission
  that names the systems they may test.

## 4. Details and evidence

Code is left out, because it may hold secrets; it is in findings.json, where the ids identify each finding.

### F-01 Title of x-secret (critical)

- x/1: Message of x-secret.
  - Evidence: x-secret matched (src/app.py:1)
- Fix: Fix x-secret.
- Done when: `assayly verify` passes proof-1-x.py, and a new run no longer lists it.
- Area, source: Security. x: x-secret, assayly 0.0.0; OWASP LLM Top 10 LLM01:2025

### F-02 Title of x-cors (medium)

- x/2: Message of x-cors.
  - Evidence: x-cors matched (api/server.py:2)
- Fix: Fix x-cors.
- Done when: a new run no longer lists it.
- Area, source: Security. x: x-cors, assayly 0.0.0

### R-01 Title of eval-missing (medium, to review)

- x/3: Message of eval-missing.
  - At src/app.py:3
- What to do: Fix eval-missing.
- Area, source: Eval coverage. x: eval-missing, assayly 0.0.0

## 5. Known risks

### OWASP LLM Top 10 2025

Source: https://genai.owasp.org/llm-top-10/ (read 2026-12-02).

| ID | Risk | Result |
|---|---|---|
| LLM01:2025 | Prompt Injection | 1 confirmed, 0 to review: F-01 |
| LLM02:2025 | Sensitive Information Disclosure | not covered by the checks that ran |
| LLM03:2025 | Supply Chain | not covered by the checks that ran |
| LLM04:2025 | Data and Model Poisoning | not covered by the checks that ran |
| LLM05:2025 | Improper Output Handling | not covered by the checks that ran |
| LLM06:2025 | Excessive Agency | not covered by the checks that ran |
| LLM07:2025 | System Prompt Leakage | not covered by the checks that ran |
| LLM08:2025 | Vector and Embedding Weaknesses | not covered by the checks that ran |
| LLM09:2025 | Misinformation | not covered by the checks that ran |
| LLM10:2025 | Unbounded Consumption | not covered by the checks that ran |

### OWASP Agentic Top 10 2026 (2025-12-09)

Source: https://genai.owasp.org/top-10-for-agentic-applications-2026/ (read 2026-12-02).

| ID | Risk | Result |
|---|---|---|
| ASI01 | Agent Goal Hijack | not covered by the checks that ran |
| ASI02 | Tool Misuse and Exploitation | not covered by the checks that ran |
| ASI03 | Identity and Privilege Abuse | not covered by the checks that ran |
| ASI04 | Agentic Supply Chain Vulnerabilities | not covered by the checks that ran |
| ASI05 | Unexpected Code Execution (RCE) | not covered by the checks that ran |
| ASI06 | Memory & Context Poisoning | not covered by the checks that ran |
| ASI07 | Insecure Inter-Agent Communication | not covered by the checks that ran |
| ASI08 | Cascading Failures | not covered by the checks that ran |
| ASI09 | Human-Agent Trust Exploitation | not covered by the checks that ran |
| ASI10 | Rogue Agents | not covered by the checks that ran |

## 6. Method, scores and tools

### Severity

Critical and high findings could expose data, credentials or control of the system, or stop a
feature from working. Medium ones weaken a protection or will stop working later. Low ones are good
practice. Known weaknesses in dependencies follow the CVSS score of their advisory (critical from
9.0, high from 7.0, medium from 4.0), and are medium when it gives none. Other findings have no CVSS
score, because nothing was exploited.

### Order and suggested dates

Dates are suggestions, given by the first of these rules that fits; within one date
the more severe comes first, then the shorter work.
Effort is typical for this kind of fix; nobody estimated it for this project.

- today: critical or high confirmed findings about credentials others may read
- this week: critical confirmed findings
- 30 days: high confirmed findings that usually take hours or days
- 30 days: critical or high questions to review
- 60 days: high or medium confirmed findings
- 90 days: everything else

### Scores

Each area starts at 5. The worst confirmed finding caps it:
critical 1, high 2, medium 3, low 4; 3 or more critical findings give 0.
Questions to review cap it at 4. n/a means the checks for that area found no
file they apply to. There is no overall score, because one number would hide what was not checked.

### Measured accuracy

On its public demo project, with network access, Assayly 0.5.0 found 57 of 57 planted defects, with 0 false positives and 0 decoys hit. This was measured on the demo, not on this target; Assayly's
authors planted those defects, so expect other results on other projects (https://github.com/kinhdx/assayly/blob/main/docs/demo/benchmark.md).

### Checks and tools

| Check | Result | Files | Confirmed | To review | Tools | Note |
|---|---|---|---|---|---|---|
| x | found issues |  | 3 | 1 |  |  |
| y | skipped |  | 0 | 0 |  |  |

### This run

| | |
|---|---|
| Run | r |
| Target kind | app |
| Started | 2026-12-02T08:00:00+00:00 |
| Finished | 2026-12-02T08:00:00+00:00 |
| Network allowed | no |
