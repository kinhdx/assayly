# Audit report: demo / shop

| | |
|---|---|
| Run | r |
| Target kind | app |
| Started | 2026-12-02T08:00:00+00:00 |
| Finished | 2026-12-02T08:00:00+00:00 |
| Assayly | 0.0.0 |
| Network allowed | no |
| Findings | 4 (3 confirmed, 1 to review) |
| Measured accuracy | On the demo project, with network access, Assayly 0.3.1 found 55 of 55 planted defects, with 0 false positives and 0 decoys hit (https://github.com/kinhdx/assayly/blob/main/docs/demo/benchmark.md). This was measured on the demo, not on this target. |

## Scope and limits

This report lists what the checks below found in the target when the run was made. It covers only
the rules these checks implement, and it is no guarantee that other issues are absent.
Network access was not allowed for this run: only the target's files were read, and no running
system or third-party service was contacted.
Findings marked "to review" have no reproducible evidence yet and are never counted as confirmed.

| Check | Outcome | Files checked | Confirmed | To review | Tools | Note |
|---|---|---|---|---|---|---|
| x | found issues |  | 3 | 1 |  |  |
| y | skipped |  | 0 | 0 |  |  |

## Scorecard

| Dimension | Score | Confirmed | To review | Coverage |
|---|---|---|---|---|
| Security | 1/5 | 2 | 0 | partial: x could not analyse every file |
| Permissions | not assessed | 0 | 0 | no check for this dimension ran |
| Cost | not assessed | 0 | 0 | no check for this dimension ran (y did not run) |
| Reliability | not assessed | 0 | 0 | no check for this dimension ran |
| Eval coverage | 4/5 | 0 | 1 | partial: x could not analyse every file |
| Governance | not assessed | 0 | 0 | no check for this dimension ran |
| Maintainability | not assessed | 0 | 0 | no check for this dimension ran |

A score is capped by the worst confirmed finding in the dimension:
critical 1, high 2, medium 3, low 4; 3 or more critical findings give 0.
Findings to review cap it at 4. 5/5 means no
issue was found by the checks that ran; it does not mean that none exists. n/a means those checks
found no file they apply to.

## Top fixes

1. **Title of x-secret** (critical, effort S, security)
   Rule x: x-secret. Where: src/app.py:1.
   Fix: Fix x-secret.
2. **Title of x-cors** (medium, effort S, security)
   Rule x: x-cors. Where: api/server.py:2.
   Fix: Fix x-cors.

## To review

These need a person to confirm or dismiss them; they are not confirmed findings.

- **Title of eval-missing** (medium): x: eval-missing. Where: src/app.py:3.

## Roadmap

### 30 days

- Fix: Title of x-secret (critical, effort S)

### 60 days

- Fix: Title of x-cors (medium, effort S)

### 90 days

- Review: Title of eval-missing (medium, effort L)

## Risk register

### OWASP LLM Top 10 2025

Source: https://genai.owasp.org/llm-top-10/ (read 2026-12-02).

| ID | Risk | Status |
|---|---|---|
| LLM01:2025 | Prompt Injection | 1 confirmed, 0 to review |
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

| ID | Risk | Status |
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

## Coverage gaps

Parts of the target these checks could not analyse; findings there may be missing.

- x: Title of x-gap. broken.py:4

## Evidence appendix

Code snippets are left out of this report; they are in findings.json. Findings of one rule are
grouped: the first few are shown in full, the others on one line each (their evidence is in
findings.json).

### x: x-secret: Title of x-secret

- Status: confirmed; severity critical; tool assayly 0.0.0
- Classified as: OWASP LLM Top 10 2025 LLM01:2025
- x/1: Message of x-secret.
  - Evidence: x-secret matched (src/app.py:1)
  - Proof test: proof-1-x.py (fails before the fix, as it should)

### x: x-cors: Title of x-cors

- Status: confirmed; severity medium; tool assayly 0.0.0
- x/2: Message of x-cors.
  - Evidence: x-cors matched (api/server.py:2)

### x: x-gap: Title of x-gap

- Status: confirmed; severity info; tool assayly 0.0.0
- x/4: Message of x-gap.
  - Evidence: x-gap matched (broken.py:4)

### x: eval-missing: Title of eval-missing

- Status: to review; severity medium; tool assayly 0.0.0
- x/3: Message of eval-missing.
