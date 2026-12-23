# Benchmark: Assayly on the demo project

Assayly 0.4.3, network allowed, Python 3.12.16 on Linux x86_64, run `20261223T175328Z-d8f7134a`.

| Measure | Result |
|---|---|
| Planted expectations of the checks that ran | 56 |
| Found | 56 (100%): 31 confirmed, 25 for review |
| Expectations of checks that did not run | 0 |
| False positives (findings matching no planted defect) | 0 |
| Decoys hit | 0 |
| Proof tests failing before the fix | 16 of 16 |
| Proof tests verified fixed (`assayly verify`) | 16 of 16 |
| Findings in the fixed tree | 0 |
| Live-data findings, not planted (demo / fixed tree) | 0 / 14 |
| Audit time | 10.52 s |

## Per check

| Check | Outcome | Tools | Planted | Found | False positives | Seconds |
|---|---|---|---|---|---|---|
| ai.agent-config | failed | - | 2 | 2 | 0 | 0.02 |
| ai.automations | failed | - | 3 | 3 | 0 | 0.05 |
| ai.eval-gaps | failed | - | 3 | 3 | 0 | 0.01 |
| ai.mcp-config | failed | - | 6 | 6 | 0 | 0.01 |
| ai.model-lifecycle | failed | - | 3 | 3 | 0 | 0.07 |
| ai.promptfoo | skipped | promptfoo 0.126.0 | 0 | 0 | 0 | 0.0 |
| app.ci-workflows | failed | - | 6 | 6 | 0 | 0.01 |
| app.config-credentials | failed | - | 1 | 1 | 0 | 0.01 |
| app.deps-exist | failed | - | 2 | 2 | 0 | 0.17 |
| app.gitlab-ci | failed | - | 1 | 1 | 0 | 0.01 |
| app.gitleaks | failed | gitleaks gitleaks version 8.30.1 | 3 | 3 | 0 | 0.36 |
| app.osv | failed | osv-scanner osv-scanner version: 2.8.1 | 4 | 4 | 0 | 3.29 |
| app.project-hygiene | failed | - | 4 | 4 | 0 | 0.01 |
| app.semgrep | failed | semgrep 1.190.0 | 15 | 15 | 0 | 2.8 |
| app.supabase-rls | failed | - | 2 | 2 | 0 | 0.0 |
| app.test-isolation | failed | - | 1 | 1 | 0 | 0.0 |

## Live-data findings, demo and fixed tree (packages not planted; one line per package and version, which may have several advisories)

- Vulnerable dependency starlette 0.41.3 (requirements.txt)
- Vulnerable dependency starlette 0.41.3 (services/reports/requirements.txt)
