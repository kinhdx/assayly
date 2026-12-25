# Benchmark: Assayly on the demo project

Assayly 0.5.0, network not allowed, Python 3.12.16 on Linux x86_64, run `20261225T125647Z-c8e7ba08`.

| Measure | Result |
|---|---|
| Planted expectations of the checks that ran | 51 |
| Found | 51 (100%): 25 confirmed, 26 for review |
| Expectations of checks that did not run | 6 |
| False positives (findings matching no planted defect) | 0 |
| Decoys hit | 0 |
| Proof tests failing before the fix | 10 of 10 |
| Proof tests verified fixed (`assayly verify`) | 10 of 10 |
| Findings in the fixed tree | 0 |
| Live-data findings, not planted (demo / fixed tree) | 0 / 0 |
| Audit time | 6.79 s |

## Per check

| Check | Outcome | Tools | Planted | Found | False positives | Seconds |
|---|---|---|---|---|---|---|
| ai.agent-config | failed | - | 2 | 2 | 0 | 0.03 |
| ai.automations | failed | - | 4 | 4 | 0 | 0.08 |
| ai.eval-gaps | failed | - | 3 | 3 | 0 | 0.01 |
| ai.mcp-config | failed | - | 6 | 6 | 0 | 0.01 |
| ai.model-lifecycle | failed | - | 3 | 3 | 0 | 0.1 |
| ai.promptfoo | skipped | - | 0 | 0 | 0 | 0.0 |
| app.ci-workflows | failed | - | 6 | 6 | 0 | 0.01 |
| app.config-credentials | failed | - | 1 | 1 | 0 | 0.01 |
| app.deps-exist | skipped | - | 2 | not run | 0 | 0.0 |
| app.gitlab-ci | failed | - | 1 | 1 | 0 | 0.01 |
| app.gitleaks | failed | gitleaks gitleaks version 8.30.1 | 3 | 3 | 0 | 0.47 |
| app.osv | skipped | - | 4 | not run | 0 | 0.0 |
| app.project-hygiene | failed | - | 4 | 4 | 0 | 0.01 |
| app.semgrep | failed | semgrep 1.190.0 | 15 | 15 | 0 | 3.97 |
| app.supabase-rls | failed | - | 2 | 2 | 0 | 0.0 |
| app.test-isolation | failed | - | 1 | 1 | 0 | 0.0 |
