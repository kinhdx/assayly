# Benchmark: Assayly on the demo project

Assayly 0.1.0.dev0, network not allowed, Python 3.12.16 on Linux x86_64, run `20261203T144750Z-132129ad`.

| Measure | Result |
|---|---|
| Planted expectations of the checks that ran | 27 |
| Found | 27 (100%): 13 confirmed, 14 for review |
| Expectations of checks that did not run | 6 |
| False positives (findings matching no planted defect) | 0 |
| Decoys hit | 0 |
| Proof tests failing before the fix | 5 of 5 |
| Proof tests verified fixed (`assayly verify`) | 5 of 5 |
| Findings in the fixed tree | 0 |
| Live-data findings, not planted (demo / fixed tree) | 0 / 0 |
| Audit time | 4.59 s |

## Per check

| Check | Outcome | Tools | Planted | Found | False positives | Seconds |
|---|---|---|---|---|---|---|
| ai.automations | failed | - | 3 | 3 | 0 | 0.02 |
| ai.eval-gaps | failed | - | 3 | 3 | 0 | 0.0 |
| ai.mcp-config | failed | - | 6 | 6 | 0 | 0.01 |
| ai.promptfoo | skipped | - | 0 | 0 | 0 | 0.0 |
| app.deps-exist | skipped | - | 2 | not run | 0 | 0.0 |
| app.gitleaks | failed | gitleaks gitleaks version 8.30.1 | 2 | 2 | 0 | 0.37 |
| app.osv | skipped | - | 4 | not run | 0 | 0.0 |
| app.semgrep | failed | semgrep 1.187.0 | 11 | 11 | 0 | 2.82 |
| app.supabase-rls | failed | - | 2 | 2 | 0 | 0.0 |
