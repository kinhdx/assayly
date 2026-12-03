# Benchmark: Assayly on the demo project

Assayly 0.1.0.dev0, network allowed, Python 3.12.16 on Linux x86_64, run `20261203T144800Z-272a8bba`.

| Measure | Result |
|---|---|
| Planted expectations of the checks that ran | 33 |
| Found | 33 (100%): 19 confirmed, 14 for review |
| Expectations of checks that did not run | 0 |
| False positives (findings matching no planted defect) | 0 |
| Decoys hit | 0 |
| Proof tests failing before the fix | 11 of 11 |
| Proof tests verified fixed (`assayly verify`) | 11 of 11 |
| Findings in the fixed tree | 0 |
| Live-data findings, not planted (demo / fixed tree) | 0 / 13 |
| Audit time | 8.24 s |

## Per check

| Check | Outcome | Tools | Planted | Found | False positives | Seconds |
|---|---|---|---|---|---|---|
| ai.automations | failed | - | 3 | 3 | 0 | 0.02 |
| ai.eval-gaps | failed | - | 3 | 3 | 0 | 0.0 |
| ai.mcp-config | failed | - | 6 | 6 | 0 | 0.01 |
| ai.promptfoo | skipped | promptfoo 0.126.0 | 0 | 0 | 0 | 0.0 |
| app.deps-exist | failed | - | 2 | 2 | 0 | 0.29 |
| app.gitleaks | failed | gitleaks gitleaks version 8.30.1 | 2 | 2 | 0 | 0.36 |
| app.osv | failed | osv-scanner osv-scanner version: 2.7.1 | 4 | 4 | 0 | 1.17 |
| app.semgrep | failed | semgrep 1.187.0 | 11 | 11 | 0 | 2.87 |
| app.supabase-rls | failed | - | 2 | 2 | 0 | 0.0 |

## Live-data findings, demo and fixed tree (packages not planted; one line per package and version, which may have several advisories)

- Vulnerable dependency anyio 4.9.0 (requirements.txt)
- Vulnerable dependency certifi 2026.7.22 (requirements.txt)
- Vulnerable dependency idna 3.9.0 (requirements.txt)
- Vulnerable dependency starlette 0.41.3 (requirements.txt)
- Vulnerable dependency tqdm 4.9.0 (requirements.txt)
