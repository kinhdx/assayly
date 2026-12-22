# Benchmark

How well Assayly's checks find what they claim to find, measured on a project with known defects.

## The demo project

[`demo/app`](../demo/app) ("Ledgerly") is an intentionally flawed project written for this repository:
a Next.js client and an Express API, a FastAPI service, Supabase migrations, npm and PyPI manifests
and lockfiles, dotenv files, MCP client configurations, scheduled jobs that call models, and model
calls without evals. Every value that looks like a credential is a random string that was never
valid. It is realistic source for static analysis, not a runnable application; never install its
dependencies (two of them do not exist on the public registries, on purpose).

[`demo/defects.yaml`](../demo/defects.yaml) is the ground truth:

- **defects**: each planted defect with what a check must report for it (check, rule, file, status,
  and whether a proof test is expected);
- **decoys**: code that looks risky but is fine, with the rules that must not report it;
- **fixed**: how the fixed version is built ([`demo/fixed`](../demo/fixed) holds only the files that
  change, copied over the app);
- **thresholds**: the lowest results the benchmark accepts.

Adding a defect means changing the demo and the manifest, never the benchmark.

## What is measured

[`scripts/benchmark.py`](../scripts/benchmark.py) audits a copy of the demo with every installed
check and reports:

| Measure | Meaning |
|---|---|
| Detection | Expectations found / expectations of the checks that ran. A check that is skipped (tool missing, network not allowed) is reported as not run, never as a miss or a pass. |
| False positives | Findings that match no planted defect, except live-data findings (below). |
| Decoys hit | Findings at a decoy for one of its rules. |
| Proof tests | Of the expected proof tests: how many fail on the demo, and how many `assayly verify` reports fixed on the fixed tree. |
| Fixed tree | Findings when the fixed version is audited (should be none). |
| Live-data findings | Findings of `app.osv` and `app.deps-exist` about packages the demo does not plant (a finding about a planted package that matches no expectation is a false positive): a newly published advisory, or a vulnerable transitive dependency that osv-scanner resolves. They are listed, but are neither false positives nor fixed-tree failures, because the data behind them changes daily (`live_data_rules` in the manifest; other findings of these checks, such as a manifest that cannot be read, are gated). Planted defects of these checks must still be found, and their proof tests must pass on the fixed tree. |
| Time | Wall-clock time of the audit and of each check. |

A finding matches an expectation when its check, rule (an id or a prefix), status and one of its
file locations agree, and, where the manifest says so, its title or message names the package or
table. The benchmark exits with code 1 when a result is below the thresholds, and the CI `tools`
job runs it on every pull request with pinned analysers, once with local files only and once with
network access (`app.osv` queries osv.dev, `app.deps-exist` the npm and PyPI registries).

```bash
uv run python scripts/benchmark.py --out bench            # local files and installed analysers
uv run python scripts/benchmark.py --out bench --network  # also app.osv and app.deps-exist
```

## Results

From the CI `tools` job, [run 51150857429](https://github.com/kinhdx/assayly/actions/runs/51150857429) (Linux, Python 3.12, Semgrep 1.190.0, gitleaks
8.30.1, osv-scanner 2.7.1). The full outputs are in [docs/demo](demo/).

With network access (every check except `ai.promptfoo`):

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
| Live-data findings, not planted (demo / fixed tree) | 0 / 26 |
| Audit time | 10.03 s |

| Check | Outcome | Tools | Planted | Found | False positives | Seconds |
|---|---|---|---|---|---|---|
| ai.agent-config | failed | - | 2 | 2 | 0 | 0.03 |
| ai.automations | failed | - | 3 | 3 | 0 | 0.05 |
| ai.eval-gaps | failed | - | 3 | 3 | 0 | 0.01 |
| ai.mcp-config | failed | - | 6 | 6 | 0 | 0.01 |
| ai.model-lifecycle | failed | - | 3 | 3 | 0 | 0.08 |
| ai.promptfoo | skipped | promptfoo 0.126.0 | 0 | 0 | 0 | 0.0 |
| app.ci-workflows | failed | - | 6 | 6 | 0 | 0.01 |
| app.config-credentials | failed | - | 1 | 1 | 0 | 0.01 |
| app.deps-exist | failed | - | 2 | 2 | 0 | 0.17 |
| app.gitlab-ci | failed | - | 1 | 1 | 0 | 0.01 |
| app.gitleaks | failed | gitleaks gitleaks version 8.30.1 | 3 | 3 | 0 | 0.38 |
| app.osv | failed | osv-scanner osv-scanner version: 2.7.1 | 4 | 4 | 0 | 1.61 |
| app.project-hygiene | failed | - | 4 | 4 | 0 | 0.01 |
| app.semgrep | failed | semgrep 1.190.0 | 15 | 15 | 0 | 3.37 |
| app.supabase-rls | failed | - | 2 | 2 | 0 | 0.0 |
| app.test-isolation | failed | - | 1 | 1 | 0 | 0.0 |

With local files and analysers only (`app.osv` and `app.deps-exist` do not run):

| Measure | Result |
|---|---|
| Planted expectations of the checks that ran | 50 |
| Found | 50 (100%): 25 confirmed, 25 for review |
| Expectations of checks that did not run | 6 |
| False positives (findings matching no planted defect) | 0 |
| Decoys hit | 0 |
| Proof tests failing before the fix | 10 of 10 |
| Proof tests verified fixed (`assayly verify`) | 10 of 10 |
| Findings in the fixed tree | 0 |
| Live-data findings, not planted (demo / fixed tree) | 0 / 0 |
| Audit time | 5.76 s |

The live-data findings of the network run are vulnerable transitive dependencies that osv-scanner
resolves for the fixed tree's requirements files (anyio, certifi, idna, starlette, tqdm): real
advisories, not planted, and not counted against the result.

## Limits

- The demo and the checks have the same author. Decoys and the fixed tree measure false positives,
  but a demo written by someone else would be a stronger test; results on other projects will be
  lower.
- One planted instance per rule and file: matching is per file, so two findings of one rule in one
  file count once.
- `app.osv` and `app.deps-exist` depend on live data: their unplanted findings are reported, not
  gated, and the fixed tree's pins are refreshed from time to time. If someone publishes a package
  under a planted name, the network run fails and the manifest is updated.
- osv-scanner resolves the transitive dependencies of `requirements.txt` through deps.dev. In the
  demo, the planted package that does not exist appears to stop that resolution, so the demo's
  network run sees direct pins only, while the fixed tree also gets transitive packages; this is
  why live-data findings show up mainly in the fixed tree.
- `ai.promptfoo` needs an authorized staging endpoint and is not part of the benchmark.
- Timings are from GitHub's hosted runners and vary between runs.
