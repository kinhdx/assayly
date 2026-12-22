# Published audit of the demo project

The audit of [`demo/app`](../../demo/app) and the benchmark results, as produced by the CI `tools`
job ([run 51149655125](https://github.com/kinhdx/assayly/actions/runs/51149655125)) with pinned analysers and network access allowed:

| File | Content |
|---|---|
| [report.html](report.html), [report.md](report.md) | The human report: scope, scorecard, top fixes, roadmap, OWASP risk register, evidence |
| [findings.json](findings.json) | Every finding with its evidence, the connector and automation inventories, proof tests |
| `proof-*.py` | The proof tests `findings.json` lists: each fails while its finding is present (`assayly verify` reruns them against a fixed copy) |
| [benchmark.md](benchmark.md), [benchmark.json](benchmark.json) | Detection, false positives, decoys, proof tests, fixed tree, timings (network run) |
| [benchmark-offline.md](benchmark-offline.md), [benchmark-offline.json](benchmark-offline.json) | The same without network access |

Everything that looks like a credential in the demo is synthetic, and Assayly does not store
secret values. To regenerate these files, download the `demo-benchmark` artifact of a CI run
(`gh run download <run id> -n demo-benchmark`) and copy its `network/` files (proof tests included) here, with
`offline/benchmark.*` as `benchmark-offline.*`. Method and limits: [docs/benchmark.md](../benchmark.md).

On every push to `main`, CI also runs the repository's GitHub Action on `demo/app` and uploads the
SARIF to code scanning, so the repository's Security tab lists the demo's defects as open alerts.
They are intended: they show what the alerts look like and that they keep their identity across runs.
The Dependabot alerts on the `demo/` manifests are intended for the same reason; Dependabot opens
no pull requests for them (see `.github/dependabot.yml`).
