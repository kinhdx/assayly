# Published audit of the demo project

The audit of [`demo/app`](../../demo/app) and the benchmark results, as produced by the CI `tools`
job ([run 50142146942](https://github.com/kinhdx/assayly/actions/runs/50142146942)) with pinned analysers and network access allowed:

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
