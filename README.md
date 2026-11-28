# Assayly

Evidence-first audits for AI systems and AI-built software.

Assayly reviews two kinds of targets:

- **AI systems**: agents, scheduled automations, RAG pipelines, MCP connectors. It looks at permissions and
  blast radius, model choice and cost, overlapping automations, and gaps in evaluation.
- **Software built with AI tools**: apps generated with coding agents or app builders. It looks for missing
  security controls, authorization and data-access mistakes, leaked secrets, and non-existent dependencies.

Every finding carries reproducible evidence, and where possible a generated test that fails until the issue
is fixed.

> Status: pre-alpha. The core (run orchestration, JSON and SARIF output) is in place; check packs are being
> built. See [roadmap](#roadmap).

## Principles

- **Local by default.** Nothing leaves your machine unless you pass an explicit opt-in flag.
- **Evidence over opinion.** A finding without reproducible evidence is not reported as confirmed.
- **Static first.** Dynamic tests run only against systems you own or are authorized in writing to test.
- **Honest scope.** Assayly is not a penetration test, a certification, or a compliance opinion.

## Install (development)

```bash
uv sync
uv run assayly --version
uv run assayly doctor   # shows which optional analysers are installed
```

## Usage

```bash
uv run assayly run path/to/target                 # writes runs/<tenant>/<run-id>/findings.{json,sarif}
uv run assayly run path/to/target -c assayly.yaml # settings from a YAML run configuration
uv run assayly schema --out schemas               # export the findings JSON Schema
```

Run configuration keys (all optional): `tenant_id`, `project`, `target_name`, `target_kind` (`app` or
`ai_system`), `output_dir`, `enabled_checks`, `disabled_checks`, `allow_network` (default `false`),
`tool_timeout_seconds`. Command-line options override the file; a relative `output_dir` is relative to the
config file. Keep the output directory outside the target, or later runs will analyse earlier outputs.

In SARIF, findings without evidence are emitted as `kind: review` / `level: none` under a separate
`<rule>/needs-review` rule with no `security-severity`; evidence snippets stay in `findings.json` only.

Optional external analysers, used when present: Semgrep, gitleaks, osv-scanner, promptfoo.

## Roadmap

| Milestone | Scope |
|---|---|
| Core | Finding schema (JSON Schema, versioned), plugin checks, run orchestrator, JSON and SARIF output |
| App pack | Missing authz and security controls, secrets, dependency existence, database row-level security |
| AI-system pack | Connector permission matrix, toxic data flows, automation overlap and cost, evaluation gaps |
| Proof tests | Generated failing tests per finding (pytest, Playwright) |
| Reports | Scored rubric, prioritized fixes, risk register mapped to OWASP, evidence appendix |
| Demo | Intentionally flawed sample app with a published audit and detection numbers |

Detailed phases: [`docs/roadmap.md`](docs/roadmap.md). Architecture decisions: [`docs/adr`](docs/adr).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
