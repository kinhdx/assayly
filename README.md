# Assayly

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18627/badge)](https://www.bestpractices.dev/projects/18627)

Evidence-first audits for AI systems and AI-built software.

Assayly reviews two kinds of targets:

- **AI systems**: agents, scheduled automations, RAG pipelines, MCP connectors. It looks at permissions and
  blast radius, model choice and cost, overlapping automations, and gaps in evaluation.
- **Software built with AI tools**: apps generated with coding agents or app builders. It looks for missing
  security controls, authorization and data-access mistakes, leaked secrets, and non-existent dependencies.

Every finding carries reproducible evidence, and where possible a generated test that fails until the issue
is fixed.

> Status: alpha (0.5.0). Core, app and AI-system check packs, proof tests, reports, a benchmarked
> demo, and CI adoption (container image, GitHub Action, baselines). See [roadmap](#roadmap) and the [benchmark](docs/benchmark.md).

## Principles

- **Local by default.** Nothing leaves your machine unless you pass an explicit opt-in flag.
- **Evidence over opinion.** A finding without reproducible evidence is not reported as confirmed.
- **Static first.** Dynamic tests run only against systems you own or are authorized in writing to test.
- **Honest scope.** Assayly is not a penetration test, a certification, or a compliance opinion.

## Scope and limits

- Assayly reads files. It runs no target code, starts no MCP server and runs no scheduled job; the
  only dynamic test (`ai.promptfoo`) needs an authorized staging endpoint and an explicit opt-in.
- It reports what its checks implement. An empty result means these checks found nothing, not that
  nothing is wrong; every report states which checks ran, which were skipped and why.
- Findings without reproducible evidence are "for review", never confirmed, and never fail a CI
  gate. Static rules miss what they cannot see: configuration in other repositories or services,
  runtime behaviour, code generated at build time.
- Measured on a demo project with known defects: [docs/benchmark.md](docs/benchmark.md), with the
  published audit in [docs/demo](docs/demo/). Each pack's documentation lists its own limits.
  The open code scanning alerts of this repository come from that demo, on purpose: CI audits
  `demo/app` with the GitHub Action and uploads the SARIF.

## Install

Python 3.11 or later, from a release tag of this repository:

```bash
pip install "git+https://github.com/kinhdx/assayly@v0.5.0"
assayly --version
assayly doctor          # shows which optional analysers are installed
```

Or as a container, which reads the target from a mounted folder and runs as a non-root user (uid
10001 unless `--user` says otherwise; outputs are readable by their owner only). The default image
holds Assayly only: checks that need Semgrep, gitleaks or osv-scanner are skipped, and say so in the
report. `--target full` builds the image with those analysers; [docs/ci.md](docs/ci.md) covers it,
the GitHub Action and GitLab CI.

```bash
docker build -t assayly "https://github.com/kinhdx/assayly.git#v0.5.0"
mkdir -p runs
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/my-app:/target:ro" -v "$PWD/runs:/out" \
  assayly run /target --out /out
```

Optional external analysers, used when present on `PATH`: Semgrep, gitleaks, osv-scanner, promptfoo
(the versions tested in CI and installed in the full image are pinned in
[`ci/analyser-versions.sh`](ci/analyser-versions.sh); promptfoo's in `.github/workflows/ci.yml`).

## Install (development)

```bash
uv sync
uv run assayly --version
uv run assayly doctor   # shows which optional analysers are installed
```

## Usage

Installed with pip or as a container, drop the `uv run` prefix.

```bash
uv run assayly run path/to/target                 # writes runs/<tenant>/<run-id>/findings.{json,sarif}, report.{md,html}
uv run assayly run path/to/target -c assayly.yaml # settings from a YAML run configuration
uv run assayly verify runs/<tenant>/<run-id> -t path/to/target  # re-run proof tests after fixing
uv run assayly report runs/<tenant>/<run-id> --overrides scores.yaml  # render the reports again
uv run assayly schema --out schemas               # export the findings JSON Schema
```

Run configuration keys (all optional): `tenant_id`, `project`, `target_name`, `target_kind` (`app` or
`ai_system`), `output_dir`, `enabled_checks`, `disabled_checks`, `allow_network` (default `false`),
`tool_timeout_seconds` and `check_timeout_seconds` (limits per external tool and per check without
one, 600 each; a check stopped at its limit is reported as an error), `automation_token_estimates`, `report_profile` (a YAML report profile merged
over the shipped `src/assayly/reporting/data/profile.yaml`; also `--report-profile`) and `promptfoo` (see [docs/ai-system-pack.md](docs/ai-system-pack.md)). Command-line options override the file; a relative `output_dir` is relative to the
config file. Keep the output directory outside the target, or later runs will analyse earlier outputs.

In SARIF, findings without evidence are emitted as `kind: review` / `level: none` under a separate
`<rule>/needs-review` rule with no `security-severity`; evidence snippets stay in `findings.json` only.
Each result carries a fingerprint (`partialFingerprints`, key `assaylyFinding/v1`) built from the check,
rule, severity, path and what the finding says; line numbers are left out when there is a snippet,
so moved code keeps its fingerprint. GitHub code scanning tracks alerts with its own
`primaryLocationLineHash`, which its `upload-sarif` action adds; the Assayly fingerprint is the one
`--baseline` uses.

### Reports

`report.md` and `report.html` (self-contained, nothing fetched, prints on A4) open with one page for
whoever decides: the result in a sentence, what to do now, the findings by severity and a 0-5 score
per area ("not assessed" when no check for it ran). Then come every fix with why it matters, where
it is, a suggested date and how to tell it is done; the questions for a person, kept apart; what was
and was not checked; and a risk register for OWASP LLM Top 10 2025 and OWASP Agentic Top 10 2026.
Code snippets are left out. Areas, scoring, dates, taxonomies, rule mappings and templates come from a YAML report profile, and an
assessor can replace a score with a reason: see [docs/reports.md](docs/reports.md).

### Proof tests

For supported confirmed findings (Supabase tables without RLS; MCP credentials, unpinned
packages, plain-HTTP servers and Gemini `trust` in JSON or TOML configurations; dependencies
missing from the public registry; vulnerable versions pinned in npm, Python and Cargo lockfiles;
at most 200 per run), the run also writes a standalone
`unittest` file that fails while the finding is present, runs it once (in an isolated interpreter)
to confirm that, and lists it in `findings.json`. After fixing, `assayly verify` re-runs them:
see [docs/proof-tests.md](docs/proof-tests.md).

### CI gating

Setup for GitHub Actions (this repository is a composite action), GitLab CI and plain Docker:
[docs/ci.md](docs/ci.md).

`--fail-on <severity>` (`info`, `low`, `medium`, `high`, `critical`) makes `assayly run` exit with code 1
when a confirmed finding has that severity or higher, or when a check errors, fails to load or was
requested with `--check` but is not installed (any of these may have missed findings). Findings that need review and skipped checks never fail the run. Exit code 2 means
an invalid configuration; no audit runs then. Otherwise output files are written before the gate decides.

`--baseline <findings.json>` (with `--fail-on`) counts only findings that are not in an earlier run, by
the same fingerprint as SARIF: adopt the gate on existing code, keep the first run's `findings.json`,
and fail on what a change adds; the new findings are listed. Check errors still fail the run. When
in doubt a finding counts as new. A finding without a code snippet (secrets, whose values are never
kept; vulnerable or missing dependencies; tables without row level security) includes its line, so
it reads as new when lines above it change, as lockfiles often do; a finding whose severity or
message changes (new advisory data) reads as new too. Secret findings name the variable or key the
value is assigned to when it can be read (never the value), so a new secret under another name on
the line of a removed one reads as new. The reverse is a known limit: a new secret of the same rule
in the same file, on the line of a removed one and under the same name (or with no readable name),
reads as known, since nothing that depends on a secret value is kept.

### Built-in app pack

| Check | What it reports | Needs |
|---|---|---|
| `app.semgrep` | Own rules: credentials exposed to client code, permissive CORS (confirmed); missing authorization, CSRF protection, security headers, rate limiting (review) | Semgrep |
| `app.gitleaks` | Hard-coded secrets in the target's files (not git history); values are redacted. Provider token formats are confirmed; gitleaks' generic keyword-and-entropy rule is for review, and its hits on the names of dbt `config()` options are left out unless the name or the option's value could be a credential. In such a call gitleaks can also miss a credential in the option after a value ending in "key". Names of COBOL data items are left out too, and a token that counts through the alphabet, as samples do, is for review | gitleaks |
| `app.osv` | Dependencies with known vulnerabilities, from lockfiles and manifests | osv-scanner, network opt-in |
| `app.deps-exist` | npm/PyPI dependencies that do not exist in the public registry | network opt-in |
| `app.ci-workflows` | GitHub Actions workflows: third-party actions and reusable workflows not pinned to a commit SHA and secrets passed to them, `pull_request_target` workflows that check out the pull request's code, `permissions: write-all`, token permissions left to the default (review), jobs without a timeout | nothing |
| `app.gitlab-ci` | GitLab CI/CD pipelines and their local includes: other projects' files included without a commit SHA, components by a moving version, remote files without an integrity hash; images not pinned by digest (review), credentials written in variables (review, names only), jobs without a timeout (review) | nothing |
| `app.config-credentials` | Docker Compose environment variables and build arguments, env files and dbt profiles: settings named as credentials with a value, or a variable's default, written in the file (review, names only) | nothing |
| `app.supabase-rls` | Public tables in `supabase/migrations` without row level security; always-true policies (review) | nothing |
| `app.project-hygiene` | Node.js and Python pins (version files, Dockerfile images, `engines`, `requires-python`) that allow only end-of-life versions; manifests without a lockfile and code without tests (review) | nothing |
| `app.test-isolation` | Python, JavaScript and TypeScript tests that drop or empty database objects through connection settings from the environment, with no sign of a local or test-only target (review) | nothing |

What the Semgrep rules confirm, what they leave for review, and their known limits:
[docs/app-semgrep-rules.md](docs/app-semgrep-rules.md). The workflow rules, their sources and
limits: [docs/app-ci-workflows.md](docs/app-ci-workflows.md) (GitHub Actions) and
[docs/app-gitlab-ci.md](docs/app-gitlab-ci.md) (GitLab CI). Credentials in configuration files:
[docs/app-config-credentials.md](docs/app-config-credentials.md). The project hygiene rules and
their release data: [docs/app-project-hygiene.md](docs/app-project-hygiene.md). Tests that
can destroy shared data: [docs/app-test-isolation.md](docs/app-test-isolation.md).

The target is untrusted and cannot hide findings: its `.gitleaks.toml`, `gitleaks:allow` comments,
`osv-scanner.toml`, `nosemgrep` comments, `.semgrepignore` and `.gitignore` are not honoured (`.gitignore` only settles whether personal agent settings are reported as committed), and each `.gitleaksignore` entry (which gitleaks
always applies) is reported for review. Symlinks and junctions are not followed out of the target. `app.osv` and `app.deps-exist` send package
names and versions to OSV/deps.dev and npm/PyPI, so they only run when network access is opted in
(`--allow-network` or `allow_network: true` in the run configuration). A dependency
missing from the registry is confirmed only when no private registry or npm scope could explain it.

### Built-in AI-system pack

| Check | What it reports | Needs |
|---|---|---|
| `ai.mcp-config` | Inventory of MCP servers in project-level client configs with their capabilities (permission matrix); toxic flows (private data + untrusted input + outbound channel), unpinned or archived packages, literal credentials, plain-HTTP servers, confirmations skipped | nothing |
| `ai.agent-config` | Coding-agent settings and CI or script commands that remove human approval: whole-shell pre-approval, approvals or sandbox off, MCP servers approved automatically, `--dangerously-skip-permissions` / `--yolo` runs, an agent action anyone can trigger (Claude Code, Codex, Gemini CLI; Cursor, VS Code, Aider for review) | nothing |
| `ai.automations` | Inventory of scheduled jobs (GitHub Actions, Vercel, Cloudflare Workers, Kubernetes, crontab, Render, Netlify, Supabase Cron) with runs per day, models, tier and estimated daily cost; overlapping jobs, very frequent schedules, frontier models run hourly or more, LLM jobs without a known model (review) | nothing |
| `ai.model-lifecycle` | Model ids in code and configuration that the provider has shut down, serves with another model or has deprecated (Anthropic, OpenAI, Gemini API, from a dated table), and floating `-latest` aliases | nothing |
| `ai.eval-gaps` | Code calling an LLM SDK without an eval suite, evals in CI, versioned prompts or a golden dataset (review) | nothing |
| `ai.promptfoo` | Prompt-injection tests against an authorized staging endpoint: fixed canary cases (confirmed when the reply is the canary, otherwise for review), optional generated attacks graded by your LLM provider (review) | promptfoo 0.126.0, network opt-in, `promptfoo` config block |

Files read, the capability catalog, the price table, the injection cases, findings and limits:
[docs/ai-system-pack.md](docs/ai-system-pack.md). The static checks start no MCP server, run no job and resolve no
variable. `ai.promptfoo` lets promptfoo resolve the `{{env.NAME}}` references you configure, and is the only check that sends anything to a live system: test
prompts to the endpoint you name and, with a `redteam` block, the endpoint's replies to the LLM
provider you name.

## Roadmap

| Milestone | Scope |
|---|---|
| Core | Finding schema (JSON Schema, versioned), plugin checks, run orchestrator, JSON and SARIF output |
| App pack | Missing authz and security controls, secrets, dependency existence, database row-level security |
| AI-system pack | Connector permission matrix, toxic data flows, automation overlap and cost, evaluation gaps |
| Proof tests | Generated failing tests per finding (unittest, file-based; tests against a running app later) |
| Reports | Scored rubric, prioritized fixes, risk register mapped to OWASP, evidence appendix |
| Demo | Intentionally flawed sample app with a published audit and detection numbers ([benchmark](docs/benchmark.md)) |

Detailed phases: [`docs/roadmap.md`](docs/roadmap.md). Architecture decisions: [`docs/adr`](docs/adr).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
