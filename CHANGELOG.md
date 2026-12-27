# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- `app.test-isolation` reads JavaScript and TypeScript tests as well: SQL sent through `pg`, `mysql2`,
  `postgres` and other drivers, and wipes by Prisma, Drizzle, TypeORM, Sequelize, Knex and Kysely. It
  follows imports through `package.json` and `tsconfig.json`, and reads the setup files of Jest and
  Vitest. Expect new findings for review. What it counts as isolated: `docs/app-test-isolation.md`.
- Three new dependencies: `tree-sitter`, `tree-sitter-javascript` and `tree-sitter-typescript` (MIT).
  They contain native code; ready-made packages exist for Windows, macOS and Linux, except Alpine Linux
  on ARM, where a C compiler is needed.

### Changed
- `report.html` and `report.md` have a new layout. The first page gives the result in a sentence, what
  to do now, the findings by severity and the score per area, drawn as bars in HTML. After it: the
  first fixes, every fix and question with a reference (`F-01`, `R-01`), what was and was not checked,
  details with "why it matters" and "done when", the risk register, and the method. The HTML report
  prints on A4 with page numbers. A custom template still gets the fields it used;
  `view.evidence` now has one entry per fix or question, up to `limits.appendix_findings` findings,
  without coverage gaps.
- Fixes are ordered by suggested date and severity: confirmed credentials others may read first
  (today), then critical ones (this week). Critical or high findings for review are due in 30 days
  instead of 90. Before, short work could put a critical fix behind a high one. In a report profile:
  new `credential` condition in `roadmap`, new weights, 5 `top_fixes` and 100 `review_items`.
- A score reads "too little read" when checks opened less than half of the project's code files and
  nothing was confirmed in the area; before, it could read 5/5.
- `findings.json` schema 0.5.0: a check's rules may carry `why` (why a finding matters, in plain words)
  and `credential` (additive: reports of 0.4.0 still validate against it). Every shipped rule has a
  `why`.
- Vendor data read again on 2026-12-25. Model prices: new Claude Opus 5.6, Claude Sonnet 5.6,
  GPT-6.3 Astra and Gemini Helium; `gpt-5.6-sol` costs more. Model lifecycle: `gpt-4o`,
  `gpt-4o-mini`, `gpt-4.1` and `gpt-4.1-mini` are now reported without a date in the name too
  (OpenAI shuts them down on 2027-01-14), `gemini-4-argon` is reported as served by
  `gemini-4-carbon`, `lyria-realtime-exp` as shut down, and the replacements of Claude Opus 4.5 and
  Sonnet 4.5 are the 5.6 models.
- `ai.mcp-config` reports `mcp-server-sqlite` and `mcp-server-sentry` as archived.
- `app.test-isolation` follows a call from a test into a function of the project that drops or empties
  tables, such as a reset script or a loader of sample data. Expect new findings for review.

### Fixed
- `app.osv` named the fix of one advisory when a package has several, so the upgrade could leave most
  of them open (`urllib3` 1.24.2 instead of 2.8.0). It now names the lowest listed release that fixes
  every advisory with a known fix, names those without one, says when it is a new major version, and
  lists the fixes one by one when it cannot tell. Commit ids are no longer listed as releases.
- `app.gitleaks` no longer reports names of COBOL data items (`IF A-KEY = WS-KEY-01`) as possible
  secrets. In COBOL text is always in quotes; quoted values are still reported.
- `app.gitleaks` reports a provider token for review, no longer as confirmed, when it holds eight or
  more letters or digits in order (`ABCDEFGH`), as made-up samples do.
- `ai.agent-config` no longer reports `.claude/settings.local.json` as committed when a `.gitignore`
  of the target leaves it out. What the file allows is still judged.
- Reports say next to the scores when much of the code was not read, with the types and how many
  files of each were. Test files that `app.project-hygiene` only recognises by name no longer
  count as read.
- `app.test-isolation` no longer takes a test for isolated when it sets the variable only if it is
  missing (`os.environ["DATABASE_URL"] = os.getenv("DATABASE_URL", "...")`): a value from the shell
  stays in force.
- `app.test-isolation` no longer reports tests on engines that can only be SQLite: the URL is built
  from `sqlite...`, or the engine is given `check_same_thread`, an option only SQLite has.
- `ai.mcp-config` no longer reports a toxic flow for `mcp-server-fetch` alone when it surely refuses
  internal addresses: version 2026.10.10 or later, or `@latest` with no option or variable that picks
  an older release, started without `--allow-private-ips`. When the configuration does not settle the
  release, for example without a version, the flow is reported for review: a runner may reuse an older
  release it has cached.
- `ai.mcp-config` no longer takes an npm package for the Python server of the same name
  (`mcp-server-sqlite`, `mcp-server-fetch` and others).
- `ai.agent-config` looks for `*:*` in Cursor's `mcpAllowlist`, the entry that allows every MCP
  tool. It looked for `*`, which Cursor ignores.
- Reports count what they leave out in words that agree ("1 more group", not "1 more groups").

## [0.5.0] - 2026-12-25

### Added
- `check_timeout_seconds` (default 600): a check that starts no external tool now has a time limit too.
  `assayly run` runs these checks in a separate process. One that hangs or crashes is reported as an
  error, and the other checks go on.
- Library: `run_audit(..., worker=CheckWorker(env, discovery))` does the same for the checks that
  `discover_checks` returned. Other check objects run in the calling process with no limit, and the run
  notes name them (checks with external tools aside, whose tools have their own limit). Without a
  worker, nothing changes.
- `ai.automations` reads three more schedulers: Render cron jobs (`render.yaml`), Netlify scheduled
  functions (`netlify.toml` and `export const config` in a function) and Supabase Cron
  (`cron.schedule` and the calls that change or remove a job, in `supabase/migrations`). New
  values of `source` in the automation inventory: `render`, `netlify`, `supabase-cron`; a job that
  runs several times a minute has `min_interval_minutes: 0`. Railway is not read: its config files
  stop being read on 2027-01-01. See `docs/ai-system-pack.md`.
- `findings.json` schema 0.4.0, for the new `source` values (additive: reports of 0.3.0 still
  validate against it).

### Fixed
- `ai.agent-config` and `app.deps-exist` no longer end with an error on a `package.json` nested too
  deeply to parse, nor `app.deps-exist` on such a `pyproject.toml`. The file is reported as not
  readable, like any other file that cannot be parsed, and the rest of the check's findings are kept.
  The same for a `package.json` or `pyproject.toml` that holds a number of several thousand digits.
- `app.deps-exist` no longer ends with an error on a requirements file whose `-r` line names a path
  that no file can have (a NUL character, a name longer than the file system allows), nor
  `app.gitlab-ci` on such a local `include`. The line is skipped, as for any include that is not a
  file in the project.
- `app.deps-exist` no longer ends with an error on an index or registry setting that is not a URL,
  such as `-i [`. It counts as a private index, so the lookups in that file are reported for review.

### Security
- The `repr` of `LocalRunner` no longer shows the environment it was given, which can hold credentials.
- The checks that read files in Python are now tried with generated input: in the tests (Hypothesis),
  and by coverage-guided fuzzing (Atheris) on pull requests and every week. See `CONTRIBUTING.md`
  for what is covered. The fixes above came from it.
- The latest release is now checked every week (`published-release.yml`): its image tags, its signed
  provenance and SBOM, and advisories published since on the packages in the images. An advisory
  that has a fixed version and is older than 45 days fails the run. The same check for any version:
  `scripts/check_release.py`, see `docs/ci.md`.

## [0.4.3] - 2026-12-24

### Fixed
- `ai.agent-config` no longer stalls on a script with very many heredocs that never end or continued
  lines: the reading time grew with the square of the file's size.

### Security
- The full image has osv-scanner 2.8.1 compiled with Go 1.27.5, in place of the published binary,
  and `wcmatch` 13.0.2 for Semgrep, for the security fixes in both.

## [0.4.2] - 2026-12-24

### Changed
- osv-scanner 2.8.1 (was 2.7.1) in the full image and the GitHub Action. It can resolve transitive
  Python dependencies to other versions, so `app.osv` findings can change: on the demo's fixed tree
  it no longer reports four packages at old versions that a fresh install would not choose.

### Removed
- pip is no longer in the images: audits do not need it, and it has known advisories. An image that
  installs packages on top of these has to bring its own installer.

### Security
- The full image has gitleaks 8.30.1 compiled with Go 1.27.5 and current modules, in place of the
  published binary, whose Go and `golang.org/x/crypto` versions have known advisories.
- `SECURITY.md` lists the known advisories left in the images. It named only those of two Semgrep
  dependencies before.

## [0.4.1] - 2026-12-23

### Changed
- The GitHub Action runs the released full image of its version by default instead of building it,
  which saves a few minutes per run. Set `image: ""` to build it as before.
- `SECURITY.md` gives the reason for each open OpenSSF Scorecard finding.

### Security
- The full image has `mcp` 1.30.0, a dependency of Semgrep with fixes for known advisories, in place
  of the 1.29.0 that Semgrep requires. Assayly does not use the Semgrep command that needs it.

## [0.4.0] - 2026-12-23

### Added
- `app.test-isolation`: Python tests that drop or empty database objects through connection
  settings taken from the environment, with no sign of a local or test-only target (medium, for
  review). See `docs/app-test-isolation.md`.
- Release images get a signed build provenance and an SBOM (SPDX) in the registry; `docs/ci.md`
  shows how to verify them.

### Changed
- Images install Python dependencies from lockfiles, checked by hash (`uv.lock`, and
  `ci/semgrep/requirements.txt` for Semgrep), and start from base images pinned by digest, so a
  rebuild gets the same dependencies. The GitHub Action pins the actions it uses to commits.
- `SECURITY.md`: scope, response times, how releases are built and known advisories.
- Semgrep 1.190.0 (was 1.187.0) in the full image and the GitHub Action.
- `app.gitleaks`: a hit of the generic rule on the name of an option in a dbt `{{ config(...) }}`
  call (`strategy='merge_by_key', partition_by_expr=...`: the rule reads the next option's name as
  the secret) is no longer reported, unless that option's name suggests a credential or its value
  could be one.
- `app.semgrep` rule `sql-built-from-strings`: findings in test code have severity low, not high.
  Severity is part of a finding's fingerprint, so a baseline made earlier shows them as new once.

## [0.3.1] - 2026-12-23

### Fixed
- `app.gitlab-ci`: each job's images are resolved as GitLab runs the job: an image written in a
  template with the variables of each job that extends it, job variables set in another file,
  and only the pipeline variables the job inherits (`inherit: variables`). A template whose jobs
  all pin its image is no longer reported. `trigger: null` drops an inherited trigger, so the job
  is checked for a timeout and images, and a local file included again takes its last place in
  the merge order.
- `app.config-credentials`: a value with `%` signs (`Str0ng%PASS%word`) is read as written, not as
  a `%NAME%` reference, which these formats do not have; env files a Compose service names with
  `format: raw` are read without interpolation, so a `$` in a written value no longer hides it.

## [0.3.0] - 2026-12-21

### Added
- `app.config-credentials` (CWE-798, to review): settings named as credentials whose value, or a
  variable's default (`${NAME:-value}`, `env_var('NAME', 'value')`), is written in Docker Compose
  files (`environment`, `build.args`, and the env files named by `env_file`), env files
  (`.env`, `.env.*`, `*.env`) or dbt `profiles.yml`. Names and lines only, never values; see
  `docs/app-config-credentials.md`.
- `app.gitlab-ci`: GitLab CI/CD pipelines (`.gitlab-ci.yml`, also in a sub-project) and the files
  they include with `include: local`. Confirmed: `include: project` without a `ref`, components
  without a version or by `~latest` or a partial version, `include: remote` without `integrity`.
  For review: project includes by a branch or tag, images and services not pinned by digest,
  variables named as credentials with a value written in the file (names only, never values),
  and jobs without a `timeout` (through `extends` and YAML merge keys). Each rule cites the
  GitLab page it follows (`data/gitlab-ci.yaml`); see `docs/app-gitlab-ci.md`.
- `app.semgrep` rule `sql-built-from-strings` (CWE-89, to review): Python SQL text built by an
  f-string, `%`, `.format`, `+` or `+=` that reaches a DB-API `execute`/`executemany`/
  `executescript`, SQLAlchemy `text`/`exec_driver_sql` or pandas `read_sql`/`read_sql_query`,
  also through a variable in the same function. Constant SQL with its values passed as parameters
  (also through SQLAlchemy `bindparams`, `values` or column expressions), literal-only text and
  psycopg `sql` composition are not reported; interpolated constants can be. See
  `docs/app-semgrep-rules.md`.
- Release images on GitHub Container Registry: `ghcr.io/kinhdx/assayly:<version>` (slim, also
  `latest`) and `ghcr.io/kinhdx/assayly:<version>-full` (with the pinned analysers, also `full`),
  published by `.github/workflows/release.yml` for each release tag. `docs/ci.md` and the action's
  `image` input point to them.
- Reports say what was checked. Each check records how many files it found that it applies to
  (`inputs` in `findings.json`); a check that ran and found none is listed as "nothing to check",
  and a scorecard dimension where every check that ran had nothing to check shows "n/a" instead
  of a full score (the risk register says the same per item). The check table also gives each
  check's confirmed and to-review counts, and a new table lists the target's files by type with
  how many a check read and which checks, so file types no check reads (SQL, say) are visible.
  Checks that scan files of any type, such as the secrets scan, are named separately and record no
  count. `ai.model-lifecycle` counts only files that name a model, so a project that calls no
  model has nothing for it to check. `app.osv` and `ai.promptfoo` do not report inputs. Plugin checks opt in with
  `reports_inputs` and `CheckContext.note_input`.
- `findings.json` schema 0.3.0: `CheckResult.inputs` and `AuditRun.coverage` (additive; reports of
  older runs render as before).
- The report header gives the measured accuracy of the published demo benchmark (planted defects
  found, false positives, decoys hit), labelled as measured on the demo, not on the target.

### Changed
- The evidence appendix of report.md and report.html groups findings by check, rule, status,
  severity and title: the first three of each group are shown in full, with every later one that has a proof test,
  the others on one line each with their message (their evidence stays in findings.json). A
  hundred hits of one rule take a hundred lines, not six hundred.
  `findings.json`, SARIF and baselines still hold one finding per location; custom templates can
  still use `view.appendix`, and the groups are `view.evidence`.
- `app.gitleaks`: hits of gitleaks' generic rule (`secret/generic-api-key`, a keyword near an
  assignment and an entropy threshold) are now "to review" with the title "Possible hard-coded
  secret", no longer confirmed: on real projects it matches configuration keys and column names
  as often as credentials. Provider-specific rules stay confirmed. Locations keep the match's last
  line when it spans several.
- `app.semgrep` rule `sql-built-from-strings`: an f-string that interpolates only names in
  capitals (module constants such as `{COLUMNS}`) is no longer reported.
- Demo: three planted defects (SQL built from strings, a GitLab include without a ref, a database
  password in a Compose file) and three decoys; the published benchmark and the accuracy line in
  reports are refreshed.

### Fixed
- `app.semgrep` runs Semgrep with one job: with several, a scan of the same files dropped some
  taint matches (the SQL rule) from one run to the next without an error. Scans take a little
  longer.

## [0.2.0] - 2026-12-18

### Added
- `app.project-hygiene`: Node.js and Python pins that allow only versions past their end of life
  (`.nvmrc`, `.node-version`, `.python-version`, `.tool-versions`, official `node`/`python`
  Dockerfile images, `engines.node`, `requires-python`; confirmed, judged on the date the release
  data was read), manifests that declare dependencies without a lockfile and source code without
  a test suite (both for review). The demo plants four (D36-D39) with two decoys.
- `app.semgrep` rules for LLM calls that can hang or fail on the first transient error (OpenAI and
  Anthropic SDKs, Python and Node): `llm-timeout-disabled` (`timeout=None`, confirmed),
  `llm-retries-disabled` (`max_retries=0` / `maxRetries: 0`, for review) and
  `llm-call-default-timeout` (a call in a request handler on a client without a timeout, for
  review); scored under reliability. The demo plants one of each (D34, D35) with two decoys.
- A full container image (`docker build --target full .`) with gitleaks, osv-scanner and Semgrep
  at the versions in `ci/analyser-versions.sh`, which the CI `tools` job now reads too; the
  default image stays slim.
- A composite GitHub Action (`action.yml`): builds or takes the full image, audits the workspace
  read-only, uploads the SARIF to code scanning and the reports as an artifact, and fails on the
  audit's exit code (inputs `fail-on`, `baseline`, `config`, `allow-network`). Setup for GitHub
  Actions, GitLab CI and plain Docker in `docs/ci.md`.
- SARIF results carry a fingerprint (`partialFingerprints`, key `assaylyFinding/v1`) built from
  the check, rule, severity, path and what the finding says; findings with a code snippet keep it
  when code moves, the others include their line. Limits: see the README's CI gating section.
- `assayly run --baseline <findings.json>`: with `--fail-on`, only findings whose fingerprint is not
  in the earlier run fail the gate, and they are listed (check errors still fail it).
- Confirmed secret findings (`app.gitleaks`, and `app.semgrep` rules with `redact`) name the
  variable or key the value is assigned to when it can be read, never the value, so two secrets
  in one file stay apart. Semgrep rules point to the name with the `name` metadata key (a
  metavariable) and end their message with `[assayly-name: $NAME]`, since Semgrep reports bound
  metavariables only in the message; the marker is removed from the reported message.
- `ai.agent-config`: coding-agent settings and commands that let an agent act without a human
  approving it (Claude Code, Codex CLI, Gemini CLI; Cursor, VS Code Copilot and Aider for review),
  from a dated catalog (`data/agent-settings.yaml`), with proof tests. The demo gains two planted
  defects (D25, D26) and two decoys. Shell scripts are read with quoted arguments that run over
  lines, heredoc bodies a shell reads through `|&`, a pipe continued after the body or a quoted
  shell name are read as commands, heredoc delimiters are matched as whole words, and action
  inputs written as YAML block scalars are read.
- `ai.model-lifecycle`: model ids in code and configuration that the provider has shut down,
  serves with another model or has deprecated, and floating `-latest` aliases, from a dated table
  of the Anthropic, OpenAI and Gemini API deprecation pages (`lifecycle` in `data/models.yaml`),
  with proof tests. The demo gains three planted defects (D27-D29) and a decoy; its digest and
  report summary jobs move from `gpt-5-nano`, shut down on 2026-12-11, to `gpt-6-luna`.
- `app.ci-workflows`: GitHub Actions workflows with third-party actions or reusable workflows not
  pinned to a commit SHA and secrets passed to them, `pull_request_target` workflows that check
  out the pull request's code, `permissions: write-all`, token permissions left to the default
  (review) and jobs without a timeout, each rule citing the GitHub page it follows
  (`data/ci-workflows.yaml`). The demo gains four planted defects (D30-D33) and a decoy; its other
  workflows get read-only tokens and timeouts.

## [0.1.0] - 2026-12-04

First release: the v0.1 roadmap (core, app and AI-system packs, proof tests, reports, demo and
benchmark).

### Added
- Project skeleton: package, CLI (`--version`, `doctor`), tests, lint, type checks, CI, Docker image.
- ADR 0001: architecture boundaries and the path to a hosted service.
- Domain models (Project, Target, AuditRun, Finding, Evidence, ProofTest, Report), all carrying `tenant_id`
  and the run-scoped ones also `run_id`; versioned JSON Schema of `findings.json` in `schemas/` and `assayly schema` to regenerate it.
- Findings are `confirmed` only with evidence, otherwise `needs_review`; they record the producing tool and
  version, and CWE/OWASP classifications with the list version.
- Check plugins discovered from the `assayly.checks` entry-point group; checks needing a missing tool or
  network access (without opt-in) are skipped with a message; a crashing check does not abort the run.
- `Runner` (local subprocess, explicit environment; tools resolved only from absolute `PATH` entries, never
  the current directory; the whole process tree is killed on timeout; batch-file tools never receive cmd.exe metacharacters) and `Storage` (tenant-scoped run
  directory on disk) interfaces.
- YAML run configuration and `assayly run <target>`, writing `findings.json` and SARIF 2.1.0 `findings.sarif`.
- `report.md`, a human report written by `assayly run`: scope and limits, a 0-5 score per dimension
  (security, permissions, cost, reliability, eval coverage, governance, maintainability; "not assessed"
  when no check for it ran), top fixes grouped per check, rule and title (one fix per vulnerable package) and ranked by severity x effort, findings to
  review kept apart, a 30/60/90-day roadmap, a risk register for OWASP LLM Top 10 2025 and OWASP Agentic
  Top 10 2026, and an evidence appendix without code snippets. Dimensions, scoring, weights, buckets,
  taxonomies, rule mappings and templates come from a report profile (YAML), not code: `assayly run
  --report-profile <file>` or `report_profile` in the run configuration merges a profile over the shipped
  one, and an invalid profile stops the run before any check. A report that fails to render (a custom
  template error) is reported and exits 1; `findings.json` and SARIF are still written. Checks describe
  their rules for reports with the optional `report_rules` and `report_covers` attributes (third-party
  checks that already define attributes with these names must use these types), recorded as `rules` and
  `covers` on each check result in `findings.json`.
- `report.html`: the same report as one self-contained page (inline styles, no scripts, nothing
  fetched, a `default-src 'none'` Content-Security-Policy), written by `assayly run`.
- `demo/`: an intentionally flawed sample project (own, synthetic code: a Next.js/Express web app, a
  FastAPI service, Supabase migrations, MCP configs, scheduled LLM jobs) with every planted defect,
  decoy and the fixed version listed in `demo/defects.yaml`; tests check that the manifest is
  consistent and that the checks without external analysers find exactly the planted defects.
- `scripts/benchmark.py` measures the checks on the demo: detection, false positives, decoy hits,
  proof tests that fail before and pass after the fix, findings left in the fixed version, and time
  per check. The CI `tools` job runs it with pinned analysers, with and without network access, and
  fails below the manifest's thresholds. Findings of `app.osv` and `app.deps-exist` about packages
  the demo does not plant are reported as live-data findings, not counted against the result.
  Results and the published audit of the demo: `docs/benchmark.md`, `docs/demo/`.
- `assayly report <run dir>` renders `report.md` and `report.html` again from `findings.json`, with
  `--report-profile`, `--format md|html`, and `--overrides`: assessor scores per dimension, each with a
  reason, shown next to the computed score. See `docs/reports.md`.
- `report-profile.json` in each run directory records the resolved report profile; `assayly report`
  renders with it unless `--report-profile` names another (recorded once both reports rendered with
  it; `assayly run` records it only when both reports were written). A record that names custom
  templates, or one that cannot be read, is refused, since templates are code. An invalid
  configured profile stops `run_audit` before any check. `assayly report`
  refuses a `findings.json` whose findings, evidence, inventories or proof tests belong to another
  tenant or run, whose proof tests point to findings that are not confirmed, or with duplicate
  finding ids or proof test paths.
- `assayly run --fail-on <severity>`: exit code 1 on confirmed findings at or above the severity, or when
  a check errored, failed to load or was requested but is not installed, for CI gating. `assayly doctor` also lists installed checks and what each needs.
- App pack checks: `app.gitleaks` (hard-coded secrets, redacted), `app.osv` (vulnerable dependencies,
  network opt-in), `app.deps-exist` (dependencies missing from the npm/PyPI registry, network opt-in) and
  `app.supabase-rls` (Supabase public tables without row level security, always-true policies for review).
  Tool configuration shipped by the audited target cannot hide findings, a failed scan is reported as a
  check error, never as a pass, and claims the static reading cannot back are reported for review.
- `app.semgrep` with assayly's own Semgrep rules for JavaScript/TypeScript (Express, Next.js) and Python
  (FastAPI, Flask): client-exposed credentials and permissive CORS are confirmed findings; missing
  authorization, CSRF protection, security headers and rate limiting are reported for review. The
  target's `nosemgrep` comments, `.semgrepignore`, `.gitignore` and Semgrep's 1 MB file limit cannot hide
  matches; snippets hold only the matched code (none for credential rules); matches in test code and
  files Semgrep cannot parse are reported for review instead of being confirmed or silently passed;
  a per-file timeout or other analysis failure makes the check an error.
  Flask-CORS settings inherited from `app.config` are confirmed only when the file shows the app being
  created and every configuration write before the call; otherwise the call is reported for review.
  Dotenv templates (`.env.example` and similar) are reported for review, not as exposures. An Origin header
  echoed by hand next to Allow-Credentials is reported for review. Known limits
  are listed in `docs/app-semgrep-rules.md`.
- `findings.json` schema 0.2.0: `inventories`, structured lists produced by checks (additive change).
- AI-system pack: `ai.mcp-config` reads project-level MCP client configurations (Claude Code, Cursor,
  VS Code, Gemini CLI, Codex CLI, Windsurf, Continue) without starting servers, writes a connector
  inventory with capabilities from a dated catalog, and reports toxic flows, unpinned or archived
  packages, literal credentials (values never stored), plain-HTTP servers, Gemini `trust`, header
  helper commands and code-executing servers. See `docs/ai-system-pack.md`.
- AI-system pack: `ai.automations` lists scheduled jobs (GitHub Actions, Vercel, Cloudflare Workers,
  Kubernetes CronJobs, crontab files) in an inventory of kind `automations` with runs per day, the
  models found in the job and the local files it calls, their tier and an estimated daily cost from a
  dated price table. It flags overlapping jobs, schedules under five minutes, frontier models run hourly
  or more often, and LLM jobs without an identifiable model (all for review). New run configuration key
  `automation_token_estimates` sets the tokens per run used for the estimate.
- AI-system pack: `ai.eval-gaps` reports code that imports an LLM SDK without an eval suite, evals
  run in CI, versioned prompts or a golden dataset (all for review).
- AI-system pack: `ai.promptfoo` (opt-in: network access plus a new `promptfoo` run configuration
  block naming an authorized staging endpoint) sends fixed prompt-injection cases with promptfoo
  0.126.0 and confirms replies that are essentially a per-run canary (other replies containing it
  are for review); with a `redteam` block it also runs
  generated attacks graded by the operator's LLM provider (for review). promptfoo runs outside the
  target with telemetry, sharing and remote generation disabled. Run configuration validation
  errors no longer repeat input values (an invalid tenant id or path is still named), and YAML
  syntax errors give only the line and column.
- Proof tests: for confirmed findings of `app.supabase-rls` (tables without RLS) and `ai.mcp-config`
  (literal credentials, unpinned packages, plain-HTTP servers, Gemini `trust`), `app.deps-exist`
  (dependencies missing from the public registry) and `app.osv` (vulnerable versions pinned in
  `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`,
  `Pipfile.lock`, `requirements*.txt` or `Cargo.lock`), the run writes a
  standalone `unittest` file that fails while the finding is present, runs it once in an isolated
  interpreter, and records the outcome in `findings.json` (`proof_tests`) and SARIF. New command
  `assayly verify <run dir> --target <project>` re-runs them after a fix, counting only tests that
  failed on the audited target and refusing edited test files, and writes `proof-results.json`.
  `findings.json` schema: `proof_tests[].sha256`. See `docs/proof-tests.md`.

### Fixed
- `app.deps-exist`: a package of an npm/yarn or uv workspace (its root or a member) still resolves
  the other members locally, but a same-named dependency anywhere else (another project, a
  requirements file) is now looked up and reported for review; member patterns, exclusions and
  `**` are read, and wildcards skip dot folders. `pnpm-workspace.yaml` no longer exempts anything:
  pnpm 9 links only `workspace:` specs. `workspace = false` in `[tool.uv.sources]` no longer
  hides a dependency. A private index now applies only to the installs that read it: a public
  requirements file that shares an included file with a private one is confirmed again. Files
  included with `-r` are read whatever their name (`base.in`) and however the option is written
  (`-rbase.txt`). `npmRegistryServer` under `npmScopes` in `.yarnrc.yml` no longer makes
  unscoped packages private. An `.npmrc` line with a long run of spaces no longer takes quadratic
  time.
- Proof tests: a dependency proof is an error when a folder of the project cannot be listed, and
  a vulnerable-version proof is an error when its lockfile was replaced by a folder.
- `app.deps-exist`: a requirements line with a long run of spaces after the package name took
  quadratic time to read.
- `app.deps-exist`: npm workspace patterns that start with `..` (`"../packages/*"`) and the extglobs
  `+(a|b)`, `?(a|b)` and `*(a|b)` now find their members (`!(a|b)` is still not expanded); a member
  beside the root still looks up its siblings itself, since an install in its folder does not find
  that root. An exclusion that cannot be read exactly (an approximated or nested extglob, a `..` in
  the middle, a character class, an escape, a `{1..3}` range, braces holding a `/`, too many alternatives, or a uv
  exclusion with wildcards, which there cross `/`) now makes no folder a member, so lookups still
  run; exclusions ignore case and their wildcards enter dot folders, as npm reads them. A member pattern read
  otherwise than npm reads it (an escape, a nested extglob, a leading `/`) is skipped, and `[^a]`
  is a negated class as in npm. uv workspace patterns are read without braces or extglobs, which
  uv does not have. A
  requirements include spelled in another case (`-r Base.txt` for `base.txt`) on a case-insensitive
  file system is read once under the file's own name, so a private index seen through either name
  applies. Folders that cannot be listed are reported for review (`folder-not-readable`) instead of
  being skipped silently.
- `app.supabase-rls`: a `drop table` statement with a long run of spaces inside a quoted name took
  quadratic time (tens of seconds for 32 KB); so did a long run of `$` characters, many statements in
  one file (line counting), dynamic SQL next to many tables, and many renames or drops of tables
  with many policies. Messages list at most five places of doubt. A `search_path` change and a
  temporary table of the same name make later unqualified statements uncertain (also in later
  files), `AS RESTRICTIVE` policies are not reported as opening every row, and `(((true)))` is
  recognised as always true.
- `ai.mcp-config`: quadratic time on a long dotted argument, on escaped quotes, on thousands of
  servers or literal credentials in one file, on long Gemini allow/exclude lists, and on thousands of
  `NAME=value` prefixes in one command; line lookups are now bounded per file. Credentials in a
  package URL are removed whatever precedes `://` and for every URL in an argument; `env` options
  such as `-i` no longer hide the program.

[Unreleased]: https://github.com/kinhdx/assayly/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/kinhdx/assayly/compare/v0.4.3...v0.5.0
[0.4.3]: https://github.com/kinhdx/assayly/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/kinhdx/assayly/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/kinhdx/assayly/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/kinhdx/assayly/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/kinhdx/assayly/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/kinhdx/assayly/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kinhdx/assayly/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/kinhdx/assayly/releases/tag/v0.1.0
