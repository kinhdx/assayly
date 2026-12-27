# Roadmap

Product goal: audit (A) AI systems (agents, scheduled automations, RAG, MCP connectors) and (B) software built
with AI tools, producing a scored written report in which every finding has reproducible evidence and, where
possible, a generated test that fails until the issue is fixed. Used first for hands-on audit engagements;
the same core must later serve teams (CLI, CI, SARIF) and a hosted multi-tenant service (see ADR 0001).

## Acceptance criteria (v0.1)
1. `assayly run <target>` writes JSON findings (versioned schema), SARIF, and a Markdown/HTML report.
2. Checks are plugins behind one interface; adding a check needs no core change.
3. The app pack finds the planted defects in the demo app; detection rate and false positives measured and published.
4. The AI-system pack produces a connector permission matrix and an automation overlap/frequency/cost analysis
   from local files only.
5. High-severity findings in the demo come with a generated failing test that passes after the fix.
6. Fully local by default; any third-party call needs an explicit opt-in flag per run.
7. CI green (lint, types, tests, Docker); docs cover install, usage, writing a check, scope and limits.

## Non-goals for v0.1
Web UI, accounts, billing, hosted service, scanning third-party live systems, compliance or certification claims,
competing with commercial SAST engines.

## Phases
| # | Phase | Outputs | Status |
|---|---|---|---|
| 0 | Bootstrap | package, CLI skeleton, lint/types/tests, CI, Docker, ADR 0001 | done |
| 1 | Core | domain models (Project, Target, AuditRun, Finding, Evidence, ProofTest, Report) with `tenant_id`/`run_id`, JSON Schema export + version; `Check` plugin registry via entry points; `Runner` and `Storage` interfaces with local implementations; run config (YAML); orchestrator; JSON and SARIF writers; `assayly run` | done |
| 2 | App pack | Semgrep wrapper + own rules (missing authz, client-side secrets, permissive CORS, missing CSRF/security headers/rate limiting); gitleaks; osv-scanner; dependency existence check (hallucinated packages); Supabase RLS static check from migrations; `assayly run --fail-on <severity>` exit code for CI gating | done |
| 3 | AI-system pack | MCP/connector config parse (no server execution) -> permission matrix + toxic flows (private data + outbound channel); scheduled automation inventory -> overlap, frequency, model tier, cost; eval-gap checklist; opt-in promptfoo prompt-injection pack against an authorized staging endpoint | done |
| 4 | Proof tests | per-finding test templates (`unittest`, static: they read the project's files; tests against a running app and Playwright deferred); confirm they fail; re-run after fix (`assayly verify`) | done |
| 5 | Reports | rubric 0-5 on 7 dimensions (security, permissions, cost, reliability, eval coverage, governance, maintainability); top-10 fixes by severity x effort; risk register mapped to OWASP LLM Top 10 2025 and OWASP Agentic Top 10 (pin versions); evidence appendix; 30/60/90 roadmap; HTML via templates | done |
| 6 | Demo + benchmark | intentionally flawed sample app (own code, documented planted defects), published audit, detection / false-positive / runtime numbers | done |

## v0.2: thin dimensions and CI adoption

| # | Item | Status |
|---|---|---|
| A1 | `ai.agent-config`: agent settings and commands that remove human approval | done |
| A2 | `ai.model-lifecycle`: retired, redirected and deprecated model ids, floating aliases | done |
| A3 | `app.ci-workflows`: GitHub Actions pinning, permissions, pull request checkouts, timeouts | done |
| C1 | SARIF `partialFingerprints`, stable across runs | done |
| C2 | `--baseline <findings.json>`: the gate counts only new findings | done |
| C3 | Full container image with the pinned analysers, published to GHCR with each release | done |
| C4 | Composite GitHub Action (`action.yml`) | done |
| C5 | [`docs/ci.md`](ci.md): GitHub Actions, GitLab CI, plain Docker | done |
| A5 | LLM call resilience: Semgrep rules for disabled timeouts and retries, default timeouts in request handlers | done |
| A4 | `app.project-hygiene`: lockfiles, end-of-life runtimes, missing test suites | done |

Released as 0.2.0 on 2026-12-18.

## v0.3: reports that show scope, and pipelines beyond GitHub

| # | Item | Status |
|---|---|---|
| B1 | Generic secret-scanner hits for review; checks report their inputs ("nothing to check", n/a dimensions, files by type) | done |
| B2 | Shorter reports: evidence grouped per rule, measured accuracy in the header | done |
| B3 | `app.semgrep` rule for SQL built from strings | done |
| B4 | `app.gitlab-ci`: includes, images, credentials in variables, timeouts | done |
| B5 | `app.config-credentials`: literal credentials in Compose files, env files and dbt profiles | done |
| B6 | Release 0.3.0: demo and benchmark refreshed | done |

Released as 0.3.0 on 2026-12-21.

## v0.4: fewer false alarms, verifiable releases

| # | Item | Status |
|---|---|---|
| E1 | `app.gitleaks`: hits on the names of dbt `config()` options left out | done |
| E2 | `app.semgrep`: SQL built from strings is low severity in test code | done |
| E3 | Actions and images pinned by digest, dependencies locked, releases with signed provenance and SBOM, CodeQL and OpenSSF Scorecard | done |
| E4 | `app.test-isolation`: tests that destroy data through shared connection settings | done |
| E5 | SQL and dbt checks: a survey of real SQL files found too little to report; to be revisited | deferred |
| E6 | Release 0.4.0: demo and benchmark refreshed | done |

Done when:
- every action, base image and Python dependency of the images is pinned by commit, digest or hash,
  and a test fails when one is not;
- the demo benchmark finds every planted defect, with no false positive and no decoy hit;
- the 0.4.0 images' provenance and SBOM verify with the commands in [`docs/ci.md`](ci.md);
- CodeQL has no open alert in product code, and each open Scorecard finding is fixed or explained;
- SARIF output validates against the OASIS 2.1.0 schema (tested in CI).

## v0.5: hostile input

| # | Item | Status |
|---|---|---|
| F1 | Time limit for checks that run in Python, in a separate process | done |
| F2 | Fuzzing: Hypothesis in the tests, Atheris in CI | done |
| F3 | Release checks in the repository, a weekly check of the published release | done |
| F4 | `ai.automations`: Render, Netlify and Supabase `pg_cron` schedules (Railway left out: its config files stop being read on 2027-01-01) | done |
| F5 | Release 0.5.0: demo and benchmark refreshed | done |

## v0.6: JavaScript and TypeScript tests

| # | Item | Status |
|---|---|---|
| G1 | `app.test-isolation` reads JavaScript and TypeScript tests | done |
| G2 | Precision measured on public projects not used to write the rules | done |
| G3 | Reports: one page to decide on, then every fix with why it matters; order by date and severity; A4 print | done |
| G4 | Release 0.6.0: a planted test and a decoy in the demo, benchmark refreshed | open |

## Rules for findings
- Severity requires evidence; unconfirmed items are reported as "needs review", never as confirmed.
- Map to CWE and OWASP IDs with the list version recorded.
- Record tool name and version for every machine-produced finding.
- Wording: never "pentest", "certified", "compliant" or "secure"; reports state scope and limits.
