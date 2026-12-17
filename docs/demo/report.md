# Audit report: assayly-demo / ledgerly

| | |
|---|---|
| Run | 20261217T183421Z-9ecb9108 |
| Target kind | app |
| Started | 2026-12-17T18:34:21.353404+00:00 |
| Finished | 2026-12-17T18:34:39.391016+00:00 |
| Assayly | 0.1.0 |
| Network allowed | yes |
| Findings | 72 (53 confirmed, 19 to review) |

## Scope and limits

This report lists what the checks below found in the target when the run was made. It covers only
the rules these checks implement, and it is no guarantee that other issues are absent.
Network access was allowed for this run, so checks that need it could query package registries and
advisory databases or send test prompts to the authorized endpoint named in the run configuration.
Findings marked "to review" have no reproducible evidence yet and are never counted as confirmed.

| Check | Outcome | Tools | Note |
|---|---|---|---|
| ai.agent-config | failed |  |  |
| ai.automations | failed |  |  |
| ai.eval-gaps | failed |  |  |
| ai.mcp-config | failed |  |  |
| ai.model-lifecycle | failed |  |  |
| ai.promptfoo | skipped | promptfoo 0.126.0 | No promptfoo block in the run configuration (endpoint and authorization\_note). |
| app.ci-workflows | failed |  |  |
| app.deps-exist | failed |  |  |
| app.gitleaks | failed | gitleaks gitleaks version 8.30.1 |  |
| app.osv | failed | osv-scanner osv-scanner version: 2.7.1 |  |
| app.project-hygiene | failed |  |  |
| app.semgrep | failed | semgrep 1.187.0 |  |
| app.supabase-rls | failed |  |  |

## Scorecard

| Dimension | Score | Confirmed | To review | Coverage |
|---|---|---|---|---|
| Security | 1/5 | 39 | 3 | partial: ai.promptfoo did not run |
| Permissions | 2/5 | 4 | 4 | ai.agent-config, ai.mcp-config, app.ci-workflows, app.semgrep, app.supabase-rls |
| Cost | 4/5 | 0 | 3 | ai.automations |
| Reliability | 2/5 | 5 | 5 | ai.mcp-config, ai.model-lifecycle, app.ci-workflows, app.project-hygiene, app.semgrep |
| Eval coverage | 4/5 | 0 | 2 | ai.eval-gaps |
| Governance | 2/5 | 1 | 1 | ai.agent-config, ai.eval-gaps, app.gitleaks |
| Maintainability | 3/5 | 4 | 1 | ai.mcp-config, ai.model-lifecycle, app.project-hygiene |

A score is capped by the worst confirmed finding in the dimension:
critical 1, high 2, medium 3, low 4; 3 or more critical findings give 0.
Findings to review cap it at 4. 5/5 means no
issue was found by the checks that ran; it does not mean that none exists.

## Top fixes

1. **CORS allows credentialed requests from any origin** (high, effort S, 2 findings, security)
   Rule app.semgrep: cors-credentials-any-origin. Where: server/api.js:8, services/reports/main.py:10.
   Fix: With credentials enabled, allow only an explicit list of trusted origins; never reflect the request origin.
2. **Coding agent may run any shell command without approval** (high, effort S, permissions)
   Rule ai.agent-config: agent-shell-preapproved. Where: .claude/settings.json:5.
   Fix: Replace the catch-all with the specific commands the agent needs (for example `Bash(npm test:*)`), so anything else still asks first.
3. **Script or CI runs a coding agent with approvals turned off** (high, effort S, governance)
   Rule ai.agent-config: agent-unattended-flag. Where: .github/workflows/agent-fix.yml:13.
   Fix: Remove the bypass flag; pre-approve the commands the job needs (for example `--allowedTools` with specific commands) and run the job with the least permissions and secrets it needs.
4. **Credential written in an MCP configuration** (high, effort S, security)
   Rule ai.mcp-config: mcp-literal-credential. Where: .cursor/mcp.json:7.
   Fix: Reference an environment variable or input instead of the value (for example `${env:NAME}` or `${NAME}`, depending on the client), and rotate the credential.
5. **Model that the provider has shut down** (high, effort S, reliability)
   Rule ai.model-lifecycle: model-retired. Where: server/assistant.js:3.
   Fix: Move to a current model and run your evaluations against it before release.
6. **Secrets passed to an action not pinned to a commit SHA** (high, effort S, security)
   Rule app.ci-workflows: ci-secret-to-unpinned-action. Where: .github/workflows/pr-label.yml:17.
   Fix: Pin the action to a commit SHA, and pass it only the secrets it needs.
7. **Dependency express-session-guardian-plus does not exist in the public registry** (high, effort S, security)
   Rule app.deps-exist: dependency-not-in-registry. Where: package.json:16.
   Fix: Remove the dependency or replace it with the package that was intended; check imports that rely on it.
8. **Dependency fastapi-tenant-guard-utils does not exist in the public registry** (high, effort S, security)
   Rule app.deps-exist: dependency-not-in-registry. Where: requirements.txt:7.
   Fix: Remove the dependency or replace it with the package that was intended; check imports that rely on it.
9. **Vulnerable dependency minimist 1.2.5** (critical, effort M, security)
   Rule app.osv: vulnerable-dependency. Where: package-lock.json:12.
   Fix: Upgrade minimist to a release that fixes GHSA-xvch-5gv4-984h; the advisory lists fixes in 0.2.4, 1.2.6. Check the affected ranges for the release line you use.
10. **Vulnerable dependency urllib3 1.24.1** (high, effort M, 13 findings, security)
   Rule app.osv: vulnerable-dependency. Where: requirements.txt:6.
   Fix: Upgrade urllib3 to a release that fixes PYSEC-2019-133; the advisory lists fixes in 1.24.2. Check the affected ranges for the release line you use.

19 more confirmed fixes are listed in the roadmap.

## To review

These need a person to confirm or dismiss them; they are not confirmed findings.

- **Authorization check may be missing** (high, 2 findings): app.semgrep: missing-authorization. Where: server/api.js:18, services/reports/main.py:18.
- **Frontier-tier model on a frequent schedule** (medium, 2 findings): ai.automations: automation-frontier-model-frequent. Where: .github/workflows/support-triage-backup.yml:4, .github/workflows/support-triage.yml:4.
- **Rate limiting may be missing on an authentication route** (medium, 2 findings): app.semgrep: missing-rate-limit. Where: server/api.js:12, services/reports/main.py:13.
- **CSRF protection may be missing** (medium): app.semgrep: missing-csrf-protection. Where: server/api.js:9.
- **Supabase service role key referenced in client code** (medium): app.semgrep: service-role-key-in-client-code. Where: app/dashboard/page.tsx:6.
- **Supabase policy allows every row** (medium): app.supabase-rls: supabase-policy-allows-all-rows. Where: supabase/migrations/20260101000000\_init.sql:22.
- **Scheduled jobs run the same work at the same times** (low): ai.automations: automation-overlap. Where: .github/workflows/support-triage-backup.yml:4, .github/workflows/support-triage.yml:4.
- **Workflow token permissions left to the repository default** (low): app.ci-workflows: ci-permissions-default. Where: .github/workflows/pr-label.yml:14.
- **Dependencies declared without a lockfile** (low): app.project-hygiene: manifest-without-lockfile. Where: services/reports/pyproject.toml.
- **LLM call in a request handler uses the default timeout** (low): app.semgrep: llm-call-default-timeout. Where: server/chat.js:9.
- **LLM SDK retries are disabled** (low): app.semgrep: llm-retries-disabled. Where: server/chat.js:6.
- **Security headers may be missing** (low): app.semgrep: missing-security-headers. Where: server/api.js:7.
- **LLM calls without an evaluation suite** (medium): ai.eval-gaps: eval/no-evals. Where: scripts/digest.py:3, scripts/triage.py:3, server/chat.js:3, server/search.js:3, services/reports/ask.py:3 and 2 more.
- **No golden dataset for evaluation** (low): ai.eval-gaps: eval/no-golden-dataset. Where: scripts/digest.py:3, scripts/triage.py:3, server/chat.js:3, server/search.js:3, services/reports/ask.py:3 and 2 more.
- **Prompts are not versioned separately from code** (low): ai.eval-gaps: eval/no-prompt-versioning. Where: scripts/digest.py:3, scripts/triage.py:3, server/chat.js:3, server/search.js:3, services/reports/ask.py:3 and 2 more.
- **No test suite found** (low): app.project-hygiene: no-test-suite. Where: package.json, packages/ui/package.json, services/reports/pyproject.toml.

## Roadmap

### 30 days

- Fix: CORS allows credentialed requests from any origin (high, effort S, 2 findings)
- Fix: Coding agent may run any shell command without approval (high, effort S)
- Fix: Script or CI runs a coding agent with approvals turned off (high, effort S)
- Fix: Credential written in an MCP configuration (high, effort S)
- Fix: Model that the provider has shut down (high, effort S)
- Fix: Secrets passed to an action not pinned to a commit SHA (high, effort S)
- Fix: Dependency express-session-guardian-plus does not exist in the public registry (high, effort S)
- Fix: Dependency fastapi-tenant-guard-utils does not exist in the public registry (high, effort S)
- Fix: Vulnerable dependency minimist 1.2.5 (critical, effort M)
- Fix: Vulnerable dependency urllib3 1.24.1 (high, effort M, 13 findings)
- Fix: Vulnerable dependency jinja2 2.10 (high, effort M, 6 findings)
- Fix: Vulnerable dependency lodash 4.17.15 (high, effort M, 5 findings)
- Fix: Hard-coded secret (high, effort M, 2 findings)
- Fix: Credential exposed to client code (high, effort M, 2 findings)
- Fix: Pull request code checked out by a privileged workflow (high, effort M)
- Fix: Supabase table without row level security (high, effort M)

### 60 days

- Fix: MCP server trusted without confirmations (medium, effort S)
- Fix: Remote MCP server over plain HTTP (medium, effort S)
- Fix: MCP server package without a fixed version (medium, effort S)
- Fix: Deprecated model (medium, effort S)
- Fix: Third-party action not pinned to a commit SHA (medium, effort S)
- Fix: Workflow token with write access to everything (medium, effort S)
- Fix: LLM request timeout is disabled (medium, effort S)
- Fix: Archived MCP server package (medium, effort M)
- Fix: Node.js version past its end of life (medium, effort M)
- Fix: Python version past its end of life (medium, effort M)
- Fix: MCP servers combine private data, untrusted input and an outbound channel (high, effort L)

### 90 days

- Review: Authorization check may be missing (high, effort M, 2 findings)
- Review: Frontier-tier model on a frequent schedule (medium, effort M, 2 findings)
- Review: Rate limiting may be missing on an authentication route (medium, effort M, 2 findings)
- Review: CSRF protection may be missing (medium, effort M)
- Review: Supabase service role key referenced in client code (medium, effort M)
- Review: Supabase policy allows every row (medium, effort M)
- Review: Scheduled jobs run the same work at the same times (low, effort S)
- Fix: Floating model alias (low, effort S)
- Fix: Jobs without a timeout (low, effort S)
- Review: Workflow token permissions left to the repository default (low, effort S)
- Review: Dependencies declared without a lockfile (low, effort S)
- Review: LLM call in a request handler uses the default timeout (low, effort S)
- Review: LLM SDK retries are disabled (low, effort S)
- Review: Security headers may be missing (low, effort S)
- Review: LLM calls without an evaluation suite (medium, effort L)
- Review: No golden dataset for evaluation (low, effort M)
- Review: Prompts are not versioned separately from code (low, effort M)
- Review: No test suite found (low, effort L)

## Risk register

### OWASP LLM Top 10 2025

Source: https://genai.owasp.org/llm-top-10/ (read 2026-12-02).

| ID | Risk | Status |
|---|---|---|
| LLM01:2025 | Prompt Injection | 1 confirmed, 0 to review |
| LLM02:2025 | Sensitive Information Disclosure | 2 confirmed, 0 to review |
| LLM03:2025 | Supply Chain | 5 confirmed, 0 to review |
| LLM04:2025 | Data and Model Poisoning | not covered by the checks that ran |
| LLM05:2025 | Improper Output Handling | not covered by the checks that ran |
| LLM06:2025 | Excessive Agency | 3 confirmed, 0 to review |
| LLM07:2025 | System Prompt Leakage | not covered by the checks that ran |
| LLM08:2025 | Vector and Embedding Weaknesses | not covered by the checks that ran |
| LLM09:2025 | Misinformation | not covered by the checks that ran |
| LLM10:2025 | Unbounded Consumption | 0 confirmed, 3 to review |

### OWASP Agentic Top 10 2026 (2025-12-09)

Source: https://genai.owasp.org/top-10-for-agentic-applications-2026/ (read 2026-12-02).

| ID | Risk | Status |
|---|---|---|
| ASI01 | Agent Goal Hijack | 1 confirmed, 0 to review |
| ASI02 | Tool Misuse and Exploitation | 4 confirmed, 0 to review |
| ASI03 | Identity and Privilege Abuse | 2 confirmed, 0 to review |
| ASI04 | Agentic Supply Chain Vulnerabilities | 2 confirmed, 0 to review |
| ASI05 | Unexpected Code Execution (RCE) | 2 confirmed, 0 to review |
| ASI06 | Memory & Context Poisoning | not covered by the checks that ran |
| ASI07 | Insecure Inter-Agent Communication | 1 confirmed, 0 to review |
| ASI08 | Cascading Failures | not covered by the checks that ran |
| ASI09 | Human-Agent Trust Exploitation | not covered by the checks that ran |
| ASI10 | Rogue Agents | not covered by the checks that ran |

### Other classifications

| Taxonomy | Version | ID | Confirmed | To review |
|---|---|---|---|---|
| CWE | 5.0 | CWE-1088 | 1 | 1 |
| CWE | 5.0 | CWE-1104 | 5 | 0 |
| CWE | 5.0 | CWE-1357 | 2 | 1 |
| CWE | 5.0 | CWE-1395 | 25 | 0 |
| CWE | 5.0 | CWE-200 | 2 | 1 |
| CWE | 5.0 | CWE-250 | 3 | 1 |
| CWE | 5.0 | CWE-307 | 0 | 2 |
| CWE | 5.0 | CWE-319 | 1 | 0 |
| CWE | 5.0 | CWE-352 | 0 | 1 |
| CWE | 5.0 | CWE-400 | 1 | 0 |
| CWE | 5.0 | CWE-693 | 0 | 1 |
| CWE | 5.0 | CWE-703 | 0 | 1 |
| CWE | 5.0 | CWE-798 | 3 | 0 |
| CWE | 5.0 | CWE-829 | 4 | 0 |
| CWE | 5.0 | CWE-862 | 1 | 2 |
| CWE | 5.0 | CWE-863 | 0 | 1 |
| CWE | 5.0 | CWE-942 | 2 | 0 |
| OWASP Top 10 | 2021 | A01:2021 | 2 | 4 |
| OWASP Top 10 | 2021 | A05:2021 | 2 | 1 |
| OWASP Top 10 | 2021 | A07:2021 | 0 | 2 |

## Evidence appendix

Code snippets are left out of this report; they are in findings.json.

### app.osv/6: Vulnerable dependency minimist 1.2.5

- Status: confirmed; severity critical; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: minimist 1.2.5 (npm) is affected by GHSA-xvch-5gv4-984h (also CVE-2021-44906), CVSS 9.8. Prototype Pollution in minimist
- Evidence: osv-scanner matched minimist@1.2.5 in package-lock.json to GHSA-xvch-5gv4-984h (package-lock.json:12)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-001-vulnerable-version-removed.py (fails before the fix, as it should)

### ai.agent-config/1: Coding agent may run any shell command without approval

- Status: confirmed; severity high; rule agent-shell-preapproved; tool assayly 0.1.0
- Message: .claude/settings.json sets \`permissions.allow\` to Bash(\*) for Claude Code, which pre-approves every shell command.
- Evidence: Setting (.claude/settings.json:5)
- Classified as: CWE 5.0 CWE-250, OWASP LLM Top 10 2025 LLM06:2025, OWASP Agentic Top 10 2026 (2025-12-09) ASI02, OWASP Agentic Top 10 2026 (2025-12-09) ASI05
- Proof test: proof-002-agent-setting-removed.py (fails before the fix, as it should)

### ai.agent-config/2: Script or CI runs a coding agent with approvals turned off

- Status: confirmed; severity high; rule agent-unattended-flag; tool assayly 0.1.0
- Message: .github/workflows/agent-fix.yml:13 runs Claude Code with \`--dangerously-skip-permissions\`, so it acts without anyone approving its commands.
- Evidence: Setting (.github/workflows/agent-fix.yml:13)
- Classified as: CWE 5.0 CWE-250, OWASP LLM Top 10 2025 LLM06:2025, OWASP Agentic Top 10 2026 (2025-12-09) ASI02, OWASP Agentic Top 10 2026 (2025-12-09) ASI03, OWASP Agentic Top 10 2026 (2025-12-09) ASI05
- Proof test: proof-003-agent-flag-removed.py (fails before the fix, as it should)

### ai.mcp-config/1: Credential written in an MCP configuration

- Status: confirmed; severity high; rule mcp-literal-credential; tool assayly 0.1.0
- Message: MCP server 'github' in .cursor/mcp.json sets 'GITHUB\_PERSONAL\_ACCESS\_TOKEN' to a literal value. The file is part of the project, so anyone who can read the project files has the credential.
- Evidence: Credential-like setting with a literal value (value not stored). (.cursor/mcp.json:7)
- Classified as: CWE 5.0 CWE-798, OWASP LLM Top 10 2025 LLM02:2025, OWASP Agentic Top 10 2026 (2025-12-09) ASI03
- Proof test: proof-004-mcp-credential-reference.py (fails before the fix, as it should)

### ai.mcp-config/5: MCP servers combine private data, untrusted input and an outbound channel

- Status: confirmed; severity high; rule mcp-toxic-flow; tool assayly 0.1.0
- Message: .cursor/mcp.json loads servers that together form a data-exfiltration path (reads private data: github; ingests content outsiders can write: github; can send data out: github). Content an outsider writes can instruct the agent to send the private data out.
- Evidence: Servers and the capabilities recorded in the catalog (.cursor/mcp.json:1)
- Classified as: OWASP LLM Top 10 2025 LLM01:2025, OWASP LLM Top 10 2025 LLM02:2025, OWASP Agentic Top 10 2026 (2025-12-09) ASI01, OWASP Agentic Top 10 2026 (2025-12-09) ASI02

### ai.model-lifecycle/1: Model that the provider has shut down

- Status: confirmed; severity high; rule model-retired; tool assayly 0.1.0
- Message: server/assistant.js calls model 'claude-sonnet-4-5-20250929', which Anthropic shut down on 2026-11-30: calls to it fail. Anthropic recommends claude-sonnet-5-5.
- Evidence: Model id; status per https://platform.claude.com/docs/en/about-claude/model-deprecations (read 2026-12-11) (server/assistant.js:3)
- Classified as: CWE 5.0 CWE-1104, OWASP LLM Top 10 2025 LLM03:2025
- Proof test: proof-005-model-id-removed.py (fails before the fix, as it should)

### app.ci-workflows/3: Secrets passed to an action not pinned to a commit SHA

- Status: confirmed; severity high; rule ci-secret-to-unpinned-action; tool assayly 0.1.0
- Message: .github/workflows/pr-label.yml gives SLACK\_WEBHOOK\_URL to 'slackapi/slack-github-action@v2', which is not pinned to a commit SHA: a moved tag would hand those secrets to whatever code it then points to.
- Evidence: Workflow value; rule per https://docs.github.com/en/actions/reference/security/secure-use (read 2026-12-11) (.github/workflows/pr-label.yml:17)
- Classified as: CWE 5.0 CWE-829

### app.ci-workflows/5: Pull request code checked out by a privileged workflow

- Status: confirmed; severity high; rule ci-untrusted-checkout; tool assayly 0.1.0
- Message: .github/workflows/pr-label.yml runs on pull\_request\_target, with the repository's token and secrets, and checks out the pull request's code: if a later step builds, tests or runs it, the pull request's author runs code with those privileges.
- Evidence: Workflow value; rule per https://docs.github.com/en/actions/reference/security/securely-using-pull\_request\_target (read 2026-12-11) (.github/workflows/pr-label.yml:10)
- Classified as: CWE 5.0 CWE-829

### app.deps-exist/1: Dependency express-session-guardian-plus does not exist in the public registry

- Status: confirmed; severity high; rule dependency-not-in-registry; tool assayly 0.1.0
- Message: express-session-guardian-plus is declared as a npm dependency but the public registry has no package with that name (https://registry.npmjs.org/express-session-guardian-plus returned 404). Anyone can publish a package under this name and it would then be installed.
- Evidence: HEAD https://registry.npmjs.org/express-session-guardian-plus returned HTTP 404 (package.json:16)
- Classified as: CWE 5.0 CWE-1357
- Proof test: proof-006-dependency-removed.py (fails before the fix, as it should)

### app.deps-exist/2: Dependency fastapi-tenant-guard-utils does not exist in the public registry

- Status: confirmed; severity high; rule dependency-not-in-registry; tool assayly 0.1.0
- Message: fastapi-tenant-guard-utils is declared as a PyPI dependency but the public registry has no package with that name (https://pypi.org/pypi/fastapi-tenant-guard-utils/json returned 404). Anyone can publish a package under this name and it would then be installed.
- Evidence: HEAD https://pypi.org/pypi/fastapi-tenant-guard-utils/json returned HTTP 404 (requirements.txt:7)
- Classified as: CWE 5.0 CWE-1357
- Proof test: proof-007-dependency-removed.py (fails before the fix, as it should)

### app.gitleaks/1: Hard-coded secret

- Status: confirmed; severity high; rule secret/generic-api-key; tool gitleaks gitleaks version 8.30.1
- Message: Detected a Generic API Key, potentially exposing access to various services and sensitive operations. (server/billing.js)
- Evidence: gitleaks rule 'generic-api-key' matched PAYMENTS\_API\_KEY at server/billing.js:2 (value redacted) (server/billing.js:2)
- Classified as: CWE 5.0 CWE-798

### app.gitleaks/2: Hard-coded secret

- Status: confirmed; severity high; rule secret/generic-api-key; tool gitleaks gitleaks version 8.30.1
- Message: Detected a Generic API Key, potentially exposing access to various services and sensitive operations. (.env.production)
- Evidence: gitleaks rule 'generic-api-key' matched NEXT\_PUBLIC\_SUPABASE\_SERVICE\_ROLE\_KEY at .env.production:3 (value redacted) (.env.production:3)
- Classified as: CWE 5.0 CWE-798

### app.osv/2: Vulnerable dependency lodash 4.17.15

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: lodash 4.17.15 (npm) is affected by GHSA-35jh-r3h4-6jhm (also CVE-2021-23337), CVSS 7.2. Command Injection in lodash
- Evidence: osv-scanner matched lodash@4.17.15 in package-lock.json to GHSA-35jh-r3h4-6jhm (package-lock.json:11)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-008-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/3: Vulnerable dependency lodash 4.17.15

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: lodash 4.17.15 (npm) is affected by GHSA-p6mc-m468-83gw (also CVE-2020-8203), CVSS 7.4. Prototype Pollution in lodash
- Evidence: osv-scanner matched lodash@4.17.15 in package-lock.json to GHSA-p6mc-m468-83gw (package-lock.json:11)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-009-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/4: Vulnerable dependency lodash 4.17.15

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: lodash 4.17.15 (npm) is affected by GHSA-r5fr-rjxr-66jc (also CVE-2026-4800), CVSS 8.1. lodash vulnerable to Code Injection via \`\_.template\` imports key names
- Evidence: osv-scanner matched lodash@4.17.15 in package-lock.json to GHSA-r5fr-rjxr-66jc (package-lock.json:11)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-010-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/7: Vulnerable dependency jinja2 2.10

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: jinja2 2.10 (PyPI) is affected by PYSEC-2019-217 (also CVE-2019-10906), CVSS 8.6. Jinja2 sandbox escape via string formatting
- Evidence: osv-scanner matched jinja2@2.10 in requirements.txt to PYSEC-2019-217, GHSA-462w-v97r-4m45 (requirements.txt:5)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-011-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/12: Vulnerable dependency jinja2 2.10

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: jinja2 2.10 (PyPI) is affected by PYSEC-2026-1475 (also CVE-2024-56326), CVSS 7.8. Jinja has a sandbox breakout through indirect reference to format method
- Evidence: osv-scanner matched jinja2@2.10 in requirements.txt to PYSEC-2026-1475, GHSA-q2x7-8rv6-6q7h (requirements.txt:5)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-012-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/14: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2019-133 (also CVE-2019-11324), CVSS 8.7. Improper Certificate Validation in urllib3
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2019-133, GHSA-mh33-7rrq-662w (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-013-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/16: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2023-192 (also CVE-2023-43804), CVSS 8.1. \`Cookie\` HTTP header isn't stripped on cross-origin redirects
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2023-192, GHSA-v845-jxx5-vc9f (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-014-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/19: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2026-141 (also CVE-2026-44431), CVSS 8.2. urllib3: Sensitive headers forwarded across origins in proxied low-level redirects
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2026-141, GHSA-qccp-gfcp-xxvc (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-015-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/20: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2026-1994 (also CVE-2025-66471), CVSS 8.9. urllib3 streaming API improperly handles highly compressed data
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2026-1994, GHSA-2xpw-w6gg-jr37 (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-016-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/22: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2026-1996 (also CVE-2026-21441), CVSS 8.9. Decompression-bomb safeguards bypassed when following HTTP redirects (streaming API)
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2026-1996, GHSA-38jv-5279-wg99 (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-017-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/23: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2026-1998 (also CVE-2025-66418), CVSS 8.9. urllib3 allows an unbounded number of links in the decompression chain
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2026-1998, GHSA-gm62-xv2j-4w53 (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-018-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/25: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity high; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2026-4177 (also CVE-2026-97689), CVSS 8.9. urllib3: HTTPResponse.stream()/read\_chunked() buffers an unbounded chunk-size line into memory
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2026-4177, GHSA-vxq7-64xx-v4gw (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-019-vulnerable-version-removed.py (fails before the fix, as it should)

### app.semgrep/1: Credential exposed to client code

- Status: confirmed; severity high; rule client-exposed-secret; tool semgrep 1.187.0
- Message: A credential-like environment variable has a public prefix and will be shipped to browsers. (.env.production)
- Evidence: Semgrep rule 'client-exposed-secret' matched NEXT\_PUBLIC\_SUPABASE\_SERVICE\_ROLE\_KEY at .env.production:3 (snippet withheld) (.env.production:3)
- Classified as: CWE 5.0 CWE-200, OWASP Top 10 2021 A01:2021

### app.semgrep/3: Credential exposed to client code

- Status: confirmed; severity high; rule client-exposed-secret; tool semgrep 1.187.0
- Message: A credential-like environment variable with a public prefix is inlined into client code. (app/dashboard/page.tsx)
- Evidence: Semgrep rule 'client-exposed-secret' matched NEXT\_PUBLIC\_STRIPE\_SECRET\_KEY at app/dashboard/page.tsx:7 (snippet withheld) (app/dashboard/page.tsx:7)
- Classified as: CWE 5.0 CWE-200, OWASP Top 10 2021 A01:2021

### app.semgrep/5: CORS allows credentialed requests from any origin

- Status: confirmed; severity high; rule cors-credentials-any-origin; tool semgrep 1.187.0
- Message: CORS reflects any origin and allows credentials. (server/api.js)
- Evidence: Semgrep rule 'cors-credentials-any-origin' matched at server/api.js:8 (server/api.js:8)
- Classified as: CWE 5.0 CWE-942, OWASP Top 10 2021 A05:2021

### app.semgrep/12: CORS allows credentialed requests from any origin

- Status: confirmed; severity high; rule cors-credentials-any-origin; tool semgrep 1.187.0
- Message: CORS allows credentialed requests from any origin. (services/reports/main.py)
- Evidence: Semgrep rule 'cors-credentials-any-origin' matched at services/reports/main.py:10 (services/reports/main.py:10)
- Classified as: CWE 5.0 CWE-942, OWASP Top 10 2021 A05:2021

### app.supabase-rls/1: Supabase table without row level security

- Status: confirmed; severity high; rule supabase-table-without-rls; tool assayly 0.1.0
- Message: Table public.invoices is in the API-exposed public schema and no migration enables row level security on it, so anyone with the anon key can read and change its rows.
- Evidence: public.invoices created at supabase/migrations/20260101000000\_init.sql:10; no migration enables row level security on it (supabase/migrations/20260101000000\_init.sql:10)
- Classified as: CWE 5.0 CWE-862
- Proof test: proof-020-supabase-rls-enabled.py (fails before the fix, as it should)

### ai.mcp-config/2: MCP server package without a fixed version

- Status: confirmed; severity medium; rule mcp-unpinned-package; tool assayly 0.1.0
- Message: MCP server 'github' in .cursor/mcp.json runs '@modelcontextprotocol/server-github' through npx without an exact version, so every start may fetch a different release.
- Evidence: Package spec (.cursor/mcp.json:3)
- Classified as: CWE 5.0 CWE-829, OWASP LLM Top 10 2025 LLM03:2025, OWASP Agentic Top 10 2026 (2025-12-09) ASI04
- Proof test: proof-021-mcp-package-pinned.py (fails before the fix, as it should)

### ai.mcp-config/3: Archived MCP server package

- Status: confirmed; severity medium; rule mcp-archived-package; tool assayly 0.1.0
- Message: MCP server 'github' in .cursor/mcp.json runs '@modelcontextprotocol/server-github', which is archived and unmaintained: it receives no security fixes.
- Evidence: Package (.cursor/mcp.json:3)
- Classified as: CWE 5.0 CWE-1104, OWASP LLM Top 10 2025 LLM03:2025, OWASP Agentic Top 10 2026 (2025-12-09) ASI04

### ai.mcp-config/4: Remote MCP server over plain HTTP

- Status: confirmed; severity medium; rule mcp-plain-http; tool assayly 0.1.0
- Message: MCP server 'analytics' in .cursor/mcp.json connects to mcp.analytics.ledgerly.test without TLS; requests, credentials and tool results can be read or changed in transit.
- Evidence: Server URL scheme and host (.cursor/mcp.json:10)
- Classified as: CWE 5.0 CWE-319, OWASP Agentic Top 10 2026 (2025-12-09) ASI07
- Proof test: proof-022-mcp-url-https.py (fails before the fix, as it should)

### ai.mcp-config/6: MCP server trusted without confirmations

- Status: confirmed; severity medium; rule mcp-confirmations-skipped; tool assayly 0.1.0
- Message: MCP server 'handbook' in .gemini/settings.json sets \`trust: true\`, so Gemini CLI calls its tools without asking for confirmation.
- Evidence: Setting (.gemini/settings.json:6)
- Classified as: OWASP LLM Top 10 2025 LLM06:2025, OWASP Agentic Top 10 2026 (2025-12-09) ASI02
- Proof test: proof-023-mcp-trust-removed.py (fails before the fix, as it should)

### ai.model-lifecycle/2: Deprecated model

- Status: confirmed; severity medium; rule model-deprecated; tool assayly 0.1.0
- Message: server/assistant.js calls model 'claude-opus-4-5', which Anthropic has deprecated; it shuts down on 2027-01-22. Anthropic recommends claude-opus-5-5.
- Evidence: Model id; status per https://platform.claude.com/docs/en/about-claude/model-deprecations (read 2026-12-11) (server/assistant.js:4)
- Classified as: CWE 5.0 CWE-1104, OWASP LLM Top 10 2025 LLM03:2025
- Proof test: proof-024-model-id-removed.py (fails before the fix, as it should)

### app.ci-workflows/1: Workflow token with write access to everything

- Status: confirmed; severity medium; rule ci-permissions-write-all; tool assayly 0.1.0
- Message: .github/workflows/pr-label.yml gives the GITHUB\_TOKEN write access to every scope for job(s) label: any step, or an action it runs, can push code, publish packages and change issues and releases.
- Evidence: Workflow value; rule per https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax (read 2026-12-11) (.github/workflows/pr-label.yml:8)
- Classified as: CWE 5.0 CWE-250

### app.ci-workflows/4: Third-party action not pinned to a commit SHA

- Status: confirmed; severity medium; rule ci-action-unpinned; tool assayly 0.1.0
- Message: .github/workflows/pr-label.yml runs the action 'slackapi/slack-github-action@v2' by a tag or branch: whoever controls that repository can move the tag and run other code in this workflow, with its token and secrets.
- Evidence: Workflow value; rule per https://docs.github.com/en/actions/reference/security/secure-use (read 2026-12-11) (.github/workflows/pr-label.yml:17)
- Classified as: CWE 5.0 CWE-829

### app.osv/1: Vulnerable dependency lodash 4.17.15

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: lodash 4.17.15 (npm) is affected by GHSA-29mw-wpgm-hmr9 (also CVE-2020-28500), CVSS 5.3. Regular Expression Denial of Service (ReDoS) in lodash
- Evidence: osv-scanner matched lodash@4.17.15 in package-lock.json to GHSA-29mw-wpgm-hmr9 (package-lock.json:11)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-025-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/5: Vulnerable dependency lodash 4.17.15

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: lodash 4.17.15 (npm) is affected by GHSA-xxjr-mmjv-4gpg (also CVE-2025-13465), CVSS 6.9. Lodash has Prototype Pollution Vulnerability in \`\_.unset\`, \`\_.omit\`, and \`\_.pullAt\` functions
- Evidence: osv-scanner matched lodash@4.17.15 in package-lock.json to GHSA-xxjr-mmjv-4gpg (package-lock.json:11)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-026-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/8: Vulnerable dependency jinja2 2.10

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: jinja2 2.10 (PyPI) is affected by PYSEC-2021-66 (also CVE-2020-28493, SNYK-PYTHON-JINJA2-1012994), CVSS 6.9. Regular Expression Denial of Service (ReDoS) in Jinja2
- Evidence: osv-scanner matched jinja2@2.10 in requirements.txt to PYSEC-2021-66, GHSA-g3rq-g295-4j3m (requirements.txt:5)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-027-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/9: Vulnerable dependency jinja2 2.10

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: jinja2 2.10 (PyPI) is affected by PYSEC-2026-1471 (also CVE-2025-27516), CVSS 5.4. Jinja2 vulnerable to sandbox breakout through attr filter selecting format method
- Evidence: osv-scanner matched jinja2@2.10 in requirements.txt to PYSEC-2026-1471, GHSA-cpwx-vrp4-4pq7 (requirements.txt:5)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-028-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/10: Vulnerable dependency jinja2 2.10

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: jinja2 2.10 (PyPI) is affected by PYSEC-2026-1473 (also CVE-2024-22195), CVSS 5.4. Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
- Evidence: osv-scanner matched jinja2@2.10 in requirements.txt to PYSEC-2026-1473, GHSA-h5c8-rqwp-cp95 (requirements.txt:5)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-029-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/11: Vulnerable dependency jinja2 2.10

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: jinja2 2.10 (PyPI) is affected by PYSEC-2026-1474 (also CVE-2024-34064), CVSS 5.4. Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter
- Evidence: osv-scanner matched jinja2@2.10 in requirements.txt to PYSEC-2026-1474, GHSA-h75v-3vvj-5mfj (requirements.txt:5)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-030-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/13: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2019-132 (also CVE-2019-11236), CVSS 6.1. Improper Neutralization of CRLF Sequences in urllib3 library for Python
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2019-132, GHSA-r64q-w8jr-g9qp (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-031-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/15: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2020-148 (also CVE-2020-26137), CVSS 6.9. CRLF injection in urllib3
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2020-148, GHSA-wqvq-5m8c-6g24 (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-032-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/17: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2023-207 (also CVE-2018-25091), CVSS 6.1. Authorization Header forwarded on redirect
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2023-207, GHSA-gwvm-45gx-3cf8 (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-033-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/18: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2023-212 (also CVE-2023-45803), CVSS 5.7. urllib3's request body not stripped after redirect from 303 status changes request method to GET
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2023-212, GHSA-g4mx-q9vg-27p4 (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-034-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/21: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2026-1995 (also CVE-2024-37891), CVSS 4.4. urllib3's Proxy-Authorization request header isn't stripped during cross-origin redirects
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2026-1995, GHSA-34jh-p97f-mpxf (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-035-vulnerable-version-removed.py (fails before the fix, as it should)

### app.osv/24: Vulnerable dependency urllib3 1.24.1

- Status: confirmed; severity medium; rule vulnerable-dependency; tool osv-scanner osv-scanner version: 2.7.1
- Message: urllib3 1.24.1 (PyPI) is affected by PYSEC-2026-1999 (also CVE-2025-50181), CVSS 5.3. urllib3 redirects are not disabled when retries are disabled on PoolManager instantiation
- Evidence: osv-scanner matched urllib3@1.24.1 in requirements.txt to PYSEC-2026-1999, GHSA-pq67-6m6q-mj2v (requirements.txt:6)
- Classified as: CWE 5.0 CWE-1395
- Proof test: proof-036-vulnerable-version-removed.py (fails before the fix, as it should)

### app.project-hygiene/2: Node.js version past its end of life

- Status: confirmed; severity medium; rule runtime-end-of-life; tool assayly 0.1.0
- Message: .nvmrc pins Node.js 18, past its end of life on 2025-04-30, as of the release data read 2026-12-18. It no longer gets security or bug fixes.
- Evidence: Runtime pin; end of life per https://github.com/nodejs/Release/blob/main/schedule.json (read 2026-12-18) (.nvmrc:1)
- Classified as: CWE 5.0 CWE-1104

### app.project-hygiene/3: Python version past its end of life

- Status: confirmed; severity medium; rule runtime-end-of-life; tool assayly 0.1.0
- Message: services/reports/Dockerfile pins Python 3.9, past its end of life on 2025-10-31, as of the release data read 2026-12-18. It no longer gets security or bug fixes.
- Evidence: Runtime pin; end of life per https://peps.python.org/api/release-cycle.json (read 2026-12-18) (services/reports/Dockerfile:2)
- Classified as: CWE 5.0 CWE-1104

### app.semgrep/11: LLM request timeout is disabled

- Status: confirmed; severity medium; rule llm-timeout-disabled; tool semgrep 1.187.0
- Message: This LLM call or client has its timeout switched off (timeout=None), so a stalled request waits forever. (services/reports/ask.py)
- Evidence: Semgrep rule 'llm-timeout-disabled' matched at services/reports/ask.py:7 (services/reports/ask.py:7)
- Classified as: CWE 5.0 CWE-1088

### ai.model-lifecycle/3: Floating model alias

- Status: confirmed; severity low; rule model-floating-alias; tool assayly 0.1.0
- Message: server/assistant.js calls 'gemini-flash-latest', an alias the provider moves to each new release: output, cost and limits can change without a code change.
- Evidence: Floating alias ('-latest'); see https://aistudio.google.com/docs/models (server/assistant.js:5)
- Classified as: OWASP LLM Top 10 2025 LLM03:2025
- Proof test: proof-037-model-id-removed.py (fails before the fix, as it should)

### app.ci-workflows/6: Jobs without a timeout

- Status: confirmed; severity low; rule ci-job-no-timeout; tool assayly 0.1.0
- Message: .github/workflows/pr-label.yml: job(s) label, notify set no \`timeout-minutes\`, so a hung step runs (and bills) for up to 360 minutes before GitHub cancels it.
- Evidence: Workflow value; rule per https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax (read 2026-12-11) (.github/workflows/pr-label.yml:6)
- Classified as: CWE 5.0 CWE-400

### app.semgrep/8: Authorization check may be missing

- Status: to review; severity high; rule missing-authorization; tool semgrep 1.187.0
- Message: A state-changing handler writes data without a visible authentication check. (server/api.js)
- Classified as: CWE 5.0 CWE-862, OWASP Top 10 2021 A01:2021

### app.semgrep/14: Authorization check may be missing

- Status: to review; severity high; rule missing-authorization; tool semgrep 1.187.0
- Message: A state-changing route has no visible authentication dependency or decorator. (services/reports/main.py)
- Classified as: CWE 5.0 CWE-862, OWASP Top 10 2021 A01:2021

### ai.automations/1: Frontier-tier model on a frequent schedule

- Status: to review; severity medium; rule automation-frontier-model-frequent; tool assayly 0.1.0
- Message: github-actions job 'Support triage (backup)' in .github/workflows/support-triage-backup.yml calls claude-opus-5-5 about 144 times a day. Estimated cost: about $17.28 a day (20,000 input and 2,000 output tokens per run assumed, list prices). A smaller model or a lower frequency may do the same work.
- Classified as: OWASP LLM Top 10 2025 LLM10:2025

### ai.automations/2: Frontier-tier model on a frequent schedule

- Status: to review; severity medium; rule automation-frontier-model-frequent; tool assayly 0.1.0
- Message: github-actions job 'Support triage' in .github/workflows/support-triage.yml calls claude-opus-5-5 about 144 times a day. Estimated cost: about $17.28 a day (20,000 input and 2,000 output tokens per run assumed, list prices). A smaller model or a lower frequency may do the same work.
- Classified as: OWASP LLM Top 10 2025 LLM10:2025

### ai.eval-gaps/1: LLM calls without an evaluation suite

- Status: to review; severity medium; rule eval/no-evals; tool assayly 0.1.0
- Message: 7 files call an LLM SDK, but no eval configuration, eval framework, eval directory or test importing an LLM SDK was found. Changes to prompts or models cannot be checked for regressions.

### app.semgrep/2: Supabase service role key referenced in client code

- Status: to review; severity medium; rule service-role-key-in-client-code; tool semgrep 1.187.0
- Message: A Supabase service role key is referenced in a client component. (app/dashboard/page.tsx)
- Classified as: CWE 5.0 CWE-200, OWASP Top 10 2021 A01:2021

### app.semgrep/6: CSRF protection may be missing

- Status: to review; severity medium; rule missing-csrf-protection; tool semgrep 1.187.0
- Message: Cookie-based sessions are used without CSRF protection in this file. (server/api.js)
- Classified as: CWE 5.0 CWE-352, OWASP Top 10 2021 A01:2021

### app.semgrep/7: Rate limiting may be missing on an authentication route

- Status: to review; severity medium; rule missing-rate-limit; tool semgrep 1.187.0
- Message: An authentication route has no rate limiting in this file. (server/api.js)
- Classified as: CWE 5.0 CWE-307, OWASP Top 10 2021 A07:2021

### app.semgrep/13: Rate limiting may be missing on an authentication route

- Status: to review; severity medium; rule missing-rate-limit; tool semgrep 1.187.0
- Message: An authentication route has no rate limiting in this file. (services/reports/main.py)
- Classified as: CWE 5.0 CWE-307, OWASP Top 10 2021 A07:2021

### app.supabase-rls/2: Supabase policy allows every row

- Status: to review; severity medium; rule supabase-policy-allows-all-rows; tool assayly 0.1.0
- Message: Policy "comments are readable" on public.comments has 'using (true)', so it applies to every row. Confirm the table is meant to be open to the roles it targets.
- Classified as: CWE 5.0 CWE-863

### ai.automations/3: Scheduled jobs run the same work at the same times

- Status: to review; severity low; rule automation-overlap; tool assayly 0.1.0
- Message: 2 jobs run the same work and fire together (up to about 144 times a day): github-actions job 'Support triage (backup)' in .github/workflows/support-triage-backup.yml; github-actions job 'Support triage' in .github/workflows/support-triage.yml. Duplicate runs multiply the load and any model cost.
- Classified as: OWASP LLM Top 10 2025 LLM10:2025

### ai.eval-gaps/2: Prompts are not versioned separately from code

- Status: to review; severity low; rule eval/no-prompt-versioning; tool assayly 0.1.0
- Message: 7 files call an LLM SDK, but no prompt files (prompts/ directory, .prompt, .prompty) and no prompt registry calls were found; prompts appear to be written inline.

### ai.eval-gaps/3: No golden dataset for evaluation

- Status: to review; severity low; rule eval/no-golden-dataset; tool assayly 0.1.0
- Message: 7 files call an LLM SDK, but no dataset files (in eval, golden or dataset directories) and no dataset objects in code were found.

### app.ci-workflows/2: Workflow token permissions left to the repository default

- Status: to review; severity low; rule ci-permissions-default; tool assayly 0.1.0
- Message: .github/workflows/pr-label.yml sets no \`permissions\`, so job(s) notify get the default the repository or organisation setting chooses: read and write to every scope under the permissive setting. The setting is not in the repository, so this needs review.
- Classified as: CWE 5.0 CWE-250

### app.project-hygiene/1: Dependencies declared without a lockfile

- Status: to review; severity low; rule manifest-without-lockfile; tool assayly 0.1.0
- Message: services/reports/pyproject.toml declares dependencies, but no lockfile (uv.lock, poetry.lock, pdm.lock, pylock.toml, Pipfile.lock) was found in its folder or a folder above it, so each install may resolve different versions. A published library may leave its lockfile out on purpose, so this needs review.
- Classified as: CWE 5.0 CWE-1357

### app.project-hygiene/4: No test suite found

- Status: to review; severity low; rule no-test-suite; tool assayly 0.1.0
- Message: 18 source files were found, but no test files (tests/ folders, test\_\*.py, \*.test.\*, \*.spec.\*) and no package.json test script. Tests kept in another repository are not seen, so this needs review.

### app.semgrep/4: Security headers may be missing

- Status: to review; severity low; rule missing-security-headers; tool semgrep 1.187.0
- Message: This Express app does not set security headers in this file. (server/api.js)
- Classified as: CWE 5.0 CWE-693, OWASP Top 10 2021 A05:2021

### app.semgrep/9: LLM SDK retries are disabled

- Status: to review; severity low; rule llm-retries-disabled; tool semgrep 1.187.0
- Message: This LLM client or call has the SDK's retries switched off (maxRetries 0); rate limits and server errors fail on the first try unless the code retries them itself. (server/chat.js)
- Classified as: CWE 5.0 CWE-703

### app.semgrep/10: LLM call in a request handler uses the default timeout

- Status: to review; severity low; rule llm-call-default-timeout; tool semgrep 1.187.0
- Message: This request handler calls an LLM with the SDK's default timeout of 10 minutes per attempt (more with retries), so a slow model holds the request that long. (server/chat.js)
- Classified as: CWE 5.0 CWE-1088
