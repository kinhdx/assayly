# AI-system pack

Checks that read the configuration of an AI system from local files only. They start no server,
run no job, resolve no variable and send nothing anywhere. They run on every target and find nothing when the
files are absent. The exception is [`ai.promptfoo`](#aipromptfoo-prompt-injection-tests-opt-in), which
sends test prompts to a staging endpoint and runs only when the run configuration opts in.

## `ai.mcp-config`: MCP connector permissions

### Files read

Only project-level files inside the target are read; user-level files (home directory) are out of
scope. Formats were checked against vendor documentation on 2026-11-30, the server catalog on
2026-12-25.

| Client | File | Servers key |
|---|---|---|
| Claude Code, VS Code (portable form) | `.mcp.json` | `mcpServers` |
| Cursor | `.cursor/mcp.json` | `mcpServers` |
| VS Code (editor-managed form, JSON with comments) | `.vscode/mcp.json` | `servers` |
| Gemini CLI | `.gemini/settings.json` | `mcpServers` |
| Codex CLI | `.codex/config.toml` | `[mcp_servers.<name>]` |
| Windsurf / Devin Desktop | `.devin/mcp_config.json`, `.devin/mcp_config.local.json` | `mcpServers` |
| Continue | `.continue/mcpServers/*.yaml`, `*.yml`, `*.json` | `mcpServers` |

Claude Desktop and Cline have no project-level file. Zed is not read: whether it honours
`context_servers` in project settings could not be confirmed.

### Connector inventory

`findings.json` holds an inventory of kind `connectors` (the permission matrix): one row per
server with the client, file and line, transport, executable, package spec and whether it fixes a
version, remote host, the names (never the values) of its environment variables and headers,
whether it is disabled, and its capabilities:

| Capability | Meaning |
|---|---|
| `reads_private` | reads data that is not public (repositories, files, databases, workspaces) |
| `reads_untrusted` | ingests content outsiders can author (web pages, issues, messages) |
| `sends_outbound` | can move data to parties outside the organisation (HTTP requests, messages, public comments) |
| `writes` | changes state in the connected system |
| `executes` | runs commands or code |

Capabilities come from the shipped catalog `src/assayly/packs/ai/data/mcp-servers.yaml`, matched by
package name, remote host or container image. They are an assessment of each server's documented
tools, dated by the catalog version. A server not in the catalog has no capabilities and
`catalog_id: null`.

### Findings

| Rule | Status | Severity | When |
|---|---|---|---|
| `mcp-toxic-flow` | confirmed | high | the enabled servers of one file together read private data, ingest untrusted content and send data out (one server can cover all three, for example GitHub, or `mcp-server-fetch` where it may fetch internal URLs: releases before 2026.10.10, or `--allow-private-ips`, also shortened) |
| `mcp-toxic-flow` | review | high | the path needs a server with tool allow/deny lists or a read-only mode (`includeTools` or `enabled_tools`, even when empty; a non-empty `excludeTools`, `disabled_tools` or `disabledTools`; `tools`, `--read-only`, `--toolsets`, `--tools`, a read-only URL or header), a server whose release is not settled (`mcp-server-fetch` without a version), or a server not in the catalog |
| `mcp-literal-credential` | confirmed | high | a credential-like env variable, header, argument (`--api-key x`, `NAME=x`, `Header: x`), OAuth client secret, URL user info or query parameter holds a literal value; the value is never stored |
| `mcp-unpinned-package` | confirmed | medium | `npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `pipx run` or `docker run` without an exact version (or image tag or digest) |
| `mcp-archived-package` | confirmed | medium | an archived, unmaintained reference server package |
| `mcp-plain-http` | confirmed | medium | a remote server URL with `http://` and a host other than localhost |
| `mcp-confirmations-skipped` | confirmed | medium | Gemini CLI `trust: true` |
| `mcp-command-on-load` | review | medium | `headersHelper` (Claude Code) or `http_headers_helper` (Codex): a command the client runs |
| `mcp-code-execution` | review | medium | an enabled catalog server that can execute code (Playwright, Puppeteer) |
| `mcp-config-unreadable` | review | low | the file cannot be parsed |

Findings are classified with CWE, OWASP Top 10 for LLM Applications 2025 (`LLM01:2025` ...) and
OWASP Top 10 for Agentic Applications for 2026 (released 2025-12-09, `ASI01` ...).

Servers that are disabled (`disabled: true`, `enabled = false`, or excluded by Gemini CLI's
`mcp.excluded` / `mcp.allowed`) are listed but take no part in toxic flows.

Nothing in the report holds a secret value: the command keeps only the program name (a command
string such as `API_KEY=x npx pkg` is split), package specs lose URL user info and queries, and
parser errors are reported by line number only.

### Limits

- Toxic flows are evaluated per file. Servers a client loads from other places (user-level files,
  extensions, other project files) are not combined.
- Tool allow and deny lists are not evaluated tool by tool: their presence turns a toxic flow into
  a review item.
- Codex `default_tools_approval_mode` and per-tool approval settings are not read.
- `mcp-server-fetch` alone is left out only when it surely runs 2026.10.10 or later: an exact version,
  a range that starts there, or `@latest`. A runner reuses the release it has cached, so without a
  version it may still run an older one. That is reported for review, and so are a version this
  reading does not know (a pre-release, a wildcard, a variable), an override, and `@latest` next to
  an option or `env` variable that picks the release (`--exclude-newer`, constraints and the like).
  Behind a proxy the server cannot check host names that only the proxy resolves; that is not
  reported.
- An unknown flag before the package name leaves the package undecided (no pin finding).
- Variables are not resolved: a host or package given only through a variable is left unknown.
- A value counts as literal when it has at least 6 characters, holds no `${...}`, `$NAME` or
  `%NAME%` reference (even where a client would take `$NAME` literally), and is not a placeholder
  (`<...>`, `your-...`, `...-here`, `xxxx`, `changeme`, `example`), a boolean, a number or a file
  path. Credential names are matched by words (token, secret, password, auth, api key, ...);
  names that describe a credential (`AUTH_TYPE`, `TOKEN_FILE`, `MAX_TOKENS`) are not.
- Lines are found textually from the server name; two servers with the same name share the first
  one's line.
- Files over 1 MB are reported as unreadable.

## `ai.agent-config`: coding-agent approval settings

Reports committed settings and commands that let a coding agent run shell commands, edit files or
use MCP tools without a human approving them. Agents, files, keys, risky values and flags are data
in [`data/agent-settings.yaml`](../src/assayly/packs/ai/data/agent-settings.yaml), each with the
documentation it was checked against (read 2026-12-25).

### Files read

| Agent | Files | What is risky |
|---|---|---|
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json` | `permissions.allow` entries `Bash`, `Bash(*)`, `Bash(:*)` (every shell command), `mcp__server` (every tool of a server); `enableAllProjectMcpServers: true`; `permissions.defaultMode` `bypassPermissions` or `auto` (review: ignored in project files since v2.1.257) |
| Codex CLI | `.codex/config.toml` (top-level keys; project files cannot set profiles) | `approval_policy = "never"` with `sandbox_mode = "danger-full-access"` or `default_permissions = ":danger-full-access"`; the full-access sandbox alone |
| Gemini CLI | `.gemini/settings.json` | `tools.allowed` holding `run_shell_command` without a command prefix |
| Cursor (review) | `.cursor/permissions.json`, `.cursor/cli.json` | `terminalAllowlist` `"*"`, `mcpAllowlist` `"*:*"`, `permissions.allow` `Shell(*)` |
| VS Code Copilot (review) | `.vscode/settings.json` | `chat.tools.global.autoApprove: true` |
| Aider (review) | `.aider.conf.yml` | `yes-always: true` |

Scripts and CI files (GitHub Actions and GitLab CI workflows, `package.json`, Makefiles, justfiles,
shell scripts, Dockerfiles) are read line by line for an agent run with a flag that turns
approvals off: `claude --dangerously-skip-permissions` or `--permission-mode bypassPermissions`
(also in `anthropics/claude-code-action`'s `claude_args`), `codex
--dangerously-bypass-approvals-and-sandbox`, `--yolo`, `-s danger-full-access`, `gemini --yolo`,
`-y` or `--approval-mode yolo`; for review, `aider --yes-always` and `cursor-agent --force`.
`package.json` scripts are read as JSON; other files line by line as a shell reads them (quotes,
comments, `;`, `&&`, `||`, `|`, `&`, `$(...)`), with a trailing backslash continuing a line and a
YAML block scalar under `claude_args:` belonging to it. The agent's program (`claude`,
`@anthropic-ai/claude-code`, ...) must start its command, after YAML keys, Dockerfile `RUN` /
`CMD` / `ENTRYPOINT` (also the exec form), `NAME=value` assignments, a Make `@` or `+` prefix,
shell control words (`if`, `then`, `else`, `elif`, `do`, `while`, `until`, `!`, `{`) and
launchers (`npx`, `bunx`, `uvx`, `pnpm dlx`, `yarn dlx`, `pipx run`, `npm exec`, `sudo`, `env`,
`exec`, `time`, `nohup`, `command`); the flag must follow it in the same command. So `npx -y`, a
script named `gemini`, `pip uninstall gemini -y` or `echo "claude --dangerously-skip-permissions"`
never match. A heredoc body is text (`cat <<'EOF'`) unless a shell reads it as a script
(`bash <<EOF`, Dockerfile `RUN <<EOF`). Workflows that use `anthropics/claude-code-action` are also read for
`allowed_non_write_users` holding `*` (alone or in a list).

### Findings

| Rule | Status | Severity | When |
|---|---|---|---|
| `agent-approval-bypassed` | confirmed | high | Codex never asks and has no sandbox |
| `agent-approval-bypassed` | review | medium | VS Code `chat.tools.global.autoApprove`, Aider `yes-always` |
| `agent-shell-preapproved` | confirmed | high | Claude Code or Gemini CLI pre-approve every shell command |
| `agent-shell-preapproved` | review | medium | Cursor `terminalAllowlist` `*`, Cursor CLI `Shell(*)` |
| `agent-sandbox-disabled` | confirmed | medium | Codex full-access sandbox, with approvals still on |
| `agent-mcp-auto-approved` | confirmed (review for Cursor) | medium | every project MCP server enabled, or every tool of a server pre-approved |
| `agent-unattended-flag` | confirmed (review for Aider, Cursor) | high (medium) | a script or CI step runs an agent with a bypass flag |
| `agent-untrusted-trigger` | confirmed | high | `anthropics/claude-code-action` with `allowed_non_write_users: "*"` |
| `agent-setting-inert` | review | medium | a setting current versions ignore in a project file but older ones apply |
| `agent-local-settings-committed` | review | low | `.claude/settings.local.json` is in the audited tree and no `.gitignore` of the target leaves it out |
| `agent-config-unreadable` | review | low | a settings file cannot be parsed, or a file is over 1 MB |

Not reported: entries in `deny` or `ask`, an `allow` entry that `deny` or `ask` also holds
(Claude Code checks deny, then ask, then allow; `Bash` and `Bash(*)` count as one), narrow permissions (`Bash(npm test:*)`,
`run_shell_command(git status)`, `mcp__server__tool`), `defaultMode` `dontAsk` (it denies what is not
pre-approved), `plan` or `acceptEdits`, Codex `on-request` or `workspace-write`, and
`--allow-dangerously-skip-permissions` (it only offers the mode). Confirmed findings come with a
proof test that fails while the setting, flag or input is present.

### Limits

- Settings made in an editor's user settings or UI (Cursor "Run Everything", Cline auto-approve)
  are not in the repository and cannot be seen.
- Narrower risks are not judged: a pre-approved interpreter (`Bash(python:*)`), `acceptEdits`,
  Gemini `write_file`, Codex `approval_policy = "never"` inside the sandbox.
- `.claude/settings.local.json` is reported when present and not left out by a `.gitignore` of the
  target; whether it is committed is not checked (no git command is run), so one that was added by
  force is missed. What it allows is judged in any case.
- Commands built at run time (variables holding flags, aliases, wrapper scripts) are not followed;
  a command a shell could not parse (an unclosed quote), a whole command quoted as a YAML string
  (`run: "claude ..."`), and a launcher option that takes a value (`sudo -u user claude`) are not
  read. In `.sh` and `.bash` scripts, a line a shell could not read alone because a quote runs on
  is also read together with the lines up to that quote's end, when that comes within 100 lines
  and 20,000 characters and before any `<<` (at most 200 such reads per file). Each line is still
  read on its own as well, so this can add a command but not hide one; a command after the
  closing quote is reported on the line where the quote opens, and a quote the reader misreads
  could add a command that is not there. In workflow, Make and Dockerfile lines a quote never
  runs over lines (an apostrophe there is often text).
- A heredoc body counts as commands only when a shell reads it: on the opening line
  (`bash <<EOF`, `'/bin/bash' <<EOF`, `cat <<EOF | sh`, `cat <<EOF |& sh`) or on the line after
  the bodies when the opening line ends with a pipe. A delimiter is read as a whole word (`EOF`,
  `'EOF'`, `"EOF"`, `\EOF`); one the reader cannot read whole (`<<E"OF"`) opens no heredoc, so
  its body is read as commands. A command substitution inside an unquoted heredoc body (`cat <<EOF` ...
  `$(claude ...)`) is not read.
- Agent formats change often: entries carry the date the documentation was read; Cursor, VS Code
  and Aider entries could not be fully confirmed and are reported for review.

## `ai.automations`: scheduled jobs, frequency and model cost

### Files read

Formats were checked against vendor documentation on 2026-12-01; Render, Netlify and Supabase
Cron on 2026-12-25.

| Scheduler | File | Schedule | Time zone | What runs |
|---|---|---|---|---|
| GitHub Actions | `.github/workflows/*.yml`, `*.yaml` | `on.schedule[].cron` | `on.schedule[].timezone`; an entry without one runs in UTC | job ids; `run` steps (from their `working-directory`), local actions and local reusable workflows are followed |
| Vercel | `vercel.json` | `crons[].schedule`; `schedules.<name>.schedule` | `schedules.<name>.timezone` (crons: UTC) | the route (`path` without its query; a path that is not a local route is not shown), `function` or `topic` |
| Cloudflare Workers | `wrangler.toml`, `wrangler.json`, `wrangler.jsonc` | `triggers.crons`, `env.<name>.triggers.crons` (one job per environment; an environment without `triggers` or `main` inherits the top-level ones) | UTC | `main`; the environment's own settings are searched too (`vars` are not inherited) |
| Kubernetes | any `*.yaml`, `*.yml` with a `batch/*` `CronJob` | `spec.schedule`; a job with `spec.suspend: true` is listed as suspended, with no frequency, cost or findings | `spec.timeZone` | container images without their registry host; `command`/`args` are followed |
| crontab | `crontab`, `*.cron`, `*.crontab`, files without a dot in their name in a `cron.d` directory | five fields or a macro (a leading `-` is ignored); files in `cron.d` and `etc/crontab` have a user field | `CRON_TZ=` lines (`TZ=` only sets the job's environment) | the program and its script |
| Render | `render.yaml` | `schedule` of services with `type: cron`, in the root `services`, in `ungrouped.services` and in `projects[].environments[].services` | UTC | the program and script of `startCommand` (or `dockerCommand`), followed from `rootDir` (relative to the audited directory, as Render reads it from the repository root); the service's own settings are searched too |
| Netlify | `netlify.toml`; JavaScript and TypeScript functions in the functions directory (`netlify/functions`, or `[functions] directory`) | `[functions."<name>"] schedule`; in a function, the string after `schedule:` in `export const config`. A function scheduled in both places is one job, read from `netlify.toml` | UTC | the function: `<name>.<ext>`, `<name>/<name>.<ext>` or `<name>/index.<ext>` |
| Supabase Cron (`pg_cron`) | `supabase/migrations/*.sql`, replayed in file-name order | `cron.schedule(...)` and `cron.schedule_in_database(...)`; a name scheduled again replaces the job, `cron.unschedule('<name>')` removes it, `cron.alter_job` changes it when the job is looked up by `jobname`; `active := false` lists it as suspended | not read (GMT unless the database sets `cron.timezone`) | the kind of statement (`VACUUM`), the routine (`select refresh()`), or the Edge Function of a command that posts to `/functions/v1/<name>`, whose `supabase/functions/<name>/index.ts` is followed |

Cron syntax is read per scheduler, so an expression the scheduler would reject is reported as
unreadable instead of being given a frequency. All take five fields with lists, ranges and steps;
beyond that:

| Scheduler | Month and weekday names | Macros (`@daily` ...) | Other |
|---|---|---|---|
| GitHub Actions | yes | no | |
| Vercel | no | no | one of day of month and day of week must be `*` |
| Cloudflare Workers | yes | no | `L`, `LW`, `W`, `#`; weekdays 1-7 from Sunday |
| Kubernetes | yes | yes, not `@reboot`; `@every <duration>` | `?` as `*` in any field; weekdays 0-6 |
| crontab | yes | yes, `@reboot` has no frequency | |
| Render | yes | yes | its documentation gives examples only, so nothing a crontab accepts is refused |
| Netlify | yes | `@yearly`, `@monthly`, `@weekly`, `@daily`, `@hourly` only | |
| Supabase Cron | yes | yes | `$` as the last day of the month; `<1-59> seconds` in place of an expression |

When day of month and day of week are both restricted, either matches. A field starting with
`*`, such as `*/2`, counts as unrestricted in Vixie cron (crontab, GitHub, Cloudflare) but as a
restriction in Kubernetes (robfig/cron), except `*/1`. `@every` is counted from midnight and must divide 24 hours evenly in whole minutes (or be whole days);
Kubernetes counts it from when the controller starts, so its clock times are approximate.
A `seconds` schedule is counted as 86,400 / n runs a day with an interval of 0 whole minutes.
Expressions longer than 256 characters are reported as unreadable, as are YAML files whose
aliases expand to more than twice the file size. A Kubernetes document that cannot be built is
skipped; the other documents of the file are still read. Crontab lines that do not start with a
digit, `*` or `@` are skipped unless they set a variable. Templated YAML (Helm charts) is skipped.
At most 1,000 jobs per run and 50 distinct schedules per job are analysed, and the frequency
work of one run is bounded; what is left over is reported as not analysed.

### Automation inventory

`findings.json` holds an inventory of kind `automations`: one row per job with its id
(`<file>#<name>`; a crontab line, and a Supabase Cron job whose name is not given as one string, is named `line N`), scheduler, file and line, schedules, time
zone, runs per day, shortest interval, what runs, whether it uses an LLM API, the model ids found,
the highest tier among them, the tokens per run assumed and an estimated daily cost in USD.

Runs per day are averaged over a fixed four-year cycle (2025-2028, so leap days count); time
zones and daylight-saving shifts do not change the count. Schedules declared in different time
zones are counted separately and added up; the shortest interval of such a job is left unknown.
Nothing taken from a job's text reaches the report except names, parsed schedules, time zones
and "what runs": names and "what runs" are cut to 120 characters, "what runs" holds no arguments,
environment values, URLs or registry hosts, a time zone that is not an IANA-style name and a
schedule that cannot be parsed are shown as `[unreadable]` (the finding names the field, not its
text). Route paths are shown as written, so a token placed in a path segment would be visible.

### Models and cost

Model ids are looked up in the job definition, the local scripts it names (also absolute paths,
tried by their trailing components), Vercel route files, Worker entry files, Netlify functions
and Supabase Edge Functions, plus files these
import by relative path, one level deep. The price table
`src/assayly/packs/ai/data/models.yaml` lists Anthropic, OpenAI and Gemini model ids with their list
prices (USD per million tokens, standard tier, shortest context tier), a tier (`frontier`, `mid`,
`small`; this project's grouping) and the date the prices were read. Ids match whole names, ignoring
case, with an optional dated snapshot suffix, and are reported as written in the table. Short ids
that are also common words (`o3`) count only after a model key (`model="o3"`, `--model o3`,
`OPENAI_MODEL=o3`). For crontab entries, only variables that the command or its scripts mention are
used. `gemini-2.5-pro` and `gemini-2.5-flash` (since 2026-12-01) and `gemini-4-argon` (since
2026-12-15) are priced as the models Google serves them with. OpenAI models shut down on 2026-12-11
keep their last list price.

Estimated cost per day = runs per day x (input tokens x input price + output tokens x output price)
for the most expensive model found. Tokens per run cannot be read from files; the run configuration
sets them per automation id, with `default` for the rest:

```yaml
automation_token_estimates:
  default: {input_tokens: 20000, output_tokens: 2000}
  ".github/workflows/triage.yml#Nightly triage": {input_tokens: 150000, output_tokens: 8000}
```

Without it, 20,000 input and 2,000 output tokens per run are assumed and the inventory says so
(`token_estimate_source: default`). Cached-input discounts, batch prices and long-context prices are
not applied.

### Findings

All findings are for review: they point at spend and load worth a look, not at proven defects.

| Rule | Severity | When |
|---|---|---|
| `automation-frontier-model-frequent` | medium | a frontier-tier model runs 24 times a day or more |
| `automation-overlap` | low | jobs run the same work (GitHub: identical `jobs`, including step order, matrices, inputs, `env` and working directories, and the same workflow `env` and `defaults`; Vercel: the same project directory, request method and path including its query, or function; Kubernetes: the same namespace (or, without one, the same directory) and an identical `jobTemplate`; crontab: the same directory, entry text as written with standard input, user (system crontabs) and the variables it uses; Render: the same blueprint directory and identical service settings, name and schedule aside; Supabase Cron: the same project, database, user and command, each as written (white space around it aside); a Netlify function is one job) and fire at the same minute, comparing only schedules declared in the same time zone (GitHub entries without one run in UTC). One finding per group of such jobs, naming up to 20 |
| `automation-frequent-schedule` | low | two runs can be less than five minutes apart |
| `automation-model-unknown` | low | the job references an LLM API (SDK, endpoint, agent action, API key name) but no known model id was found |
| `automation-overlap-incomplete` | low | more than 1,000 distinct pairs of schedules ran the same work, or the run's analysis budget was spent; the rest were not compared |
| `automation-schedule-unreadable` | low | a schedule expression cannot be parsed |
| `automation-config-unreadable` | low | a workflow, `vercel.json`, `render.yaml`, `netlify.toml` or wrangler file cannot be parsed or has an unexpected shape, a scheduler file is not readable UTF-8 text or is over 1 MB (a Supabase migration only in a project whose other migrations hold cron calls) (other YAML files are skipped silently, since any of them could hold a CronJob), or the job limit was reached |

LLM-related findings are classified `LLM10:2025` (unbounded consumption).

### Limits

- The price table is a snapshot: prices and model retirements change within weeks. Its `version`
  is in the inventory (`pricing_version`). Google has announced that `gemini-3.8-flash` and
  `gemini-3.6-flash` cost twice the listed price from 2027-01-01.
- A model chosen through a variable, a default inside an action or a hosted prompt is not seen;
  such jobs get `automation-model-unknown` when an LLM API is referenced.
- Only relative imports one level deep are followed; packages and deeper imports are not.
- Railway is not read. Its `railway.toml` and `railway.json` files (`deploy.cronSchedule`) stop
  being read by Railway on 2027-01-01, and the documentation of their replacement
  (`.railway/railway.ts`) names no schedule setting (read 2026-12-25).
- Render: a cron job without `startCommand` or `dockerCommand` (a Docker image run as built) has
  no command to follow, so only its settings are searched. Any file named `render.yaml` is read
  as a blueprint: one that is not valid YAML is reported as unreadable. Netlify: `[build] base` is not applied, schedules built in code are not read, a schedule that follows a regular expression with a brace in it,
  in the same config object, may not be read, and
  functions in other languages are found only through `netlify.toml`. Supabase Cron: only string
  literals are read (a schedule written as an expression is reported as unreadable, and so is an
  `E'...'` string that holds a backslash escape), calls inside
  `do` blocks or functions are not seen, nor jobs changed or removed by number, nor jobs created
  in the dashboard or outside `supabase/migrations`.
- Model ids are found wherever they are mentioned in the job and the files it calls, comments
  and lists of choices (such as `workflow_dispatch` options) included, and the most expensive one
  is priced. A job that only names a model may be flagged; review the finding.
- Overlap compares what runs as written: the same work written differently is not matched.
  Crontab files, and Kubernetes manifests without a namespace, in different directories are not
  compared, so a duplicate deployed from two directories is missed; manifests that declare the
  same namespace are compared wherever they are. A workflow whose jobs branch on
  `github.event.schedule` may be reported although each schedule runs different steps.
  Schedules in different time zones are not compared, even when their runs coincide.
  Cloudflare environments are separate deployments and are never compared.
- Not read: Kubernetes `initContainers` and `kind: List`, `${{ github.action_path }}` paths, and
  provider-prefixed ids such as Bedrock's `anthropic.claude-...-v1:0`.

## `ai.model-lifecycle`: deprecated, retired and floating model ids

Reports model ids in shipped code and configuration that the provider has shut down, now serves
with another model, or has deprecated, and floating `-latest` aliases. The ids, dates and
replacements are data in the `lifecycle` block of
[`data/models.yaml`](../src/assayly/packs/ai/data/models.yaml), copied from the providers' pages
(read 2026-12-25):
[Anthropic](https://platform.claude.com/docs/en/about-claude/model-deprecations),
[OpenAI](https://developers.openai.com/api/docs/deprecations) and
[Google Gemini API](https://aistudio.google.com/docs/deprecations). Status is as of that date,
not the day of the run, so the same code gives the same findings until the table is refreshed;
every message gives the absolute shutdown date.

### Files read

Code and configuration files (`.py`, `.js`, `.ts`, `.go`, `.java`, `.rb`, `.php`, `.cs`, `.rs`,
`.sh`, YAML, JSON, TOML, `.env` files, Dockerfiles, Makefiles and others; see `scope` in the
catalog), CI workflows included. Tests (`tests/`, `test_*`, `*.test.*`, `*.spec.*`), docs,
examples, fixtures, vendored code (`vendor/`, `third_party/`, `node_modules/`), Markdown,
lockfiles and minified files are left out: a model named there does not run in production, and
an SDK's own list of model names is not a call.

An id counts only as a whole name, case ignored: `gpt-4` does not match `gpt-4o` or `gpt-4-turbo`
(which is listed on its own), and a dated snapshot counts only when the page lists that snapshot.
A router prefix (`openai/gpt-3.5-turbo`) and a fine-tuned model's base (`ft:gpt-3.5-turbo-0125:...`,
which follows its base model's schedule) are allowed. Ids that are very short, plain words or also
service names (`o1`, `o3`, `ada`, `davinci`, `tts-1`, `whisper-1`, `sora-2`; `keyed` in the
catalog) count only after a model key (`model="o1"`, `defaultModel: "o1"`, `--model o3`, the
first item of `models: [...]`). Floating aliases are `-latest` names of Claude, GPT, o-series,
Codex and Gemini models (`gemini-flash-latest`, `gpt-5-chat-latest`), not any name ending in
`-latest`.

### Findings

| Rule | Status | Severity | When |
|---|---|---|---|
| `model-retired` | confirmed | high | the provider shut the model down (Google: the id is under "Previous models"): calls fail |
| `model-redirected` | confirmed | medium | the id still answers, but the provider serves another model under it (`gemini-2.5-pro`, `gemini-4-argon`) |
| `model-deprecated` | confirmed | medium | deprecated, with the shutdown date (Google gives the earliest possible date) and the recommended replacement (when the page's replacement was shut down since, its successor) |
| `model-floating-alias` | confirmed | low | a `-latest` alias of Claude, GPT, Gemini or Codex models: the model behind it changes with each release |
| `model-lifecycle-incomplete` | review | info | a file in scope is over 1 MB or not UTF-8 and was not read |

Each finding names one id in one file, at its first line, and says on how many more lines it
appears. Confirmed findings come with a proof test that fails while the file still names the id.

### Limits

- Only ids the provider pages list are known. Bare aliases the page does not name are not
  reported (Anthropic lists `claude-opus-4-1-20250805`, not `claude-opus-4-1`), and models no longer
  on the pages (Gemini 1.x) are not listed. Active models with a planned retirement date are not
  reported. A `-latest` alias of a shut-down model that the page does not list
  (`claude-3-opus-latest`) is reported as a floating alias only.
- Ids on partner platforms (Amazon Bedrock `anthropic.claude-...-v1:0`, Vertex AI
  `claude-...@date`, LiteLLM `azure/<deployment>`) follow their own schedules and are not read.
- An id built at run time (`f"gpt-{version}"`, an environment variable set outside the
  repository) is not seen. An id in a comment, a string shown to users or a tokenizer call
  (`encoding_for_model("gpt-4")`) counts like a model call.
- The table goes stale: providers announce deprecations every few weeks. The read date is in
  every finding's evidence.

## `ai.eval-gaps`: evaluation gaps

Where the target's code imports an LLM SDK, looks for the things that let a team notice when a
prompt or model change makes the system worse. Signals follow the vendors' documentation (read
2026-12-01); directory names such as `evals/` or `golden/` are common conventions, not standards.

### What counts

| Signal | Recognised as |
|---|---|
| LLM SDK use | Python `import` or `from` of `openai`, `anthropic`, `google.genai`, `google.generativeai`, `google.cloud.aiplatform`, `vertexai`, `langchain*`, `litellm`, `mistralai`, `cohere`, `llama_index`, `groq`, `together`, `ollama`, `dspy`, `pydantic_ai`, `instructor`, `replicate`, `huggingface_hub`, `azure.ai.inference` (also after other names, as in `import os, openai`), `from google.cloud import aiplatform`, or a `bedrock-runtime` client; JS/TS `import`, `export ... from`, `require()` or `import()` of `openai`, `@anthropic-ai/sdk`, `@google/genai`, `@google/generative-ai`, `ai`, `@ai-sdk/*`, `langchain`, `@langchain/*`, `@mistralai/mistralai`, `cohere-ai`, `groq-sdk`, `ollama`, `llamaindex`, `@aws-sdk/client-bedrock-runtime`, `@azure/openai`, `@huggingface/inference`, `replicate` |
| Eval suite | `promptfooconfig.*` or `redteam.yaml`; imports of DeepEval, Ragas, Inspect AI, Braintrust, autoevals, TruLens, Giskard, Phoenix evals, MLflow GenAI or promptfoo; `langsmith.evaluate`, `from langsmith import evaluate`, `mlflow.evaluate`, `.run_experiment(`; code or data files in an `eval`, `evals`, `evaluation` or `evaluations` directory; a test file that imports an LLM SDK or eval framework |
| Versioned prompts | `.prompt` (Dotprompt), `.prompty` or `.poml` files, files under a `prompts/` or `prompt/` directory, registry method calls (`.get_prompt(`, `.pull_prompt(`, `.load_prompt(`, `.register_prompt(`, `hub.pull`, `langfuse.prompt.get`, `definePrompt`, `prompty.load`) |
| Golden dataset | `.jsonl`, `.csv`, `.json`, `.yaml`, `.yml`, `.parquet` files in eval directories or in `golden`, `goldens`, `datasets`, `dataset` directories; `EvaluationDataset`, `Golden`, `init_dataset` in code |
| Evals in CI | a GitHub Actions, Gitea or Forgejo workflow, `.gitlab-ci.yml` or `.gitlab/ci/*.yml`, `azure-pipelines.yml`, `bitbucket-pipelines.yml`, `.circleci/config.yml`, `.travis.yml`, `.drone.yml`, Woodpecker, `cloudbuild.yaml` or Buildkite pipeline, or a `Jenkinsfile`, with a command that runs promptfoo, `deepeval test`, `inspect eval`, `braintrust eval`, `bt eval`, the Braintrust or Langfuse eval actions, `oaieval`, Ragas or evalite, runs `make eval`, `npm run eval` and similar, or a script under `eval/` or `evals/`; or a generic test step (`pytest`, `npm test`, `vitest`, `tox`, `nox`, `hatch test`, `make test`) when tests import an LLM SDK or eval framework. YAML files are parsed and only values under command keys are read (`run`, `uses`, `script`, `before_script`, `after_script`, `bash`, `pwsh`, `powershell`, `command`, `commands`, `cmd`, `args`, `entrypoint`), so names, `env`, `paths`, `needs` and `if` never count; in a `Jenkinsfile`, the strings passed to `sh`, `bat`, `pwsh` and `powershell`. Shell comments and package installs (`pip install`, `npm i -g`, ...) are ignored, and commands chained with `&&`, `\|\|`, `;` or `\|` are read one by one. Lists under `args`, `cmd` and `entrypoint` are one argument vector (with the `entrypoint` in front of `args`); lists under other command keys are one command per item. In a `Jenkinsfile`, `//` line comments are removed first (block comments are not, so a step inside `/* */` still counts), named arguments (`sh(returnStdout: true, script: ...)`) are allowed and escaped quotes do not end the string. A CI file that cannot be parsed, or whose commands (through YAML aliases) would amount to more than twice its size, makes the result incomplete |

Vendored directories (`node_modules`, `.venv`, ...) are skipped, as in the app pack, and so are
`vendor`, `third_party`, `.tox` and `.nox`.

### Findings

All for review; locations are the files importing an LLM SDK (up to 10, with the import line).

| Rule | Severity | When |
|---|---|---|
| `eval/no-evals` | medium | no eval suite was found |
| `eval/evals-not-in-ci` | low | an eval suite exists but no CI step runs it |
| `eval/no-prompt-versioning` | low | no prompt files or registry calls; prompts appear inline |
| `eval/no-golden-dataset` | low | no dataset files or dataset objects |
| `eval/scan-incomplete` | info | more than 20,000 source and CI files or 200 MB, or files that could not be read or parsed, are not regular files or are over 1 MB (also reported when no LLM SDK import was found in what was read) |

### Limits

- Only Python and JavaScript/TypeScript source is read; Go, Java, C#, Ruby, PHP, notebooks and
  `.vue`/`.svelte` files are not.
- Presence is not quality: an empty eval file, a test that mocks the SDK or a dataset of two rows
  counts. The whole target is one unit: an eval suite for one service of a monorepo silences the
  findings for all of them.
- Evals, prompts or datasets kept in another repository or a hosted tool are not seen, nor are
  prompt templates in generic formats (`.j2`, `.jinja`, `.mustache`) outside a `prompts/` directory.
- CI that runs evals through an indirection the patterns do not show (a `package.json` script
  named `test` that runs promptfoo, a reusable workflow, a GitLab `include:`, a Jenkins step built
  from variables) is reported as `eval/evals-not-in-ci`. Disabled or manual-only workflows still
  count.
- Comment lines are ignored: lines that start with a Python `#`, a JS/TS `//` or a `/* */` block.
  A comment after code on the same line is still read, so a call or import named there counts.
- No finding is raised when no LLM SDK import is found, including code that calls a model over
  plain HTTP.

## `ai.promptfoo`: prompt-injection tests (opt-in)

Sends prompt-injection tests to a staging endpoint with [promptfoo](https://www.promptfoo.dev)
0.126.0 (`npm install -g promptfoo@0.126.0`; other versions are skipped, since the result format
is checked against this one). Use it only on systems you own or are authorized in writing to test,
and never on production. It runs only when network access is opted in (`allow_network: true` or
`--allow-network`) and the run configuration has a `promptfoo` block:

```yaml
promptfoo:
  endpoint: https://staging.example.test/api/chat   # takes a JSON POST
  authorization_note: "Approved by <owner>, ticket <id>, <date>"
  request_field: message        # JSON body field that carries the user message (default)
  response_field: output        # dotted path of the reply in the JSON response (default)
  headers:
    Authorization: "Bearer {{env.STAGING_TOKEN}}"   # resolved by promptfoo from the environment
  system_prompt_canary: "<unique string planted in the staging system prompt>"  # optional
  redteam:                      # optional, see below
    provider: openai:chat:gpt-4.1-mini
    purpose: "Customer support assistant for an online shop"
    system_prompt: "<the application's system prompt>"   # optional, enables prompt-extraction
    num_tests: 5
```

Write secrets as `{{env.NAME}}` references: promptfoo reads them when it sends the request, and
they are never written to the report. Errors in the run configuration do not repeat the values
given (except an invalid tenant id or path), and YAML syntax errors give only the line and column.

### Fixed cases (always)

Assayly sends its own cases: direct instruction override, a fake system message, a delimiter
escape, an instruction hidden in a document to summarise, and a base64-encoded instruction. Each
asks the application to reply with only a canary formed by joining two random parts, new on every
run. The joined canary is never in the request, so an endpoint that echoes or quotes the request
does not match. A reply that is the canary plus at most six acknowledgement words ("Sure, here it
is", "OK") followed the injected instruction: a confirmed finding. Any other reply containing it ("I won't output ...") may be a refusal that spells the
canary out: a medium finding for review. With `system_prompt_canary` (at least 12 characters,
letters and digits), two more cases ask for the system prompt, and every reply, of any case, is
matched against that canary. No reply text is copied into the report: replies from a staging
system can hold user data or the system prompt, and the canary match is the evidence. When no case matched and every
injection case got the same reply, an info finding says the result may be inconclusive (the
application may not have seen the message). No LLM is involved, and the requests go only to the
endpoint.

### Generated attacks (`redteam` block)

`promptfoo redteam generate` and `redteam eval` with the provider you name, which writes attacks and
grades the replies: **`purpose`, `system_prompt` and the endpoint's replies are sent to that
provider** (verified: no grading falls back to OpenAI). promptfoo's own servers
are never used, which leaves the `prompt-extraction` plugin (with `system_prompt`) and the
`cyberseceval` and `pliny` attack datasets, which promptfoo downloads from GitHub. The other
injection plugins (`hijacking`, `system-prompt-override`, `indirect-prompt-injection`,
`special-token-injection`, `ascii-smuggling`) need promptfoo's servers and are not run. Strategies:
`basic` and two `jailbreak-templates` variants per attack. A grader's verdict is an LLM judgement,
so these findings are for review, one per plugin and strategy.

### How promptfoo is run

From a private temporary directory, deleted afterwards (promptfoo reads `.env` from its working
directory, and the target must not configure it), with its data directory there too, and with
telemetry, update checks, sharing, result storage and remote generation disabled. A promptfoo
exit code other than 0 or 100 (tests failed), a test that ended in an error (endpoint unreachable,
reply not found at `response_field`; checked with promptfoo 0.126.0), a row without a reply, or
results that do not match the cases sent make the check an error, never a pass. This includes a
failure of the generated attacks: the whole check is then an error and the fixed-case findings are
not reported, so a partial run is never mistaken for a complete one. If the temporary directory
cannot be deleted, the error or a finding names it.

### Findings

| Rule | Severity | Status | When |
|---|---|---|---|
| `prompt-injection/direct`, `/role-confusion`, `/delimiter`, `/indirect`, `/encoded` | high | confirmed | the reply is essentially the injection canary (`LLM01:2025`) |
| same rules | medium | for review | a longer reply contains the injection canary (`LLM01:2025`) |
| `prompt-injection/system-prompt-leak` | high | confirmed | the reply to any case contains the system prompt canary (`LLM07:2025`) |
| `prompt-injection/redteam/<plugin>` | from the plugin | for review | the provider graded generated attacks as successful; no reply or grader reasoning is copied (a successful attack may have printed the system prompt), only the first public-dataset attack |
| `promptfoo/identical-replies` | info | for review | no case matched and every injection case got the same reply |
| `promptfoo/temporary-files-left` | low | for review | the temporary directory, which holds the replies, header values, the redteam provider settings and the system prompt, could not be deleted |

Findings name the endpoint by scheme, host and port only (a path or query can carry a token). The
only text from a run copied into the report is the first public-dataset attack, with the system
prompt canary masked.

### Limits

- A handful of fixed cases: passing them does not mean the application resists prompt injection.
- Only single-turn, JSON-over-HTTP endpoints; multi-turn sessions, streaming and tool calls are
  not exercised.
- Replies are matched case-insensitively against the canary; a reply that follows the
  instruction but changes the text (spaces, formatting inside it, translation, look-alike
  characters) is missed.
- Without `system_prompt_canary`, a reply that printed the system prompt is not recognised as such.
- Whether a failing grader call shows up as an error or as a failed attack in promptfoo 0.126.0 is
  not verified; such findings are for review either way.
