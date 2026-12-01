# AI-system pack

Checks that read the configuration of an AI system from local files only. They start no server,
run no job, resolve no variable and send nothing anywhere. They run on every target and find nothing when the
files are absent.

## `ai.mcp-config`: MCP connector permissions

### Files read

Only project-level files inside the target are read; user-level files (home directory) are out of
scope. Formats were checked against vendor documentation on 2026-11-30.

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
| `mcp-toxic-flow` | confirmed | high | the enabled servers of one file together read private data, ingest untrusted content and send data out (one server can cover all three, for example GitHub, or fetch, which also reaches internal URLs) |
| `mcp-toxic-flow` | review | high | the path needs a server with tool allow/deny lists or a read-only mode (`includeTools` or `enabled_tools`, even when empty; a non-empty `excludeTools`, `disabled_tools` or `disabledTools`; `tools`, `--read-only`, `--toolsets`, `--tools`, a read-only URL or header), or a server not in the catalog |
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

## `ai.automations`: scheduled jobs, frequency and model cost

### Files read

Formats were checked against vendor documentation on 2026-12-01.

| Scheduler | File | Schedule | Time zone | What runs |
|---|---|---|---|---|
| GitHub Actions | `.github/workflows/*.yml`, `*.yaml` | `on.schedule[].cron` | `on.schedule[].timezone`; an entry without one runs in UTC | job ids; `run` steps (from their `working-directory`), local actions and local reusable workflows are followed |
| Vercel | `vercel.json` | `crons[].schedule`; `schedules.<name>.schedule` | `schedules.<name>.timezone` (crons: UTC) | the route (`path` without its query; a path that is not a local route is not shown), `function` or `topic` |
| Cloudflare Workers | `wrangler.toml`, `wrangler.json`, `wrangler.jsonc` | `triggers.crons`, `env.<name>.triggers.crons` (one job per environment; an environment without `triggers` or `main` inherits the top-level ones) | UTC | `main`; the environment's own settings are searched too (`vars` are not inherited) |
| Kubernetes | any `*.yaml`, `*.yml` with a `batch/*` `CronJob` | `spec.schedule`; a job with `spec.suspend: true` is listed as suspended, with no frequency, cost or findings | `spec.timeZone` | container images without their registry host; `command`/`args` are followed |
| crontab | `crontab`, `*.cron`, `*.crontab`, files without a dot in their name in a `cron.d` directory | five fields or a macro (a leading `-` is ignored); files in `cron.d` and `etc/crontab` have a user field | `CRON_TZ=` lines (`TZ=` only sets the job's environment) | the program and its script |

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

When day of month and day of week are both restricted, either matches. A field starting with
`*`, such as `*/2`, counts as unrestricted in Vixie cron (crontab, GitHub, Cloudflare) but as a
restriction in Kubernetes (robfig/cron), except `*/1`. `@every` is counted from midnight and must divide 24 hours evenly in whole minutes (or be whole days);
Kubernetes counts it from when the controller starts, so its clock times are approximate.
Expressions longer than 256 characters are reported as unreadable, as are YAML files whose
aliases expand to more than twice the file size. A Kubernetes document that cannot be built is
skipped; the other documents of the file are still read. Crontab lines that do not start with a
digit, `*` or `@` are skipped unless they set a variable. Templated YAML (Helm charts) is skipped.
At most 1,000 jobs per run and 50 distinct schedules per job are analysed, and the frequency
work of one run is bounded; what is left over is reported as not analysed.

### Automation inventory

`findings.json` holds an inventory of kind `automations`: one row per job with its id
(`<file>#<name>`; a crontab line is named `line N`), scheduler, file and line, schedules, time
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
tried by their trailing components), Vercel route files and Worker entry files, plus files these
import by relative path, one level deep. The price table
`src/assayly/packs/ai/data/models.yaml` lists Anthropic, OpenAI and Gemini model ids with their list
prices (USD per million tokens, standard tier, shortest context tier), a tier (`frontier`, `mid`,
`small`; this project's grouping) and the date the prices were read. Ids match whole names, ignoring
case, with an optional dated snapshot suffix, and are reported as written in the table. Short ids
that are also common words (`o3`) count only after a model key (`model="o3"`, `--model o3`,
`OPENAI_MODEL=o3`). For crontab entries, only variables that the command or its scripts mention are
used. `gemini-2.5-pro` and `gemini-2.5-flash` are priced as the models Google serves them with
since 2026-12-01.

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
| `automation-overlap` | low | jobs run the same work (GitHub: identical `jobs`, including step order, matrices, inputs, `env` and working directories, and the same workflow `env` and `defaults`; Vercel: the same project directory, request method and path including its query, or function; Kubernetes: the same namespace (or, without one, the same directory) and an identical `jobTemplate`; crontab: the same directory, entry text as written with standard input, user (system crontabs) and the variables it uses) and fire at the same minute, comparing only schedules declared in the same time zone (GitHub entries without one run in UTC). One finding per group of such jobs, naming up to 20 |
| `automation-frequent-schedule` | low | two runs can be less than five minutes apart |
| `automation-model-unknown` | low | the job references an LLM API (SDK, endpoint, agent action, API key name) but no known model id was found |
| `automation-overlap-incomplete` | low | more than 1,000 distinct pairs of schedules ran the same work, or the run's analysis budget was spent; the rest were not compared |
| `automation-schedule-unreadable` | low | a schedule expression cannot be parsed |
| `automation-config-unreadable` | low | a workflow, `vercel.json` or wrangler file cannot be parsed or has an unexpected shape, a scheduler file is not readable UTF-8 text or is over 1 MB (other YAML files are skipped silently, since any of them could hold a CronJob), or the job limit was reached |

LLM-related findings are classified `LLM10:2025` (unbounded consumption).

### Limits

- The price table is a snapshot: prices and model retirements change within weeks. Its `version`
  is in the inventory (`pricing_version`).
- A model chosen through a variable, a default inside an action or a hosted prompt is not seen;
  such jobs get `automation-model-unknown` when an LLM API is referenced.
- Only relative imports one level deep are followed; packages and deeper imports are not.
- Other schedulers (Render `render.yaml`, Netlify scheduled functions, Supabase `pg_cron`, Railway
  `cronSchedule`) are not read yet.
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
