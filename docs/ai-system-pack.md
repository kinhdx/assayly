# AI-system pack

Checks that read the configuration of an AI system from local files only. They start no server,
resolve no variable and send nothing anywhere. They run on every target and find nothing when the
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
