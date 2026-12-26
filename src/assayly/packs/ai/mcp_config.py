"""MCP connector permission matrix and risky connector configuration, read from local files.

Every MCP server declared in a project-level client configuration is listed in a connector
inventory, with the capabilities the shipped catalog records for it. Findings:

- toxic flow: one configuration file whose servers together read private data, ingest content
  that outsiders can author, and send data out: a prompt injection in the untrusted content can
  make the agent leak the private data;
- a package run without a fixed version (``npx -y pkg``), or an archived, unmaintained package;
- a credential written literally in ``env``, headers, arguments or URLs (the value is never
  stored);
- a remote server reached over plain HTTP;
- settings that skip confirmations (Gemini CLI ``trust``) or run a command when the
  configuration loads (``headersHelper``, ``http_headers_helper``);
- a server that can execute code (needs review).

No server is started and no variable is resolved.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from importlib.resources import files
from typing import ClassVar

import yaml

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import (
    Capability,
    Connector,
    ConnectorInventory,
    Evidence,
    Finding,
    Location,
    Severity,
    ToolInfo,
)
from assayly.packs.ai._mcp_entry import Entry, read_entry
from assayly.packs.ai._mcp_guard import Guard
from assayly.packs.ai._mcp_reading import LOCAL_HOSTS
from assayly.packs.ai._mcp_sources import (
    ConfigFile,
    RawServer,
    find_config_files,
    read_config,
)
from assayly.packs.app._tools import cwe
from assayly.taxonomies import asi, llm

TOOL = ToolInfo(name="assayly", version=__version__)

_LOCAL_HOSTS = LOCAL_HOSTS


def normalize_package(name: str) -> str:
    """Lower case, with runs of ``-``, ``_`` and ``.`` as one ``-`` (PyPI name rules)."""
    return re.sub(r"[-_.]+", "-", name.lower())


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    capabilities: tuple[Capability, ...]
    archived: frozenset[str]
    guards: tuple[Guard, ...] = ()

    def capabilities_of(self, entry: Entry) -> tuple[list[Capability], dict[Capability, str]]:
        """The capabilities, less those the configured release refuses by default.

        Also those it may refuse, with the first release that does: the configuration does not
        settle which release runs.
        """
        if not entry.python_package:
            return list(self.capabilities), {}
        names = [*entry.env_keys, *entry.assigned]
        state = {g: g.holds(entry.package, entry.args, names) for g in self.guards}
        off = {g.capability for g, holds in state.items() if holds}
        unsettled = {g.capability: g.since for g, holds in state.items() if holds is None}
        return [c for c in self.capabilities if c not in off], unsettled


@dataclass(frozen=True)
class Catalog:
    version: str
    packages: dict[str, CatalogEntry]  # npm names, lower case
    python_packages: dict[str, CatalogEntry]  # normalised PyPI names
    hosts: dict[str, CatalogEntry]
    images: dict[str, CatalogEntry]


def load_catalog() -> Catalog:
    data = yaml.safe_load(
        (files("assayly.packs.ai") / "data" / "mcp-servers.yaml").read_text(encoding="utf-8")
    )
    packages: dict[str, CatalogEntry] = {}
    python_packages: dict[str, CatalogEntry] = {}
    hosts: dict[str, CatalogEntry] = {}
    images: dict[str, CatalogEntry] = {}
    for item in data["servers"]:
        archived = item.get("archived_packages", [])
        entry = CatalogEntry(
            id=item["id"],
            capabilities=tuple(Capability(c) for c in item.get("capabilities", [])),
            archived=frozenset(
                [n.lower() for n in archived] + [normalize_package(n) for n in archived]
            ),
            guards=tuple(
                Guard(Capability(g["capability"]), str(g["since"]), tuple(g["unless_args"]))
                for g in item.get("guards", [])
            ),
        )
        for name in item.get("packages", []):
            packages[name.lower()] = entry
        for name in item.get("python_packages", []):
            python_packages[normalize_package(name)] = entry
        for host in item.get("hosts", []):
            hosts[host.lower()] = entry
        for image in item.get("images", []):
            images[image.lower()] = entry
    return Catalog(str(data["version"]), packages, python_packages, hosts, images)


@dataclass
class Server:
    """A server entry with its catalog match; holds no secret value."""

    raw: RawServer
    config: ConfigFile
    entry: Entry
    connector: Connector
    archived: bool = False
    # Capabilities the release that runs may have given up, and the first release that did.
    unsettled: dict[Capability, str] = field(default_factory=dict)


class McpConfigCheck(Check):
    id = "ai.mcp-config"
    report_rules, report_covers = declared_rules("assayly.packs.ai", id)
    title = "MCP connector permissions"
    description: ClassVar[str] = (
        "Lists the MCP servers of project-level client configurations with their capabilities, "
        "and reports toxic flows, unpinned or archived packages, literal credentials, plain-HTTP "
        "servers and settings that skip confirmations."
    )
    reports_inputs: ClassVar[bool] = True

    def __init__(self, catalog: Catalog | None = None) -> None:
        self._catalog = catalog

    def run(self, ctx: CheckContext) -> list[Finding]:
        catalog = self._catalog or load_catalog()
        findings: list[Finding] = []
        connectors: list[Connector] = []
        for config in find_config_files(ctx.target):
            ctx.note_input(config.rel)
            read_config(config)
            if config.error is not None:
                findings.append(_unreadable(ctx, config))
                continue
            servers = [_server(config, raw, catalog) for raw in config.servers]
            connectors.extend(server.connector for server in servers)
            for server in servers:
                findings.extend(_server_findings(ctx, server))
            enabled = [s for s in servers if not s.connector.disabled]
            findings.extend(_toxic_flow(ctx, config, enabled))
        ctx.add_inventory(
            ConnectorInventory(
                tenant_id=ctx.tenant_id,
                run_id=ctx.run_id,
                check_id=ctx.check_id,
                catalog_version=catalog.version,
                connectors=connectors,
            )
        )
        return findings


def _server(config: ConfigFile, raw: RawServer, catalog: Catalog) -> Server:
    entry = read_entry(config, raw)
    match = None
    name = None
    if entry.package_name:
        # PyPI treats "-", "_" and "." alike; npm names are matched as written.
        name = (
            normalize_package(entry.package_name)
            if entry.python_package
            else entry.package_name.lower()
        )
    if name:
        table = catalog.python_packages if entry.python_package else catalog.packages
        match = table.get(name)
        if match is None and entry.executable == "docker":
            match = catalog.images.get(entry.package_name.lower())  # type: ignore[union-attr]
    if match is None and entry.host:
        match = catalog.hosts.get(entry.host)
    capabilities, unsettled = match.capabilities_of(entry) if match else ([], {})
    connector = Connector(
        client=config.source.client,
        name=raw.name,
        config=Location(path=config.rel, start_line=raw.line, end_line=raw.line),
        transport=entry.transport,
        command=entry.executable,
        package=entry.package,
        pinned=entry.pinned,
        url_host=entry.host,
        env_keys=entry.env_keys,
        header_keys=entry.header_keys,
        disabled=entry.disabled,
        limited=entry.limited,
        catalog_id=match.id if match else None,
        capabilities=capabilities,
    )
    return Server(
        raw=raw,
        config=config,
        entry=entry,
        connector=connector,
        archived=bool(match and name and name in match.archived),
        unsettled=unsettled,
    )


# --- findings -------------------------------------------------------------------------------


def _where(server: Server, line: int | None = None) -> Location:
    number = line or server.raw.line
    return Location(path=server.config.rel, start_line=number, end_line=number)


def _server_findings(ctx: CheckContext, server: Server) -> list[Finding]:
    found: list[Finding] = []
    connector = server.connector
    label = f"MCP server {connector.name!r} in {connector.config.path}"
    here = _where(server)

    for key, line in server.entry.secrets:
        location = _where(server, line)
        finding = ctx.finding(
            rule_id="mcp-literal-credential",
            title="Credential written in an MCP configuration",
            message=f"{label} sets {key!r} to a literal value. The file is part of the "
            "project, so anyone who can read the project files has the credential.",
            severity=Severity.HIGH,
            tool=TOOL,
            locations=[location],
            evidence=[
                ctx.evidence(
                    "Credential-like setting with a literal value (value not stored).",
                    location=location,
                    snippet=f"{key}: [redacted]",
                )
            ],
            classifications=[cwe(798), llm(2), asi(3)],
            remediation="Reference an environment variable or input instead of the value "
            "(for example `${env:NAME}` or `${NAME}`, depending on the client), and rotate "
            "the credential.",
        )
        # Labels such as "URL credentials" or "X (URL query)" are not setting names.
        plain_key = " (" not in key and not key.endswith("URL credentials")
        found.append(
            _proved(ctx, finding, server, "mcp_credential_reference", key=key, when=plain_key)
        )

    if connector.package and connector.pinned is False:
        if server.entry.executable == "docker":
            kind = "docker"
        else:
            kind = "python" if server.entry.python_package else "npm"
        finding = ctx.finding(
            rule_id="mcp-unpinned-package",
            title="MCP server package without a fixed version",
            message=f"{label} runs {connector.package!r} through {connector.command} without "
            "an exact version, so every start may fetch a different release.",
            severity=Severity.MEDIUM,
            tool=TOOL,
            locations=[here],
            evidence=[ctx.evidence("Package spec", location=here, snippet=connector.package)],
            classifications=[cwe(829), llm(3), asi(4)],
            remediation="Pin an exact version (for example `pkg@1.2.3`, `pkg==1.2.3`, or an "
            "image digest) and update it deliberately.",
        )
        found.append(
            _proved(
                ctx,
                finding,
                server,
                "mcp_package_pinned",
                package=server.entry.package_name,
                kind=kind,
                when=server.entry.package_name is not None,
            )
        )

    if server.archived:
        found.append(_archived(ctx, server))

    if (
        server.entry.scheme == "http"
        and connector.url_host
        and connector.url_host not in _LOCAL_HOSTS
    ):
        finding = ctx.finding(
            rule_id="mcp-plain-http",
            title="Remote MCP server over plain HTTP",
            message=f"{label} connects to {connector.url_host} without TLS; requests, "
            "credentials and tool results can be read or changed in transit.",
            severity=Severity.MEDIUM,
            tool=TOOL,
            locations=[here],
            evidence=[
                ctx.evidence(
                    "Server URL scheme and host",
                    location=here,
                    snippet=f"http://{connector.url_host}",
                )
            ],
            classifications=[cwe(319), asi(7)],
            remediation="Use an https:// URL.",
        )
        found.append(_proved(ctx, finding, server, "mcp_url_https", host=connector.url_host))

    entry = server.raw.entry
    if connector.client == "gemini-cli" and entry.get("trust") is True:
        location = _where(server, server.config.line_of(r"\"trust\"[ \t]*:", after=server.raw.line))
        finding = ctx.finding(
            rule_id="mcp-confirmations-skipped",
            title="MCP server trusted without confirmations",
            message=f"{label} sets `trust: true`, so Gemini CLI calls its tools without "
            "asking for confirmation.",
            severity=Severity.MEDIUM,
            tool=TOOL,
            locations=[location],
            evidence=[ctx.evidence("Setting", location=location, snippet="trust: true")],
            classifications=[llm(6), asi(2)],
            remediation="Remove `trust`, or limit the server with `includeTools` to tools "
            "that cannot change data or send it out.",
        )
        found.append(_proved(ctx, finding, server, "mcp_trust_removed"))

    for helper in ("headersHelper", "http_headers_helper"):
        value = entry.get(helper)
        if isinstance(value, str) and value.strip():
            location = _where(
                server, server.config.line_of(re.escape(helper), after=server.raw.line)
            )
            found.append(
                ctx.finding(
                    rule_id="mcp-command-on-load",
                    title="MCP configuration runs a command",
                    message=f"{label} sets `{helper}`, a command the client runs to build request "
                    "headers. Review what it runs: anyone who can change this file can run "
                    "commands on the machines that load it.",
                    severity=Severity.MEDIUM,
                    tool=TOOL,
                    locations=[location],
                    classifications=[cwe(78), asi(5)],
                    remediation="Keep header helpers in user-level configuration, not in a "
                    "committed project file.",
                )
            )

    if Capability.EXECUTES in connector.capabilities and not connector.disabled:
        found.append(
            ctx.finding(
                rule_id="mcp-code-execution",
                title="MCP server can execute code",
                message=f"{label} ({connector.catalog_id}) offers tools that run code. A prompt "
                "injection reaching the agent can use them.",
                severity=Severity.MEDIUM,
                tool=TOOL,
                locations=[here],
                classifications=[llm(6), asi(5)],
                remediation="Disable the code-running tools, run the server in a sandbox, or "
                "require confirmation for those tools.",
            )
        )
    return found


def _proved(
    ctx: CheckContext,
    finding: Finding,
    server: Server,
    template: str,
    *,
    when: bool = True,
    **facts: object,
) -> Finding:
    """Attach a proof test, when the server can be found again with the standard library.

    YAML configurations (Continue) cannot be read without a YAML library, and list entries
    without a unique name cannot be told apart once the list changes: those get no proof test.
    """
    config = server.config
    if not when or config.source.syntax == "yaml":
        return finding
    servers = config.data.get(config.source.servers_key) if isinstance(config.data, dict) else None
    if isinstance(servers, list):
        if "name-counts" not in config.cache:  # counted once per file, not once per finding
            names = [s.get("name") for s in servers if isinstance(s, dict)]
            config.cache["name-counts"] = Counter(n for n in names if isinstance(n, str))
        named = config.cache["name-counts"][server.raw.name] == 1
    else:
        named = isinstance(servers, dict)
    if not named:
        return finding
    return ctx.add_proof(
        finding,
        template,
        file=config.rel,
        syntax=config.source.syntax,
        servers_key=config.source.servers_key,
        server=server.raw.name,
        **facts,
    )


def _archived(ctx: CheckContext, server: Server) -> Finding:
    connector = server.connector
    here = _where(server)
    return ctx.finding(
        rule_id="mcp-archived-package",
        title="Archived MCP server package",
        message=f"MCP server {connector.name!r} in {connector.config.path} runs "
        f"{server.entry.package_name!r}, which is archived and unmaintained: it receives no "
        "security fixes.",
        severity=Severity.MEDIUM,
        tool=TOOL,
        locations=[here],
        evidence=[ctx.evidence("Package", location=here, snippet=server.entry.package_name)],
        classifications=[cwe(1104), llm(3), asi(4)],
        remediation="Move to the maintained server (see the archive notice on the package).",
    )


_LEGS = (Capability.READS_PRIVATE, Capability.READS_UNTRUSTED, Capability.SENDS_OUTBOUND)
_LEG_TEXT = {
    Capability.READS_PRIVATE: "reads private data",
    Capability.READS_UNTRUSTED: "ingests content outsiders can write",
    Capability.SENDS_OUTBOUND: "can send data out",
}


def _toxic_flow(ctx: CheckContext, config: ConfigFile, servers: list[Server]) -> list[Finding]:
    """Private data + untrusted input + an outbound channel among the servers of one file.

    Confirmed only when catalog servers without tool restrictions cover all three; when servers
    with tool lists or a read-only mode, servers whose release is not settled, or servers not in
    the catalog are needed to complete the path, it is reported for review.
    """

    def providers(pool: list[Server]) -> dict[Capability, list[str]]:
        return {
            leg: [s.connector.name for s in pool if leg in s.connector.capabilities]
            for leg in _LEGS
        }

    known = providers(servers)
    if not any(known.values()):
        return []
    full = {
        leg: [
            s.connector.name
            for s in servers
            if leg in s.connector.capabilities
            and not s.connector.limited
            and leg not in s.unsettled
        ]
        for leg in _LEGS
    }
    unknown = [s.connector.name for s in servers if s.connector.catalog_id is None]
    location = Location(path=config.rel, start_line=1, end_line=1)
    summary = "; ".join(f"{_LEG_TEXT[leg]}: {', '.join(known[leg])}" for leg in _LEGS if known[leg])

    def flow(message: str, evidence: list[Evidence]) -> Finding:
        return ctx.finding(
            rule_id="mcp-toxic-flow",
            title="MCP servers combine private data, untrusted input and an outbound channel",
            message=message,
            severity=Severity.HIGH,
            tool=TOOL,
            locations=[location],
            evidence=evidence,
            classifications=[llm(1), llm(2), asi(1), asi(2)],
            remediation="Split these servers across separate agent configurations, make the "
            "outbound or untrusted-input server read-only, or require confirmation for tools "
            "that send data out.",
        )

    if all(full.values()):
        evidence = ctx.evidence(
            "Servers and the capabilities recorded in the catalog",
            location=location,
            snippet=summary,
        )
        return [
            flow(
                f"{config.rel} loads servers that together form a data-exfiltration path "
                f"({summary}). Content an outsider writes can instruct the agent to send the "
                "private data out.",
                [evidence],
            )
        ]
    if all(known.values()):
        needed = [
            (s, leg)
            for s in servers
            for leg in _LEGS
            if not full[leg] and leg in s.connector.capabilities
        ]
        reasons = []
        limited = dict.fromkeys(s.connector.name for s, _ in needed if s.connector.limited)
        if limited:
            reasons.append(
                f"Tool lists or a read-only mode on {', '.join(limited)} may remove the "
                "capabilities needed: check which tools stay enabled."
            )
        for s, leg in needed:
            if leg in s.unsettled:
                since = s.unsettled[leg]
                reasons.append(
                    f"{s.connector.name} {_LEG_TEXT[leg]} only in releases before {since}, and the "
                    "configuration does not settle which release runs (a runner may reuse an older "
                    f"one it has cached): require {since} or later."
                )
        return [
            flow(
                f"{config.rel} loads servers that may form a data-exfiltration path ({summary}). "
                + " ".join(reasons),
                [],
            )
        ]
    if unknown:
        missing = ", ".join(_LEG_TEXT[leg] for leg in _LEGS if not known[leg])
        return [
            flow(
                f"{config.rel} loads servers that cover part of a data-exfiltration path "
                f"({summary}); servers not in the catalog ({', '.join(unknown)}) may supply the "
                f"rest ({missing}).",
                [],
            )
        ]
    return []


def _unreadable(ctx: CheckContext, config: ConfigFile) -> Finding:
    location = Location(path=config.rel)
    return ctx.finding(
        rule_id="mcp-config-unreadable",
        title="MCP configuration could not be read",
        message=f"{config.rel} could not be parsed ({config.error}); its servers were not "
        "analysed.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[location],
        remediation="Fix the file syntax so the client and this check read the same servers.",
    )
