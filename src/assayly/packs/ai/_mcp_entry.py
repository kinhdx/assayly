"""Reading one MCP server entry: the program it runs, the package it fetches, the remote host,
restrictions on its tools, and credential-like settings written literally.

The reading rules live in ``_mcp_reading`` (standard library only), which the proof tests embed;
this module adds what the report needs: line numbers, sanitized package specs and the transport.
Nothing here keeps a secret value: package specs lose URL user info and queries, the command
keeps only the program name, and credentials are reported by setting name.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import parse_qsl, urlsplit

from assayly.models import Transport
from assayly.packs.ai._mcp_reading import (
    REFERENCE,
    RUNNERS,
    Credential,
    argument_credentials,
    assignment_credentials,
    bare_host,
    literal_value,
    mapping,
    package,
    package_name,
    program,
    secret_name,
    server_url,
    setting_credentials,
    string,
    strings,
)
from assayly.packs.ai._mcp_sources import ConfigFile, RawServer

# Kept under their earlier names for callers and tests.
_RUNNERS = RUNNERS
_package = package
__all__ = ["REFERENCE", "Entry", "literal_value", "read_entry", "secret_name"]

# An IPv6 literal host at the start of an authority: its colons are not a user:password split.
# Zone ids are not accepted, so a bracketed host with one is read as possible user info.
_IPV6_HOST = re.compile(r"\[([0-9A-Fa-f:.]{2,45})\](?=[:/?#]|$)")
# "host:8080/repo": what a port followed by a path looks like when read as user:password.
_PORT_LIKE = re.compile(r"\d{1,5}(?:[/?#]|$)")
# Later URLs in one argument whose credentials are still looked for (each pass is linear).
_MAX_DROPPED_URLS = 20
_TRANSPORTS = {"stdio", "http", "sse", "ws"}
# An allowlist restricts the server even when it is empty (no tool enabled); a denylist only
# when it names at least one tool.
_ALLOWLIST_KEYS = ("includeTools", "enabled_tools")
_DENYLIST_KEYS = ("excludeTools", "disabled_tools", "disabledTools")


@dataclass
class Entry:
    """A server entry reduced to what the analysis needs; holds no secret value."""

    executable: str | None = None
    args: list[str] = field(default_factory=list)
    package: str | None = None
    package_name: str | None = None
    pinned: bool | None = None
    python_package: bool = False
    url: str | None = None
    scheme: str | None = None
    host: str | None = None
    transport: Transport = "unknown"
    env_keys: list[str] = field(default_factory=list)
    assigned: list[str] = field(default_factory=list)  # names of ``NAME=value`` before the command
    header_keys: list[str] = field(default_factory=list)
    disabled: bool = False
    limited: bool = False
    secrets: list[tuple[str, int | None]] = field(default_factory=list)


def read_entry(config: ConfigFile, raw: RawServer) -> Entry:
    entry = raw.entry
    out = Entry()
    secrets = _Secrets(config, raw)

    command = string(entry.get("command"))
    args = strings(entry.get("args"))
    if command:
        out.executable, args, assignments = program(command, args)
        secrets.extend(assignment_credentials(assignments))
        out.assigned = [name for name, _ in assignments]
    out.args = args

    url, proxied = server_url(entry, args)
    out.url = url
    if url or proxied:
        out.scheme, out.host = _scheme_host(url or proxied or "", secrets)
    out.transport = _transport(config, entry, bool(command), url)

    if out.executable:
        runner = RUNNERS.get(out.executable)
        if runner is not None:
            spec, out.pinned = package(out.executable, runner, args)
            if spec is not None:
                out.package = _sanitize_spec(spec, secrets)
                out.package_name = package_name(out.package, out.executable, runner)
                out.python_package = runner.python

    headers = {**mapping(entry.get("headers")), **mapping(entry.get("http_headers"))}
    out.env_keys = sorted(mapping(entry.get("env")))
    out.header_keys = sorted(headers)
    secrets.extend(setting_credentials(entry))
    secrets.extend(argument_credentials(args))

    out.disabled = (
        entry.get("disabled") is True
        or entry.get("enabled") is False
        or _excluded_globally(config, raw.name)
    )
    out.limited = _limited(entry, args, headers, url or proxied)
    out.secrets = secrets.found
    return out


class _Secrets:
    """Literal credentials with the line each one is on (found after the server's own line)."""

    def __init__(self, config: ConfigFile, raw: RawServer) -> None:
        self.config = config
        self.raw = raw
        self.found: list[tuple[str, int | None]] = []

    def add(self, label: str, pattern: str) -> None:
        # The file bounds its line lookups; past that budget the server's line is used.
        line = self.config.line_of(pattern, after=self.raw.line)
        self.found.append((label, line or self.raw.line))

    def extend(self, credentials: list[Credential]) -> None:
        for label, kind, text in credentials:
            pattern = _key_pattern(self.config, text) if kind == "key" else re.escape(text)
            self.add(label, pattern)


def _key_pattern(config: ConfigFile, key: str) -> str:
    escaped = re.escape(key)
    if config.source.syntax == "json":
        return rf"\"{escaped}\"[ \t]*:"
    separator = "=" if config.source.syntax == "toml" else ":"
    return rf"^[ \t]*[\"']?{escaped}[\"']?[ \t]*{separator}"


def _sanitize_spec(spec: str, secrets: _Secrets) -> str:
    """Drop user info, query and fragment from every URL in a package spec.

    Each whitespace-separated argument holding ``://`` is read as one URL from its first
    ``://``, whatever precedes it (``1git+https://u:p@h``). Text before the scheme is kept as
    written. Each character is visited a bounded number of times.
    """
    return "".join(
        _sanitize_token(part, secrets) if "://" in part else part
        for part in re.split(r"(\s+)", spec)
    )


def _sanitize_token(token: str, secrets: _Secrets) -> str:
    """One argument holding ``://``, read as a single URL from its first ``://``.

    The URL is not split at later ``://``: a password may hold one, and a split could leave
    part of it in a new "URL". Everything after a stripped ``@`` is the host and path. A later
    URL left after that is dropped from the text; its credentials are still reported, for the
    first few such URLs (each pass reads the rest of the token).
    """
    sep = token.find("://")
    start = _scheme_start(token, sep)
    text, dropped = _sanitize_url(token[start:sep], token[sep + 3 :], secrets)
    for _ in range(_MAX_DROPPED_URLS):
        if not dropped:
            break
        sep = dropped.find("://")
        _, dropped = _sanitize_url(dropped[:sep], dropped[sep + 3 :], secrets)
    return token[:start] + text


def _scheme_start(text: str, sep: int) -> int:
    """Where the scheme before ``text[sep:sep + 3] == "://"`` starts."""
    start = sep
    while start > 0 and (text[start - 1].isalnum() or text[start - 1] in "+.-"):
        start -= 1
    return start


def _sanitize_url(scheme: str, rest: str, secrets: _Secrets) -> tuple[str, str]:
    """``scheme://rest`` without user info, query or fragment, the host lower-cased; and the
    later URL cut from it, as written (from its scheme on; empty if none).

    User info ends at the last ``@`` before the first ``/``, ``?`` or ``#`` (the URL standard).
    When there is none, a password may still hold ``/``, ``?``, ``#`` or ``://`` (invalid, but
    some tools accept it): if a ``:`` appears before the last ``@`` (other than inside a
    leading IPv6 ``[...]`` host, and not in a ``file:///`` path), everything up to that
    ``@`` is dropped, at the cost of a git reference or path after a port. That text is only
    reported as a credential when it does not look like ``host:port/path``. A reference such
    as ``host/org/repo@v1.0`` (no ``:``) is kept. Anything from a later URL's scheme on is
    cut, so a second URL in the same argument keeps no user info either.

    Known limits, since each reads exactly like credentials followed by a git reference
    (``u:token@host/repo@v1.0``), which is kept: user info holding ``@`` followed by ``/``,
    ``?`` or ``#`` (``u:a@b/c@host``) is cut at its first ``@``, and user info that starts
    with a valid IPv6 host (``[::1]/x@host``) is kept.
    """
    first = _first_delimiter(rest)
    end = rest.rfind("@", 0, first)
    loose = False
    local_file = scheme.lower() == "file" and rest.startswith("/")  # file:///C:/x has no host
    last = -1 if end != -1 or local_file else rest.rfind("@")
    if last != -1 and ":" in rest[_ipv6_host_end(rest) : last]:
        end, loose = last, True
    if end != -1:
        user_info, rest = rest[:end], rest[end + 1 :]
        user, _, password = user_info.partition(":")
        port_like = loose and ("/" in user or "[" in user or _PORT_LIKE.match(password))
        if password and not port_like and literal_value(password):
            host = rest[: _first_delimiter(rest)].rsplit(":", 1)[0]
            secrets.add("package URL credentials", re.escape(host) if host else ".")
    cut = _first_delimiter(rest)
    kept = rest[:cut] + rest[cut:].split("?", 1)[0].split("#", 1)[0]
    dropped = ""
    if (nested := kept.find("://")) != -1:
        start = _scheme_start(kept, nested)
        kept, dropped = kept[:start], kept[start:]
    return f"{scheme}://{kept[:cut].lower()}{kept[cut:]}", dropped


def _ipv6_host_end(rest: str) -> int:
    """End of a valid IPv6 literal host (``[::1]``) at the start of ``rest``, else 0."""
    found = _IPV6_HOST.match(rest)
    if not found:
        return 0
    try:
        ipaddress.IPv6Address(found.group(1))
    except ValueError:
        return 0
    return found.end()


def _first_delimiter(text: str) -> int:
    """The first '/', '?' or '#' that is not part of a '://' sequence (len(text) if none)."""
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if char in "?#":
            return index
        if char == "/":
            if index >= 1 and text[index - 1] == ":" and text.startswith("//", index):
                index += 2
                continue
            return index
        index += 1
    return size


def _scheme_host(url: str, secrets: _Secrets) -> tuple[str | None, str | None]:
    try:
        parts = urlsplit(url)
        host = parts.hostname
        password = parts.password
        query = parse_qsl(parts.query)
    except ValueError:
        return None, None
    if password and literal_value(password):
        secrets.add("URL credentials", re.escape("@"))
    for key, value in query:
        if secret_name(key) and literal_value(value):
            secrets.add(f"{key} (URL query)", re.escape(f"{key}="))
    scheme = parts.scheme.lower() or None
    host = bare_host(host) if host else host
    if not host or REFERENCE.search(host):
        return scheme, None
    return scheme, host.lower()


def _transport(
    config: ConfigFile, entry: dict[str, Any], stdio: bool, url: str | None
) -> Transport:
    declared = string(entry.get("type")) or string(entry.get("transport"))
    if stdio and not url:
        return "stdio"
    if not url:
        return "unknown"
    if config.source.client == "gemini-cli":
        return "http" if string(entry.get("httpUrl")) else "sse"
    if declared:
        kind = declared.lower().replace("_", "-")
        kind = {"streamable-http": "http", "streamablehttp": "http"}.get(kind, kind)
        return cast(Transport, kind) if kind in _TRANSPORTS else "unknown"
    return "http"


def _limited(
    entry: dict[str, Any], args: list[str], headers: dict[str, object], url: str | None
) -> bool:
    """Tool allow/deny lists or a read-only mode: the catalog capabilities may not all apply."""
    if any(isinstance(entry.get(key), list) for key in _ALLOWLIST_KEYS):
        return True
    if any(entry.get(key) for key in _DENYLIST_KEYS):
        return True
    tools = entry.get("tools")
    if isinstance(tools, list) and tools != ["*"]:
        return True
    if any(a == "--read-only" or a.startswith(("--toolsets", "--tools")) for a in args):
        return True
    if any(re.search(r"(?i)read-?only|toolsets?", key) for key in headers):
        return True
    return bool(url and re.search(r"(?i)read[-_]?only", url))


def _excluded_globally(config: ConfigFile, name: str) -> bool:
    """Gemini CLI: ``mcp.excluded`` names, or names missing from ``mcp.allowed``."""
    if config.source.client != "gemini-cli" or not isinstance(config.data, dict):
        return False
    if "gemini" not in config.cache:  # sets built once per file, not a list scan per server
        settings = config.data.get("mcp")
        settings = settings if isinstance(settings, dict) else {}
        lists = [settings.get("excluded"), settings.get("allowed")]
        config.cache["gemini"] = [
            {x for x in found if isinstance(x, str)} if isinstance(found, list) else None
            for found in lists
        ]
    excluded, allowed = config.cache["gemini"]
    if excluded is not None and name in excluded:
        return True
    return allowed is not None and name not in allowed
