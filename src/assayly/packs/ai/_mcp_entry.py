"""Reading one MCP server entry: the program it runs, the package it fetches, the remote host,
restrictions on its tools, and credential-like settings written literally.

Nothing here keeps a secret value: package specs lose URL user info and queries, the command
keeps only the program name, and credentials are reported by setting name.
"""

from __future__ import annotations

import itertools
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import parse_qsl, urlsplit

from assayly.models import Transport
from assayly.packs.ai._mcp_sources import ConfigFile, RawServer, line_of

# A value that refers to a variable instead of holding the credential itself.
REFERENCE = re.compile(r"\$\{|\$[A-Za-z_]|%[A-Za-z_][A-Za-z0-9_]*%")
_PLACEHOLDER = re.compile(
    r"(?i)(^<.*>$|^\[.*\]$|^\*+$|x{4,}|\.\.\.$|\byour[-_ ]|[-_ ]here$|insert|replace|changeme|"
    r"change[-_ ]me|placeholder|example|dummy|redacted|^todo$)"
)
_NOT_LITERAL = re.compile(r"(?i)^(true|false|yes|no|on|off|null|none|-?\d+(\.\d+)?)$")
_PATH_LIKE = re.compile(r"(?i)^(\.{1,2}[\\/]|[\\/]|~|[a-z]:[\\/])|\.(json|pem|key|p12|txt|crt)$")
_AUTH_SCHEME = re.compile(r"(?i)^(bearer|basic|token)\s+")

# Words of a setting name that mark it as a credential, and words that mark a setting about a
# credential (its type, file, lifetime...) rather than the credential itself.
_SECRET_WORDS = {
    "token", "secret", "password", "passwd", "pwd", "apikey", "auth", "authorization", "bearer",
    "cookie", "credential", "credentials", "privatekey", "accesskey", "pat",
}  # fmt: skip
_SECRET_PAIRS = {("api", "key"), ("private", "key"), ("access", "key"), ("secret", "key")}
_DESCRIPTIVE_WORDS = {
    "type", "mode", "method", "url", "uri", "endpoint", "host", "header", "provider", "timeout",
    "ttl", "expiry", "expires", "enabled", "file", "path", "dir", "name", "user", "username",
    "id", "scope", "scopes", "max", "min", "limit", "count", "length", "size", "issuer",
    "audience", "domain", "region", "version", "env", "var",
}  # fmt: skip

_EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_PEP440_EXACT = re.compile(r"^[0-9][0-9A-Za-z.!+_-]*$")
_SCHEME_OR_PATH = re.compile(r"(?i)^(?:[a-z][a-z0-9+.-]*:|\.|/|~|[a-z]:[\\/]|\\)")
_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/:@-]*$")
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_HEADER_ARG = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.+)$")
# A URL runs to the next whitespace: quotes and apostrophes may appear in user info.
_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://\S+")
_TRANSPORTS = {"stdio", "http", "sse", "ws"}


@dataclass(frozen=True)
class Runner:
    subcommand: str | None
    switches: frozenset[str]  # flags without a value
    valued: frozenset[str]  # flags followed by a value
    package_flags: frozenset[str]  # flags whose value is the package
    python: bool = False


def _runner(
    subcommand: str | None, switches: str, valued: str, package: str, python: bool = False
) -> Runner:
    return Runner(
        subcommand,
        frozenset(switches.split()),
        frozenset(valued.split()),
        frozenset(package.split()),
        python,
    )


_RUNNERS = {
    "npx": _runner(
        None,
        "-y --yes -q --quiet --no --no-install --ignore-existing --prefer-offline "
        "--prefer-online --offline",
        "--registry --cache --node-options --prefix --userconfig -c --call --loglevel",
        "-p --package",
    ),
    "bunx": _runner(None, "-y --yes --bun --silent", "--registry", "-p --package"),
    "pnpm": _runner("dlx", "-s --silent --shell-mode", "--registry --reporter", "--package"),
    "yarn": _runner("dlx", "-q --quiet", "", "-p --package"),
    "uvx": _runner(
        None,
        "--isolated --offline -q --quiet -v --verbose -n --no-cache --refresh --native-tls "
        "--no-progress --managed-python --no-managed-python --no-python-downloads",
        "--with --with-editable --with-requirements --python -p --index --default-index "
        "--index-url --extra-index-url --cache-dir --prerelease --resolution --env-file "
        "--refresh-package --constraints -c --overrides --exclude-newer",
        "--from",
        python=True,
    ),
    "pipx": _runner(
        "run",
        "--verbose -v --quiet -q --no-cache --system-site-packages",
        "--python --pip-args --index-url",
        "--spec",
        python=True,
    ),
    "docker": _runner(
        "run",
        "-i -t -it -ti -d --rm --init --privileged --read-only --interactive --tty --detach -P "
        "--publish-all",
        "-e --env --env-file -v --volume --mount --name --network -p --publish -w --workdir -u "
        "--user --entrypoint --platform -l --label --add-host --cpus -m --memory --pull "
        "--cap-drop --cap-add --security-opt --restart --hostname -h --tmpfs --gpus --ulimit "
        "--shm-size --dns --log-driver --log-opt --ipc --pid --runtime --device --group-add "
        "--cidfile --stop-signal --stop-timeout",
        "",
    ),
}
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
    header_keys: list[str] = field(default_factory=list)
    disabled: bool = False
    limited: bool = False
    secrets: list[tuple[str, int | None]] = field(default_factory=list)


def read_entry(config: ConfigFile, raw: RawServer) -> Entry:
    entry = raw.entry
    out = Entry()
    secrets = _Secrets(config, raw)

    command = _string(entry.get("command"))
    args = _strings(entry.get("args"))
    if command:
        out.executable, args = _program(command, args, secrets)
    out.args = args

    out.url = _string(entry.get("httpUrl")) or _string(entry.get("url"))
    out.url = out.url or _string(entry.get("serverUrl"))
    # A local proxy such as mcp-remote names the remote server in its arguments.
    proxied = None if out.url else next((a for a in args if _is_http_url(a)), None)
    if out.url or proxied:
        out.scheme, out.host = _scheme_host(out.url or proxied or "", secrets)
    out.transport = _transport(config, entry, bool(command), out.url)

    if out.executable:
        runner = _RUNNERS.get(out.executable)
        if runner is not None:
            spec, out.pinned = _package(out.executable, runner, args)
            if spec is not None:
                out.package = _sanitize_spec(spec, secrets)
                out.package_name = _package_name(out.package, out.executable, runner)
                out.python_package = runner.python

    env = _mapping(entry.get("env"))
    headers = {**_mapping(entry.get("headers")), **_mapping(entry.get("http_headers"))}
    out.env_keys = sorted(env)
    out.header_keys = sorted(headers)
    for key, value in [*env.items(), *headers.items()]:
        secrets.check(key, value)
    for key in ("oauthClientSecret", "client_secret", "clientSecret"):
        secrets.check(key, entry.get(key))
    for nested in ("auth", "oauth"):
        for key, value in _mapping(entry.get(nested)).items():
            secrets.check(key, value)
    secrets.scan_args(args)

    out.disabled = (
        entry.get("disabled") is True
        or entry.get("enabled") is False
        or _excluded_globally(config, raw.name)
    )
    out.limited = _limited(entry, args, headers, out.url or proxied)
    out.secrets = secrets.found
    return out


# --- secrets ---------------------------------------------------------------------------------


def words(name: str) -> list[str]:
    """``OPENAI_API_KEY`` -> openai, api, key; ``apiKey`` -> api, key."""
    parts: list[str] = []
    for chunk in re.split(r"[^A-Za-z0-9]+", name):
        parts.extend(re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", chunk))
    return [p.lower() for p in parts if p]


def secret_name(name: str) -> bool:
    parts = words(name)
    found = set(parts)
    if found & _DESCRIPTIVE_WORDS:
        return False
    if found & _SECRET_WORDS:
        return True
    return any(pair in _SECRET_PAIRS for pair in itertools.pairwise(parts))


def literal_value(value: object) -> bool:
    """A value that holds a credential itself (not a reference, placeholder, flag or path)."""
    if not isinstance(value, str):
        return False
    value = _AUTH_SCHEME.sub("", value.strip()).strip()
    return (
        len(value) >= 6
        and not REFERENCE.search(value)
        and not _PLACEHOLDER.search(value)
        and not _NOT_LITERAL.match(value)
        and not _PATH_LIKE.search(value)
    )


class _Secrets:
    def __init__(self, config: ConfigFile, raw: RawServer) -> None:
        self.config = config
        self.raw = raw
        self.found: list[tuple[str, int | None]] = []

    def add(self, label: str, pattern: str) -> None:
        line = line_of(self.config.text, pattern, after=self.raw.line) or self.raw.line
        self.found.append((label, line))

    def check(self, key: str, value: object) -> None:
        if secret_name(key) and literal_value(value):
            self.add(key, _key_pattern(self.config, key))

    def scan_args(self, args: list[str]) -> None:
        for index, token in enumerate(args):
            if token.startswith("-"):
                flag, sep, inline = token.partition("=")
                if not secret_name(flag):
                    if sep:  # --header=Authorization: Bearer x, --env=NAME=x
                        self._value_forms(inline)
                    continue
                value = inline if sep else (args[index + 1] if index + 1 < len(args) else "")
                if not value.startswith("-") and literal_value(value):
                    self.add(flag, re.escape(flag))
                continue
            self._value_forms(token)

    def _value_forms(self, token: str) -> None:
        """``NAME=value`` and ``Header: value`` forms of an argument."""
        assignment = _ASSIGNMENT.match(token)
        if assignment and secret_name(assignment[1]) and literal_value(assignment[2]):
            self.add(assignment[1], re.escape(f"{assignment[1]}="))
            return
        header = _HEADER_ARG.match(token)
        if header and secret_name(header[1]) and literal_value(header[2]):
            self.add(f"{header[1]} (header argument)", re.escape(f"{header[1]}:"))


def _key_pattern(config: ConfigFile, key: str) -> str:
    escaped = re.escape(key)
    if config.source.syntax == "json":
        return rf"\"{escaped}\"\s*:"
    separator = "=" if config.source.syntax == "toml" else ":"
    return rf"^\s*[\"']?{escaped}[\"']?\s*{separator}"


# --- program, package, URL -------------------------------------------------------------------


def _program(command: str, args: list[str], secrets: _Secrets) -> tuple[str | None, list[str]]:
    """The program name, and the arguments once a shell-style command string is split.

    ``API_KEY=x npx pkg``, ``env API_KEY=x npx pkg`` and ``cmd /c npx pkg`` run ``npx``.
    """
    first = command.split()[0] if command.split() else ""
    shell_like = bool(_ASSIGNMENT.match(first)) or _basename(first) in {"env", "cmd", *_RUNNERS}
    # A path such as "C:\\Program Files\\nodejs\\npx.cmd" is one program, not a command line.
    tokens = (command.split() if shell_like else [command]) + args
    while True:
        while tokens and _ASSIGNMENT.match(tokens[0]):
            name, value = _ASSIGNMENT.match(tokens[0]).groups()  # type: ignore[union-attr]
            secrets.check(name, value)
            tokens = tokens[1:]
        if not tokens:
            return None, []
        program = _basename(tokens[0])
        if program == "env":
            tokens = tokens[1:]
            continue
        if program == "cmd" and len(tokens) > 2 and tokens[1].lower() in ("/c", "/k"):
            tokens = tokens[2:]
            continue
        return program, tokens[1:]


def _basename(command: str) -> str:
    name = posixpath.basename(command.replace("\\", "/")).lower()
    for suffix in (".cmd", ".exe", ".bat", ".ps1"):
        name = name.removesuffix(suffix)
    return name


def _package(executable: str, runner: Runner, args: list[str]) -> tuple[str | None, bool | None]:
    """The package spec a runner fetches, and whether it fixes an exact version.

    An unknown flag before the package makes both unknown: its value could be taken for the
    package (and could hold anything).
    """
    rest = list(args)
    if runner.subcommand is not None:
        if not rest or rest[0] != runner.subcommand:
            return None, None
        rest = rest[1:]
    explicit: str | None = None
    first: str | None = None
    index = 0
    while index < len(rest):
        token = rest[index]
        flag, has_inline, inline = token.partition("=")
        if token == "--":  # noqa: S105 (end of options, not a password)
            first = rest[index + 1] if index + 1 < len(rest) else None
            break
        if not token.startswith("-"):
            first = token
            break
        if flag in runner.package_flags:
            explicit = inline if has_inline else (rest[index + 1] if index + 1 < len(rest) else "")
            index += 1 if has_inline else 2
        elif flag in runner.valued:
            index += 1 if has_inline else 2
        elif flag in runner.switches:
            index += 1
        else:
            return None, None
    spec = explicit or first
    if not spec:
        return None, None
    if REFERENCE.search(spec):
        return spec, None
    if executable == "docker":
        if not _IMAGE.match(spec):
            return None, None
        return spec, "@sha256:" in spec or _image_tag(spec) not in (None, "latest")
    return spec, _pinned(spec, python=runner.python)


def _pinned(spec: str, *, python: bool) -> bool | None:
    if _SCHEME_OR_PATH.match(spec):  # git+, github:, npm:, file:, URLs, local paths
        return None
    if python:
        name, sep, version = spec.partition("==")
        if sep:
            version = version.removeprefix("=")
            return bool(name) and bool(_PEP440_EXACT.match(version.strip()))
        name, sep, version = spec.partition("@")
        return bool(sep) and bool(name) and bool(_PEP440_EXACT.match(version.strip()))
    at = spec.find("@", 1)  # skip the scope's leading @
    return at != -1 and bool(_EXACT_SEMVER.match(spec[at + 1 :]))


def _sanitize_spec(spec: str, secrets: _Secrets) -> str:
    """Drop user info, query and fragment from every URL in a package spec."""
    return _URL.sub(lambda match: _sanitize_url(match[0], secrets), spec)


def _sanitize_url(url: str, secrets: _Secrets) -> str:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
        password = parts.password
    except ValueError:
        return url.split("://", 1)[0] + "://[unreadable]"
    if password and literal_value(password):
        secrets.add("package URL credentials", re.escape(host) if host else ".")
    return f"{parts.scheme}://{host}{port}{parts.path}"


def _is_http_url(value: str) -> bool:
    return value.lower().startswith(("http://", "https://"))


def _package_name(spec: str, executable: str, runner: Runner) -> str:
    if executable == "docker":
        name = spec.split("@", 1)[0]
        tag = _image_tag(name)
        return name[: -len(tag) - 1] if tag else name
    if runner.python:
        return re.split(r"[=<>!~@\[ ;]", spec, maxsplit=1)[0]
    at = spec.find("@", 1)
    return spec if at == -1 else spec[:at]


def _image_tag(image: str) -> str | None:
    last = image.rsplit("/", 1)[-1].split("@", 1)[0]
    return last.split(":", 1)[1] if ":" in last else None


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
    if not host or REFERENCE.search(host):
        return scheme, None
    return scheme, host.lower()


def _transport(
    config: ConfigFile, entry: dict[str, Any], stdio: bool, url: str | None
) -> Transport:
    declared = _string(entry.get("type")) or _string(entry.get("transport"))
    if stdio and not url:
        return "stdio"
    if not url:
        return "unknown"
    if config.source.client == "gemini-cli":
        return "http" if _string(entry.get("httpUrl")) else "sse"
    if declared:
        kind = declared.lower().replace("_", "-")
        kind = {"streamable-http": "http", "streamablehttp": "http"}.get(kind, kind)
        return cast(Transport, kind) if kind in _TRANSPORTS else "unknown"
    return "http"


# --- restrictions ----------------------------------------------------------------------------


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
    settings = config.data.get("mcp")
    if not isinstance(settings, dict):
        return False
    excluded = settings.get("excluded")
    allowed = settings.get("allowed")
    if isinstance(excluded, list) and name in excluded:
        return True
    return isinstance(allowed, list) and name not in allowed


# --- small helpers ---------------------------------------------------------------------------


def _string(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _mapping(value: object) -> dict[str, object]:
    """Keys as strings; values kept as they are (never stringified)."""
    if not isinstance(value, dict):
        return {}
    return {str(key): item for key, item in value.items()}
