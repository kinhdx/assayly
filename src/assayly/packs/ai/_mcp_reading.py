"""Reading one MCP server entry: the reading shared by ai.mcp-config and its proof tests, which
embed this file. Standard library only, and no import of assayly.

It finds the program behind wrappers (``env``, ``cmd /c``, ``NAME=value`` prefixes), the package a
runner fetches and whether its version is exact, the server URL, and settings that hold a
credential written literally. Nothing here keeps a secret value.
"""

import itertools
import posixpath
import re
from dataclasses import dataclass
from typing import Any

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
ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_HEADER_ARG = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.+)$")
_ENV_OPTIONS_WITH_VALUE = {"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-P"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}  # noqa: S104


def bare_host(host: str) -> str:
    """The host without the zone id of an IPv6 literal (``fe80::1%eth0``), which names no host."""
    return host.split("%", 1)[0] if ":" in host else host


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


RUNNERS = {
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


# --- credentials -----------------------------------------------------------------------------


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


# A literal credential as found: (label in the report, how to find its line, the text to find).
# The kinds are "key" (a setting name), "flag" (a command-line flag), "assign" (NAME=) and
# "header" (Name:).
Credential = tuple[str, str, str]


def setting_credentials(entry: dict[str, Any]) -> list[Credential]:
    """Literal credentials in the entry's env, headers and OAuth settings, in reading order."""
    found: list[Credential] = []

    def check(key: str, value: object) -> None:
        if secret_name(key) and literal_value(value):
            found.append((key, "key", key))

    env = mapping(entry.get("env"))
    headers = {**mapping(entry.get("headers")), **mapping(entry.get("http_headers"))}
    for key, value in [*env.items(), *headers.items()]:
        check(key, value)
    for key in ("oauthClientSecret", "client_secret", "clientSecret"):
        check(key, entry.get(key))
    for nested in ("auth", "oauth"):
        for key, value in mapping(entry.get(nested)).items():
            check(key, value)
    return found


def argument_credentials(args: list[str]) -> list[Credential]:
    """Literal credentials in arguments: ``--token x``, ``--token=x``, ``NAME=x``, ``Name: x``."""
    found: list[Credential] = []

    def value_forms(token: str) -> None:
        assignment = ASSIGNMENT.match(token)
        if assignment and secret_name(assignment[1]) and literal_value(assignment[2]):
            found.append((assignment[1], "assign", f"{assignment[1]}="))
            return
        header = _HEADER_ARG.match(token)
        if header and secret_name(header[1]) and literal_value(header[2]):
            found.append((f"{header[1]} (header argument)", "header", f"{header[1]}:"))

    for index, token in enumerate(args):
        if token.startswith("-"):
            flag, sep, inline = token.partition("=")
            if not secret_name(flag):
                if sep:  # --header=Authorization: Bearer x, --env=NAME=x
                    value_forms(inline)
                continue
            value = inline if sep else (args[index + 1] if index + 1 < len(args) else "")
            if not value.startswith("-") and literal_value(value):
                found.append((flag, "flag", flag))
            continue
        value_forms(token)
    return found


def assignment_credentials(assignments: list[tuple[str, str]]) -> list[Credential]:
    """Literal credentials in ``NAME=value`` prefixes of the command."""
    return [
        (name, "key", name)
        for name, value in assignments
        if secret_name(name) and literal_value(value)
    ]


# --- program and package ---------------------------------------------------------------------


def program(
    command: str | None, args: list[str]
) -> tuple[str | None, list[str], list[tuple[str, str]]]:
    """(program name, its arguments, ``NAME=value`` assignments before it).

    ``API_KEY=x npx pkg``, ``env API_KEY=x npx pkg`` and ``cmd /c npx pkg`` run ``npx``.
    """
    if not command:
        return None, args, []
    first = command.split()[0] if command.split() else ""
    shell_like = bool(ASSIGNMENT.match(first)) or basename(first) in {"env", "cmd", *RUNNERS}
    # A path such as "C:\\Program Files\\nodejs\\npx.cmd" is one program, not a command line.
    tokens = (command.split() if shell_like else [command]) + args
    assignments: list[tuple[str, str]] = []
    index = 0  # walking by index: slicing the list on every token would be quadratic
    while True:
        while index < len(tokens) and (assignment := ASSIGNMENT.match(tokens[index])):
            assignments.append((assignment[1], assignment[2]))
            index += 1
        if index >= len(tokens):
            return None, [], assignments
        name = basename(tokens[index])
        if name == "env":
            index += 1
            # env's own options (-i, -u NAME, --chdir=DIR, --) come before the assignments.
            while index < len(tokens) and tokens[index].startswith("-"):
                option = tokens[index]
                index += 1
                if option == "--":
                    break
                if option in _ENV_OPTIONS_WITH_VALUE:
                    index += 1
            continue
        if name == "cmd" and len(tokens) > index + 2 and tokens[index + 1].lower() in ("/c", "/k"):
            index += 2
            continue
        return name, tokens[index + 1 :], assignments


def basename(command: str) -> str:
    name = posixpath.basename(command.replace("\\", "/")).lower()
    for suffix in (".cmd", ".exe", ".bat", ".ps1"):
        name = name.removesuffix(suffix)
    return name


def package(executable: str, runner: Runner, args: list[str]) -> tuple[str | None, bool | None]:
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
        return spec, "@sha256:" in spec or image_tag(spec) not in (None, "latest")
    return spec, pinned(spec, python=runner.python)


def pinned(spec: str, *, python: bool) -> bool | None:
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


def package_name(spec: str, executable: str, runner: Runner) -> str:
    if executable == "docker":
        name = spec.split("@", 1)[0]
        tag = image_tag(name)
        return name[: -len(tag) - 1] if tag else name
    if runner.python:
        return re.split(r"[=<>!~@\[ ;]", spec, maxsplit=1)[0]
    at = spec.find("@", 1)
    return spec if at == -1 else spec[:at]


def image_tag(image: str) -> str | None:
    last = image.rsplit("/", 1)[-1].split("@", 1)[0]
    return last.split(":", 1)[1] if ":" in last else None


def server_url(entry: dict[str, Any], args: list[str]) -> tuple[str | None, str | None]:
    """(declared URL, remote URL named by a local proxy such as mcp-remote when none is)."""
    url = string(entry.get("httpUrl")) or string(entry.get("url"))
    url = url or string(entry.get("serverUrl"))
    proxied = None if url else next((a for a in args if is_http_url(a)), None)
    return url, proxied


def is_http_url(value: str) -> bool:
    return value.lower().startswith(("http://", "https://"))


# --- small helpers ---------------------------------------------------------------------------


def string(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def mapping(value: object) -> dict[str, object]:
    """Keys as strings; values kept as they are (never stringified)."""
    if not isinstance(value, dict):
        return {}
    return {str(key): item for key, item in value.items()}
