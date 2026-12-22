"""Credentials written in configuration files: Docker Compose, env files and dbt profiles.

Reads, as text or YAML (nothing is run and no network is used):

- Docker Compose files: each service's ``environment`` and ``build.args``, and the env files a
  service names with ``env_file``;
- env files (``.env``, ``.env.*``, ``*.env``), example files included;
- dbt ``profiles.yml``: each target's settings under ``outputs``.

A setting is reported when its name says it holds a credential and its value is written in the
file rather than referred to (``${VAR}``, ``$VAR``, ``{{ env_var('VAR') }}``), or written as the
default of such a reference (``${VAR:-value}``, ``env_var('VAR', 'value')``), which is used when
the variable is not set. Names and lines only: a value is never kept, quoted or hashed. Every
finding is for review: a password for a local development database is common and may be fine.
"""

from __future__ import annotations

import fnmatch
import itertools
import os
import re
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

import yaml
from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.ai._mcp_reading import literal_value, words
from assayly.packs.app._tools import cwe, iter_files
from assayly.packs.app._walk import walkable
from assayly.packs.app._yaml_nodes import entries, expanded_size, items, line, scalar, value

TOOL = ToolInfo(name="assayly", version=__version__)
MAX_BYTES = 1_000_000
SKIP_DIRS = {"vendor", "third_party", "node_modules"}
COMPOSE = ("compose.yml", "compose.yaml", "compose.*.yml", "compose.*.yaml", "docker-compose.yml",
           "docker-compose.yaml", "docker-compose.*.yml", "docker-compose.*.yaml")  # fmt: skip
ENV_FILES = (".env", ".env.*", "*.env")
PROFILES = ("profiles.yml", "profiles.yaml")
# Words of a name that say it holds a credential, and pairs of words that do. `pass` counts only
# as the last word (``DB_PASS``, not ``PASS_THROUGH``).
_CREDENTIAL_WORDS = {
    "password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential",
    "credentials", "privatekey", "accesskey", "secretkey",
}  # fmt: skip
_CREDENTIAL_PAIRS = {
    (word, "key")
    for word in ("api", "private", "access", "secret", "signing", "encryption", "master")
}
# Words that, after the credential word, make the name about a credential rather than the
# credential (``PASSWORD_FILE``, ``TOKEN_URL``); before it they do not (``DB_USER_PASSWORD``).
_ABOUT_WORDS = {
    "type", "mode", "method", "url", "uri", "endpoint", "host", "port", "header", "headers",
    "provider", "timeout", "ttl", "expiry", "expires", "expiration", "lifetime", "enabled",
    "disabled", "required", "file", "path", "dir", "name", "names", "user", "username", "id",
    "scope", "scopes", "max", "min", "limit", "count", "length", "size", "issuer", "audience",
    "domain", "region", "version", "env", "var", "prefix", "format", "policy", "hash", "algorithm",
    "rotation", "retries",
}  # fmt: skip
_SOPS = re.compile(r"^ENC\[")  # a value encrypted by sops
_JINJA = re.compile(r"\{\{|\{%")
# The default of a Compose reference (``${NAME:-value}``, ``${NAME-value}``) and of dbt's env_var.
_COMPOSE_DEFAULT = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}")
_DBT_DEFAULT = re.compile(r"env_var\(\s*(['\"])[^'\"]*\1\s*,\s*(['\"])(.*?)\2\s*\)")
_NAME = r"[A-Za-z_][A-Za-z0-9_.-]*"
_ENV_LINE = re.compile(rf"^\s*(?:export\s+)?({_NAME})\s*=\s*(.*)$")
_LIST_ITEM = re.compile(rf"^\s*({_NAME})=(.*)$", re.DOTALL)
_SHOWN = 100  # longest name quoted in a message
_LONE_REFERENCE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?")
_VALUE_LINES = 100  # longest quoted env value read, in lines


def _matches(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(name.lower(), pattern) for pattern in patterns)


def kind_of(rel: str) -> str | None:
    """'compose', 'env' or 'profiles' for a file this check reads, else None."""
    name = rel.rsplit("/", 1)[-1]
    if _matches(name, COMPOSE):
        return "compose"
    if _matches(name, PROFILES):
        return "profiles"
    if _matches(name, ENV_FILES):
        return "env"
    return None


def credential_name(name: str) -> bool:
    """A name that says it holds a credential, with no word after that makes it about one."""
    if not re.fullmatch(_NAME, name):
        return False
    parts = words(name)
    last = -1
    for index, part in enumerate(parts):
        if part in _CREDENTIAL_WORDS or (part == "pass" and index == len(parts) - 1):
            last = index
    for index, pair in enumerate(itertools.pairwise(parts), start=1):
        if pair in _CREDENTIAL_PAIRS:
            last = max(last, index)
    return last >= 0 and not set(parts[last + 1 :]) & _ABOUT_WORDS


def _written(text: str | None) -> str | None:
    """'value' when the value holds the credential itself (not a reference, Jinja, placeholder,
    path or sops-encrypted value), 'default' when a reference in it has such a default, else
    None. ``$$`` is a literal ``$``, and so is ``%``: these formats have no ``%NAME%`` reference."""
    if text is None or _SOPS.match(text.strip()):
        return None
    text = text.replace("$$", "_")
    if not _JINJA.search(text) and literal_value(text.replace("%", "_")):
        return "value"
    defaults = [m.group(1) for m in _COMPOSE_DEFAULT.finditer(text)]
    defaults += [m.group(3) for m in _DBT_DEFAULT.finditer(text)]
    return "default" if any(literal_value(d.replace("%", "_")) for d in defaults) else None


@dataclass(frozen=True)
class _Found:
    name: str
    line: int
    where: str  # what the setting is, for the message
    how: str  # 'value' (written as the value) or 'default' (as the default of a reference)


class _Unreadable(Exception):
    pass


class ConfigCredentialsCheck(Check):
    id = "app.config-credentials"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Credentials written in configuration files"
    description: ClassVar[str] = (
        "Reports Docker Compose environment variables and build arguments, env file entries and "
        "dbt profile settings that hold a credential written in the file instead of a reference "
        "to the environment."
    )
    reports_inputs: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        # Env files are read last, once every Compose file has said how it reads them: found by
        # name, or named by `env_file` (in walk order), each with the formats it is read in.
        env_files: dict[str, tuple[Path, set[bool]]] = {}  # rel -> (path, {raw?})
        named: list[tuple[Path, str, bool]] = []
        for path in iter_files(ctx.target):
            rel = path.relative_to(ctx.target).as_posix()
            kind = kind_of(rel)
            if kind is None or SKIP_DIRS & set(rel.split("/")[:-1]) or not _valid(rel):
                continue
            if kind == "env":
                env_files[rel] = (path, {False})
            else:
                findings.extend(_file(ctx, path, rel, kind, named))
        for path, rel, raw in named:
            env_files.setdefault(rel, (path, set()))[1].add(raw)
        for rel, (path, formats) in env_files.items():
            findings.extend(_file(ctx, path, rel, "env", [], formats))
        return findings


def _file(
    ctx: CheckContext,
    path: Path,
    rel: str,
    kind: str,
    env_files: list[tuple[Path, str, bool]],
    formats: Collection[bool] = (False,),
) -> list[Finding]:
    """Findings of one file; an env file is read in each of ``formats`` (True: Compose's ``raw``
    format) and a setting found in both is reported once."""
    ctx.note_input(rel)
    try:
        if path.stat().st_size > MAX_BYTES:
            raise _Unreadable("larger than 1 MB")
        text = path.read_text(encoding="utf-8-sig")
        if kind == "env":
            found = [item for raw in sorted(formats) for item in _env_entries(text, raw)]
        else:
            root = _root(text)
            if kind == "compose":
                found = list(_compose(root))
                env_files.extend(_env_files(ctx, path, root))
            else:
                found = list(_profiles(root))
    except (OSError, UnicodeDecodeError):
        return [_unreadable(ctx, rel, "cannot be read as UTF-8 text")]
    except _Unreadable as error:
        return [_unreadable(ctx, rel, str(error))]
    seen: set[tuple[str, int]] = set()
    out: list[Finding] = []
    for item in found:
        if (item.name, item.line) not in seen:
            seen.add((item.name, item.line))
            out.append(_finding(ctx, rel, kind, item))
    return out


def _valid(rel: str) -> bool:
    try:
        Location(path=rel)
    except ValidationError:  # a name the report cannot hold
        return False
    return True


def _root(text: str) -> yaml.MappingNode:
    try:
        node = yaml.compose(text)
    except yaml.YAMLError as error:
        raise _Unreadable("not valid YAML (or more than one document)") from error
    except RecursionError as error:
        raise _Unreadable("nested too deeply") from error
    if node is None:
        raise _Unreadable("empty")
    budget = 2 * len(text) + 10_000
    if expanded_size(node, {}, budget) > budget:
        raise _Unreadable("YAML aliases expand too far")
    if not isinstance(node, yaml.MappingNode):
        raise _Unreadable("the top level is not a mapping")
    return node


# --- env files ----------------------------------------------------------------------------------


def _quoted(lines: list[str], after: int, first: str, quote: str) -> tuple[str, int] | None:
    """The value in quotes that starts with ``first`` (the text after the opening quote) and may go
    on over the lines from ``after``, and the index of the line after it; None when no closing
    quote comes within ``_VALUE_LINES`` lines. A backslash escapes a character in double quotes.
    Each character is read once."""
    parts: list[str] = []
    current, taken = first, after
    for _ in range(_VALUE_LINES):
        escaped = False
        for position, char in enumerate(current):
            if escaped:
                escaped = False
            elif quote == '"' and char == "\\":
                escaped = True
            elif char == quote:
                parts.append(current[:position])
                return "\n".join(parts), taken
        parts.append(current)
        if taken >= len(lines):
            break
        current, taken = lines[taken], taken + 1
    return None


def _env_entries(text: str, raw: bool = False) -> Iterator[_Found]:
    """Entries of an env file: a value in quotes may go on over several lines (single quotes keep
    ``$`` literal); otherwise it ends at an inline `` #`` comment. In Compose's ``raw`` format the
    rest of the line is the value, as written: no quotes, comments or ``$`` references."""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        number = index + 1
        match = _ENV_LINE.match(lines[index])
        index += 1
        if not match:
            continue
        value = match.group(2).strip()
        if raw:  # `$` is literal; a value that is only `${NAME}` is still no credential
            given = "" if _LONE_REFERENCE.fullmatch(value) else value.replace("$", "_")
        elif value and value[0] in "\"'":
            found = _quoted(lines, index, value[1:], value[0])
            if found is None:  # never closed: read the first line only
                given = value[1:]
            else:
                given, index = found
            if value[0] == "'":
                given = given.replace("$", "_")
        else:
            # `#` after a space starts a comment, also right after `=` (an empty value).
            spaced = lines[index - 1][match.start(2) - 1].isspace()
            given = (
                ""
                if value.startswith("#") and spaced
                else re.split(r"\s+#", value, maxsplit=1)[0].strip()
            )
        how = _written(given)
        if how and credential_name(match.group(1)):
            yield _Found(match.group(1), number, "an env file entry", how)


# --- Docker Compose -----------------------------------------------------------------------------


def _services(root: yaml.Node) -> list[tuple[str, yaml.Node]]:
    return [
        (name, service)
        for name, (_, service) in entries(value(root, "services")).items()
        if isinstance(service, yaml.MappingNode)
    ]


def _assignments(node: yaml.Node | None) -> Iterator[tuple[str, yaml.Node, str | None]]:
    """(name, node for its line, literal value or None) of an `environment` or `args` block, as a
    mapping or a list of ``NAME=value`` (a bare ``NAME`` passes the host's value through)."""
    if isinstance(node, yaml.MappingNode):
        for name, (key, val) in entries(node).items():
            yield name, key, scalar(val)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            match = _LIST_ITEM.match(scalar(item) or "")
            if match:
                yield match.group(1), item, match.group(2)


def _compose(root: yaml.Node) -> Iterator[_Found]:
    for service, body in _services(root):
        blocks = (
            (value(body, "environment"), f"an environment variable of service {service!r}"),
            (value(value(body, "build"), "args"), f"a build argument of service {service!r}"),
        )
        for block, where in blocks:
            for name, node, text in _assignments(block):
                how = _written(text)
                if how and credential_name(name):
                    yield _Found(name, line(node), _short(where), how)


def _env_files(ctx: CheckContext, path: Path, root: yaml.Node) -> Iterator[tuple[Path, str, bool]]:
    """Env files the services name with `env_file` (a path, a list, or ``{path: ..., format:
    ...}``), from the Compose file's folder, inside the target and not in a skipped folder, and
    whether they are read in the ``raw`` format."""
    for _, body in _services(root):
        listed = value(body, "env_file")
        nodes = listed.value if isinstance(listed, yaml.SequenceNode) else [listed]
        for node in nodes:
            raw = False
            given = None
            if isinstance(node, yaml.MappingNode):
                given = scalar(value(node, "path"))
                raw = scalar(value(node, "format")) == "raw"
            given = given or scalar(node)
            if not given or "$" in given:
                continue
            candidate = Path(os.path.normpath(path.parent / given))
            if not walkable(ctx.target, candidate):  # outside the target, through a link...
                continue
            rel = candidate.relative_to(os.path.normpath(ctx.target)).as_posix()
            if not SKIP_DIRS & set(rel.split("/")[:-1]) and _valid(rel):
                yield candidate, rel, raw


# --- dbt profiles -------------------------------------------------------------------------------


def _profiles(root: yaml.Node) -> Iterator[_Found]:
    for profile, _, body in items(root):
        for target, (_, settings) in entries(value(body, "outputs")).items():
            where = _short(f"a setting of dbt profile {profile!r}, target {target!r}")
            for name, (key, val) in entries(settings).items():
                if name == "keyfile_json" and isinstance(val, yaml.MappingNode):
                    how = _written((scalar(value(val, "private_key")) or "").replace("$", "_"))
                    if how:  # a service account key written inline
                        yield _Found(name, line(key), where, how)
                elif credential_name(name):
                    how = _written((scalar(val) or "").replace("$", "_"))  # dbt reads no $NAME
                    if how:
                        yield _Found(name, line(key), where, how)


# --- findings -----------------------------------------------------------------------------------

_KIND_FIX = {
    "compose": "Pass it from the environment (`${NAME}`, or `${NAME:?}` to require it), or use "
    "Compose `secrets:`",
    "env": "Keep env files with real values out of the repository (commit an example with "
    "placeholders)",
    "profiles": "Read it with `{{ env_var('NAME') }}`",
}


_HOW = {
    "value": "a value written in the file",
    "default": "a reference whose default, used when the variable is not set, is written in the "
    "file",
}


def _finding(ctx: CheckContext, rel: str, kind: str, item: _Found) -> Finding:
    return ctx.finding(
        rule_id="config-literal-credential",
        title="Credential written in a configuration file",
        message=f"{rel} sets {_short(item.name)}, {item.where}, to "
        + _HOW[item.how]
        + ": anyone who can read the file can read it. A password for a local development service "
        "may be fine; one that reaches a shared or production system is not.",
        severity=Severity.MEDIUM,
        tool=TOOL,
        locations=[Location(path=rel, start_line=item.line)],
        classifications=[cwe(798)],
        remediation=f"{_KIND_FIX[kind]}; rotate the value if it was ever real.",
    )


def _short(text: str) -> str:
    return text if len(text) <= _SHOWN else text[:_SHOWN] + "..."


def _unreadable(ctx: CheckContext, rel: str, why: str) -> Finding:
    return ctx.finding(
        rule_id="config-file-unreadable",
        title="Configuration file not read",
        message=f"{rel} was not read: {why}.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[Location(path=rel)],
    )
