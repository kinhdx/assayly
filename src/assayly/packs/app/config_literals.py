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
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar

import yaml
from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.ai._mcp_reading import literal_value, secret_name, words
from assayly.packs.app._tools import cwe, iter_files
from assayly.packs.app._yaml_nodes import entries, expanded_size, items, line, scalar, value

TOOL = ToolInfo(name="assayly", version=__version__)
MAX_BYTES = 1_000_000
SKIP_DIRS = {"vendor", "third_party", "node_modules"}
COMPOSE = ("compose.yml", "compose.yaml", "compose.*.yml", "compose.*.yaml", "docker-compose.yml",
           "docker-compose.yaml", "docker-compose.*.yml", "docker-compose.*.yaml")  # fmt: skip
ENV_FILES = (".env", ".env.*", "*.env")
PROFILES = ("profiles.yml", "profiles.yaml")
# dbt settings that hold a credential although their name alone does not say so.
_DBT_CREDENTIALS = {"keyfile_json", "private_key_passphrase", "client_secret", "refresh_token"}
_JINJA = re.compile(r"\{\{|\{%")
# The default of a Compose reference (``${NAME:-value}``, ``${NAME-value}``) and of dbt's env_var.
_COMPOSE_DEFAULT = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}")
_DBT_DEFAULT = re.compile(r"env_var\(\s*(['\"])[^'\"]*\1\s*,\s*(['\"])(.*?)\2\s*\)")
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$")
_SHOWN = 100  # longest name quoted in a message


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


def _credential_name(name: str) -> bool:
    """A name that says it holds a credential; config files also end a name with `pass` for a
    password (``DB_PASS``, not ``PASS_THROUGH``)."""
    parts = words(name)
    return secret_name(name) or (
        bool(parts) and parts[-1] == "pass" and secret_name("_".join([*parts[:-1], "password"]))
    )


def _written(text: str | None) -> str | None:
    """'value' when the value holds the credential itself (not a reference, Jinja, placeholder or
    path), 'default' when a reference in it has such a default, else None."""
    if text is None:
        return None
    if not _JINJA.search(text) and literal_value(text):
        return "value"
    defaults = [m.group(1) for m in _COMPOSE_DEFAULT.finditer(text)]
    defaults += [m.group(3) for m in _DBT_DEFAULT.finditer(text)]
    return "default" if any(literal_value(d) for d in defaults) else None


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
        read: set[str] = set()
        env_files: list[tuple[Path, str]] = []  # env files that Compose files name
        for path in iter_files(ctx.target):
            rel = path.relative_to(ctx.target).as_posix()
            kind = kind_of(rel)
            if kind is None or SKIP_DIRS & set(rel.split("/")[:-1]) or not _valid(rel):
                continue
            read.add(rel)
            findings.extend(_file(ctx, path, rel, kind, env_files))
        for path, rel in env_files:
            if rel not in read:
                read.add(rel)
                findings.extend(_file(ctx, path, rel, "env", []))
        return findings


def _file(
    ctx: CheckContext, path: Path, rel: str, kind: str, env_files: list[tuple[Path, str]]
) -> list[Finding]:
    ctx.note_input(rel)
    try:
        if path.stat().st_size > MAX_BYTES:
            raise _Unreadable("larger than 1 MB")
        text = path.read_text(encoding="utf-8-sig")
        if kind == "env":
            found = list(_env_entries(text))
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


def _env_value(raw: str) -> str:
    """The value of an env file line: inside quotes, or up to an inline ` #` comment."""
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0]:
        return raw[1:-1]
    if raw[:1] in "\"'":  # an opening quote whose value goes on past this line
        return raw[1:]
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def _env_entries(text: str) -> Iterator[_Found]:
    for number, raw in enumerate(text.splitlines(), start=1):
        match = _ENV_LINE.match(raw)
        how = _written(_env_value(match.group(2))) if match else None
        if match and how and _credential_name(match.group(1)):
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
            text = scalar(item)
            if text and "=" in text:
                name, _, given = text.partition("=")
                yield name.strip(), item, given


def _compose(root: yaml.Node) -> Iterator[_Found]:
    for service, body in _services(root):
        blocks = (
            (value(body, "environment"), f"an environment variable of service {service!r}"),
            (value(value(body, "build"), "args"), f"a build argument of service {service!r}"),
        )
        for block, where in blocks:
            for name, node, text in _assignments(block):
                how = _written(text)
                if how and _credential_name(name):
                    yield _Found(name, line(node), _short(where), how)


def _env_files(ctx: CheckContext, path: Path, root: yaml.Node) -> Iterator[tuple[Path, str]]:
    """Env files the services name with `env_file` (a path, a list, or ``{path: ...}``), from the
    Compose file's folder, inside the target."""
    target = ctx.target.resolve()
    for _, body in _services(root):
        listed = value(body, "env_file")
        nodes = listed.value if isinstance(listed, yaml.SequenceNode) else [listed]
        for node in nodes:
            given = scalar(value(node, "path")) if isinstance(node, yaml.MappingNode) else None
            given = given or scalar(node)
            if not given or "$" in given:
                continue
            candidate = path.parent / given
            try:
                rel = candidate.resolve().relative_to(target).as_posix()
            except (OSError, ValueError):  # outside the target
                continue
            if candidate.is_file() and _valid(rel):
                yield candidate, rel


# --- dbt profiles -------------------------------------------------------------------------------


def _profiles(root: yaml.Node) -> Iterator[_Found]:
    for profile, _, body in items(root):
        for target, (_, settings) in entries(value(body, "outputs")).items():
            where = _short(f"a setting of dbt profile {profile!r}, target {target!r}")
            for name, (key, val) in entries(settings).items():
                if name == "keyfile_json" and isinstance(val, yaml.MappingNode):
                    inner = scalar(value(val, "private_key"))
                    if inner and not _JINJA.search(inner):  # a service account key written inline
                        yield _Found(name, line(key), where, "value")
                elif _credential_name(name) or name in _DBT_CREDENTIALS:
                    how = _written(scalar(val))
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
