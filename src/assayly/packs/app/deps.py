"""Declared dependencies that do not exist in the public registry ("hallucinated" packages).

AI coding tools sometimes add imports of packages that were never published. Anyone can later
register such a name and ship code that the project then installs. This check looks every declared
npm and PyPI dependency up in the public registry, so it sends package names to third parties and
needs ``allow_network``.
"""

from __future__ import annotations

import json
import os
import re
import time
import tomllib
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, ClassVar, Literal, Protocol
from urllib.parse import quote, urlsplit

from assayly import __version__
from assayly.checks import Check, CheckContext
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._tools import ToolError, cwe, iter_files

Ecosystem = Literal["npm", "PyPI"]
TOOL = ToolInfo(name="assayly", version=__version__)

_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
# Specs npm resolves without the registry: protocols, git/GitHub shorthands, local folders
# (absolute, relative, home or Windows drive paths) and local tarballs.
_NPM_NOT_REGISTRY = re.compile(
    r"^(?:file:|link:|workspace:|portal:|patch:|git|https?:|github:|gitlab:|bitbucket:"
    r"|[\w.-]+/[\w.-]+|[./~\\]|[A-Za-z]:[\\/])"
    r"|\.(?:tgz|tar|tar\.gz)$",
    re.IGNORECASE,
)
_PY_NAME = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
# PEP 508 direct reference: "name @ url", also written "name@ url" or "name[extra] @url".
_PY_DIRECT = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*@")
_PY_INCLUDE = re.compile(r"^\s*(?:-r|--requirement)(?:\s+|=)(\S+)")
_ARCHIVES = (".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2")
# npm/yarn settings that point installs at a registry other than the public one.
_NPM_REGISTRY_SETTING = re.compile(
    r"^\s*(?:registry\s*=|registry\s+|npmRegistryServer\s*:)\s*[\"']?(?P<url>[^\s\"']+)"
)
_PUBLIC_NPM = ("registry.npmjs.org", "registry.yarnpkg.com")
_PY_INDEX_OPTION = re.compile(
    r"^\s*(?P<option>-i|--index-url|--extra-index-url|-f|--find-links)(?:\s+|=)(?P<value>\S+)"
)
_PUBLIC_PYPI = ("pypi.org", "pypi.python.org", "files.pythonhosted.org")


class HttpClient(Protocol):
    def status(self, url: str) -> int:
        """HTTP status of a HEAD request. Raises OSError when the registry cannot be reached."""
        ...


@dataclass(frozen=True)
class UrllibHttpClient:
    """HEAD requests without proxy settings from the environment (the library never reads it)."""

    timeout: float = 15.0

    def status(self, url: str) -> int:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(  # noqa: S310 - fixed https registry URLs only
            url, method="HEAD", headers={"User-Agent": f"assayly/{__version__}"}
        )
        try:
            with opener.open(request, timeout=self.timeout) as response:
                return int(response.status)
        except urllib.error.HTTPError as exc:
            return int(exc.code)


@dataclass(frozen=True)
class Declaration:
    ecosystem: Ecosystem
    name: str
    location: Location
    private_registry: bool


def registry_url(ecosystem: Ecosystem, name: str) -> str:
    if ecosystem == "npm":
        return f"https://registry.npmjs.org/{quote(name, safe='@')}"
    return f"https://pypi.org/pypi/{quote(normalise_pypi(name))}/json"


def normalise_pypi(name: str) -> str:
    """PEP 503 name normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


class DependencyExistenceCheck(Check):
    id = "app.deps-exist"
    title = "Dependencies missing from the public registry"
    description = (
        "Looks up every npm and PyPI dependency declared in package.json, requirements*.txt and "
        "pyproject.toml in the public registry. Sends package names to npm and PyPI."
    )
    needs_network: ClassVar[bool] = True

    def __init__(
        self, http: HttpClient | None = None, workers: int = 8, retry_delay: float = 2.0
    ) -> None:
        self.http = http or UrllibHttpClient()
        self.workers = workers
        self.retry_delay = retry_delay

    def run(self, ctx: CheckContext) -> list[Finding]:
        grouped: dict[tuple[Ecosystem, str], list[Declaration]] = {}
        unreadable: list[Location] = []
        for decl in declarations(ctx.target, unreadable):
            key = (
                decl.ecosystem,
                decl.name if decl.ecosystem == "npm" else normalise_pypi(decl.name),
            )
            grouped.setdefault(key, []).append(decl)
        urls = [registry_url(eco, name) for eco, name in grouped]
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            statuses = list(pool.map(self._status, urls))
        findings: list[Finding] = []
        for decls, url, status in zip(grouped.values(), urls, statuses, strict=True):
            if status != 404:
                continue
            # One lookup per name, but each declaration keeps its own registry context: a private
            # index in one project must not soften the finding for a project using the public one.
            public = [d for d in decls if not _maybe_private(d)]
            private = [d for d in decls if _maybe_private(d)]
            if public:
                findings.append(self._finding(ctx, public, url, maybe_private=False))
            if private:
                findings.append(self._finding(ctx, private, url, maybe_private=True))
        return findings + [self._unreadable(ctx, where) for where in unreadable]

    def _status(self, url: str) -> int:
        """200 or 404; anything else is retried once and then fails the check, never a finding."""
        for attempt in range(2):
            if attempt:
                time.sleep(self.retry_delay)  # registries answer bursts with 429 or 503
            try:
                status = self.http.status(url)
            except OSError as exc:
                raise ToolError(f"cannot reach {url}: {exc}") from exc
            if status in (200, 404):
                return status
        raise ToolError(f"unexpected HTTP {status} from {url}")

    @staticmethod
    def _unreadable(ctx: CheckContext, where: Location) -> Finding:
        # Not a pass: the dependencies in this file were not checked at all.
        return ctx.finding(
            rule_id="manifest-not-readable",
            title=f"Dependency manifest {where.path} could not be parsed",
            message=f"{where.path} is not valid, so its dependencies were not looked up.",
            severity=Severity.LOW,
            tool=TOOL,
            locations=[where],
            remediation="Fix the file syntax and run the audit again.",
        )

    @staticmethod
    def _finding(
        ctx: CheckContext, decls: list[Declaration], url: str, *, maybe_private: bool
    ) -> Finding:
        first = decls[0]
        locations = [d.location for d in decls]
        message = (
            f"{first.name} is declared as a {first.ecosystem} dependency but the public registry "
            f"has no package with that name ({url} returned 404)."
        )
        if maybe_private:
            # A private registry or npm scope can legitimately host it: no claim without review.
            return ctx.finding(
                rule_id="dependency-not-in-registry",
                title=f"Dependency {first.name} not found in the public registry",
                message=message
                + " It may come from a private registry or a local project; confirm its source.",
                severity=Severity.MEDIUM,
                tool=TOOL,
                locations=locations,
                classifications=[cwe(1357)],
                remediation="Confirm the package source, or remove the dependency.",
            )
        return ctx.finding(
            rule_id="dependency-not-in-registry",
            title=f"Dependency {first.name} does not exist in the public registry",
            message=message
            + " Anyone can publish a package under this name and it would then be installed.",
            severity=Severity.HIGH,
            tool=TOOL,
            locations=locations,
            evidence=[
                ctx.evidence(f"HEAD {url} returned HTTP 404", location=first.location),
            ],
            classifications=[cwe(1357)],
            remediation=(
                "Remove the dependency or replace it with the package that was intended; check "
                "imports that rely on it."
            ),
        )


def _maybe_private(decl: Declaration) -> bool:
    """A private registry or an npm scope could legitimately host the package."""
    return decl.private_registry or decl.name.startswith("@")


def declarations(target: Path, problems: list[Location] | None = None) -> Iterator[Declaration]:
    """Registry dependencies declared in the target. Unparseable manifests go to ``problems``."""
    sink: list[Location] = [] if problems is None else problems
    yield from _npm(target, sink)
    yield from _python(target, sink)


def _rel(target: Path, path: Path) -> str:
    return path.relative_to(target).as_posix()


def _read(path: Path) -> str:
    # utf-8-sig: manifests saved by Windows editors often start with a byte order mark.
    return path.read_text(encoding="utf-8-sig", errors="replace")


def _line_of(lines: list[str], name: str) -> int | None:
    """First line naming the package as a whole word, so 'six' does not match 'sixty'."""
    word = re.compile(rf"(?<![\w.@/-]){re.escape(name)}(?![\w.-])", re.IGNORECASE)
    return next((n for n, text in enumerate(lines, 1) if word.search(text)), None)


def _npm(target: Path, problems: list[Location]) -> Iterator[Declaration]:
    manifests = list(iter_files(target, names={"package.json"}))
    # A project-level config governs installs in its own directory and the projects below it.
    private_dirs = {
        p.parent
        for p in iter_files(target, names={".npmrc", ".yarnrc", ".yarnrc.yml"})
        if _npm_private_registry(_read(p))
    }
    parsed = [(path, _load_json(target, path, problems)) for path in manifests]
    local = {str(data.get("name")) for _, data in parsed if data.get("name")}
    # Sibling packages resolve locally only inside a declared workspace; otherwise a same-named
    # project elsewhere in the tree proves nothing, so the lookup still runs (for review).
    workspace = any("workspaces" in data for _, data in parsed) or any(
        iter_files(target, names={"pnpm-workspace.yaml"})
    )
    for path, data in parsed:
        lines = _read(path).splitlines()
        private = any(d == path.parent or d in path.parent.parents for d in private_dirs)
        for section in _NPM_SECTIONS:
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                real = _npm_registry_name(str(name), str(spec))
                if real is None or (workspace and real in local):
                    continue
                line = _line_of(lines, str(name))
                yield Declaration(
                    "npm",
                    real,
                    Location(path=_rel(target, path), start_line=line, end_line=line),
                    private or real in local,
                )


def _npm_private_registry(config: str) -> bool:
    """True when an active (uncommented) setting sends unscoped installs to a non-public registry.

    Scoped registries (``@scope:registry=``) are not matched: scoped packages are already only
    reported for review.
    """
    for line in config.splitlines():
        m = _NPM_REGISTRY_SETTING.match(line)
        if m and _host(m.group("url")) not in _PUBLIC_NPM:
            return True
    return False


def _host(url: str) -> str:
    """Exact host name of a registry URL, also when the scheme is missing."""
    parsed = urlsplit(url if "//" in url else f"//{url}")
    return (parsed.hostname or "").rstrip(".")


def _npm_registry_name(name: str, spec: str) -> str | None:
    """The registry package a dependency resolves to, or None when it is not a registry package."""
    if spec.startswith("npm:"):  # alias: "npm:real-name@^1.0.0"
        alias = spec[4:]
        at = alias.rfind("@")
        return alias[:at] if at > 0 else alias
    if _NPM_NOT_REGISTRY.search(spec):
        return None
    return name


def _load_json(target: Path, path: Path, problems: list[Location]) -> dict[str, Any]:
    try:
        data = json.loads(_read(path))
    except json.JSONDecodeError:
        problems.append(Location(path=_rel(target, path)))
        return {}
    return data if isinstance(data, dict) else {}


def _python(target: Path, problems: list[Location]) -> Iterator[Declaration]:
    projects: list[tuple[Path, str, dict[str, Any]]] = []
    for path in iter_files(target, names={"pyproject.toml"}):
        text = _read(path)
        try:
            projects.append((path, text, tomllib.loads(text)))
        except tomllib.TOMLDecodeError:
            problems.append(Location(path=_rel(target, path)))
    local = {name for _, _, data in projects if (name := _project_name(data))}
    # Sibling projects resolve locally only inside a declared uv workspace; otherwise a same-named
    # project elsewhere proves nothing, so the lookup still runs and a miss goes to review.
    workspace = any(
        _table(_table(_table(data.get("tool")).get("uv")).get("workspace"))
        for _, _, data in projects
    )

    def settle(decl: Declaration, exempt: set[str]) -> Declaration | None:
        name = normalise_pypi(decl.name)
        if name in exempt or (workspace and name in local):
            return None
        return replace(decl, private_registry=True) if name in local else decl

    for path, private in _requirement_files(target).items():
        for decl in _requirements(target, path, private):
            if (kept := settle(decl, set())) is not None:
                yield kept
    for path, text, data in projects:
        # The project itself (extras) and its uv source overrides are resolved without PyPI.
        exempt = {_project_name(data)} | _uv_sourced_names(data)
        for decl in _pyproject(target, path, text, data):
            if (kept := settle(decl, exempt)) is not None:
                yield kept


def _project_name(data: dict[str, Any]) -> str:
    name = _table(data.get("project")).get("name")
    return normalise_pypi(str(name)) if name else ""


def _uv_sourced_names(data: dict[str, Any]) -> set[str]:
    """Dependencies this project resolves from a workspace, path, git or URL source via uv."""
    names: set[str] = set()
    sources = _table(_table(_table(data.get("tool")).get("uv")).get("sources"))
    for name, source in sources.items():
        entries = source if isinstance(source, list) else [source]
        if any(_table(e).keys() & {"workspace", "path", "git", "url"} for e in entries):
            names.add(normalise_pypi(str(name)))
    return names


def _requirement_files(target: Path) -> dict[Path, bool]:
    """Requirement files to read, each with whether a private index applies to it.

    These are requirements*.txt, files under requirements/, and in-target files they include with
    -r. pip reads a file and its includes as one invocation with one shared index configuration,
    so an index option anywhere in a group of linked files applies to every file in that group.
    """
    roots = [
        p
        for p in iter_files(target, pattern="*.txt")
        if p.name.startswith("requirements") or p.parent.name == "requirements"
    ]
    # Only files the walk accepts (inside the target, no symlinks) can be followed.
    allowed = {os.path.normcase(p): p for p in iter_files(target, pattern="*.txt")}
    links: dict[Path, set[Path]] = {}
    own_index: dict[Path, bool] = {}
    queue = list(roots)
    while queue:
        current = queue.pop()
        if current in own_index:
            continue
        lines = _logical_lines(_read(current))
        own_index[current] = any(_private_index_option(line) for _, line in lines)
        links.setdefault(current, set())
        for _, line in lines:
            if m := _PY_INCLUDE.match(line):
                key = os.path.normcase(os.path.normpath(current.parent / m.group(1)))
                if (child := allowed.get(key)) is not None:
                    links[current].add(child)
                    links.setdefault(child, set()).add(current)
                    queue.append(child)

    private: dict[Path, bool] = {}
    for start in own_index:
        if start in private:
            continue
        group, todo = set(), [start]
        while todo:
            node = todo.pop()
            if node not in group:
                group.add(node)
                todo.extend(links.get(node, ()))
        shared = any(own_index.get(node, False) for node in group)
        private.update(dict.fromkeys(group, shared))
    return private


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """(first line number, text) with trailing-backslash continuations joined, as pip does."""
    result: list[tuple[int, str]] = []
    pending: list[str] = []
    first = 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not pending:
            first = number
        if raw.endswith("\\"):
            pending.append(raw[:-1])
            continue
        result.append((first, " ".join([*pending, raw])))
        pending = []
    if pending:
        result.append((first, " ".join(pending)))
    return result


def _requirements(target: Path, path: Path, private: bool) -> Iterator[Declaration]:
    rel = _rel(target, path)
    for number, raw in _logical_lines(_read(path)):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-", ".", "/")) or "://" in line:
            continue
        spec = line.split(" --", 1)[0].strip()  # per-requirement options such as --hash
        if "/" in spec or "\\" in spec or spec.lower().endswith(_ARCHIVES):
            continue  # a local path or archive, not a registry name
        if _PY_DIRECT.match(spec):
            continue
        if m := _PY_NAME.match(spec):
            yield Declaration(
                "PyPI", m.group(1), Location(path=rel, start_line=number, end_line=number), private
            )


def _pyproject(target: Path, path: Path, text: str, data: dict[str, Any]) -> Iterator[Declaration]:
    lines = text.splitlines()
    project = _table(data.get("project"))
    tool = _table(data.get("tool"))
    poetry = _table(tool.get("poetry"))
    private = any(
        _host(str(_table(entry).get("url", ""))) not in _PUBLIC_PYPI
        for section, key in (
            (tool.get("uv"), "index"),
            (poetry, "source"),
            (tool.get("pdm"), "source"),
        )
        for entry in _entries(_table(section).get(key))
    )

    specs: list[str] = list(_strings(project.get("dependencies")))
    # Build requirements are installed to run the build, so a missing one is just as exploitable.
    specs.extend(_strings(_table(data.get("build-system")).get("requires")))
    for group in _dict_values(project.get("optional-dependencies")):
        specs.extend(_strings(group))
    for group in _dict_values(data.get("dependency-groups")):
        specs.extend(_strings(group))
    names = [m.group(1) for s in specs if not _PY_DIRECT.match(s) and (m := _PY_NAME.match(s))]

    poetry_groups = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    poetry_groups += [
        g.get("dependencies") for g in _dict_values(poetry.get("group")) if isinstance(g, dict)
    ]
    for deps in poetry_groups:
        if isinstance(deps, dict):
            names.extend(
                name
                for name, spec in deps.items()
                if name.lower() != "python"
                and not (isinstance(spec, dict) and {"path", "git", "url"} & spec.keys())
            )

    rel = _rel(target, path)
    for name in names:
        line = _line_of(lines, name)
        yield Declaration("PyPI", name, Location(path=rel, start_line=line, end_line=line), private)


def _private_index_option(line: str) -> bool:
    """An index or find-links option whose source is not the public PyPI index."""
    m = _PY_INDEX_OPTION.match(line)
    if not m:
        return False
    if m.group("option") in ("-f", "--find-links"):
        return True  # local directories or pages of archives
    return _host(m.group("value")) not in _PUBLIC_PYPI


def _entries(value: object) -> list[Any]:
    """A TOML table or array of tables as a list."""
    if isinstance(value, list):
        return value
    return [value] if isinstance(value, dict) else []


def _table(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _strings(value: object) -> Iterable[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _dict_values(value: object) -> Iterable[Any]:
    return (
        [v for v in value.values() if isinstance(v, dict | list)] if isinstance(value, dict) else []
    )
