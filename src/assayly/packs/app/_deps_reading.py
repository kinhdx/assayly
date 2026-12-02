"""Reading the dependencies a target declares: shared by app.deps-exist and its proof tests, which
embed this file. Standard library only; the only other import is the shared file walk, which the
proof tests embed too.

It reads package.json, requirements files and pyproject.toml the way npm, pip, uv, Poetry and PDM
resolve them, and keeps only names that would be fetched from a registry.
"""

import json
import os
import re
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from assayly.packs.app._walk import iter_files, walkable

Ecosystem = Literal["npm", "PyPI"]

_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
# Specs npm resolves without the registry: protocols, git/GitHub shorthands, local folders
# (absolute, relative, home or Windows drive paths) and local tarballs.
_NPM_NOT_REGISTRY = re.compile(
    r"^(?:file:|link:|workspace:|portal:|patch:|git|https?:|github:|gitlab:|bitbucket:"
    r"|[\w.-]+/[\w.-]+|[./~\\]|[A-Za-z]:[\\/])"
    r"|\.(?:tgz|tar|tar\.gz)$",
    re.IGNORECASE,
)
_BRACES = re.compile(r"\{([^{}]*)\}")
_EXTGLOB_ONE = re.compile(r"@\(([^()|]*\|[^()]*)\)")
_PY_NAME = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
# PEP 508 direct reference: "name @ url", also written "name@ url" or "name[extra] @url".
_PY_DIRECT = re.compile(r"^\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\]\s*)?@")
_PY_INCLUDE = re.compile(r"^\s*(?:-r\s*|--requirement(?:\s*=\s*|\s+))(\S+)")
_ARCHIVES = (".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2")
# npm/yarn settings that point installs at a registry other than the public one.
# npmRegistryServer only at the top level of .yarnrc.yml: under npmScopes it serves one scope.
# No two \s runs meet, so a long run of spaces is read in linear time.
_NPM_REGISTRY_SETTING = re.compile(
    r"^(?:\s*registry(?:\s*=\s*|\s+)|[\"']?npmRegistryServer[\"']?\s*:\s*)[\"']?(?P<url>[^\s\"']+)"
)
_PUBLIC_NPM = ("registry.npmjs.org", "registry.yarnpkg.com")
_PY_INDEX_OPTION = re.compile(
    r"^\s*(?P<option>-i|--index-url|--extra-index-url|-f|--find-links)(?:\s+|=)(?P<value>\S+)"
)
_PUBLIC_PYPI = ("pypi.org", "pypi.python.org", "files.pythonhosted.org")


@dataclass(frozen=True)
class Declaration:
    ecosystem: Ecosystem
    name: str
    path: str  # POSIX, relative to the target
    line: int | None
    private_registry: bool


def normalise_pypi(name: str) -> str:
    """PEP 503 name normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


def maybe_private(decl: Declaration) -> bool:
    """A private registry or an npm scope could legitimately host the package."""
    return decl.private_registry or decl.name.startswith("@")


def declarations(
    target: Path, problems: list[str] | None = None, unwalked: list[str] | None = None
) -> Iterator[Declaration]:
    """Registry dependencies declared in the target.

    The target-relative paths of manifests that cannot be parsed go to ``problems``. When
    ``unwalked`` is given, directories that cannot be listed (so not read) go to it as well.
    """
    sink: list[str] = [] if problems is None else problems
    if unwalked is not None:
        found: list[str] = []
        for _ in iter_files(target, names={"package.json"}, unreadable=found):
            pass
        unwalked.extend(Path(os.path.relpath(f, target)).as_posix() for f in found)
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


def _npm(target: Path, problems: list[str]) -> Iterator[Declaration]:
    manifests = list(iter_files(target, names={"package.json"}))
    # A project-level config governs installs in its own directory and the projects below it.
    private_dirs = {
        p.parent
        for p in iter_files(target, names={".npmrc", ".yarnrc", ".yarnrc.yml"})
        if _npm_private_registry(_read(p))
    }
    parsed = [(path, _load_json(target, path, problems)) for path in manifests]
    local = {str(data.get("name")) for _, data in parsed if data.get("name")}
    # npm and yarn link a sibling package for a package of the same workspace (its root or a
    # member). pnpm 9 links only "workspace:" specs, which are not registry specs anyway, so
    # pnpm-workspace.yaml exempts nothing. A same-named project elsewhere proves nothing: the
    # lookup still runs and a miss goes to review.
    workspaces = _workspaces(
        [(path.parent, _npm_workspace_patterns(data)) for path, data in parsed],
        [(path.parent, str(data.get("name"))) for path, data in parsed if data.get("name")],
    )
    for path, data in parsed:
        linked = _linked(path.parent, workspaces)
        lines = _read(path).splitlines()
        private = any(d == path.parent or d in path.parent.parents for d in private_dirs)
        for section in _NPM_SECTIONS:
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, spec in deps.items():
                real = _npm_registry_name(str(name), str(spec))
                if real is None or real in linked:
                    continue
                line = _line_of(lines, str(name))
                yield Declaration(
                    "npm",
                    real,
                    _rel(target, path),
                    line,
                    private or real in local,
                )


def _npm_workspace_patterns(data: dict[str, Any]) -> list[str]:
    """Member patterns of a package.json "workspaces" (a list, or {"packages": [...]})."""
    spec = data.get("workspaces")
    if isinstance(spec, dict):
        spec = spec.get("packages")
    return [str(p) for p in _strings(spec)]


Workspace = tuple[Path, list[str], set[str]]  # root folder, member patterns, member names


def _workspaces(
    declared: list[tuple[Path, list[str]]], projects: list[tuple[Path, str]]
) -> list[Workspace]:
    """Each declared workspace with the names of the projects that are its members."""
    return [
        (root, patterns, {name for folder, name in projects if _member(folder, root, patterns)})
        for root, patterns in declared
        if patterns
    ]


def _linked(folder: Path, workspaces: list[Workspace]) -> set[str]:
    """Names a project in ``folder`` resolves inside its own workspace (as root or member)."""
    names: set[str] = set()
    for root, patterns, members in workspaces:
        if folder == root or _member(folder, root, patterns):
            names |= members
    return names


def _member(folder: Path, root: Path, patterns: list[str]) -> bool:
    """Whether ``folder`` matches the workspace ``patterns`` of ``root`` ("!" excludes)."""
    try:
        parts = folder.relative_to(root).parts
    except ValueError:
        return False
    included = excluded = False
    for pattern in patterns:
        negated = pattern.startswith("!")
        segments = [s for s in pattern.lstrip("!").strip("/").split("/") if s not in ("", ".")]
        if _glob(list(parts), segments):
            excluded, included = (True, included) if negated else (excluded, True)
    return included and not excluded


def _glob(parts: list[str], segments: list[str]) -> bool:
    """Path segments against glob segments, where "**" matches any number of segments.

    Dynamic programming over (segment, part) pairs: patterns come from the audited files, so a
    run of "**" must not make the match exponential.
    """
    # matched[j]: the segments seen so far match parts[:j].
    matched = [True] + [False] * len(parts)
    for segment in segments:
        # As node-glob and uv: wildcards do not enter folders whose name starts with a dot.
        if segment == "**":
            for j in range(1, len(parts) + 1):
                matched[j] = matched[j] or (matched[j - 1] and not parts[j - 1].startswith("."))
        else:
            hidden = not segment.startswith(".")
            matched = [False] + [
                matched[j]
                and any(fnmatchcase(parts[j], choice) for choice in _braces(segment))
                and not (hidden and parts[j].startswith("."))
                for j in range(len(parts))
            ]
    return matched[-1]


def _braces(segment: str, limit: int = 64) -> list[str]:
    """A glob segment with its {a,b} alternatives expanded, as npm's workspace globs do.

    At most ``limit`` results (the pattern comes from the audited files); past it, the segment is
    kept literally, which only means fewer members (more lookups, never fewer).
    """
    # npm's extglob "@(a|b)" (exactly one of) is the same set as "{a,b}".
    results, pending = (
        [],
        [_EXTGLOB_ONE.sub(lambda m: "{" + m.group(1).replace("|", ",") + "}", segment)],
    )
    while pending:
        item = pending.pop()
        found = next((m for m in _BRACES.finditer(item) if "," in m.group(1)), None)
        if found is None:
            results.append(item)
        else:
            head, tail = item[: found.start()], item[found.end() :]
            pending += [head + choice + tail for choice in found.group(1).split(",")]
        if len(results) + len(pending) > limit:
            return [segment]
    return results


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


def _load_json(target: Path, path: Path, problems: list[str]) -> dict[str, Any]:
    try:
        data = json.loads(_read(path))
    except json.JSONDecodeError:
        problems.append(_rel(target, path))
        return {}
    return data if isinstance(data, dict) else {}


def _python(target: Path, problems: list[str]) -> Iterator[Declaration]:
    projects: list[tuple[Path, str, dict[str, Any]]] = []
    for path in iter_files(target, names={"pyproject.toml"}):
        text = _read(path)
        try:
            projects.append((path, text, tomllib.loads(text)))
        except tomllib.TOMLDecodeError:
            problems.append(_rel(target, path))
    local = {name for _, _, data in projects if (name := _project_name(data))}
    # A project of a uv workspace (its root or a member) resolves the other members locally;
    # requirements files and projects outside it do not, so the lookup still runs (review).
    declared = []
    for path, _, data in projects:
        table = _table(_table(_table(data.get("tool")).get("uv")).get("workspace"))
        if table:
            include = [str(m) for m in _strings(table.get("members"))]
            exclude = [f"!{m}" for m in _strings(table.get("exclude"))]
            declared.append((path.parent, [".", *include, *exclude]))
    workspaces = _workspaces(
        declared,
        [(path.parent, name) for path, _, data in projects if (name := _project_name(data))],
    )

    def settle(decl: Declaration, exempt: set[str]) -> Declaration | None:
        name = normalise_pypi(decl.name)
        if name in exempt:
            return None
        return replace(decl, private_registry=True) if name in local else decl

    for path, private in _requirement_files(target).items():
        for decl in _requirements(target, path, private):
            if (kept := settle(decl, set())) is not None:
                yield kept
    for path, text, data in projects:
        # The project itself (extras) and its uv source overrides are resolved without PyPI.
        exempt = {_project_name(data)} | _uv_sourced_names(data) | _linked(path.parent, workspaces)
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
        # "workspace = false" sends the package back to the index.
        if any(
            _table(e).get("workspace") is True or _table(e).keys() & {"path", "git", "url"}
            for e in entries
        ):
            names.add(normalise_pypi(str(name)))
    return names


def _requirement_files(target: Path) -> dict[Path, bool]:
    """Requirement files to read, each with whether a private index may apply to it.

    These are requirements*.txt, files under requirements/, and in-target files they include with
    -r (any name). Installing a root file reads it and everything it includes with one index
    configuration, so an index option anywhere in that set applies to the whole set; a file read
    by several installs is private when any of them is.
    """
    roots = [
        p
        for p in iter_files(target, pattern="*.txt")
        if p.name.startswith("requirements") or p.parent.name == "requirements"
    ]
    children: dict[Path, set[Path]] = {}
    own_index: dict[Path, bool] = {}
    queue = list(roots)
    while queue:
        current = queue.pop()
        if current in own_index:
            continue
        lines = _logical_lines(_read(current))
        own_index[current] = any(_private_index_option(line) for _, line in lines)
        children[current] = set()
        for _, line in lines:
            if m := _PY_INCLUDE.match(line):
                # Only files the walk would accept (inside the target, no links) are followed.
                child = Path(os.path.normpath(current.parent / m.group(1)))
                if walkable(target, child):
                    children[current].add(child)
                    queue.append(child)

    private = dict.fromkeys(own_index, False)
    for root in roots:
        installed, todo = set(), [root]
        while todo:
            node = todo.pop()
            if node not in installed:
                installed.add(node)
                todo.extend(children.get(node, ()))
        if any(own_index[node] for node in installed):
            private.update(dict.fromkeys(installed, True))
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
            yield Declaration("PyPI", m.group(1), rel, number, private)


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
        yield Declaration("PyPI", name, rel, line, private)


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
