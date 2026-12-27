"""Project hygiene: manifests without a lockfile, end-of-life runtimes, code without tests.

Reads manifests and runtime pins as text (nothing is run or installed) with the rules in
``data/project-hygiene.yaml`` and reports:

- a ``package.json``, ``pyproject.toml`` or ``Pipfile`` that declares dependencies with no
  lockfile in its folder or a folder above it (needs review: published libraries often leave the
  lockfile out on purpose);
- a runtime pinned only to versions past their end of life, as of the date the release data was
  read: ``.nvmrc``, ``.node-version``, ``.python-version``, ``.tool-versions``, ``engines.node``
  in ``package.json``, ``requires-python`` in ``pyproject.toml`` and the official ``node`` and
  ``python`` images in Dockerfiles. A range that also allows a supported version (``>=18``) is not
  reported;
- source code with no test files and no test script (needs review: tests may live elsewhere).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache
from importlib.resources import files
from pathlib import Path, PurePosixPath
from typing import Any, ClassVar

import yaml
from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._tools import cwe, iter_files

TOOL = ToolInfo(name="assayly", version=__version__)
MAX_BYTES = 1_000_000
_NAMES = {"node": "Node.js", "python": "Python"}
_PIN_FILES = {".nvmrc": "node", ".node-version": "node", ".python-version": "python"}
_TOOL_VERSIONS = {"nodejs": "node", "node": "node", "python": "python"}
_DOCKER_IMAGE = re.compile(
    r"^[ \t]*FROM[ \t]+(?:--\S+[ \t]+)*(?:docker\.io/)?(?:library/)?(node|python):([^\s@]+)",
    re.IGNORECASE,
)
# `name[extras]==1.2.3`, optionally with a marker and a trailing line continuation; no wildcards.
_REQUIREMENT_PINNED = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*===?\s*[^\s;*,\\]+\s*(?:;[^\\]*)?\\?$"
)


@cache
def load_rules() -> dict[str, Any]:
    text = (files("assayly.packs.app") / "data" / "project-hygiene.yaml").read_text(
        encoding="utf-8"
    )
    data: dict[str, Any] = yaml.safe_load(text)
    return data


@dataclass(frozen=True)
class _Version:
    """A runtime release line: a Node.js major (``"0.10"`` before 4) or a Python minor."""

    runtime: str
    key: str


@dataclass
class _Scan:
    names: dict[str, set[str]] = field(default_factory=dict)  # folder -> file names
    manifests: list[tuple[str, Path]] = field(default_factory=list)
    pins: list[tuple[str, Path]] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    tests: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)


class ProjectHygieneCheck(Check):
    id = "app.project-hygiene"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Lockfiles, supported runtimes and tests"
    description: ClassVar[str] = (
        "Reports dependency manifests without a lockfile, runtimes (Node.js, Python) pinned only "
        "to versions past their end of life, and source code without a test suite."
    )
    reports_inputs: ClassVar[bool] = True

    def __init__(self, rules: dict[str, Any] | None = None) -> None:
        self._rules = rules

    def run(self, ctx: CheckContext) -> list[Finding]:
        rules = self._rules or load_rules()
        scan = _scan(ctx.target, rules)
        # The files it opens. Sources and tests are only looked at by name, so they are not noted
        # as read; one test stands for the test-suite rule when nothing else was there to check.
        tested = len(scan.sources) >= rules["min_source_files"]
        opened = [rel for rel, _ in scan.manifests + scan.pins]
        for rel in opened or (scan.tests[:1] if tested else []):
            ctx.note_input(rel)
        findings: list[Finding] = []
        npm_tests = False
        for rel, path in scan.manifests:
            data = _read_manifest(path, scan, rel)
            if data is None:
                continue
            if path.name == "package.json":
                npm_tests |= _has_test_script(data, rules)
            if _declares_dependencies(path.name, data) and not _locked(rel, path, scan, rules):
                findings.append(_unlocked(ctx, rel, rules))
            for line, runtime, versions, text in _manifest_runtimes(path.name, data, rules):
                findings.extend(_end_of_life(ctx, rules, rel, line, runtime, versions, text))
        for rel, path in scan.pins:
            content = _read(path, scan, rel)
            if content is None:
                continue
            for line, runtime, versions, value in _pinned_runtimes(path.name, content, rules):
                findings.extend(_end_of_life(ctx, rules, rel, line, runtime, versions, value))
        if tested and not scan.tests and not npm_tests:
            findings.append(_untested(ctx, scan))
        if scan.unreadable:
            findings.append(_incomplete(ctx, scan))
        return findings


def _scan(target: Path, rules: dict[str, Any]) -> _Scan:
    scan = _Scan()
    walk_errors: list[str] = []
    skip = {name.lower() for name in rules["skip_dirs"]}
    test_dirs = {name.lower() for name in rules["tests"]["dirs"]}
    suffixes = tuple(rules["source_suffixes"])
    not_code = tuple(rules["tests"]["not_code"])
    for path in iter_files(target, unreadable=walk_errors):
        rel = path.relative_to(target).as_posix()
        try:
            Location(path=rel)
        except ValidationError:  # a name the report cannot hold
            continue
        folders = rel.split("/")[:-1]
        lowered = {folder.lower() for folder in folders}
        if skip & lowered:
            continue
        scan.names.setdefault("/".join(folders), set()).add(path.name)
        name = path.name
        # Test names do not count on data files (`docker-compose.test.yml` is not a test).
        if lowered & test_dirs or (
            not name.lower().endswith(not_code)
            and any(fnmatch.fnmatchcase(name, pattern) for pattern in rules["tests"]["names"])
        ):
            scan.tests.append(rel)
            continue  # a project inside a test folder is a test input
        if name in rules["lockfiles"]:
            scan.manifests.append((rel, path))
        elif name in _PIN_FILES or name == ".tool-versions" or _is_dockerfile(name):
            scan.pins.append((rel, path))
        elif name.endswith(suffixes):
            scan.sources.append(rel)
    # The walker names folders by absolute path: keep the report to paths inside the target.
    scan.unreadable.extend(Path(os.path.relpath(f, target)).as_posix() for f in walk_errors)
    return scan


def _is_dockerfile(name: str) -> bool:
    name = name.lower()
    return (
        name in {"dockerfile", "containerfile"}
        or name.startswith(("dockerfile.", "dockerfile-", "containerfile."))
        or name.endswith((".dockerfile", ".containerfile"))
    ) and not name.endswith(".dockerignore")


def _read(path: Path, scan: _Scan, rel: str) -> str | None:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise OSError("too large")
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        scan.unreadable.append(rel)
        return None


def _read_manifest(path: Path, scan: _Scan, rel: str) -> dict[str, Any] | None:
    text = _read(path, scan, rel)
    if text is None:
        return None
    try:
        data = json.loads(text) if path.name == "package.json" else tomllib.loads(text)
    except (ValueError, RecursionError):
        scan.unreadable.append(rel)
        return None
    if not isinstance(data, dict):
        scan.unreadable.append(rel)
        return None
    return data


def _table(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    return value if isinstance(value, dict) else {}


def _nonempty(value: Any) -> bool:
    return isinstance(value, (dict, list)) and bool(value)


def _declares_dependencies(name: str, data: dict[str, Any]) -> bool:
    if name == "package.json":
        keys = ("dependencies", "devDependencies", "optionalDependencies")
        return any(_nonempty(data.get(key)) for key in keys)
    if name == "Pipfile":
        return _nonempty(data.get("packages")) or _nonempty(data.get("dev-packages"))
    project = _table(data, "project")
    extras = project.get("optional-dependencies")
    groups = data.get("dependency-groups")
    poetry = _table(_table(data, "tool"), "poetry")
    poetry_deps = poetry.get("dependencies")
    poetry_groups = [
        _table(group, "dependencies")
        for group in _table(poetry, "group").values()
        if isinstance(group, dict)
    ]
    return (
        _nonempty(project.get("dependencies"))
        or (isinstance(extras, dict) and any(_nonempty(v) for v in extras.values()))
        or (isinstance(groups, dict) and any(_nonempty(v) for v in groups.values()))
        or (isinstance(poetry_deps, dict) and any(k != "python" for k in poetry_deps))
        or _nonempty(poetry.get("dev-dependencies"))
        or any(_nonempty(group) for group in poetry_groups)
    )


def _locked(rel: str, path: Path, scan: _Scan, rules: dict[str, Any]) -> bool:
    locks = set(rules["lockfiles"][path.name])
    folders = rel.split("/")[:-1]
    for depth in range(len(folders), -1, -1):
        if locks & scan.names.get("/".join(folders[:depth]), set()):
            return True
    if path.name != "pyproject.toml":
        return False
    pattern = rules["pinned_requirements"]
    root = path.parents[rel.count("/")]
    return any(
        fnmatch.fnmatchcase(name, pattern) and _all_pinned(path.parent / name, root)
        for name in scan.names.get("/".join(folders), set())
    )


def _all_pinned(path: Path, root: Path) -> bool:
    """Whether every requirement in a requirements file, and the files it includes, is pinned."""
    requirements = _requirements(path, root.resolve(), (), [0])
    return bool(requirements) and all(_REQUIREMENT_PINNED.match(r) for r in requirements or ())


_INCLUDE = re.compile(r"^(?:-r\s*|--requirement(?:\s+|=))(\S+)$")


def _requirements(
    path: Path, root: Path, parents: tuple[Path, ...], reads: list[int]
) -> list[str] | None:
    """Requirement lines of ``path`` and its ``-r`` includes; None when one is not pinnable.

    ``parents`` is the include chain (a file in it is a loop); ``reads`` counts files read, so
    a file included from many places cannot make the walk explode.
    """
    try:
        resolved = path.resolve()
        resolved.relative_to(root)  # includes stay inside the target
        reads[0] += 1
        if resolved in parents or reads[0] > 50 or path.stat().st_size > MAX_BYTES:
            return None
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    requirements: list[str] = []
    for line in lines:
        # pip comments start at a `#` after whitespace; `#egg=` in a URL is not one.
        text = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
        text = re.sub(r"\s--hash[=\s]\S+", "", text)  # hashes on the requirement's own line
        if not text:
            continue
        if text.startswith(("-e", "--editable")):
            return None  # a local or VCS checkout, not a pinned version
        include = _INCLUDE.match(text)
        if include:
            included = _requirements(
                path.parent / include.group(1), root, (*parents, resolved), reads
            )
            if included is None:
                return None
            requirements.extend(included)
        elif not text.startswith("-"):  # other options: --hash, -c, --index-url, ...
            requirements.append(text)
    return requirements


def _has_test_script(data: dict[str, Any], rules: dict[str, Any]) -> bool:
    scripts = data.get("scripts")
    test = scripts.get("test") if isinstance(scripts, dict) else None
    return (
        isinstance(test, str)
        and bool(test.strip())
        and rules["tests"]["npm_placeholder"] not in test
    )


# --- Runtime versions ---------------------------------------------------------------------------

Found = tuple[int | None, str, list[_Version], str]  # line, runtime, allowed versions, text


def _manifest_runtimes(name: str, data: dict[str, Any], rules: dict[str, Any]) -> list[Found]:
    if name == "package.json":
        engines = data.get("engines")
        spec = engines.get("node") if isinstance(engines, dict) else None
        if isinstance(spec, str):
            allowed = _node_range(spec, rules)
            if allowed is not None:
                return [(None, "node", allowed, f'"engines": {{"node": "{spec}"}}')]
    elif name == "pyproject.toml":
        project = _table(data, "project")
        spec = project.get("requires-python")
        if isinstance(spec, str):
            allowed = _python_range(spec, rules)
            if allowed is not None:
                return [(None, "python", allowed, f'requires-python = "{spec}"')]
    return []


def _pinned_runtimes(name: str, text: str, rules: dict[str, Any]) -> list[Found]:
    lines = text.splitlines()
    out: list[Found] = []
    if name in _PIN_FILES:
        runtime = _PIN_FILES[name]
        for number, line in enumerate(lines, 1):
            value = line.split("#", 1)[0].strip()
            if value:  # the first version is the one used
                version = _version(runtime, value, rules)
                if version is not None:
                    out.append((number, runtime, [version], value))
                break
    elif name == ".tool-versions":
        for number, line in enumerate(lines, 1):
            words = line.split("#", 1)[0].split()
            if len(words) >= 2 and words[0] in _TOOL_VERSIONS:
                runtime = _TOOL_VERSIONS[words[0]]
                version = _version(runtime, words[1], rules)
                if version is not None:
                    out.append((number, runtime, [version], f"{words[0]} {words[1]}"))
    else:  # Dockerfile
        for number, line in enumerate(lines, 1):
            found = _DOCKER_IMAGE.match(line)
            if found and "$" not in found.group(2):
                runtime = found.group(1).lower()
                version = _version(runtime, found.group(2), rules, image=True)
                if version is not None:
                    out.append((number, runtime, [version], line.strip()[:200]))
    return out


def _version(
    runtime: str, value: str, rules: dict[str, Any], image: bool = False
) -> _Version | None:
    """The release line a pin names, or None when it floats (``lts/*``, ``3``) or is unknown."""
    table = rules["runtimes"][runtime]
    value = value.strip().strip("\"'")
    if runtime == "node":
        if value.lower().startswith("lts/"):
            major = table["codenames"].get(value[4:].lower())
            return _Version("node", str(major)) if major is not None else None
        found = re.match(r"^v?(\d+)(?:\.(\d+))?", value)
        if not found:
            return None
        key = found.group(1) if found.group(1) != "0" else f"0.{found.group(2) or ''}"
        return _Version("node", key) if key in table["end_of_life"] else None
    # Python: a minor is needed; a bare major (`python:3-slim`) floats.
    found = re.match(r"^(?:python-?)?(\d+)\.(\d+)" if not image else r"^(\d+)\.(\d+)", value)
    if not found:
        return None
    key = f"{found.group(1)}.{found.group(2)}"
    return _Version("python", key) if key in table["end_of_life"] else None


def _ended(rules: dict[str, Any], version: _Version) -> str | None:
    """The end-of-life date of ``version`` when it is on or before the read date."""
    date = rules["runtimes"][version.runtime]["end_of_life"].get(version.key)
    return date if isinstance(date, str) and len(date) == 10 and date <= rules["read"] else None


def _majors(rules: dict[str, Any]) -> list[int]:
    return sorted({int(k.split(".")[0]) for k in rules["runtimes"]["node"]["end_of_life"]})


_SEMVER = re.compile(
    r"^(<=|>=|<|>|=|\^|~)?v?(\d{1,9}|[xX*])(?:\.(\d{1,9}|[xX*]))?(?:\.(\d{1,9}|[xX*]))?"
    r"(?:[-+][0-9A-Za-z.-]*)?$"
)


def _node_range(spec: str, rules: dict[str, Any]) -> list[_Version] | None:
    """Node.js release lines an ``engines.node`` range allows, or None when it cannot be read.

    A line is allowed when the range admits some version of it. Lines past the newest known one
    count as allowed (and supported), so an open range is never reported.
    """
    known = _majors(rules)
    top = known[-1] + 1
    allowed: set[int] = set()
    for part in spec.split("||"):
        part = re.sub(r"(<=|>=|<|>|=|\^|~)\s+", r"\1", part.strip())
        hyphen = re.fullmatch(r"(\S+)\s+-\s+(\S+)", part)
        comparators = [f">={hyphen.group(1)}", f"<={hyphen.group(2)}"] if hyphen else part.split()
        low, high = 0, top
        for comparator in comparators or ["*"]:
            bounds = _bounds(comparator, top)
            if bounds is None:
                return None
            # Lines past the table all stand for `top`, so `29` or `>=30` allows `top`.
            low, high = max(low, min(bounds[0], top)), min(high, bounds[1])
        allowed.update(range(low, high + 1))
    out: list[_Version] = []
    for major in sorted(allowed):
        if major > known[-1]:
            version = _Version("node", str(top))  # newer than the table: supported
        elif major < known[1]:
            version = _Version("node", "0.12")  # 0.x and io.js 1-3 all ended by 2016
        else:
            version = _Version("node", str(major))
        if version not in out:
            out.append(version)
    return out


def _bounds(comparator: str, top: int) -> tuple[int, int] | None:
    found = _SEMVER.match(comparator)
    if not found:
        return None
    op, *parts = found.groups()
    if parts[0] in {"x", "X", "*"}:
        return (0, top) if op in {None, "=", ">=", "^", "~"} else None
    major = int(parts[0])
    minor = None if parts[1] in {None, "x", "X", "*"} else int(parts[1])
    patch = None if parts[2] in {None, "x", "X", "*"} else int(parts[2])
    if op in {None, "=", "^", "~"}:
        return (major, major)
    if op == ">=":
        return (major, top)
    if op == ">":
        return (major + 1, top) if minor is None else (major, top)
    if op == "<=":
        return (0, major)
    # "<": 18 and 18.0.0 exclude the whole line; 18.1 keeps 18.0.x.
    return (0, major - 1) if not minor and not patch else (0, major)


def _python_range(spec: str, rules: dict[str, Any]) -> list[_Version] | None:
    """Python minors a ``requires-python`` specifier set allows, or None when it cannot be read."""
    keys = sorted(rules["runtimes"]["python"]["end_of_life"], key=_release)
    major, minor = _release(keys[-1])[:2]
    candidates = [*keys, f"{major}.{minor + 1}"]
    checks: list[Callable[[tuple[int, ...]], bool]] = []
    releases: list[tuple[int, ...]] = []
    for item in spec.split(","):
        parsed = _specifier(item.strip())
        if parsed is None:
            return None
        checks.append(parsed[0])
        releases.append(parsed[1])
    allowed = []
    for key in candidates:
        minor_release = _release(key)
        # Patches where a specifier's answer can change: its own patch and the ones beside it.
        patches = {0, 10_000}
        for release in releases:
            if release[:2] == minor_release and len(release) > 2:
                patches.update({max(release[2] - 1, 0), release[2], release[2] + 1})
        if any(all(c((*minor_release, patch)) for c in checks) for patch in patches):
            allowed.append(_Version("python", key))
    return allowed


def _release(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _specifier(item: str) -> tuple[Callable[[tuple[int, ...]], bool], tuple[int, ...]] | None:
    found = re.fullmatch(r"(===|~=|==|!=|<=|>=|<|>)\s*(\d{1,9}(?:\.\d{1,9}){0,3})(\.\*)?", item)
    if not found:
        return None
    op, text, star = found.groups()
    spec = _release(text)
    if star and op not in {"==", "!="}:
        return None

    def padded(version: tuple[int, ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
        width = max(len(version), len(spec))
        return version + (0,) * (width - len(version)), spec + (0,) * (width - len(spec))

    def check(version: tuple[int, ...]) -> bool:
        if star:
            match = version[: len(spec)] == spec
            return match if op == "==" else not match
        v, s = padded(version)
        if op == "~=":
            return len(spec) >= 2 and v >= s and version[: len(spec) - 1] == spec[:-1]
        return {
            "===": v == s,
            "==": v == s,
            "!=": v != s,
            "<=": v <= s,
            ">=": v >= s,
            "<": v < s,
            ">": v > s,
        }[op]

    return check, spec


# --- Findings -----------------------------------------------------------------------------------


def _end_of_life(
    ctx: CheckContext,
    rules: dict[str, Any],
    rel: str,
    line: int | None,
    runtime: str,
    versions: list[_Version],
    text: str,
) -> list[Finding]:
    ended = [(v, _ended(rules, v)) for v in versions]
    if not ended or any(date is None for _, date in ended):
        return []
    name = _NAMES[runtime]
    lines = ", ".join(f"{name} {v.key} ({date})" for v, date in ended[-3:])
    what = (
        f"pins {name} {ended[0][0].key}, past its end of life on {ended[0][1]}"
        if len(ended) == 1
        else f"allows only {name} versions past their end of life: {lines}"
    )
    here = Location(path=rel, start_line=line)
    source = rules["sources"][runtime]
    return [
        ctx.finding(
            rule_id="runtime-end-of-life",
            title=f"{name} version past its end of life",
            message=f"{rel} {what}, as of the release data read {rules['read']}. "
            "It no longer gets security or bug fixes.",
            severity=Severity.MEDIUM,
            tool=TOOL,
            locations=[here],
            evidence=[
                ctx.evidence(
                    f"Runtime pin; end of life per {source} (read {rules['read']})",
                    location=here,
                    snippet=text[:200],
                )
            ],
            classifications=[cwe(1104)],
            remediation=f"Move to a supported {name} release line and update the pin.",
        )
    ]


def _unlocked(ctx: CheckContext, rel: str, rules: dict[str, Any]) -> Finding:
    locks = ", ".join(rules["lockfiles"][PurePosixPath(rel).name])
    return ctx.finding(
        rule_id="manifest-without-lockfile",
        title="Dependencies declared without a lockfile",
        message=f"{rel} declares dependencies, but no lockfile ({locks}) was found in its folder "
        "or a folder above it, so each install may resolve different versions. A published "
        "library may leave its lockfile out on purpose, so this needs review.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[Location(path=rel)],
        classifications=[cwe(1357)],
        remediation="Commit the lockfile your package manager writes and install from it in CI "
        "(npm ci, uv sync --locked, poetry install).",
    )


def _untested(ctx: CheckContext, scan: _Scan) -> Finding:
    return ctx.finding(
        rule_id="no-test-suite",
        title="No test suite found",
        message=f"{len(scan.sources)} source files were found, but no test files (tests/ folders, "
        "test_*.py, *.test.*, *.spec.*) and no package.json test script. Tests kept in "
        "another repository are not seen, so this needs review.",
        severity=Severity.LOW,
        tool=TOOL,
        # The project's manifests (where a test script or test dependencies would go), else a
        # sample of its source files.
        locations=[
            Location(path=rel)
            for rel in (sorted(r for r, _ in scan.manifests) or sorted(scan.sources))[:5]
        ],
        remediation="Add tests for the code paths that matter most and run them in CI.",
    )


def _incomplete(ctx: CheckContext, scan: _Scan) -> Finding:
    shown = sorted(set(scan.unreadable))[:5]
    more = len(set(scan.unreadable)) - len(shown)
    return ctx.finding(
        rule_id="project-files-unreadable",
        title="Some project files were not read",
        message="These files could not be read or parsed, or are larger than 1 MB: "
        + ", ".join(shown)
        + (f" and {more} more" if more > 0 else "")
        + ". Lockfiles, runtime pins or tests in them were missed.",
        severity=Severity.INFO,
        tool=TOOL,
    )
