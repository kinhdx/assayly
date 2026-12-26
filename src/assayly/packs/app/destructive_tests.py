"""Tests that destroy data on whatever server the environment points to.

A test that runs ``DROP``, ``TRUNCATE`` or ``metadata.drop_all()`` through the application's own
connection settings is safe only while those settings name a throwaway database. Run in a shell
where ``DATABASE_URL`` points to a shared or production server, it empties that server.

Python test files are parsed (nothing is imported or run), each together with the ``conftest.py``
files above it. A file is reported, for review, when it destroys data, itself or through a function
of the project it calls, its connection follows the environment, and nothing it can be seen to do
ties the target to a local or test database. See
``docs/app-test-isolation.md`` for what counts as each.
"""

from __future__ import annotations

import ast
import os
import re
import warnings
from bisect import bisect_left
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path, PurePosixPath
from typing import ClassVar

from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._tools import TEST_PATH, iter_files

TOOL = ToolInfo(name="assayly", version=__version__)
MAX_BYTES = 1_000_000
_MAX_LOCATIONS = 20
_MAX_PARTS = 10  # of a dotted name
_MAX_FUNCTIONS = 100  # followed from one call, within a file

_EXECUTE = frozenset({"execute", "executemany", "executescript", "exec_driver_sql"})
_CONNECT = re.compile(r"(?i)^(create_(async_)?engine|(async_)?connect(_\w+)?|create_pool)$")
_STATEMENT = re.compile(
    r"""(?isx) ^\s*
    (?: (?P<verb>drop\s+(?:table|database|schema|user|role|view|materialized\s+view)
        |truncate(?:\s+table)?|delete\s+from|create\s+user)
        \s+ (?:if\s+(?:not\s+)?exists\s+)? (?:only\s+)?
        (?P<names>[^\s;(,]+(?:\s*,\s*[^\s;(,]+)*) (?P<rest>.*) )"""
)
_SQL_ARGUMENTS = frozenset({"statement", "sql", "query", "operation"})
_DROP_ALL = re.compile(r"(?i)(^|\.)(metadata|db)\.drop_all$")
# Without IF NOT EXISTS, which keeps a database that was there before the test.
_CREATE_DATABASE = re.compile(r"(?i)^\s*create\s+(?:database|schema)\s+(?!if\s)([^\s;(]+)")
# Quoted text, PostgreSQL's $$...$$ included; one left open runs to the end.
_QUOTED = (
    r"""'[^']*(?:'|\Z) | "[^"]*(?:"|\Z) | `[^`]*(?:`|\Z) | \$(?P<tag>\w*)\$.*?(?:\$(?P=tag)\$|\Z)"""
)
_SQL_TOKEN = re.compile(
    rf"""(?sx) (?P<comment>--[^\n]*|/\*.*?(?:\*/|\Z)) | {_QUOTED}
    | (?P<end>;) | [^;'"`$/-]+ | ."""
)
# Stands for an interpolated value in SQL text; a variable is shown by its name, `{name}`.
_HOLE = "{}"
_THROWAWAY = re.compile(
    r"(?i)(^|[^a-z])(tests?|testing|tmp|temp|pytest|dummy|fixture|sandbox)([^a-z]|$)"
)
# A variable that says where to connect. One named for tests is a setting of its own.
_TARGET_VARIABLE = re.compile(
    r"(?i)(^|_)(host|hostname|server|url|uri|dsn|endpoint|database)(_|$)|^PG(HOST|HOSTADDR|DATABASE|SERVICE)$"
)
_NOT_DATABASE = re.compile(r"(?i)(^|_)(api|http|https|web|site|proxy|redis|callback|webhook)(_|$)")
_LOCAL = re.compile(r"(?i)^(localhost|127(\.\d+){3}|::1|0\.0\.0\.0|host\.docker\.internal)$")
# Text a guard compares with: a local host, or the mark of a test database or environment.
_SAFE = re.compile(rf"{_LOCAL.pattern}|(?i:^_?tests?(ing)?_?$)")
_LITERAL_TARGET = re.compile(
    r"(?i)^[a-z0-9+]+://|^(localhost|127\.0\.0\.1|::1)$|(^|[\s;])(host|server)\s*="
)
_TARGET_ARGUMENTS = frozenset(
    {"host", "hostname", "server", "address", "url", "uri", "dsn", "conninfo"}
)
# What a test replaces to keep a module from connecting.
_HANDLE = re.compile(r"(?i)(^|_)(conn|connection|engine|session|db|cursor)$")
_CONNECTION = re.compile(r"(?i)connect|engine|session|pool|cursor|^(get_)?(db|database|client)$")
_THROWAWAY_MODULES = frozenset(
    {"testcontainers", "pytest_postgresql", "pytest_mysql", "pytest_docker"}
)
# Drivers whose connections are files or memory, not servers.
_LOCAL_DRIVERS = ("sqlite3", "aiosqlite", "duckdb")
# What a followed call must do to count: a view or an account it replaces is not lost data.
_LOSES_DATA = frozenset(
    {
        "DROP TABLE",
        "DROP DATABASE",
        "DROP SCHEMA",
        "TRUNCATE",
        "TRUNCATE TABLE",
        "DELETE FROM",
        "drop_all()",
    }
)
# A quick look before a module is parsed for the functions a test calls.
_MAY_DESTROY = re.compile(rb"(?i)drop|truncate|delete")
# With stand-ins in the test, what a called function gets may not be a connection at all.
_MOCKS = frozenset({"unittest.mock", "mock", "pytest_mock"})
_FAKE = re.compile(r"(?i)fake|mock|stub|dummy|spy")
_TEST_DATABASE = re.compile(r"(?i)^\w+_tests?$")
# WHERE outside quotes and parentheses; `_filtered` counts the latter.
_WHERE = re.compile(rf"(?isx) {_QUOTED} | [()] | \bwhere\b")


@dataclass
class _Module:
    """What one parsed file does, as far as this check cares."""

    imports: set[str] = field(default_factory=set)
    names: dict[str, str] = field(default_factory=dict)  # local name -> what was imported
    variables: set[str] = field(default_factory=set)  # environment variables that name a target
    reads_environment: bool = False
    connects: bool = False
    # Engines that can only be SQLite: the lines that create one, and the names that hold one.
    sqlite_lines: list[int] = field(default_factory=list)
    sqlite: set[str] = field(default_factory=set)
    opened: list[str] = field(default_factory=list)  # other calls that connect, by name
    used: set[str] = field(default_factory=set)  # names read, as written
    # Nodes that are part of a longer name, or name a connection only to replace it.
    not_used: set[int] = field(default_factory=set)
    literal_target: bool = False  # connects to a host or URL written in the file
    guarded: bool = False  # compares something with a local host or a test mark
    test_target: bool = False  # reads such a variable named for tests
    sets_target: bool = False  # sets such a variable itself
    patched: set[str] = field(default_factory=set)  # dotted names given to patch() or setattr()
    created: set[str] = field(default_factory=set)  # databases the file creates
    destroys: list[tuple[int, str, str]] = field(default_factory=list)  # line, action, object
    destroys_at: dict[int, list[tuple[str, str]]] = field(default_factory=dict)  # the same by line
    # Calls of a name: line, name as written, first names of the arguments.
    calls: list[tuple[int, str, frozenset[str]]] = field(default_factory=list)
    stand_ins: set[str] = field(default_factory=set)  # classes of the file and their instances
    failing: set[int] = field(default_factory=set)  # lines expected to raise
    functions: dict[str, tuple[int, int]] = field(default_factory=dict)  # name -> its lines
    nested: dict[str, list[str]] = field(default_factory=dict)  # function -> those defined in it
    mocks: bool = False  # uses stand-ins for objects
    cleans_up: bool = False  # rolls back, creates a schema or names a test database
    # Nodes that set a variable to what it was, or only when it was missing.
    defaults: set[int] = field(default_factory=set)


class TestIsolationCheck(Check):
    __test__ = False  # not a pytest class
    id = "app.test-isolation"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Tests that can destroy shared data"
    description: ClassVar[str] = (
        "Reports Python tests that drop or empty database objects through connection settings "
        "taken from the environment, with no sign of a local or test-only target."
    )
    reports_inputs: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        project = _Project(ctx.target)
        findings: list[Finding] = []
        unread = list(project.unread)
        for rel in project.tests():
            ctx.note_input(rel)
            module = project.module(rel)
            if module is None:
                unread.append(rel)
            else:
                finding = _judge(ctx, project, rel, module)
                if finding is not None:
                    findings.append(finding)
        if unread:
            findings.append(_incomplete(ctx, unread))
        return findings


class _Project:
    """The target's Python files, parsed on demand."""

    def __init__(self, target: Path) -> None:
        self.unread: list[str] = []  # folders that could not be listed
        self._files: dict[str, Path] = {}
        self._modules: dict[str, _Module | None] = {}
        self._destructive: dict[str, bool] = {}
        # Last part of a module's dotted name -> files that could be it.
        self._by_name: dict[str, list[str]] = {}
        walk_errors: list[str] = []
        for path in iter_files(target, pattern="*.py", unreadable=walk_errors):
            rel = path.relative_to(target).as_posix()
            try:
                Location(path=rel)
            except ValidationError:  # a name the report cannot hold
                continue
            self._files[rel] = path
            self._by_name.setdefault(_dotted(rel)[-1], []).append(rel)
        # The walker names folders by absolute path: keep the report to paths inside the target.
        self.unread = [Path(os.path.relpath(p, target)).as_posix() for p in walk_errors]

    def tests(self) -> list[str]:
        return sorted(
            rel
            for rel in self._files
            if TEST_PATH.search(rel) or PurePosixPath(rel).name == "conftest.py"
        )

    def module(self, rel: str) -> _Module | None:
        if rel not in self._modules:
            self._modules[rel] = _parse(self._files[rel], rel)
        return self._modules[rel]

    def may_destroy(self, rel: str) -> bool:
        if rel not in self._destructive:
            try:
                path = self._files[rel]
                found = path.stat().st_size <= MAX_BYTES and _MAY_DESTROY.search(path.read_bytes())
            except OSError:
                found = None
            self._destructive[rel] = bool(found)
        return self._destructive[rel]

    def conftests(self, rel: str) -> list[str]:
        """The ``conftest.py`` files pytest loads for a test file, other than itself."""
        found = [str(folder / "conftest.py") for folder in PurePosixPath(rel).parents]
        return [name for name in found if name in self._files and name != rel]

    def first_party(self, names: Iterable[str]) -> list[str]:
        """The project files that imported names refer to; the shortest path wins."""
        found = []
        for name in sorted(names):
            parts = name.split(".")
            matches = [
                rel
                for rel in self._by_name.get(parts[-1], [])
                if _dotted(rel)[-len(parts) :] == parts
            ]
            if matches:
                found.append(min(matches, key=lambda rel: (rel.count("/"), rel)))
        return found


def _dotted(rel: str) -> list[str]:
    parts = rel.removesuffix(".py").split("/")
    return parts[:-1] if parts[-1] == "__init__" and len(parts) > 1 else parts


def _judge(ctx: CheckContext, project: _Project, rel: str, module: _Module) -> Finding | None:
    """A finding when what the file destroys, or has destroyed, can be on a shared server."""
    unit = [module, *filter(None, map(project.module, project.conftests(rel)))]
    imports = set().union(*(part.imports for part in unit))
    if (
        any(part.guarded or part.sets_target or part.literal_target for part in unit)
        or _test_settings(unit)
        or _throwaway(imports)
    ):
        return None
    created = set().union(*(part.created for part in unit))
    destroys = _shared(module.destroys, created)
    # Says nothing about a function of the application, which may connect by itself.
    sqlite = _only_sqlite(project, unit)
    source = _environment_source(project, unit, imports) if destroys and not sqlite else None
    if source is not None:
        does = f"runs {', '.join(sorted({action for _, action in destroys}))}"
        lines = sorted({line for line, _ in destroys})
    else:
        source, does, lines = _through_calls(project, unit, created, sqlite)
    if source is None:
        return None
    return ctx.finding(
        rule_id="destructive-test-on-shared-settings",
        title="Test destroys data on the server the environment points to",
        message=(
            f"{rel} {does} on a connection that follows {source}. Nothing in "
            "the test or its conftest.py limits it to a local or test database, so running it "
            "where those settings name a shared server destroys data there."
        ),
        severity=Severity.MEDIUM,
        tool=TOOL,
        locations=[Location(path=rel, start_line=n, end_line=n) for n in lines[:_MAX_LOCATIONS]],
        remediation=(
            "Give tests settings of their own (for example TEST_DATABASE_URL), and stop the run "
            "when the host is not local or the database is not a test one. Use credentials "
            "without rights to drop or truncate in shared environments."
        ),
    )


def _shared(destroys: list[tuple[int, str, str]], created: set[str]) -> list[tuple[int, str]]:
    """(line, action) of the statements on objects not named or created as throwaway ones."""
    return [
        (line, action)
        for line, action, name in destroys
        if not (_THROWAWAY.search(name) or _own(action, name, created))
    ]


def _through_calls(
    project: _Project, unit: list[_Module], created: set[str], sqlite: bool
) -> tuple[str | None, str, list[int]]:
    """For the first called function that destroys data: its connection, what it does, the calls."""
    module = unit[0]
    if any(part.mocks or part.cleans_up or part.imports & _MOCKS for part in unit) or any(
        _local_driver(part.imports) for part in unit
    ):
        return None, "", []
    replaced = {_imported(name, part) for part in unit for name in part.patched}
    engines = set().union(*(part.sqlite for part in unit))
    lines: dict[tuple[str, str], list[int]] = {}
    for line, written, arguments in module.calls:
        # `wipe(session)`: the function works on the SQLite connection it is given.
        if sqlite and (arguments & engines or any(map(_HANDLE.search, arguments))):
            continue
        if arguments & module.stand_ins or line in module.failing:
            continue
        name = _imported(written, module)
        found = None if name in replaced else _project_function(project, module, name)
        if found is not None:
            lines.setdefault(found, []).append(line)
    for (rel, function), callers in sorted(lines.items(), key=lambda item: min(item[1])):
        owner = project.module(rel)
        if owner is None or owner.guarded or owner.sets_target or owner.literal_target:
            continue
        if _throwaway(owner.imports) or _local_driver(owner.imports) or _test_settings([owner]):
            continue
        reached = _reached(owner, function)
        inside = [
            (line, action, name)
            for line in reached & owner.destroys_at.keys()
            for action, name in owner.destroys_at[line]
            # What is dropped under a name built at run time is mostly the function's own.
            if not (action.startswith("DROP") and re.search("[{%]", name))
        ]
        actions = {action for _, action in _shared(inside, created | owner.created)} & _LOSES_DATA
        if not actions:
            continue
        # A file that connects by itself does not use a connection of the test.
        imports = {".".join(_dotted(rel)), *owner.imports}
        if not owner.connects:
            imports = imports.union(*(part.imports for part in unit))
        source = _environment_source(project, unit, imports)
        if source is not None:
            does = f"calls {function}() in {rel}, which runs {', '.join(sorted(actions))}"
            return source, does, sorted(set(callers))
    return None, "", []


def _project_function(project: _Project, module: _Module, name: str) -> tuple[str, str] | None:
    """The application file and function a dotted name refers to, when the file may destroy data."""
    parts = name.split(".")
    for cut in range(len(parts) - 1, 0, -1):
        owner = ".".join(parts[:cut])
        if owner not in module.imports:
            continue
        for rel in project.first_party([owner]):
            # Test code is judged as a file of its own.
            if TEST_PATH.search(rel) or not project.may_destroy(rel):
                return None
            found = project.module(rel)
            function = ".".join(parts[cut:])
            if found is not None and function in found.functions:
                return rel, function
    return None


def _reached(module: _Module, function: str) -> set[int]:
    """The lines of a function and of those of the same file it calls or passes on."""
    lines: set[int] = set()
    seen: set[str] = set()
    waiting = [function]
    while waiting and len(seen) < _MAX_FUNCTIONS:
        name = waiting.pop()
        if name in seen or name not in module.functions:
            continue
        seen.add(name)
        start, end = module.functions[name]
        own = set(range(start, end + 1))
        # The body of a function defined inside runs only when that one is called.
        for inner in module.nested.get(name, []):
            first_line, last_line = module.functions[inner]
            own.difference_update(range(first_line, last_line + 1))
        own.add(start)
        lines |= own
        owner = name.split(".<")[0].rpartition(".")[0]
        first_call = bisect_left(module.calls, start, key=lambda call: call[0])
        for line, called, arguments in islice(module.calls, first_call, None):
            if line > end:
                break
            if line not in own:
                continue
            first, _, rest = called.partition(".")
            if owner and first in {"self", "cls"}:
                waiting.append(f"{owner}.{rest}")
            else:
                waiting.append(_inner(module, name, called) or called)
            waiting += [_inner(module, name, passed) or passed for passed in sorted(arguments)]
    return lines


def _inner(module: _Module, scope: str, name: str) -> str | None:
    """The nearest function of that name defined in a function or in one around it."""
    while scope:
        if (found := f"{scope}.<{name}>") in module.functions:
            return found
        scope = scope.rpartition(".<")[0]
    return None


def _local_driver(imports: set[str]) -> bool:
    return any(name.split(".")[0] in _LOCAL_DRIVERS for name in imports)


def _own(action: str, name: str, created: set[str]) -> bool:
    """Whether a statement stays in a database the file creates: drops it, or names it."""
    if action in {"DROP USER", "DROP ROLE", "CREATE USER"}:  # these belong to the server
        return False
    if action in {"DROP DATABASE", "DROP SCHEMA"}:
        return name in created
    return "." in name and name.split(".")[0] in created


def _only_sqlite(project: _Project, unit: list[_Module]) -> bool:
    """Whether the files make SQLite engines and use no connection that can be another one."""
    if not any(part.sqlite_lines for part in unit):
        return False
    engines = set().union(*(part.sqlite for part in unit))
    for part in unit:
        for name in part.opened:
            # `engine.connect()` uses an engine of these files.
            receiver, _, method = name.rpartition(".")
            if method != "connect" or receiver.rsplit(".", 1)[-1] not in engines:
                return False
        if any(_application_connection(project, part, name) for name in part.used):
            return False
    return True


def _application_connection(project: _Project, module: _Module, name: str) -> bool:
    """Whether a name is a connection the file imports from the application: `shop.db.engine`."""
    parts = _imported(name, module).split(".")[:_MAX_PARTS]
    for cut in range(len(parts) - 1, 0, -1):
        owner = ".".join(parts[:cut])
        if owner in module.imports and (files := project.first_party([owner])):
            return any(map(_CONNECTION.search, parts[cut:])) and not TEST_PATH.search(files[0])
    return False


def _throwaway(imports: set[str]) -> bool:
    return bool({name.split(".")[0] for name in imports} & _THROWAWAY_MODULES)


def _test_settings(parts: list[_Module]) -> bool:
    """Whether the target comes from a variable for tests, with no ordinary one to fall back on."""
    return any(part.test_target for part in parts) and not any(part.variables for part in parts)


def _environment_source(project: _Project, unit: list[_Module], imports: set[str]) -> str | None:
    """How the connection follows the environment, in words, or None when it does not appear to."""
    replaced = set()  # project modules whose connection the test replaces
    for name in set().union(*(part.patched for part in unit)):
        owner, _, attribute = name.rpartition(".")
        modules = project.first_party([owner]) if owner else []
        if modules and _CONNECTION.search(attribute):
            replaced.update(modules)
        elif owner and not modules and _CONNECT.match(attribute):
            return None  # the driver's own connect(), whoever calls it
    # A conftest.py often reads the variable in a fixture and the test connects with it.
    variables = set().union(*(part.variables for part in unit))
    if variables and any(part.connects for part in unit):
        return f"environment variables ({', '.join(sorted(variables))})"
    for rel in project.first_party(imports):
        module = project.module(rel)
        if rel in replaced or module is None or not module.connects or TEST_PATH.search(rel):
            continue
        if module.guarded or module.literal_target or _throwaway(module.imports):
            continue
        if _only_sqlite(project, [module]):
            continue
        used = [module, *filter(None, map(project.module, project.first_party(module.imports)))]
        if any(part.reads_environment for part in used) and not _test_settings(used):
            return f"the application's settings ({rel} reads them from the environment)"
    return None


def _incomplete(ctx: CheckContext, unread: list[str]) -> Finding:
    shown = ", ".join(unread[:10]) + (" ..." if len(unread) > 10 else "")
    return ctx.finding(
        rule_id="test-files-unreadable",
        title="Some test files could not be read",
        message=(
            f"{len(unread)} Python test file(s) or folder(s) could not be read or parsed: {shown}."
        ),
        severity=Severity.INFO,
        tool=TOOL,
        locations=[Location(path=rel) for rel in unread[:_MAX_LOCATIONS]],
        remediation="Review these files by hand, or fix their syntax.",
    )


def _parse(path: Path, rel: str) -> _Module | None:
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # invalid escapes in the target's strings
            tree = ast.parse(path.read_bytes())
        module = _Module()
        # First, because an instance may be made higher up in the tree than its class.
        module.stand_ins = {node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)}
        package = rel.split("/")[:-1]
        for node in ast.walk(tree):
            _read(node, module, package)
        module.functions = dict(_functions(tree))
        for name in module.functions:
            if name.endswith(">"):
                module.nested.setdefault(name.rpartition(".<")[0], []).append(name)
        # A fixture that makes the engine hands it to tests under its own name.
        module.sqlite.update(
            name.rsplit(".", 1)[-1].strip("<>")
            for name, (start, end) in module.functions.items()
            if any(start <= line <= end for line in module.sqlite_lines[:_MAX_FUNCTIONS])
        )
        module.calls.sort(key=lambda call: call[0])
        for line, action, name in module.destroys:
            module.destroys_at.setdefault(line, []).append((action, name))
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    return module


def _functions(tree: ast.Module) -> Iterator[tuple[str, tuple[int, int]]]:
    """The functions of a file with their lines: `f`, `Class.method`, and `f.<g>` for g inside f."""
    waiting: list[tuple[ast.AST, str, bool]] = [(tree, "", False)]
    while waiting:
        node, owner, inside = waiting.pop()
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            name = f"{owner}.<{node.name}>" if inside else f"{owner}.{node.name}".lstrip(".")
            yield name, (node.lineno, node.end_lineno or node.lineno)
            owner, inside = name, True
        elif isinstance(node, ast.ClassDef) and not inside:
            owner = f"{owner}.{node.name}".lstrip(".")
        steps = (ast.stmt, ast.ExceptHandler, ast.match_case)
        children = [child for child in ast.iter_child_nodes(node) if isinstance(child, steps)]
        # The last definition of a name is the one in force.
        waiting += [(child, owner, inside) for child in reversed(children)]


def _read(node: ast.AST, module: _Module, package: list[str]) -> None:
    if isinstance(node, ast.Import):
        module.imports.update(alias.name for alias in node.names)
        module.names.update({alias.asname: alias.name for alias in node.names if alias.asname})
    elif isinstance(node, ast.ImportFrom):
        base = package[: len(package) - node.level + 1] if node.level else []
        name = ".".join([*base, *([node.module] if node.module else [])])
        if name:
            module.imports.add(name)
        module.names.update({a.asname or a.name: f"{name}.{a.name}" for a in node.names})
        # `from app import db`: db may be a module.
        module.imports.update(f"{name}.{a.name}".lstrip(".") for a in node.names if a.name != "*")
    elif isinstance(node, ast.Name | ast.Attribute):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name | ast.Attribute):
            module.not_used.add(id(node.value))
        if id(node) not in module.not_used and isinstance(node.ctx, ast.Load):
            module.used.add(_name(node))
    elif isinstance(node, ast.Subscript) and _name(node.value).endswith("dependency_overrides"):
        _replaced(module, [node.slice])
    elif isinstance(node, ast.Subscript) and _name(node.value).endswith("environ"):
        if id(node) not in module.defaults:
            _variable(module, node.slice, sets=isinstance(node.ctx, ast.Store))
    elif isinstance(node, ast.Assign):
        # Seen before the targets, which are deeper in the tree.
        if isinstance(node.value, ast.Call) and _name(node.value.func) in module.stand_ins:
            module.stand_ins.update(t.id for t in node.targets if isinstance(t, ast.Name))
        if any(_name(target).endswith("dependency_overrides") for target in node.targets):
            _replaced(module, [node.value])
        _hold_sqlite(module, node.targets, node.value)
        if _follows_environment(node.value):
            module.defaults.update(id(target) for target in node.targets)
    elif isinstance(node, ast.AnnAssign):
        _hold_sqlite(module, [node.target], node.value)
    elif isinstance(node, ast.If):
        missing = _missing_variable(node.test)
        for step in node.body if missing else []:
            for target in step.targets if isinstance(step, ast.Assign) else []:
                if isinstance(target, ast.Subscript) and list(_strings(target.slice)) == [missing]:
                    module.defaults.add(id(target))
    elif isinstance(node, ast.With | ast.AsyncWith):
        if any(
            _name(item.context_expr).endswith(("raises", "assertRaises")) for item in node.items
        ):
            module.failing.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    elif isinstance(node, ast.arg):
        module.mocks |= node.arg == "mocker"
    elif isinstance(node, ast.ClassDef):
        # pydantic settings fill their fields from the environment.
        module.reads_environment |= any(_name(b).endswith("BaseSettings") for b in node.bases)
    elif isinstance(node, ast.Compare):
        operands = [node.left, *node.comparators]
        module.guarded |= any(_SAFE.match(text) for item in operands for text in _strings(item))
    elif isinstance(node, ast.Set | ast.Tuple | ast.List):
        # A list of local hosts, compared by name elsewhere.
        module.guarded |= any(_LOCAL.match(text) for text in _strings(node))
    elif isinstance(node, ast.Call):
        _call(node, module)


def _replaced(module: _Module, nodes: list[ast.expr]) -> None:
    """`app.dependency_overrides[get_db] = ...` names a connection to replace it, not to use it."""
    for node in nodes:
        module.not_used.add(id(node))
        if isinstance(node, ast.Dict):
            module.not_used.update(map(id, node.keys))


def _hold_sqlite(module: _Module, targets: list[ast.expr], value: ast.expr | None) -> None:
    if isinstance(value, ast.Call) and _sqlite_engine(value):
        module.sqlite.update(_name(target).rsplit(".", 1)[-1] for target in targets)


def _call(node: ast.Call, module: _Module) -> None:
    name = _name(node.func)
    method = name.rsplit(".", 1)[-1]
    first = node.args[0] if node.args else None
    passed_names = [_name(value) for value in [*node.args, *(word.value for word in node.keywords)]]
    if "dependency_overrides" in name:
        _replaced(module, node.args)
    module.cleans_up |= (
        method == "rollback"
        or any(map(_rolls_back, node.keywords))
        # Not as the default of a variable, which gives way to a value from the shell.
        or (
            not re.search(r"environ|getenv|setenv", name)
            and any(_TEST_DATABASE.match(text) for value in node.args for text in _strings(value))
        )
    )
    if not any(_FAKE.search(passed) or _THROWAWAY.search(passed) for passed in passed_names):
        firsts = frozenset(passed.split(".")[0] for passed in passed_names)
        module.calls.append((node.lineno, name, firsts))
    if name.endswith(("environ.get", "getenv")) and first is not None:
        _variable(module, first, sets=False)
    elif method == "setenv" and first is not None:
        if len(node.args) > 1 and _follows_environment(node.args[1]):
            return
        _variable(module, first, sets=True)
    elif method in {"load_dotenv", "dotenv_values"}:
        module.reads_environment = True
    elif method == "setattr" or name.endswith(("patch", "patch.object")):
        # patch("app.db.connect"), monkeypatch.setattr(db, "connect", ...)
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            module.patched.add(first.value)
        elif first is not None and len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
            module.patched.add(f"{_name(first)}.{node.args[1].value!s}")
    elif method in {"startswith", "endswith"} and first is not None:
        module.guarded |= any(_SAFE.match(text) for text in _strings(first))
    elif _DROP_ALL.search(name):
        module.destroys.append((node.lineno, "drop_all()", _HOLE))
    elif method in _EXECUTE:
        passed = [first, *(word.value for word in node.keywords if word.arg in _SQL_ARGUMENTS)]
        texts = [_sql(argument) for argument in passed if argument is not None]
        for statement in (part for text in texts for part in _statements(text)):
            if created := _CREATE_DATABASE.match(statement):
                module.cleans_up = True
                database = _bare(created.group(1))
                if _HOLE not in database and "%" not in database:  # a name that can be matched
                    module.created.add(database)
            module.destroys += [(node.lineno, *found) for found in _destructive(statement)]
    called = _imported(name, module)
    if _CONNECT.match(called.rsplit(".", 1)[-1]) and called.split(".")[0] not in _LOCAL_DRIVERS:
        module.connects = True
        made = node.func.value if isinstance(node.func, ast.Attribute) else None
        if _sqlite_engine(node):
            module.sqlite_lines.append(node.lineno)
        elif not (isinstance(made, ast.Call) and _sqlite_engine(made)):
            module.opened.append(called)
        # A host given by name is a target whatever it says; a first argument may be anything.
        named = [word.value for word in node.keywords if word.arg in _TARGET_ARGUMENTS]
        module.literal_target |= any(text for value in named for text in _strings(value))
        module.literal_target |= any(
            _LITERAL_TARGET.search(text) for value in node.args[:1] for text in _strings(value)
        )


def _sqlite_engine(node: ast.Call) -> bool:
    """`create_engine(f"sqlite:///{path}")`, or one with an option no other driver takes."""
    urls = [*node.args[:1], *(word.value for word in node.keywords if word.arg == "url")]
    return any(_sql(url).lower().startswith("sqlite") for url in urls) or any(
        word.arg == "connect_args"
        and isinstance(word.value, ast.Dict)
        and any(
            isinstance(key, ast.Constant) and key.value == "check_same_thread"
            for key in word.value.keys
        )
        for word in node.keywords
    )


def _rolls_back(word: ast.keyword) -> bool:
    off = isinstance(word.value, ast.Constant) and not word.value.value
    return word.arg == "force_rollback" and not off


def _environment_read(node: ast.AST) -> str | None:
    """The variable an expression reads from the environment, when it is written there."""
    read: ast.AST | None = None
    if isinstance(node, ast.Subscript) and _name(node.value).endswith("environ"):
        read = node.slice
    elif isinstance(node, ast.Call) and _name(node.func).endswith(("environ.get", "getenv")):
        read = node.args[0] if node.args else None
    if isinstance(read, ast.Constant) and isinstance(read.value, str):
        return read.value
    return None


def _follows_environment(node: ast.AST) -> bool:
    """Whether a value can be that of an ordinary variable as it is: `os.getenv("X") or "..."`.

    One that is changed on the way (`os.environ["X"] + "_test"`) is a value of the test's own.
    """
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        return _follows_environment(node.values[-1])  # an earlier one only when it is empty
    if isinstance(node, ast.BoolOp):
        return any(map(_follows_environment, node.values))
    if isinstance(node, ast.IfExp):
        return _follows_environment(node.body) or _follows_environment(node.orelse)
    name = _environment_read(node)
    if name is None:
        return False
    if _names_target(name) and not _THROWAWAY.search(name.replace("_", " ")):
        return True
    return isinstance(node, ast.Call) and any(map(_follows_environment, node.args[1:]))


def _missing_variable(test: ast.AST) -> str | None:
    """The variable a condition finds unset: `"X" not in os.environ`, `not os.getenv("X")`."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _environment_read(test.operand)
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        if isinstance(test.ops[0], ast.NotIn) and _name(test.comparators[0]).endswith("environ"):
            return next(_strings(test.left), None)
        other = test.comparators[0]
        if isinstance(test.ops[0], ast.Is) and isinstance(other, ast.Constant):
            return _environment_read(test.left) if other.value is None else None
    return None


def _names_target(name: str) -> bool:
    return bool(_TARGET_VARIABLE.search(name)) and not _NOT_DATABASE.search(name)


def _variable(module: _Module, node: ast.AST, *, sets: bool) -> None:
    """Note a read or a write of an environment variable."""
    if not sets:
        module.reads_environment = True
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return
    name = node.value
    if not _names_target(name):
        return
    if sets:
        module.sets_target = True
    elif _THROWAWAY.search(name.replace("_", " ")):
        module.test_target = True
    else:
        module.variables.add(name)


def _statements(sql: str) -> list[str]:
    """The statements of a SQL text, without comments; a `;` inside quotes separates nothing."""
    parts = [""]
    for token in _SQL_TOKEN.finditer(sql):
        if token.group("end"):
            parts.append("")
        else:
            parts[-1] += " " if token.group("comment") else token.group()
    return parts


def _destructive(statement: str) -> list[tuple[str, str]]:
    """(action, object) for each object a statement destroys, or each account it changes."""
    found = _STATEMENT.match(statement)
    if found is None:
        return []
    action = " ".join(found.group("verb").upper().split())
    if action == "DELETE FROM" and _filtered(found.group("rest")):
        return []
    return [(action, _bare(name)) for name in re.split(r"\s*,\s*", found.group("names"))]


def _filtered(rest: str) -> bool:
    """Whether a DELETE has a WHERE of its own, not one in a string or a subquery."""
    depth = 0
    for token in _WHERE.finditer(rest):
        text = token.group()
        depth += (text == "(") - (text == ")")
        if depth == 0 and text.lower() == "where":
            return True
    return False


def _imported(name: str, module: _Module) -> str:
    """A dotted name with its first part as imported: `pg.connect` is `psycopg.connect`."""
    first, dot, rest = name.partition(".")
    return module.names.get(first, first) + dot + rest


def _bare(name: str) -> str:
    return re.sub(r"[`\"'\[\]]", "", name).lower()


def _sql(node: ast.AST) -> str:
    """The text of a string expression, with a hole for each part that is not constant."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else _HOLE
    if isinstance(node, ast.FormattedValue) and isinstance(node.value, ast.Name | ast.Attribute):
        return f"{{{_name(node.value)}}}"
    if isinstance(node, ast.JoinedStr):
        return "".join(_sql(value) for value in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _sql(node.left) + _sql(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _sql(node.left)
    if isinstance(node, ast.Call):
        name = _name(node.func).rsplit(".", 1)[-1]
        if name in {"text", "SQL"} and node.args:
            return _sql(node.args[0])
        if name == "format" and isinstance(node.func, ast.Attribute):
            return _sql(node.func.value)
    return _HOLE


def _strings(node: ast.AST) -> Iterator[str]:
    items = node.elts if isinstance(node, ast.Tuple | ast.List | ast.Set) else [node]
    for item in items:
        if isinstance(item, ast.Constant) and isinstance(item.value, str):
            yield item.value


def _name(node: ast.AST) -> str:
    """The dotted name of an expression; calls and indexes inside it are skipped over."""
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Subscript):
            node = node.value
        else:
            break
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))
