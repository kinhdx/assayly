"""Decides for `app.test-isolation` whether what a test destroys can be on a shared server."""

from __future__ import annotations

import os
import re
from bisect import bisect_left
from collections.abc import Iterable
from itertools import islice
from pathlib import Path, PurePosixPath

from pydantic import ValidationError

from assayly.models import Location
from assayly.packs.app._isolation_python import read_python
from assayly.packs.app._isolation_records import (
    CONNECT,
    LOCAL_DRIVERS,
    MAX_BYTES,
    MAX_FUNCTIONS,
    THROWAWAY,
    Module,
    imported,
)
from assayly.packs.app._tools import TEST_PATH, iter_files

_MAX_PARTS = 10  # of a dotted name
# What a test replaces to keep a module from connecting.
_HANDLE = re.compile(r"(?i)(^|_)(conn|connection|engine|session|db|cursor)$")
_CONNECTION = re.compile(r"(?i)connect|engine|session|pool|cursor|^(get_)?(db|database|client)$")
_THROWAWAY_MODULES = frozenset(
    {"testcontainers", "pytest_postgresql", "pytest_mysql", "pytest_docker"}
)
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


class Project:
    """The target's Python files, parsed on demand."""

    def __init__(self, target: Path) -> None:
        self.unread: list[str] = []  # folders that could not be listed
        self._files: dict[str, Path] = {}
        self._modules: dict[str, Module | None] = {}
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

    def module(self, rel: str) -> Module | None:
        if rel not in self._modules:
            self._modules[rel] = read_python(self._files[rel], rel)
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


def shared(destroys: list[tuple[int, str, str]], created: set[str]) -> list[tuple[int, str]]:
    """(line, action) of the statements on objects not named or created as throwaway ones."""
    return [
        (line, action)
        for line, action, name in destroys
        if not (THROWAWAY.search(name) or _own(action, name, created))
    ]


def through_calls(
    project: Project, unit: list[Module], created: set[str], sqlite: bool
) -> tuple[str | None, str, list[int]]:
    """For the first called function that destroys data: its connection, what it does, the calls."""
    module = unit[0]
    if any(part.mocks or part.cleans_up or part.imports & _MOCKS for part in unit) or any(
        _local_driver(part.imports) for part in unit
    ):
        return None, "", []
    replaced = {imported(name, part) for part in unit for name in part.patched}
    engines = set().union(*(part.sqlite for part in unit))
    lines: dict[tuple[str, str], list[int]] = {}
    for line, written, arguments in module.calls:
        # `wipe(session)`: the function works on the SQLite connection it is given.
        if sqlite and (arguments & engines or any(map(_HANDLE.search, arguments))):
            continue
        if arguments & module.stand_ins or line in module.failing:
            continue
        name = imported(written, module)
        found = None if name in replaced else _project_function(project, module, name)
        if found is not None:
            lines.setdefault(found, []).append(line)
    for (rel, function), callers in sorted(lines.items(), key=lambda item: min(item[1])):
        owner = project.module(rel)
        if owner is None or owner.guarded or owner.sets_target or owner.literal_target:
            continue
        if throwaway(owner.imports) or _local_driver(owner.imports) or test_settings([owner]):
            continue
        reached = _reached(owner, function)
        inside = [
            (line, action, name)
            for line in reached & owner.destroys_at.keys()
            for action, name in owner.destroys_at[line]
            # What is dropped under a name built at run time is mostly the function's own.
            if not (action.startswith("DROP") and re.search("[{%]", name))
        ]
        actions = {action for _, action in shared(inside, created | owner.created)} & _LOSES_DATA
        if not actions:
            continue
        # A file that connects by itself does not use a connection of the test.
        imports = {".".join(_dotted(rel)), *owner.imports}
        if not owner.connects:
            imports = imports.union(*(part.imports for part in unit))
        source = environment_source(project, unit, imports)
        if source is not None:
            does = f"calls {function}() in {rel}, which runs {', '.join(sorted(actions))}"
            return source, does, sorted(set(callers))
    return None, "", []


def _project_function(project: Project, module: Module, name: str) -> tuple[str, str] | None:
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


def _reached(module: Module, function: str) -> set[int]:
    """The lines of a function and of those of the same file it calls or passes on."""
    lines: set[int] = set()
    seen: set[str] = set()
    waiting = [function]
    while waiting and len(seen) < MAX_FUNCTIONS:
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


def _inner(module: Module, scope: str, name: str) -> str | None:
    """The nearest function of that name defined in a function or in one around it."""
    while scope:
        if (found := f"{scope}.<{name}>") in module.functions:
            return found
        scope = scope.rpartition(".<")[0]
    return None


def _local_driver(imports: set[str]) -> bool:
    return any(name.split(".")[0] in LOCAL_DRIVERS for name in imports)


def _own(action: str, name: str, created: set[str]) -> bool:
    """Whether a statement stays in a database the file creates: drops it, or names it."""
    if action in {"DROP USER", "DROP ROLE", "CREATE USER"}:  # these belong to the server
        return False
    if action in {"DROP DATABASE", "DROP SCHEMA"}:
        return name in created
    return "." in name and name.split(".")[0] in created


def only_sqlite(project: Project, unit: list[Module]) -> bool:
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


def _application_connection(project: Project, module: Module, name: str) -> bool:
    """Whether a name is a connection the file imports from the application: `shop.db.engine`."""
    parts = imported(name, module).split(".")[:_MAX_PARTS]
    for cut in range(len(parts) - 1, 0, -1):
        owner = ".".join(parts[:cut])
        if owner in module.imports and (files := project.first_party([owner])):
            return any(map(_CONNECTION.search, parts[cut:])) and not TEST_PATH.search(files[0])
    return False


def throwaway(imports: set[str]) -> bool:
    return bool({name.split(".")[0] for name in imports} & _THROWAWAY_MODULES)


def test_settings(parts: list[Module]) -> bool:
    """Whether the target comes from a variable for tests, with no ordinary one to fall back on."""
    return any(part.test_target for part in parts) and not any(part.variables for part in parts)


def environment_source(project: Project, unit: list[Module], imports: set[str]) -> str | None:
    """How the connection follows the environment, in words, or None when it does not appear to."""
    replaced = set()  # project modules whose connection the test replaces
    for name in set().union(*(part.patched for part in unit)):
        owner, _, attribute = name.rpartition(".")
        modules = project.first_party([owner]) if owner else []
        if modules and _CONNECTION.search(attribute):
            replaced.update(modules)
        elif owner and not modules and CONNECT.match(attribute):
            return None  # the driver's own connect(), whoever calls it
    # A conftest.py often reads the variable in a fixture and the test connects with it.
    variables = set().union(*(part.variables for part in unit))
    if variables and any(part.connects for part in unit):
        return f"environment variables ({', '.join(sorted(variables))})"
    for rel in project.first_party(imports):
        module = project.module(rel)
        if rel in replaced or module is None or not module.connects or TEST_PATH.search(rel):
            continue
        if module.guarded or module.literal_target or throwaway(module.imports):
            continue
        if only_sqlite(project, [module]):
            continue
        used = [module, *filter(None, map(project.module, project.first_party(module.imports)))]
        if any(part.reads_environment for part in used) and not test_settings(used):
            return f"the application's settings ({rel} reads them from the environment)"
    return None
