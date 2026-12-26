"""Decides for `app.test-isolation` whether what a test destroys can be on a shared server."""

from __future__ import annotations

import os
import posixpath
import re
from bisect import bisect_left
from collections.abc import Iterable
from functools import cached_property
from itertools import islice
from pathlib import Path, PurePosixPath

from pydantic import ValidationError

from assayly.models import Location
from assayly.packs.app._isolation_files import ScriptFiles, script_name
from assayly.packs.app._isolation_javascript import MAY_CONNECT, read_javascript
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

_MAX_CALLED = 500  # functions of the application a test calls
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
        "deleteMany()",
        "delete of all rows",
        "destroy() of all rows",
        "truncate()",
        "clear()",
        "drop()",
        "sync({ force: true })",
        "synchronize(true)",
        "dropDatabase()",
        "refreshDatabase()",
        "dropTable()",
        "dropTableIfExists()",
        "dropAllTables()",
        "prisma reset",
    }
)
# A quick look before a module is parsed for the functions a test calls.
_MAY_DESTROY = re.compile(rb"(?i)drop|truncate|delete")
# In step with the statements, commands and ORM calls the reader of scripts knows.
_SCRIPT_MAY_DESTROY = re.compile(
    rb"""(?ix) \bdrop(?:\s|\\[nrt]|["'`+])+(table|database|schema|user|role|view|materialized)
    | \bcreate(?:\s|\\[nrt]|["'`+])+user\b
    | \btruncate | \bdelete(?:\s|\\[nrt]|["'`+])+from\b | \bdelete(Many|From)\b
    | \bdrop(Database|Schema|Table|All)
    | \brefreshDatabase\b | \bsync\s*\( | \bsynchronize\b | sequelize\s*\.\s*drop\b
    | \.\s*destroy\s*\(\s*[{\w] | repo(sitory)?\b[^;\n]{0,200}\.\s*clear\b
    | \.\s*del(ete)?\s*\(\s*\)
    | \b(dbs?|tx|trx|database|drizzle|conn|connection|client|orm|pool)\s*([!)]+\s*)?\.\s*delete\b
    | \bmigrate\W+reset\b | --force-reset\b"""
)
# Words about a database for tests, in the code or the comments of scripts: `shop_test`,
# DB_NAME_TEST, "a throwaway database", .env.test. Projects keep tests off other databases in more
# ways than can be told apart, and those that do speak of it somewhere.
# What is read from process.env is left out: that is judged by where the test connects.
_TEST_DATABASE = re.compile(
    rb"""(?ix) (?-i:[a-z0-9}]_teste?s?)(?=["'`?/)*,.;:\s-])
    | (?<!process\.env\.) \b (
        test(s|ing)?[_\ -](db|database|postgres|mysql|pg)
        | (db|database)(_(name|url|uri|host))?_teste?s?\b
    )
    | \.env\.(test|testing|ci)\b
    | \b(throwaway|disposable)\b[^\n]{0,40}\b(db|databases?|postgres|mysql|schemas?|one)\b
    | (?<!not\ ) \b(scratch|ephemeral|dedicated|separate|isolated)\b[^\n]{0,40}
        \b(db|databases?|postgres|mysql)\b
    | \btestcontainers\b | \bdocker[\ -]compose\b"""
)
_IMPORTS = re.compile(rb"""(?:\bfrom|\bimport|\brequire)\s*(?:\(\s*)?["'`]([^"'`\n]{1,300})["'`]""")
_PASSES_ON = re.compile(rb"\bexport\s*[*{]")
_MAX_HELPERS = 20
# A script for tests outside their folders: `test-utils/db.ts`, `src/testing.ts`. Words such as
# "sandbox" and "temp" are left out here: files of the application have them too.
_FOR_TESTS = re.compile(r"(?i)(^|[^a-z])(tests?|testing|fixtures?)([^a-z]|$)")
_MAX_FORWARDS = 5  # files that only pass an export on
# With stand-ins in the test, what a called function gets may not be a connection at all.
_MOCKS = frozenset({"unittest.mock", "mock", "pytest_mock"})


class Project:
    """The target's Python, JavaScript and TypeScript files, parsed on demand."""

    def __init__(self, target: Path) -> None:
        self.unread: list[str] = []  # folders that could not be listed
        self._files: dict[str, Path] = {}
        self._modules: dict[str, Module | None] = {}
        self._helped: dict[str, list[str]] = {}  # script -> the test helpers it uses
        self._destructive: dict[str, bool] = {}
        self._said: dict[tuple[str, re.Pattern[bytes]], bool] = {}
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
        self._scripts = ScriptFiles(target)
        self._files.update(self._scripts.files)
        # The walker names folders by absolute path: keep the report to paths inside the target.
        self.unread = [Path(os.path.relpath(p, target)).as_posix() for p in walk_errors]

    @cached_property
    def _setups(self) -> dict[str, list[str]]:
        """Folder of a Jest or Vitest configuration -> that file and the setup files it names."""
        scripts = self._scripts
        found: dict[str, list[str]] = {}
        for config in scripts.configs:
            folder = str(PurePosixPath(config).parent)
            for place, names in self._configured(config, folder).items():
                found.setdefault(place, []).extend([config, *names])
        for place, config in scripts.named_configs:  # `vitest --config config/vitest.config.ts`
            if config in scripts.files:
                for home in (place, str(PurePosixPath(config).parent)):
                    for names in self._configured(config, home).values():
                        found.setdefault(place, []).extend([config, *names])
        for place, names in scripts.package_setups.items():
            named = [scripts.setup(PurePosixPath("."), name) for name in names]
            found.setdefault(place, []).extend(filter(None, named))
        return found

    def _configured(self, config: str, home: str) -> dict[str, list[str]]:
        """Folder of tests -> the setup files a configuration names for it, read from ``home``."""
        found: dict[str, list[str]] = {home: []}
        module = self.module(config)
        for root, name in sorted(module.setups) if module is not None else []:
            start = posixpath.normpath(posixpath.join(home, root.lstrip("/")))
            setup = self._scripts.setup(PurePosixPath(start), name)
            if setup is None and "<rootDir>" not in name:
                setup = self._scripts.setup(PurePosixPath(home), name)
            if setup is not None:
                found.setdefault(start, []).append(setup)
        if len(found) == 2:  # one root, not one for each project: for the folder it is in as well
            found[home] = [setup for setups in found.values() for setup in setups]
        return found

    @cached_property
    def _setup_files(self) -> set[str]:
        return {rel for files in self._setups.values() for rel in files}

    def tests(self) -> list[str]:
        return sorted(
            rel
            for rel in self._files
            if TEST_PATH.search(rel)
            or PurePosixPath(rel).name == "conftest.py"
            or rel in self._setup_files
        )

    def helpers(self) -> list[str]:
        """The helpers of the tests judged so far that are outside the folders of tests."""
        used = {name for names in self._helped.values() for name in names}
        return sorted(filter(_FOR_TESTS.search, used.difference(self.tests())))

    def module(self, rel: str) -> Module | None:
        if rel not in self._modules:
            path, scripts = self._files[rel], self._scripts
            if rel in scripts.files:
                self._modules[rel] = read_javascript(
                    path, rel, lambda name: scripts.resolve(rel, name), scripts.prisma(rel)
                )
            else:
                self._modules[rel] = read_python(path, rel)
        return self._modules[rel]

    def worth_reading(self, rel: str) -> bool:
        """Whether a test can lead to a finding, from a quick look at its text.

        Most tests of a large project neither destroy anything nor import a file that does, and
        reading them all takes minutes.
        """
        if rel not in self._scripts.files or rel in self._setup_files:
            return True
        try:
            path = self._files[rel]
            if path.stat().st_size > MAX_BYTES or self.may_destroy(rel):
                return True
            text = path.read_bytes()
        except OSError:
            return True
        named = {found.group(1) for found in _IMPORTS.finditer(text)}
        files = [self._scripts.resolve(rel, name.decode("utf-8", "replace")) for name in named]
        near = [self._scripts.named[name] for name in files if name is not None]
        # A helper outside the folders of tests is found, and judged, through the tests that use it.
        helpers = [name for name in near if _FOR_TESTS.search(name) and not TEST_PATH.search(name)]
        return bool(helpers) or any(self.may_destroy(n) or self._forwards(n) for n in near)

    def _forwards(self, rel: str) -> bool:
        return self._says(rel, _PASSES_ON)

    def may_connect(self, rel: str) -> bool:
        return rel not in self._scripts.files or self._says(rel, MAY_CONNECT)

    def speaks_of_test_database(self, rel: str) -> bool:
        """Whether a script, its setup files or its helpers have words about a test database.

        Words next to a default do not count: `process.env.DATABASE_URL ??= ".../shop_test"` says
        what is used when nothing is set, and leaves in place what the shell has.
        """
        if rel not in self._scripts.files:
            return False
        unit = [rel, *self.around(rel)]
        if any(part.keeps_target for part in filter(None, map(self.module, unit))):
            return False
        return any(self._says(name, _TEST_DATABASE) for name in unit)

    def _says(self, rel: str, words: re.Pattern[bytes]) -> bool:
        """Whether the text of a file has some words: a quick look, instead of parsing it."""
        if (rel, words) not in self._said:
            try:
                path = self._files[rel]
                found = path.stat().st_size > MAX_BYTES or words.search(path.read_bytes())
            except OSError:
                found = True
            self._said[rel, words] = bool(found)
        return self._said[rel, words]

    def may_destroy(self, rel: str) -> bool:
        if rel not in self._destructive:
            try:
                path = self._files[rel]
                words = _SCRIPT_MAY_DESTROY if rel in self._scripts.files else _MAY_DESTROY
                found = path.stat().st_size <= MAX_BYTES and words.search(path.read_bytes())
            except OSError:
                found = None
            self._destructive[rel] = bool(found)
        return self._destructive[rel]

    def around(self, rel: str) -> list[str]:
        """The files read together with a test file, other than itself.

        For Python the ``conftest.py`` files above it. For JavaScript the setup files that the
        configuration of the test runner names, and the test helpers that it and they import.
        """
        if rel in self._scripts.files:
            above = [str(folder) for folder in PurePosixPath(rel).parents]
            near = [name for folder in above for name in self._setups.get(folder, [])]
            if not re.search(r"(?i)e2e|playwright|\.spec\.", rel):
                near = [name for name in near if "playwright" not in name]
            near += [name for setup in near for name in self._helpers(setup)]
            near += self._helpers(rel)
            return [name for name in dict.fromkeys(near) if name != rel]
        found = [str(folder / "conftest.py") for folder in PurePosixPath(rel).parents]
        return [name for name in found if name in self._files and name != rel]

    def _helpers(self, rel: str) -> list[str]:
        """The test helpers a script imports, and those they import."""
        if rel in self._helped:
            return self._helped[rel]
        found, waiting = [rel], [rel]
        while waiting and len(found) < _MAX_HELPERS:
            module = self.module(waiting.pop(0))
            for name in self.first_party(module.imports) if module is not None else []:
                # `testing.ts`, `test-utils/db.ts`: outside the folders of tests, for tests.
                if name not in found and (TEST_PATH.search(name) or THROWAWAY.search(name)):
                    found.append(name)
                    waiting.append(name)
        self._helped[rel] = found[1:]
        return found[1:]

    def first_party(self, names: Iterable[str]) -> list[str]:
        """The project files that imported names refer to; the shortest path wins."""
        found = []
        for name in sorted(names):
            if (script := self._scripts.named.get(name)) is not None:
                found += self._forwarded(script)
                continue
            parts = name.split(".")
            matches = [
                rel
                for rel in self._by_name.get(parts[-1], [])
                if _dotted(rel)[-len(parts) :] == parts
            ]
            if matches:
                found.append(min(matches, key=lambda rel: (rel.count("/"), rel)))
        return found

    def _forwarded(self, rel: str) -> list[str]:
        """A script and those it passes exports on from: `export * from "./client"`."""
        found: list[str] = []
        waiting = [rel]
        while waiting and len(found) < _MAX_FORWARDS:
            rel = waiting.pop(0)
            if rel in found:
                continue
            found.append(rel)
            module = self.module(rel) if self._forwards(rel) else None
            for _, owner, _ in module.forwards if module is not None else []:
                waiting += filter(None, [self._scripts.named.get(owner)])
        return found

    def exporter(self, rel: str, function: str) -> tuple[str, str] | None:
        """The script that defines an exported function, through files that pass it on."""
        waiting = [(rel, function)]
        for _ in range(_MAX_FORWARDS):
            if not waiting:
                break
            rel, function = waiting.pop(0)
            module = self.module(rel)
            # Test code is judged as a file of its own.
            if module is None or TEST_PATH.search(rel) or _FOR_TESTS.search(rel):
                continue
            if function in module.functions:
                # The steps of a migration are tested on a database made for it.
                return None if function.endswith((".up", ".down")) else (rel, function)
            first, dot, rest = function.partition(".")
            for exported, owner, name in module.forwards:
                target = self._scripts.named.get(owner)
                if target is not None and exported in {first, "*"}:
                    waiting.append((target, function if name == "*" else name + dot + rest))
        return None

    def name_of(self, rel: str) -> str:
        """The name a file goes by in the imports of the others."""
        return script_name(rel) if rel in self._scripts.files else ".".join(_dotted(rel))

    def test_file(self, rel: str, unit: list[Module]) -> bool:
        """Whether the runner loads the environment file of tests: `loadEnv(mode, ...)`."""
        above = {str(folder) for folder in PurePosixPath(rel).parents}
        return any(part.files_by_mode for part in unit) and bool(above & self._scripts.test_files)

    def test_command(self, rel: str) -> bool:
        """Whether the package of a script starts its tests with settings of their own."""
        if rel not in self._scripts.files:
            return False
        commands = self._scripts.test_commands
        found = [commands[f] for f in map(str, PurePosixPath(rel).parents) if f in commands]
        return not all(found) or (bool(found) and "e2e" in rel.lower())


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


def undone(unit: list[Module]) -> set[int]:
    """The lines of a test that destroy data inside a transaction that is rolled back.

    A connection that the file imports or opens must be the one rolled back, by its name. Any
    other name, such as the argument of `withRollback((client) => ...)`, is taken for it.
    """
    module = unit[0]
    undoing = [p for p in unit if p.begins and p.rolls_back and not p.commits]
    if not undoing or module.commits:
        return set()
    names = set().union(*(part.undone_on for part in undoing))
    other = module.names.keys() | module.connections
    return {
        line
        for line, calls in module.acts_on.items()
        if all(on in names or given & names or (on and on not in other) for on, given in calls)
    }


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
    called = sorted(lines.items(), key=lambda item: min(item[1]))
    for (rel, function), callers in called[: _MAX_CALLED if module.script else None]:
        owner = project.module(rel)
        if owner is None or owner.guarded or owner.sets_target or owner.literal_target:
            continue
        if owner.throwaway:
            continue
        # A rollback in the test does not reach a connection the function opens itself.
        if not owner.connects and any(part.rolls_back for part in unit):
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
        imports = {project.name_of(rel), *owner.imports}
        if not owner.connects:
            imports = imports.union(*(part.imports for part in unit))
        source = environment_source(project, unit, imports)
        if source is not None:
            if owner.script and owner.connects and owner.variables:
                source = f"environment variables ({', '.join(sorted(owner.variables))})"
            what = "the default export of" if function == "default" else f"{function}() in"
            does = f"calls {what} {rel}, which runs {', '.join(sorted(actions))}"
            return source, does, sorted(set(callers))
    return None, "", []


def _project_function(project: Project, module: Module, name: str) -> tuple[str, str] | None:
    """The application file and function a dotted name refers to, when the file may destroy data."""
    parts = name.split(".")
    for cut in range(len(parts) - 1, 0, -1):
        owner = ".".join(parts[:cut])
        if owner not in module.imports:
            continue
        if module.script:
            for rel in project.first_party([owner])[:1]:
                place = project.exporter(rel, ".".join(parts[cut:]))
                return place if place is not None and project.may_destroy(place[0]) else None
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
            if owner and (first in {"self", "cls"} or (module.script and first == "this")):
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
    settings = _settings(project, unit)
    if settings is not None:
        return settings
    for rel in project.first_party(imports):
        if not project.may_connect(rel):
            continue
        module = project.module(rel)
        if rel in replaced or module is None or not module.connects or TEST_PATH.search(rel):
            continue
        if module.guarded or module.literal_target or throwaway(module.imports):
            continue
        if module.script and (module.sets_target or module.throwaway):
            continue
        if only_sqlite(project, [module]):
            continue
        used = [module, *filter(None, map(project.module, project.first_party(module.imports)))]
        if module.script and any(part.sets_target for part in used):
            continue
        if any(part.reads_environment for part in used) and not test_settings(used):
            return f"the application's settings ({rel} reads them from the environment)"
    return None


def _settings(project: Project, unit: list[Module]) -> str | None:
    """The settings file of the application a test connects with: `new Pool({ url: config.db })`."""
    for part in unit:
        names = {imported(name, part).split(".")[0] for name in part.settings} & part.imports
        for rel in project.first_party(names):
            module = project.module(rel)
            if module is None or TEST_PATH.search(rel) or module.guarded or module.sets_target:
                continue
            if module.variables:
                return f"the application's settings ({rel} reads them from the environment)"
    return None
