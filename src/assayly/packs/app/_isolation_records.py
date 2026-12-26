"""What `app.test-isolation` records about a file, whatever its language, and how it reads SQL."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_BYTES = 1_000_000
MAX_FUNCTIONS = 100  # followed from one call, within a file
CONNECT = re.compile(r"(?i)^(create_(async_)?engine|(async_)?connect(_\w+)?|create_pool)$")
_STATEMENT = re.compile(
    r"""(?isx) ^\s*
    (?: (?P<verb>drop\s+(?:table|database|schema|user|role|view|materialized\s+view)
        |truncate(?:\s+table)?|delete\s+from|create\s+user)
        \s+ (?:if\s+(?:not\s+)?exists\s+)? (?:only\s+)?
        (?P<names>[^\s;(,]+(?:\s*,\s*[^\s;(,]+)*) (?P<rest>.*) )"""
)
# Without IF NOT EXISTS, which keeps a database that was there before the test.
CREATE_DATABASE = re.compile(r"(?i)^\s*create\s+(?:database|schema)\s+(?!if\s)([^\s;(]+)")
# Quoted text, PostgreSQL's $$...$$ included; one left open runs to the end.
_QUOTED = (
    r"""'[^']*(?:'|\Z) | "[^"]*(?:"|\Z) | `[^`]*(?:`|\Z) | \$(?P<tag>\w*)\$.*?(?:\$(?P=tag)\$|\Z)"""
)
_SQL_TOKEN = re.compile(
    rf"""(?sx) (?P<comment>--[^\n]*|/\*.*?(?:\*/|\Z)) | {_QUOTED}
    | (?P<end>;) | [^;'"`$/-]+ | ."""
)
# Stands for an interpolated value in SQL text; a variable is shown by its name, `{name}`.
HOLE = "{}"
THROWAWAY = re.compile(
    r"(?i)(^|[^a-z])(tests?|testing|tmp|temp|pytest|dummy|fixture|sandbox)([^a-z]|$)"
)
# A variable that says where to connect. One named for tests is a setting of its own.
_TARGET_VARIABLE = re.compile(
    r"(?i)(^|_)(host|hostname|server|url|uri|dsn|endpoint|database)(_|$)|^PG(HOST|HOSTADDR|DATABASE|SERVICE)$"
)
_NOT_DATABASE = re.compile(r"(?i)(^|_)(api|http|https|web|site|proxy|redis|callback|webhook)(_|$)")
LOCAL = re.compile(r"(?i)^(localhost|127(\.\d+){3}|::1|0\.0\.0\.0|host\.docker\.internal)$")
# Text a guard compares with: a local host, or the mark of a test database or environment.
SAFE = re.compile(rf"{LOCAL.pattern}|(?i:^_?tests?(ing)?_?$)")
# Drivers whose connections are files or memory, not servers.
LOCAL_DRIVERS = ("sqlite3", "aiosqlite", "duckdb")
FAKE = re.compile(r"(?i)fake|mock|stub|dummy|spy")
TEST_DATABASE = re.compile(r"(?i)^\w+_tests?$")
# WHERE outside quotes and parentheses; `_filtered` counts the latter.
_WHERE = re.compile(rf"(?isx) {_QUOTED} | [()] | \bwhere\b")


@dataclass
class Module:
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
    # JavaScript and TypeScript only.
    script: bool = False
    rolls_back: bool = False
    commits: bool = False
    begins: bool = False  # a transaction
    undone_on: set[str] = field(default_factory=set)  # names whose changes are rolled back
    # Line of a destructive call -> the name it is made on (none for a command), names it is given.
    acts_on: dict[int, list[tuple[str, set[str]]]] = field(default_factory=dict)
    connections: set[str] = field(default_factory=set)  # names that hold one the file opens
    files_by_mode: bool = False  # loads the environment file of Vite's mode, `.env.test`
    keeps_target: bool = False  # sets such a variable, but only when it is missing
    own_database: bool = False  # creates a database or schema
    throwaway: bool = False  # uses a server or database made for the run, or a stand-in for one
    forwards: list[tuple[str, str, str]] = field(default_factory=list)  # `export { a } from "./b"`
    settings: set[str] = field(default_factory=set)  # names passed to a call that connects
    setups: set[str] = field(default_factory=set)  # setup files a test configuration names
    root: str = "."  # the folder that names in a test configuration start from
    broken: bool = False  # has a syntax error next to words that may destroy data


def names_target(name: str) -> bool:
    return bool(_TARGET_VARIABLE.search(name)) and not _NOT_DATABASE.search(name)


def note_variable(module: Module, name: str | None, *, sets: bool) -> None:
    """Note a read or a write of an environment variable, if its name is known."""
    if not sets:
        module.reads_environment = True
    if name is None or not names_target(name):
        return
    if sets:
        module.sets_target = True
    elif THROWAWAY.search(name.replace("_", " ")):
        module.test_target = True
    else:
        module.variables.add(name)


def statements(sql: str) -> list[str]:
    """The statements of a SQL text, without comments; a `;` inside quotes separates nothing."""
    parts = [""]
    for token in _SQL_TOKEN.finditer(sql):
        if token.group("end"):
            parts.append("")
        else:
            parts[-1] += " " if token.group("comment") else token.group()
    return parts


def destructive(statement: str) -> list[tuple[str, str]]:
    """(action, object) for each object a statement destroys, or each account it changes."""
    found = _STATEMENT.match(statement)
    if found is None:
        return []
    action = " ".join(found.group("verb").upper().split())
    if action == "DELETE FROM" and _filtered(found.group("rest")):
        return []
    return [(action, bare(name)) for name in re.split(r"\s*,\s*", found.group("names"))]


def _filtered(rest: str) -> bool:
    """Whether a DELETE has a WHERE of its own, not one in a string or a subquery."""
    depth = 0
    for token in _WHERE.finditer(rest):
        text = token.group()
        depth += (text == "(") - (text == ")")
        if depth == 0 and text.lower() == "where":
            return True
    return False


def finish(module: Module) -> None:
    """Fill in what follows from the rest, once a file is read."""
    for name in module.functions:
        if name.endswith(">"):
            module.nested.setdefault(name.rpartition(".<")[0], []).append(name)
    # A fixture that makes the engine hands it to tests under its own name.
    module.sqlite.update(
        name.rsplit(".", 1)[-1].strip("<>")
        for name, (start, end) in module.functions.items()
        if any(start <= line <= end for line in module.sqlite_lines[:MAX_FUNCTIONS])
    )
    module.calls.sort(key=lambda call: call[0])
    for line, action, name in module.destroys:
        module.destroys_at.setdefault(line, []).append((action, name))


def imported(name: str, module: Module) -> str:
    """A dotted name with its first part as imported: `pg.connect` is `psycopg.connect`."""
    first, dot, rest = name.partition(".")
    return module.names.get(first, first) + dot + rest


def bare(name: str) -> str:
    return re.sub(r"[`\"'\[\]]", "", name).lower()
