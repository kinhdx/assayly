"""Reads a JavaScript or TypeScript file for `app.test-isolation`. Nothing is imported or run.

The syntax tree comes from tree-sitter, which also gives one for a file with errors in it.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from assayly.packs.app._isolation_records import (
    CREATE_DATABASE,
    FAKE,
    HOLE,
    LOCAL,
    MAX_BYTES,
    SAFE,
    TEST_DATABASE,
    THROWAWAY,
    Module,
    bare,
    destructive,
    finish,
    imported,
    names_target,
    note_variable,
    statements,
)

SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"})
_TYPESCRIPT = Language(tree_sitter_typescript.language_typescript())
_TSX = Language(tree_sitter_typescript.language_tsx())
_JAVASCRIPT = Language(tree_sitter_javascript.language())
_LANGUAGES = {".ts": _TYPESCRIPT, ".mts": _TYPESCRIPT, ".cts": _TYPESCRIPT, ".tsx": _TSX}
_MAX_CHAIN = 40  # parts of one dotted name
_MAX_LINKS = 200  # calls of one chain that are read, from its end
_MAX_NAME = 300  # characters of the name of a nested function
_MAX_DEPTH = 6  # of objects in the options of a connection
_MAX_OPTIONS = 100_000  # options of connections read in one file: constants can hold each other
_MAX_ALIASES = 50_000  # functions looked at for the other names a file exports them under

_RUNS_SQL = frozenset(
    {"query", "execute", "unsafe", "raw", "none", "any", "$executeRawUnsafe", "$queryRawUnsafe"}
)
_SQL_TAGS = frozenset({"sql", "$executeRaw", "$queryRaw", "query"})
_DRIVERS = frozenset(
    {
        "pg", "pg-promise", "postgres", "mysql", "mysql2", "mariadb", "mssql", "tedious",
        "oracledb", "slonik", "drizzle-orm", "knex", "sequelize", "sequelize-typescript",
        "typeorm", "kysely", "@neondatabase", "@vercel/postgres", "@planetscale", "@libsql",
        "@mikro-orm", "@nestjs/typeorm", "@nestjs/sequelize",
    }
)  # fmt: skip
# No file connects without one of these words: the drivers above, and Prisma.
MAY_CONNECT = re.compile("|".join(["prisma", *sorted(map(re.escape, _DRIVERS))]).encode(), re.I)
_OPENS = re.compile(
    r"^(Pool|Client|ConnectionPool|Connection|DataSource|Sequelize|Kysely|MikroORM"
    r"|create(Pool|Connection|Client|PoolCluster)|connect|drizzle|knex|neon|default"
    r"|forRoot(Async)?)$"
)
_LOCAL_PACKAGES = re.compile(
    r"^(better-sqlite3|sqlite3?|bun:sqlite|node:sqlite|sql\.js|expo-sqlite)(/|$)"
    r"|^drizzle-orm/(better-sqlite3|bun-sqlite|expo-sqlite|sql-js)"
)
_SQLITE = re.compile(r"(?i)^(better-)?sqlite3?($|:)|^sqljs$|^file:|:memory:")
_THROWAWAY_PACKAGES = re.compile(
    r"^(testcontainers|@testcontainers/.*|@electric-sql/pglite.*|drizzle-orm/pglite.*|pg-mem"
    r"|embedded-postgres|@embedded-postgres/.*|pglite-prisma-adapter|@databases/pg-test|pg-test-util"
    r"|jest-prisma.*|@quramy/jest-prisma.*|prismock|jest-mock-extended|vitest-mock-extended)$"
)
_TARGET_KEYS = frozenset(
    {"host", "hostname", "server", "connectionstring", "url", "uri", "datasourceurl", "database"}
)
_LITERAL_URL = re.compile(r"(?i)^[a-z][a-z0-9+]*://[^/]|^(localhost|127\.0\.0\.1|::1)$")
# The same for text that only stands somewhere in a file, where most URLs are of web services.
_DATABASE_URL = re.compile(
    r"(?i)^(postgres(ql)?|mysql2?|mariadb|mssql|sqlserver|cockroachdb|file)://?[^/]"
    r"|^(localhost|127\.0\.0\.1|::1)$"
)
# A variable that names a database server; a bare URL is mostly that of a web service.
DATABASE_VARIABLE = re.compile(
    r"(?i)(^|_)(db|database|pg|postgres(ql)?|mysql|mariadb|mssql|sql|dsn|neon|direct)(_|$)|^PG[A-Z]+$"
)
# IF NOT EXISTS may keep one that was there, unless its name is made at run time.
_CREATES = re.compile(
    r"(?i)^\s*create\s+(database|schema)\s+(?!if\s|authorization\s)"
    r"|^\s*create\s+(database|schema)\s+if\s+not\s+exists\s+[^\s;{]*\{"
)
# A setting or connection made for tests: testDb, TEST_DATABASE_URLS, scratchPool.
_OF_TESTS = re.compile(
    r"(?i)(^|_)(e2e|tests?|testing|tmp|temp|scratch|ephemeral|throwaway)_([a-z]+_)?"
    r"(dbs?|databases?|urls?|dsn|pg|postgres|schema|pool|conn(ection)?|admin)(_|$)"
)
# `testUrl` may be that of a page: these calls ask for one, or only compare.
_WEB_URL = re.compile(r"(?i)^((?!.*(db|database|pg|postgres)).*urls?)$")
_ASKS_WEB = re.compile(
    r"^(fetch|axios|got|ky|request|get|post|put|patch|delete|head|goto|visit|navigate|URL"
    r"|expect|to[A-Z]\w*|log|push)$"
)
_TEMPORARY = re.compile(
    r"(?i)^\s*create\s+(?:(?:global|local)\s+)?temp(?:orary)?\s+table\s+"
    r"(?:if\s+not\s+exists\s+)?([^\s;(]+)"
)
# The same words anywhere in a file, for a quick look before its calls are read for them.
_SPEAKS_OF_TESTS = re.compile(
    rb"(?i)(e2e|test|testing|tests|tmp|temp|scratch|ephemeral|throwaway)_?([a-z]+_?)?"
    rb"(db|database|url|dsn|pg|postgres|schema|pool|conn|admin)"
)
# Tables that a test makes for itself, next to the words of THROWAWAY.
_OWN_TABLE = re.compile(r"(?i)(^|_)(spec|e2e|scratch|throwaway|probe)(_|$)")
# Written since the grammar was: `importActual<typeof import("./db")>()` and `using`. Both are
# changed to something of the same length that it knows, so that lines and names stay.
_TYPE_OF_IMPORT = re.compile(rb"""<\s*typeof\s+import\(\s*["'][^"'\n]*["']\s*\)[\w.]*\s*>""")
_USING = re.compile(rb"(?m)^([ \t]*)(await )?using(?= \w+ =)")
_LOSES = re.compile(rb"(?i)drop|truncate|delete")
_STEPS = frozenset(
    {"await_expression", "expression_statement", "return_statement", "arrow_function"}
)
_ENVIRONMENTS = frozenset({"process.env", "Bun.env", "import.meta.env"})
_MODE = re.compile(r"(?i)node_?env|(^|\.|_)(env|environment|mode|stage)$")
# What holds one entry per environment: `knexfile[env]`, `require("./config.json")[env]`.
_BY_MODE = re.compile(
    r"(?i)knex|config|settings|options|database|connections?$|^dbs?$|^require$|env"
)
_SETTINGS = re.compile(r"(?i)sqlite|config|database|(^|[^a-z])db([^a-z]|$)|_tests?$|dsn|url$")
_TARGET_NAME = re.compile(r"(?i)url|uri|dsn|host|server|database|(^|[._])db|conn")
_TEST_FILE = re.compile(r"(^|/|\s)\.env\.(test|testing|ci)\b")
_DATABASE_NAME = re.compile(
    r"(?i)^(db|dbs|tx|trx|database|drizzle|conn|connection|client|orm|pool)$"
)
_RESET = re.compile(r"prisma\s+(migrate\s+reset|db\s+push\b.{0,200}--force-reset)")
_RUNS_COMMAND = re.compile(
    r"^(exec|spawn)(File)?(Sync|Async)?$|^(execa|execaSync|execaCommand|\$)$"
)
_THROWS = re.compile(r"^(toThrow\w*|rejects)$")
_SETUP_KEYS = frozenset({"setupFiles", "setupFilesAfterEnv", "globalSetup", "globalTeardown"})
_FUNCTIONS = frozenset({"arrow_function", "function_expression", "generator_function"})
_WRAPPERS = frozenset(
    {
        "await_expression", "parenthesized_expression", "non_null_expression", "as_expression",
        "satisfies_expression", "type_assertion",
    }
)  # fmt: skip


@dataclass(frozen=True)
class Prisma:
    """What the Prisma schema of a file's package says about its connection."""

    local: bool = False  # SQLite, or a URL written in the schema
    variables: frozenset[str] = frozenset()


def read_javascript(
    path: Path, rel: str, resolve: Callable[[str], str | None], prisma: Prisma
) -> Module | None:
    """The record of a file; ``resolve`` gives the name of the project file an import means."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        source = path.read_bytes()
        known = _TYPE_OF_IMPORT.sub(lambda found: b" " * len(found.group()), source)
        known = _USING.sub(lambda found: found[1] + b" " * len(found[2] or b"") + b"const", known)
        tree = Parser(_LANGUAGES.get(PurePosixPath(rel).suffix.lower(), _JAVASCRIPT)).parse(known)
        reader = _Reader(resolve, prisma, bool(_SPEAKS_OF_TESTS.search(source)))
        reader.walk(tree.root_node)
        return reader.module
    except (OSError, ValueError, RecursionError, MemoryError):
        return None


@dataclass
class _Reader:
    resolve: Callable[[str], str | None]
    prisma: Prisma
    speaks_of_tests: bool
    module: Module = field(default_factory=lambda: Module(script=True))
    aliases: list[tuple[str, str]] = field(default_factory=list)  # exported name, name in the file
    constants: dict[str, Node] = field(default_factory=dict)  # name -> string or option object
    # Nodes to pass over: part of a longer name, or a target that is written, not read.
    skipped: set[int] = field(default_factory=set)
    filtered: set[int] = field(default_factory=set)  # calls followed by a `.where()`
    links: dict[int, int] = field(default_factory=dict)  # call -> calls after it in its chain
    defaults: set[int] = field(default_factory=set)  # assignments made only when unset
    for_tests: set[str] = field(default_factory=set)  # names that hold a variable for tests
    lists: dict[str, bool] = field(default_factory=dict)  # name of a list -> has a test name
    run: set[int] = field(default_factory=set)  # calls that are awaited or stand by themselves
    # Names that hold an ordinary variable or connection.
    following: set[str] = field(default_factory=set)
    files: set[str] = field(default_factory=set)  # names of the project files it imports
    test_mode: bool = False  # compares NODE_ENV or the like with "test"
    test_text: bool = False  # names a test database or the URL of one somewhere
    options_left: int = _MAX_OPTIONS
    objects: list[int] = field(default_factory=lambda: [0])  # number of an object -> the one around
    within: int = 0  # the object the node being read is in
    roots: dict[int, str] = field(default_factory=dict)  # object -> its `rootDir`
    named_setups: list[tuple[int, str]] = field(default_factory=list)  # object, setup file
    temporary: set[str] = field(default_factory=set)  # tables that last as long as the connection

    def walk(self, root: Node) -> None:
        module = self.module
        # The function a node is in, whether it is one (or a class or object), the object around it.
        waiting: list[tuple[Node, str, bool, int]] = [(root, "", False, 0)]
        while waiting:
            node, owner, inside, self.within = waiting.pop()
            named = self._function(node)
            if named is not None and len(owner) < _MAX_NAME:
                name, body, runs = named
                if not inside or runs:
                    owner = f"{owner}.<{name}>" if inside else f"{owner}.{name}".lstrip(".")
                if runs:
                    module.functions[owner] = (_line(body), body.end_point[0] + 1)
                    inside = True
            self._read(node)
            if node.type == "import_statement":
                continue
            around = self.within
            if node.type == "object":
                self.objects.append(around)
                around = len(self.objects) - 1
            waiting += [(child, owner, inside, around) for child in reversed(node.named_children)]
        module.setups = {(self._root(within), name) for within, name in self.named_setups}
        self._name_exports()
        module.destroys = [found for found in module.destroys if found[2] not in self.temporary]
        module.guarded |= self.test_mode and (module.test_target or self.test_text)
        finish(module)

    def _name_exports(self) -> None:
        """Add the functions under the names they are exported or held by."""
        functions, left = self.module.functions, _MAX_ALIASES
        starting: dict[str, list[str]] = {}  # first part of a name -> the names
        for name in functions:
            starting.setdefault(name.split(".")[0], []).append(name)
        for exported, local in dict.fromkeys(self.aliases):
            if "." in exported:  # `export { a as "a.b" }`: no name that a call can have
                continue
            for name in list(starting.get(local.split(".")[0], ())):
                left -= 1
                if left < 0:
                    return
                added = exported + name[len(local) :]
                if (name == local or name.startswith(f"{local}.")) and added not in functions:
                    functions[added] = functions[name]
                    starting.setdefault(exported, []).append(added)

    def _function(self, node: Node) -> tuple[str, Node, bool] | None:
        """(name, node, whether it is a function) for a function, a class or an object with a name.

        The body may run, for a function; a class or an object only holds others.
        """
        kind = node.type
        if kind in {"function_declaration", "generator_function_declaration", "method_definition"}:
            name = node.child_by_field_name("name")
            return (_text(name), node, True) if name is not None else None
        if kind in {"class_declaration", "abstract_class_declaration"}:
            name = node.child_by_field_name("name")
            return (_text(name), node, False) if name is not None else None
        if kind == "export_statement" and (value := node.child_by_field_name("value")) is not None:
            value = _unwrap(value)
            if value.type in _FUNCTIONS or value.type == "object":
                return "default", value, value.type in _FUNCTIONS
            return None
        name = value = None
        if kind == "variable_declarator":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        elif kind == "pair":
            name, value = node.child_by_field_name("key"), node.child_by_field_name("value")
        elif kind in {"public_field_definition", "field_definition"}:
            name = node.child_by_field_name("name") or node.child_by_field_name("property")
            value = node.child_by_field_name("value")
        elif kind == "assignment_expression":
            left, value = node.child_by_field_name("left"), node.child_by_field_name("right")
            exported = _name(left) if left is not None else ""
            if value is None or not re.match(r"(module\.)?exports(\.|$)", exported):
                return None
            value = _unwrap(value)
            if value.type in _FUNCTIONS and exported != "exports":
                last = exported.rpartition("exports")[2].lstrip(".")
                return last or "default", value, True
            return None
        if name is None or value is None:
            return None
        value = _unwrap(value)
        if value.type in _FUNCTIONS or value.type == "object":
            return _key(name), value, value.type in _FUNCTIONS
        return None

    def _read(self, node: Node) -> None:
        kind = node.type
        if kind in _STEPS and node.named_children:
            self.run.add(_unwrap(node.named_children[-1]).id)
        if kind == "import_statement":
            self._import(node)
        elif kind == "export_statement":
            self._export(node)
        elif kind == "variable_declarator":
            self._declare(node)
        elif kind == "assignment_expression":
            self._assign(node)
        elif kind == "augmented_assignment_expression":  # `process.env.X ??= "..."`
            left = node.child_by_field_name("left")
            variable = _environment_read(left) if left is not None else None
            self.module.keeps_target |= variable is not None and names_target(variable)
        elif kind == "if_statement":
            self._when_missing(node)
        elif kind in {"member_expression", "subscript_expression"}:
            self._member(node)
        elif kind in {"identifier", "shorthand_property_identifier"}:
            if node.id not in self.skipped:
                self.module.used.add(_text(node))
        elif kind == "ternary_expression":
            self._by_mode(node)
        elif kind == "binary_expression":
            self._compare(node)
        elif kind == "array":
            self.module.guarded |= any(LOCAL.match(text) for text in _texts(node.named_children))
        elif kind in {"class_declaration", "abstract_class_declaration"}:
            self._class(node)
        elif kind == "pair":
            self._pair(node)
        elif kind == "template_string":
            before = ""
            for part in node.named_children:  # `.env.${process.env.NODE_ENV}`
                if part.type == "template_substitution" and before.endswith(".env."):
                    self.module.sets_target |= any(map(_MODE.search, _names_in(part)))
                before = _text(part)
            self.module.own_database |= bool(_CREATES.match(self._sql(node)))
        elif kind == "string":
            text = _string(node)
            self.module.own_database |= bool(_CREATES.match(text))
            self.module.sets_target |= bool(_TEST_FILE.search(text)) or text == ":memory:"
            self.test_text |= bool(TEST_DATABASE.match(text) or _DATABASE_URL.match(text))
        elif kind in {"call_expression", "new_expression"}:
            self._call(node)
        elif kind == "ERROR":
            self.module.broken |= bool(_LOSES.search(_left_out(node)))

    # Imports and exports

    def _source(self, node: Node | None) -> str:
        """The name an imported file or package goes by; dots separate names, so it has none."""
        specifier = _string(node) if node is not None else ""
        if not specifier:
            return ""
        if _THROWAWAY_PACKAGES.match(specifier):
            self.module.throwaway = True
        found = self.resolve(specifier)
        if found is not None:
            self.files.add(found)
        name = found or specifier.replace(".", "|")
        self.module.imports.add(name)
        return name

    def _import(self, node: Node) -> None:
        if any(child.type == "type" for child in node.children):
            return
        source = self._source(node.child_by_field_name("source"))
        names = self.module.names
        for clause in node.named_children if source else []:
            for part in clause.named_children if clause.type == "import_clause" else []:
                if part.type == "identifier":
                    names[_text(part)] = f"{source}.default"
                elif part.type == "namespace_import":
                    names[_text(part.named_children[-1])] = source
                for item in part.named_children if part.type == "named_imports" else []:
                    name = item.child_by_field_name("name")
                    if name is not None:
                        local = item.child_by_field_name("alias") or name
                        names[_text(local)] = f"{source}.{_key(name)}"

    def _export(self, node: Node) -> None:
        source = node.child_by_field_name("source")
        owner = self._source(source) if source is not None else ""
        clauses = [child for child in node.named_children if child.type == "export_clause"]
        for item in (item for clause in clauses for item in clause.named_children):
            name = item.child_by_field_name("name")
            if name is None:
                continue
            exported = _key(item.child_by_field_name("alias") or name)
            if owner:
                self.module.forwards.append((exported, owner, _key(name)))
            else:
                self.aliases.append((exported, _text(name)))
        if owner and any(child.type == "*" for child in node.children):
            self.module.forwards.append(("*", owner, "*"))
        value = node.child_by_field_name("value") or node.child_by_field_name("declaration")
        if any(child.type == "default" for child in node.children) and value is not None:
            name = value if value.type == "identifier" else value.child_by_field_name("name")
            if name is not None:
                self.aliases.append(("default", _text(name)))

    def _loaded(self, value: Node) -> str:
        """What `require("x")` or `await import("x")` loads."""
        value = _unwrap(value)
        if value.type != "call_expression":
            return ""
        called, arguments = value.child_by_field_name("function"), _arguments(value)
        if called is None or not arguments or _text(called) not in {"require", "import"}:
            return ""
        return self._source(arguments[0]) if arguments[0].type == "string" else ""

    # Names, settings and guards

    def _declare(self, node: Node) -> None:
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None or value is None:
            return
        names, value = self.module.names, _unwrap(value)
        source = self._loaded(value)
        from_environment = _name(value) in _ENVIRONMENTS
        if name.type == "object_pattern":
            for item in name.named_children:
                left = item.child_by_field_name("left") or item
                key = left.child_by_field_name("key") or left
                local = left.child_by_field_name("value") or left
                if from_environment:
                    self._variable(_key(key), sets=False)
                elif source:
                    names[_text(local)] = f"{source}.{_key(key)}"
                elif value.type == "identifier" and _text(value) in names:
                    # `import pg from "pg"; const { Pool } = pg;`
                    names[_text(local)] = f"{names[_text(value)]}.{_key(key)}"
            return
        if name.type != "identifier":
            return
        held = _text(name)
        self.skipped.add(name.id)
        if _follows_environment(value):
            self.following.add(held)
        elif self._for_tests(value):
            self.for_tests.add(held)
        elif value.type in {"new_expression", "call_expression"}:
            if self._opens(value) in {"server", "prisma"}:
                self.module.connections.add(held)
                self.following.add(held)  # `testDb` may be an ordinary connection
        elif value.type in {"string", "template_string", "binary_expression"}:
            # `const TEST_DB = process.env.TEST_DB_NAME ?? `${name}_test``
            page = re.match(r"[./]|https?:", self._sql(value))
            self.module.literal_target |= bool(_OF_TESTS.search(_words(held))) and not page
        if value.type == "array":
            self.lists[held] = any(map(_is_test, _texts(value.named_children)))
        if source:
            names[held] = source
        elif value.type == "new_expression":
            made = _name(value)
            if made.split(".")[0] in self.module.stand_ins:
                self.module.stand_ins.add(held)
            elif (known := imported(made, self.module)).split(".")[0] in self.files:
                names[held] = known  # `const s = new Seeder()`: s.reset is Seeder.reset
            else:
                self.aliases.append((held, made))
        elif value.type in {"string", "template_string", "object"}:
            self.constants[held] = value
            if value.type == "object" and _runs_nothing(value):
                self.module.stand_ins.add(held)
            if re.search(rb"\b(vi|jest|sinon)\.", (value.text or b"")[:20_000]):
                self.module.stand_ins.add(held)
        if value.type in {"new_expression", "call_expression"} and self._opens(value) == "sqlite":
            self.module.sqlite.add(held)

    def _variable(self, name: str, *, sets: bool) -> None:
        if not DATABASE_VARIABLE.search(name):
            self.module.reads_environment |= not sets
        else:
            note_variable(self.module, name, sets=sets)

    def _for_tests(self, node: Node) -> bool:
        """Whether an expression holds a variable for tests, and no ordinary one to fall back on."""
        if _follows_environment(node):
            return False
        for name in _names_in(node):
            first, _, last = name.rpartition(".")
            if first in _ENVIRONMENTS and names_target(last) and _is_test(last):
                return True
            if name.split(".")[0] in self.for_tests:
                return True
        return False

    def _assign(self, node: Node) -> None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            return
        variable = _environment_read(left)
        if variable is not None:
            self.skipped.add(left.id)
            if node.id not in self.defaults and not _follows_environment(right):
                self._variable(variable, sets=True)
            elif names_target(variable):
                self.module.keeps_target = True
        elif _name(left) in {"module.exports", "exports"}:
            value = _unwrap(right)
            if value.type == "identifier":
                self.aliases.append(("default", _text(value)))
            for item in value.named_children if value.type == "object" else []:
                if item.type == "shorthand_property_identifier":
                    self.aliases.append((_text(item), _text(item)))
                    continue
                key, local = item.child_by_field_name("key"), item.child_by_field_name("value")
                if key is not None and local is not None and local.type == "identifier":
                    self.aliases.append((_key(key), _text(local)))
        elif left.type == "identifier":
            value = _unwrap(right)
            made = value.type in {"new_expression", "call_expression"} and self._opens(value)
            if made == "sqlite":
                self.module.sqlite.add(_text(left))
            elif made:
                self.module.connections.add(_text(left))

    def _when_missing(self, node: Node) -> None:
        """`if (!process.env.X) process.env.X = "..."` leaves a value that was there."""
        condition = node.child_by_field_name("condition")
        body = node.child_by_field_name("consequence")
        if condition is None or body is None:
            return
        test = _unwrap(condition)
        missing = None
        if test.type == "unary_expression" and _operator(test) == "!":
            argument = test.child_by_field_name("argument")
            missing = _environment_read(_unwrap(argument)) if argument is not None else None
        elif test.type == "binary_expression" and _operator(test) in {"==", "==="}:
            left, right = test.child_by_field_name("left"), test.child_by_field_name("right")
            if left is not None and right is not None and _text(right) in {"undefined", "null"}:
                missing = _environment_read(left)
        if missing is None:
            return
        for step in body.named_children if body.type == "statement_block" else [body]:
            for item in step.named_children if step.type == "expression_statement" else []:
                target = item.child_by_field_name("left")
                if target is not None and _environment_read(target) == missing:
                    self.defaults.add(item.id)

    def _member(self, node: Node) -> None:
        inner = node.child_by_field_name("object")
        index = node.child_by_field_name("index")
        if index is not None and inner is not None and _name(inner) not in _ENVIRONMENTS:
            # `knexfile[process.env.NODE_ENV]`: tests have an entry of their own.
            chosen = _BY_MODE.search(_name(inner)) is not None
            self.module.sets_target |= chosen and any(map(_MODE.search, _names_in(index)))
        if inner is not None:
            self.skipped.add(inner.id)
        if node.id in self.skipped or (inner is not None and inner.type == "call_expression"):
            return
        variable = _environment_read(node)
        if variable is not None:
            self._variable(variable, sets=False)
        elif _name(node) in _ENVIRONMENTS:
            self.module.reads_environment = True
        else:
            self.module.used.add(_name(node))

    def _compare(self, node: Node) -> None:
        if _operator(node) == "+":  # ".env." + process.env.NODE_ENV
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and right is not None and _string(left).endswith(".env."):
                self.module.sets_target |= any(map(_MODE.search, _names_in(right)))
        if _operator(node) in {"??", "||"}:
            # `dialect: process.env.DB_DIALECT ?? "sqlite"`: other servers are asked for.
            other = node.child_by_field_name("right")
            local = other is not None and re.match(r"(?i)(better-)?sqlite3?$", _string(other))
            self.module.literal_target |= bool(local)
        if _operator(node) not in {"==", "===", "!=", "!=="}:
            return
        sides = [node.child_by_field_name("left"), node.child_by_field_name("right")]
        texts = list(_texts([side for side in sides if side is not None]))
        names = [_name(side) for side in sides if side is not None]
        self.module.guarded |= any(map(LOCAL.match, texts))
        if any(map(SAFE.match, texts)):
            # Test runners set NODE_ENV themselves: on its own it says nothing about the server.
            if any(map(_MODE.search, names)):
                self.test_mode = True
            else:
                self.module.guarded |= any(map(_TARGET_NAME.search, names))

    def _by_mode(self, node: Node) -> None:
        """`NODE_ENV === "test" ? sqlite : server`: tests have settings of their own."""
        condition = node.child_by_field_name("condition")
        test = _unwrap(condition) if condition is not None else node
        if test.type != "binary_expression" or _operator(test) not in {"==", "==="}:
            return
        sides = [test.child_by_field_name("left"), test.child_by_field_name("right")]
        chosen = node.child_by_field_name("consequence")
        if chosen is None or not any(map(SAFE.match, _texts([s for s in sides if s is not None]))):
            return
        names = [_name(side) for side in sides if side is not None]
        words = [*_names_in(chosen), *_texts([chosen])]
        if any(map(_MODE.search, names)) and any(map(_SETTINGS.search, words)):
            self.module.sets_target = True

    def _class(self, node: Node) -> None:
        name = node.child_by_field_name("name")
        heritage = next((c for c in node.named_children if c.type == "class_heritage"), None)
        parents = re.findall(r"[\w$.]+", _text(heritage)[:500]) if heritage is not None else []
        if any(parent.endswith("PrismaClient") for parent in parents):
            self._prisma(_line(node), sqlite=False)
        elif name is not None:
            self.module.stand_ins.add(_text(name))

    def _pair(self, node: Node) -> None:
        name, value = node.child_by_field_name("key"), node.child_by_field_name("value")
        if name is None or value is None:
            return
        key = _key(name)
        if key.isupper() and names_target(key):
            if not _follows_environment(value):
                self._variable(key, sets=True)
        elif key in _SETUP_KEYS:
            values = value.named_children if value.type == "array" else [value]
            names = filter(None, (self._path(item, 0) for item in values))
            self.named_setups += [(self.within, name) for name in names]
        elif key in {"rootDir", "root"} and (root := self._path(value, 0)):
            self.roots[self.within] = root
        elif key == "dropSchema" and _text(value) == "true":
            self.module.destroys.append((_line(node), "dropSchema", HOLE))

    def _root(self, within: int) -> str:
        """`rootDir` of Jest or `root` of Vitest, in an object or one around it."""
        for _ in range(_MAX_CHAIN):
            if within in self.roots:
                return self.roots[within]
            within = self.objects[within]
        return "."

    def _path(self, node: Node, depth: int) -> str:
        """`"./setup.ts"`, a constant that holds it, or `path.resolve(__dirname, "setup.ts")`."""
        node = self._constant(node)
        if node.type in {"call_expression", "new_expression"} and depth < _MAX_DEPTH:
            parts = [self._path(argument, depth + 1) for argument in _arguments(node)[:10]]
            return "/".join(filter(None, parts))
        return _string(node)

    # Calls

    def _call(self, node: Node) -> None:
        self._chain(node)
        if self.links.get(node.id, 0) > _MAX_LINKS:
            return
        module, line, name = self.module, _line(node), _name(node)
        method = name.rpartition(".")[2]
        arguments = _arguments(node)
        first = arguments[0] if arguments else None
        passed = [_name(argument) for argument in arguments]
        # `new Pool({ connectionString: testUrl })`, `withDatabase(url, TEST_DB)`
        if self.speaks_of_tests and not module.literal_target:
            given = {name for argument in arguments for name in _names_in(argument)}
            module.literal_target = any(
                _OF_TESTS.search(_words(text)) and text.split(".")[0] not in self.following
                for text in given
                if text.split(".")[0] not in module.functions
                and not (_WEB_URL.match(text) and _ASKS_WEB.match(method))
            )
        if method in {"require", "import"}:
            self._loaded(node)
        if not any(FAKE.search(text) or THROWAWAY.search(_words(text)) for text in passed):
            known = imported(name, module)
            if "." not in known and known in module.imports:  # `const seed = require("./seed")`
                name = f"{known}.default"
            module.calls.append((line, name, frozenset(text.split(".")[0] for text in passed)))
        self._test_tools(name, method, arguments)
        variable = _environment_read(node)
        if variable is not None:
            self._variable(variable, sets=False)
        elif re.search(r"(^|\.)(dotenv(\.default)?\.config|configDotenv|loadEnvFile)$", name):
            module.reads_environment = True
        elif first is not None and method in {
            "includes",
            "startsWith",
            "endsWith",
            "test",
            "match",
        }:
            self._look(node, method, first)
        kind = self._opens(node)
        if kind == "prisma":
            self._prisma(line, sqlite=False, options=arguments)
        elif kind == "sqlite":
            module.sqlite_lines.append(line)
        elif kind == "server":
            self._connect(name, arguments)
        if line not in module.failing:
            self._destroys(node, line, name, method, arguments)

    def _chain(self, node: Node) -> None:
        """Pass on what follows a call in a chain: a `.where()`, or that it must fail."""
        inner, properties = node.child_by_field_name("function"), []
        for _ in range(_MAX_CHAIN):
            if inner is None or inner.type not in {"member_expression", "non_null_expression"}:
                break
            if inner.type == "member_expression":
                properties.append(_text(inner.child_by_field_name("property")))
                inner = inner.child_by_field_name("object")
            else:
                inner = inner.named_children[0] if inner.named_children else None
        if inner is None or inner.type != "call_expression":
            return
        self.links[inner.id] = self.links.get(node.id, 0) + 1
        if node.id in self.filtered or any(re.match(r"(or|and)?[wW]here", p) for p in properties):
            self.filtered.add(inner.id)
        start, end = _line(inner), inner.end_point[0] + 1
        # Also `expect(await codeOf(db.query("TRUNCATE a"))).toBe("42501")`.
        fails = any(map(_THROWS.match, properties)) or (
            (tested := inner.child_by_field_name("function")) is not None
            and tested.type == "identifier"
            and _text(tested) == "expect"
        )
        fails = fails and "not" not in properties
        if fails and not {start, end} <= self.module.failing:
            self.module.failing.update(range(start, end + 1))

    def _test_tools(self, name: str, method: str, arguments: list[Node]) -> None:
        module, tool = self.module, name.split(".")[0]
        if method in {"rollback", "rollbackTransaction"}:
            module.rolls_back = True
            module.undone_on.add(tool)
        elif method in {"commit", "commitTransaction"}:
            module.commits = True
        elif method == "loadEnv" and arguments:
            chosen = _string(arguments[0]) or _name(arguments[0])
            module.files_by_mode |= chosen == "test" or bool(_MODE.search(chosen))
        elif method in {"begin", "beginTransaction", "startTransaction", "transaction"}:
            module.begins = True
        if tool == "assert" and method in {"rejects", "throws"} and arguments:
            start, end = _line(arguments[0]), arguments[0].end_point[0] + 1
            if not {start, end} <= module.failing:
                module.failing.update(range(start, end + 1))
        if ".mock." in name:  # node:test: `t.mock.method(pool, "query", ...)`
            module.mocks = True
        if tool not in {"vi", "vitest", "jest", "sinon", "mock"}:
            return
        first = _unwrap(arguments[0]) if arguments else None
        if method == "stubEnv" and first is not None and len(arguments) > 1:
            if not _follows_environment(arguments[1]):
                self._variable(_string(first), sets=True)
        elif method in {"mock", "doMock", "unstable_mockModule"} and first is not None:
            module.mocks = True
            if first.type == "call_expression":  # vi.mock(import("./db"))
                first = next(iter(_arguments(first)), first)
            if first.type == "string" and (source := self._source(first)):
                module.throwaway |= _package(source) in _DRIVERS or source.startswith("@prisma/")
                if source in self.files:
                    module.patched.add(f"{source}.connect")
        elif method in {"fn", "spyOn", "stub", "mocked", "fake", "replace"}:
            module.mocks = True

    def _look(self, node: Node, method: str, first: Node) -> None:
        """`url.includes("localhost")`, `/_test$/.test(name)`: a look at the target."""
        called = node.child_by_field_name("function")
        looked = called.child_by_field_name("object") if called is not None else None
        if looked is None:
            return
        if method == "includes" and self.lists.get(_name(looked)):  # ALLOWED.includes(dbName)
            self.module.guarded |= any(map(_TARGET_NAME.search, _names_in(first)))
        pattern, subject = (looked, first) if method == "test" else (first, looked)
        text = _text(pattern) if pattern.type == "regex" else _string(pattern)
        if re.search(r"(?i)localhost|127\b|(^|[^a-z])tests?([^a-z]|$)", text):
            self.module.guarded |= any(map(_TARGET_NAME.search, _names_in(subject)))

    def _opens(self, node: Node) -> str:
        """What a call connects to: `server`, `sqlite`, `prisma`, or nothing."""
        name = _name(node)
        if node.type == "new_expression" and name.rpartition(".")[2] == "PrismaClient":
            return "prisma"
        known = imported(name, self.module)
        called = node.child_by_field_name("function")
        if called is not None and called.type == "call_expression":
            # `require("knex")({ ... })`, but not `knex("users")("...")`
            known = self._loaded(called)
            if not known:
                return ""
        source, _, rest = known.partition(".")
        if _LOCAL_PACKAGES.match(source.replace("|", ".")):
            return "sqlite"
        if _package(source) not in _DRIVERS or not _OPENS.match(
            rest.rpartition(".")[2] or "default"
        ):
            return ""
        if source not in self.module.imports:
            return ""
        return (
            "sqlite"
            if any(self._sqlite(argument, 0) for argument in _arguments(node))
            else "server"
        )

    def _sqlite(self, node: Node, depth: int) -> bool:
        node = self._constant(node)
        if node.type in {"string", "template_string"}:
            return bool(_SQLITE.search(self._sql(node)))
        return depth < _MAX_DEPTH and any(
            key in {"dialect", "type", "client", "url", "storage", "connection"}
            and self._sqlite(value, depth + 1)
            for key, value in self._options(node)
        )

    def _prisma(self, line: int, *, sqlite: bool, options: list[Node] | None = None) -> None:
        module = self.module
        given = [option for option in options or [] if option.type != "comment"]
        if any(self._literal(option, 0) or self._for_tests(option) for option in given):
            module.connects = module.literal_target = True
        elif self.prisma.local or sqlite:
            module.sqlite_lines.append(line)
        else:
            module.connects = module.reads_environment = True
            module.opened.append("PrismaClient")
            for variable in self.prisma.variables:
                self._variable(variable, sets=False)

    def _connect(self, name: str, arguments: list[Node]) -> None:
        module = self.module
        module.connects = True
        module.opened.append(imported(name, module))
        module.literal_target |= any(self._literal(argument, 0) for argument in arguments)
        names = {name for argument in arguments for name in _names_in(argument)}
        module.settings |= names
        module.literal_target |= any(map(self._for_tests, arguments))
        driver = _package(imported(name, module).split(".")[0])
        if driver == "pg" and all(map(self._leaves_target, arguments)):
            self._variable("PGHOST", sets=False)  # what the driver itself reads

    def _leaves_target(self, node: Node) -> bool:
        """Whether options are written out and do not say where to connect: `{ max: 10 }`."""
        node = self._constant(node)
        if node.type != "object" or any(c.type == "spread_element" for c in node.named_children):
            return False
        return not any(key in {"host", "connectionString"} for key, _ in self._options(node))

    def _literal(self, node: Node, depth: int) -> bool:
        """Whether options name a host or URL, or a test database, written in the file."""
        node = self._constant(node)
        if node.type in {"string", "template_string"}:
            return bool(_LITERAL_URL.match(self._sql(node)))
        for key, value in self._options(node) if depth < _MAX_DEPTH else ():
            value = self._constant(value)
            if key.lower() in _TARGET_KEYS and value.type in {"string", "template_string"}:
                text = self._sql(value)
                if key.lower() == "database":
                    if THROWAWAY.search(text):
                        return True
                elif text and not text.startswith("{"):
                    return True
            elif self._literal(value, depth + 1):
                return True
        if node.type == "new_expression":  # an adapter or a dialect around the connection
            return depth < _MAX_DEPTH and any(self._literal(a, depth + 1) for a in _arguments(node))
        return False

    def _options(self, node: Node) -> Iterator[tuple[str, Node]]:
        """The options in an object, until too many were read in this file."""
        if node.type != "object" or self.options_left <= 0:
            return
        for pair in _pairs(node):
            self.options_left -= 1
            if self.options_left <= 0:
                return
            yield pair

    def _constant(self, node: Node) -> Node:
        node = _unwrap(node)
        if node.type in {"identifier", "shorthand_property_identifier"}:
            return self.constants.get(_text(node), node)
        return node

    def _destroys(
        self, node: Node, line: int, name: str, method: str, arguments: list[Node]
    ) -> None:
        module, receiver = self.module, name.rpartition(".")[0]
        if receiver.split(".")[0] in module.stand_ins:
            return
        given = node.child_by_field_name("arguments")
        first = arguments[0] if arguments else None
        before = len(module.destroys)
        if given is not None and given.type == "template_string":
            runs = method.startswith("$") or node.id in self.run
            if runs and (method in _SQL_TAGS or _DATABASE_NAME.match(method)):
                self._statements(line, self._sql(given), name)
            elif method == "$":
                self._command(line, [given])
        elif method in _RUNS_SQL and first is not None:
            self._statements(line, self._sql(first), name)
        elif _RUNS_COMMAND.match(method):
            self._command(line, arguments)
        elif (action := self._orm(node, name, method, receiver, arguments)) is not None:
            shown = _words(receiver.rpartition(".")[2] if method == "deleteMany" else HOLE)
            module.destroys.append((line, action, shown))
        if len(module.destroys) > before:
            # `Order.destroy({ truncate: true, transaction })`
            passed = {
                text.split(".")[0] for argument in arguments[:5] for text in _names_in(argument)
            }
            on = "" if _RUNS_COMMAND.match(method) else name.split(".")[0]
            module.acts_on.setdefault(line, []).append((on, passed))

    def _orm(
        self, node: Node, name: str, method: str, receiver: str, arguments: list[Node]
    ) -> str | None:
        """The call by which an ORM or query builder empties or drops tables, or None."""
        first = _unwrap(arguments[0]) if arguments else None
        holder = receiver.rpartition(".")[2]
        options = dict(_pairs(first)) if first is not None else {}
        everything = first is None or (
            first.type == "object" and all(_empty(value) for value in options.values())
            and options.keys() <= {"where"} and len(first.named_children) == len(options)
        )  # fmt: skip
        mongo = any(_package(name) in {"mongoose", "mongodb"} for name in self.module.imports)
        if method == "deleteMany":  # prisma.user.deleteMany(); not Mongoose's User.deleteMany()
            called = node.child_by_field_name("function")
            model = called.child_by_field_name("object") if called is not None else None
            direct = model is not None and model.type in {
                "member_expression",
                "subscript_expression",
            }
            return "deleteMany()" if direct and everything and not mongo else None
        if method in {"dropDatabase", "refreshDatabase"}:
            return None if mongo or not receiver else f"{method}()"
        if method == "sync" and _true(options.get("force")):
            return "sync({ force: true })"
        if method == "synchronize" and first is not None and _text(first) == "true":
            return "synchronize(true)"
        if method == "drop" and re.search(r"(?i)sequelize", holder):
            return "drop()"
        if method == "dropAllTables" or (method.startswith("dropTable") and first is not None):
            table = self._sql(first) if first is not None else ""
            return None if THROWAWAY.search(table) or not receiver else f"{method}()"
        if method == "truncate" and receiver and (first is None or first.type == "object"):
            called = node.child_by_field_name("function")
            table_node = called.child_by_field_name("object") if called is not None else None
            # `Order.truncate()`, `knex("orders").truncate()`; not the handle of an open file.
            plain = table_node is not None and table_node.type == "identifier"
            rows = holder[:1].isupper() or re.search(r"(?i)model|repo|table", holder)
            return "truncate()" if rows or not plain else None
        if method == "destroy" and first is not None:
            emptied = _true(options.get("truncate")) or (everything and "where" in options)
            return "destroy() of all rows" if emptied else None
        if method == "clear" and re.search(r"(?i)repo(sitory)?$", holder) and first is None:
            return "clear()"
        if node.id in self.filtered or re.search(r"(?i)\b(or|and)?where", name):
            return None
        if method == "deleteFrom" and first is not None:
            table = self._sql(first)
            return None if THROWAWAY.search(table) else "delete of all rows"
        if method == "delete" and first is not None and _DATABASE_NAME.match(holder):
            # Drizzle: db.delete(users), where users is imported or one of a list of tables.
            table = _name(first)
            known = table.split(".")[0] in self.module.names or re.search(r"(?i)table", table)
            named = first.type in {"identifier", "member_expression"} and known
            return "delete of all rows" if named and not THROWAWAY.search(_words(table)) else None
        if method in {"del", "delete"} and first is None:
            # Knex: knex("users").del()
            called = node.child_by_field_name("function")
            table_call = called.child_by_field_name("object") if called is not None else None
            if table_call is not None and table_call.type == "call_expression":
                tables = _arguments(table_call)
                plain = len(tables) == 1 and tables[0].type in {"string", "identifier"}
                if plain and (_DATABASE_NAME.match(holder) or holder == "knex"):
                    return "delete of all rows"
        return None

    def _command(self, line: int, arguments: list[Node]) -> None:
        """`execSync("npx prisma migrate reset --force")`, or its words in a list."""
        words = []
        for argument in arguments[:2]:
            items = argument.named_children if argument.type == "array" else [argument]
            words += [self._sql(item) for item in items[:20]]
        if not _RESET.search(" ".join(words)):
            return
        self.module.destroys.append((line, "prisma reset", HOLE))
        self._prisma(line, sqlite=False)

    def _statements(self, line: int, sql: str, name: str) -> None:
        module = self.module
        for statement in statements(sql):
            if created := CREATE_DATABASE.match(statement):
                module.cleans_up = True
                database = bare(created.group(1))
                if HOLE not in database:  # a name that can be matched
                    module.created.add(database)
            if temporary := _TEMPORARY.match(statement):
                self.temporary.add(bare(temporary.group(1)))
            text = statement.strip().lower()
            if text.startswith("rollback"):
                module.rolls_back = True
                module.undone_on.add(name.split(".")[0])
            module.commits |= text.startswith("commit")
            module.begins |= text.startswith(("begin", "start transaction"))
            module.destroys += [
                (line, action, table)
                for action, table in destructive(statement)
                if not _OWN_TABLE.search(table)
            ]

    def _sql(self, node: Node, depth: int = 0) -> str:
        """The text of a string expression, with a hole for each part that is not constant."""
        node = _unwrap(node)
        if depth > _MAX_CHAIN:
            return HOLE
        if node.type == "string":
            return _string(node)
        if node.type == "template_string":
            return "".join(self._piece(child) for child in node.named_children)
        if node.type == "binary_expression" and _operator(node) == "+":
            sides = [node.child_by_field_name("left"), node.child_by_field_name("right")]
            return "".join(self._sql(side, depth + 1) for side in sides if side is not None)
        if node.type == "call_expression":
            given = node.child_by_field_name("arguments")
            if given is not None and given.type == "template_string":
                return self._sql(given, depth + 1)
            arguments = _arguments(node)
            if arguments and re.search(r"(^|\.)(sql|raw|text|join|unsafe)$", _name(node)):
                return self._sql(arguments[0], depth + 1)
        if node.type == "object":
            options = dict(_pairs(node))
            for key in ("text", "sql", "query"):
                if key in options:
                    return self._sql(options[key], depth + 1)
        return HOLE

    def _piece(self, node: Node) -> str:
        if node.type != "template_substitution":
            return _string_part(node)
        inner = node.named_children[0] if node.named_children else node
        value = self.constants.get(_text(inner)) if inner.type == "identifier" else None
        if value is not None and value.type in {"string", "template_string"}:
            parts = value.named_children  # `test_${id}` keeps what is written in it
            return "".join(_string_part(p) if "fragment" in p.type else HOLE for p in parts)
        if inner.type in {"identifier", "member_expression"}:
            return f"{{{_words(_name(inner))}}}"
        return HOLE


def _runs_nothing(node: Node) -> bool:
    """Whether an object is a stand-in for a connection: a `query()` that passes nothing on."""
    for child in node.named_children[:100]:
        name = child.child_by_field_name("name" if child.type == "method_definition" else "key")
        value = child if child.type == "method_definition" else child.child_by_field_name("value")
        if name is None or value is None or _key(name) not in _RUNS_SQL:
            continue
        if value.type in _FUNCTIONS or value.type == "method_definition":
            text = (value.text or b"")[:20_000]
            return not re.search(rb"\.\s*(query|execute|unsafe|raw|apply|call)\b", text)
    return False


def _left_out(node: Node) -> bytes:
    """The text of a syntax error outside the parts of it that were understood."""
    text, start, parts = node.text or b"", node.start_byte, []
    last = start
    for child in node.named_children:
        if re.search(r"(statement|declaration|^call_expression|^comment)$", child.type):
            parts.append(text[last - start : child.start_byte - start])
            last = child.end_byte
    return b" ".join([*parts, text[last - start :]])


def _line(node: Node) -> int:
    return node.start_point[0] + 1


def _text(node: Node | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _operator(node: Node) -> str:
    return _text(node.child_by_field_name("operator"))


def _string_part(node: Node) -> str:
    text = _text(node)
    if node.type == "escape_sequence":
        return {"\\n": "\n", "\\t": "\t", "\\r": "\r"}.get(text, text[1:])
    return text


def _string(node: Node) -> str:
    """The text of a string, or of a template with nothing filled in; otherwise empty."""
    if node.type not in {"string", "template_string"}:
        return ""
    if any(child.type == "template_substitution" for child in node.named_children):
        return ""
    return "".join(map(_string_part, node.named_children))


def _texts(nodes: list[Node]) -> Iterator[str]:
    return filter(None, map(_string, nodes))


def _key(node: Node) -> str:
    return _string(node) if node.type == "string" else _text(node)


def _words(name: str) -> str:
    """`testDb` as `test_Db`, so that words can be told apart."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)


def _is_test(name: str) -> bool:
    return bool(THROWAWAY.search(_words(name).replace("_", " ")))


def _package(source: str) -> str:
    """`drizzle-orm/node-postgres` as `drizzle-orm`; a scope that is all drivers stays alone."""
    parts = source.split("/")
    if source.startswith("@"):
        scoped = "/".join(parts[:2])
        return parts[0] if parts[0] in _DRIVERS else scoped
    return parts[0]


def _unwrap(node: Node) -> Node:
    """An expression without `await`, parentheses, `!`, `as` and `satisfies` around it."""
    for _ in range(_MAX_CHAIN):
        if node.type not in _WRAPPERS or not node.named_children:
            break
        node = node.named_children[-1 if node.type == "type_assertion" else 0]
    return node


def _arguments(node: Node) -> list[Node]:
    given = node.child_by_field_name("arguments")
    if given is None or given.type != "arguments":
        return []
    return [child for child in given.named_children if child.type != "comment"]


def _pairs(node: Node) -> Iterator[tuple[str, Node]]:
    for child in node.named_children if node.type == "object" else []:
        if child.type == "shorthand_property_identifier":
            yield _text(child), child
        elif child.type == "pair":
            key, value = child.child_by_field_name("key"), child.child_by_field_name("value")
            if key is not None and value is not None:
                yield _key(key), value


def _empty(node: Node) -> bool:
    return node.type == "object" and not node.named_children


def _true(node: Node | None) -> bool:
    return node is not None and _text(node) == "true"


def _names_in(node: Node) -> Iterator[str]:
    """The names an argument reads, a few levels deep."""
    waiting = [(node, 0)]
    while waiting:
        node, depth = waiting.pop()
        if node.type in {"identifier", "member_expression", "shorthand_property_identifier"}:
            yield _name(node)
        elif depth < _MAX_DEPTH:
            waiting += [(child, depth + 1) for child in node.named_children[:50]]


def _name(node: Node) -> str:
    """The dotted name of an expression; calls and indexes inside it are skipped over."""
    parts: list[str] = []
    current: Node | None = node
    for _ in range(_MAX_CHAIN):
        if current is None:
            break
        kind = current.type
        if kind == "member_expression":
            parts.append(_text(current.child_by_field_name("property")))
            current = current.child_by_field_name("object")
        elif kind == "call_expression":
            current = current.child_by_field_name("function")
        elif kind == "new_expression":
            current = current.child_by_field_name("constructor")
        elif kind == "subscript_expression":
            current = current.child_by_field_name("object")
        elif kind in _WRAPPERS and current.named_children:
            current = _unwrap(current)
        else:
            if kind in {"identifier", "this", "super", "import", "shorthand_property_identifier"}:
                parts.append(_text(current))
            break
    return ".".join(reversed(parts))


def _environment_read(node: Node) -> str | None:
    """The variable an expression reads from the environment, when it is written there."""
    node = _unwrap(node)
    if node.type == "member_expression":
        owner = node.child_by_field_name("object")
        if owner is not None and _name(owner) in _ENVIRONMENTS:
            return _text(node.child_by_field_name("property"))
    elif node.type == "subscript_expression":
        owner, index = node.child_by_field_name("object"), node.child_by_field_name("index")
        if owner is not None and index is not None and _name(owner) in _ENVIRONMENTS:
            return _string(index)
    elif node.type == "call_expression":
        name, arguments = _name(node), _arguments(node)
        # Deno, Nest's ConfigService and prisma.config.ts.
        if arguments and re.search(
            r"(^|\.)Deno\.env\.get$|(?i:config\w*)\.(get|getOrThrow)$|^env$", name
        ):
            return _string(arguments[0]) or None
    return None


def _follows_environment(node: Node, depth: int = 0) -> bool:
    """Whether a value can be that of an ordinary variable as it is: `process.env.X ?? "..."`."""
    node = _unwrap(node)
    if depth > _MAX_CHAIN:
        return True
    if node.type == "binary_expression" and _operator(node) in {"??", "||", "&&"}:
        sides = [node.child_by_field_name("left"), node.child_by_field_name("right")]
        read = sides[1:] if _operator(node) == "&&" else sides
        return any(_follows_environment(side, depth + 1) for side in read if side is not None)
    if node.type == "ternary_expression":
        branches = [node.child_by_field_name(n) for n in ("consequence", "alternative")]
        return any(_follows_environment(b, depth + 1) for b in branches if b is not None)
    name = _environment_read(node)
    return name is not None and names_target(name) and not THROWAWAY.search(name.replace("_", " "))
