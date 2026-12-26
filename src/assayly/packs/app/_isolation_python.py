"""Reads a Python file for `app.test-isolation`. Nothing is imported or run."""

from __future__ import annotations

import ast
import re
import warnings
from collections.abc import Iterator
from pathlib import Path

from assayly.packs.app._isolation_records import (
    CONNECT,
    CREATE_DATABASE,
    FAKE,
    HOLE,
    LOCAL,
    LOCAL_DRIVERS,
    MAX_BYTES,
    MAX_FUNCTIONS,
    SAFE,
    TEST_DATABASE,
    THROWAWAY,
    Module,
    bare,
    destructive,
    imported,
    names_target,
    note_variable,
    statements,
)

_EXECUTE = frozenset({"execute", "executemany", "executescript", "exec_driver_sql"})
_SQL_ARGUMENTS = frozenset({"statement", "sql", "query", "operation"})
_DROP_ALL = re.compile(r"(?i)(^|\.)(metadata|db)\.drop_all$")
_LITERAL_TARGET = re.compile(
    r"(?i)^[a-z0-9+]+://|^(localhost|127\.0\.0\.1|::1)$|(^|[\s;])(host|server)\s*="
)
_TARGET_ARGUMENTS = frozenset(
    {"host", "hostname", "server", "address", "url", "uri", "dsn", "conninfo"}
)


def read_python(path: Path, rel: str) -> Module | None:
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # invalid escapes in the target's strings
            tree = ast.parse(path.read_bytes())
        module = Module()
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
            if any(start <= line <= end for line in module.sqlite_lines[:MAX_FUNCTIONS])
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


def _read(node: ast.AST, module: Module, package: list[str]) -> None:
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
            note_variable(module, node.slice, sets=isinstance(node.ctx, ast.Store))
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
        module.guarded |= any(SAFE.match(text) for item in operands for text in _strings(item))
    elif isinstance(node, ast.Set | ast.Tuple | ast.List):
        # A list of local hosts, compared by name elsewhere.
        module.guarded |= any(LOCAL.match(text) for text in _strings(node))
    elif isinstance(node, ast.Call):
        _call(node, module)


def _replaced(module: Module, nodes: list[ast.expr]) -> None:
    """`app.dependency_overrides[get_db] = ...` names a connection to replace it, not to use it."""
    for node in nodes:
        module.not_used.add(id(node))
        if isinstance(node, ast.Dict):
            module.not_used.update(map(id, node.keys))


def _hold_sqlite(module: Module, targets: list[ast.expr], value: ast.expr | None) -> None:
    if isinstance(value, ast.Call) and _sqlite_engine(value):
        module.sqlite.update(_name(target).rsplit(".", 1)[-1] for target in targets)


def _call(node: ast.Call, module: Module) -> None:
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
            and any(TEST_DATABASE.match(text) for value in node.args for text in _strings(value))
        )
    )
    if not any(FAKE.search(passed) or THROWAWAY.search(passed) for passed in passed_names):
        firsts = frozenset(passed.split(".")[0] for passed in passed_names)
        module.calls.append((node.lineno, name, firsts))
    if name.endswith(("environ.get", "getenv")) and first is not None:
        note_variable(module, first, sets=False)
    elif method == "setenv" and first is not None:
        if len(node.args) > 1 and _follows_environment(node.args[1]):
            return
        note_variable(module, first, sets=True)
    elif method in {"load_dotenv", "dotenv_values"}:
        module.reads_environment = True
    elif method == "setattr" or name.endswith(("patch", "patch.object")):
        # patch("app.db.connect"), monkeypatch.setattr(db, "connect", ...)
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            module.patched.add(first.value)
        elif first is not None and len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
            module.patched.add(f"{_name(first)}.{node.args[1].value!s}")
    elif method in {"startswith", "endswith"} and first is not None:
        module.guarded |= any(SAFE.match(text) for text in _strings(first))
    elif _DROP_ALL.search(name):
        module.destroys.append((node.lineno, "drop_all()", HOLE))
    elif method in _EXECUTE:
        passed = [first, *(word.value for word in node.keywords if word.arg in _SQL_ARGUMENTS)]
        texts = [_sql(argument) for argument in passed if argument is not None]
        for statement in (part for text in texts for part in statements(text)):
            if created := CREATE_DATABASE.match(statement):
                module.cleans_up = True
                database = bare(created.group(1))
                if HOLE not in database and "%" not in database:  # a name that can be matched
                    module.created.add(database)
            module.destroys += [(node.lineno, *found) for found in destructive(statement)]
    called = imported(name, module)
    if CONNECT.match(called.rsplit(".", 1)[-1]) and called.split(".")[0] not in LOCAL_DRIVERS:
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
    if names_target(name) and not THROWAWAY.search(name.replace("_", " ")):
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


def _sql(node: ast.AST) -> str:
    """The text of a string expression, with a hole for each part that is not constant."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else HOLE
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
    return HOLE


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
