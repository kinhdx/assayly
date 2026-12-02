"""Replaying Supabase SQL migrations: the reading shared by app.supabase-rls and its proof
tests, which embed this file. Standard library only, and no import of assayly.

This is a lexical reader, not a SQL parser: comments, string literals and dollar-quoted
bodies are blanked first, then statements are matched one by one in migration order.
"""

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

_IDENT = r'(?:"(?:[^"]|"")+"|[A-Za-z_][A-Za-z0-9_$]*)'
_NAME = rf"(?P<name>{_IDENT}(?:\s*\.\s*{_IDENT})?)"
_CREATE = re.compile(
    rf"^create\s+(?:(?:global\s+|local\s+)?(?P<temp>temp|temporary)\s+|unlogged\s+)?table\s+"
    rf"(?P<ine>if\s+not\s+exists\s+)?{_NAME}",
    re.IGNORECASE,
)
_ALTER = re.compile(
    rf"^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{_NAME}\s+(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_RLS = re.compile(r"\b(?P<mode>enable|disable)\s+row\s+level\s+security\b", re.IGNORECASE)
_SET_SCHEMA = re.compile(rf"^set\s+schema\s+(?P<schema>{_IDENT})\s*$", re.IGNORECASE)
_SEARCH_PATH = re.compile(r"^set\s+(?:session\s+|local\s+)?(?:search_path|schema)\b", re.IGNORECASE)
# Searched only inside string literals and dollar-quoted bodies found by the lexer: text there
# that switches row level security means dynamic SQL the static reading cannot follow.
_RLS_TEXT = re.compile(r"row\s+level\s+security|\b(?:create|alter|drop)\s+table\b", re.IGNORECASE)
_RENAME = re.compile(rf"^rename\s+to\s+(?P<new>{_IDENT})\s*$", re.IGNORECASE)
# The trailing CASCADE/RESTRICT is removed by drop_names(): an optional suffix after a lazy group
# backtracks quadratically over long whitespace runs (inside quoted names, which keep it).
_DROP = re.compile(r"^drop\s+table\s+(?:if\s+exists\s+)?(?P<names>.*)$", re.IGNORECASE | re.DOTALL)
_POLICY = re.compile(
    rf"^create\s+policy\s+(?P<policy>{_IDENT})\s+on\s+{_NAME}\s+(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_ALTER_POLICY = re.compile(
    rf"^alter\s+policy\s+(?P<policy>{_IDENT})\s+on\s+{_NAME}\s+(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_DROP_POLICY = re.compile(
    rf"^drop\s+policy\s+(?:if\s+exists\s+)?(?P<policy>{_IDENT})\s+on\s+{_NAME}",
    re.IGNORECASE,
)
_CLAUSE = re.compile(r"\b(?P<clause>using|with\s+check)\s*\(", re.IGNORECASE)
_RESTRICTIVE = re.compile(r"\s*as\s+restrictive\b", re.IGNORECASE)  # right after the table
MAX_CLAUSE = 1_000  # characters of a clause examined for the constant true
_DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
_DYNAMIC_DISABLE = re.compile(r"disable\s+row\s+level\s+security", re.IGNORECASE)


@dataclass
class _Table:
    created: Any  # a location, whatever the caller builds
    rls_enabled: bool = False
    disabled_at: Any = None
    # Dynamic SQL ran after the explicit disable and may have re-enabled RLS.
    disable_in_doubt: bool = False
    disabled_seq: int = 0  # the statement that last disabled RLS, in replay order


@dataclass
class _OpenPolicy:
    """A policy with at least one always-true clause, as left by the latest migration."""

    name: str
    where: Any
    clauses: set[str]


TableKey = tuple[str, str]


@dataclass(frozen=True)
class Statement:
    text: str
    line: int
    source: str = ""
    """The statement as written, including its literals (``text`` has them blanked)."""


def blank_non_code(sql: str, literals: list[str] | None = None) -> str:
    """Replace comments, string literals and dollar-quoted bodies with spaces, keeping newlines.

    Offsets and line numbers are unchanged, so matches map back to the original file. When
    ``literals`` is given, the text of each string literal and dollar-quoted body is appended.
    """
    out = list(sql)
    i, n = 0, len(sql)

    def blank(start: int, end: int) -> None:
        for k in range(start, min(end, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        ch = sql[i]
        if sql.startswith("--", i):
            end = sql.find("\n", i)
            end = n if end == -1 else end
            blank(i, end)
            i = end
        elif sql.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:  # PostgreSQL block comments nest
                if sql.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif sql.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif ch == "'":
            # E'...' strings also accept backslash escapes, so \' does not end them.
            escapes = i > 0 and sql[i - 1] in "eE" and (i < 2 or not _is_ident_char(sql[i - 2]))
            j = i + 1
            while j < n:
                if (escapes and sql[j] == "\\") or sql.startswith("''", j):
                    j += 2  # an escaped character or a doubled quote
                elif sql[j] == "'":
                    j += 1
                    break
                else:
                    j += 1
            if literals is not None:
                literals.append(sql[i:j])
            blank(i, j)
            i = j
        elif (
            ch == "$"
            and (i == 0 or not _is_ident_char(sql[i - 1]))  # '$' inside a name is not a quote
            and (tag := _DOLLAR_TAG.match(sql, i))  # match at i: slicing would be quadratic
        ):
            close = sql.find(tag.group(0), i + len(tag.group(0)))
            end = n if close == -1 else close + len(tag.group(0))
            if literals is not None:
                literals.append(sql[i:end])
            blank(i, end)
            i = end
        elif ch == '"':  # quoted identifiers are code; skip them so a ';' inside is not a split
            close = sql.find('"', i + 1)
            while close != -1 and sql.startswith('""', close):
                close = sql.find('"', close + 2)
            i = n if close == -1 else close + 1
        else:
            i += 1
    return "".join(out)


def _squash_whitespace(code: str) -> str:
    """Collapse whitespace runs to one space, except inside quoted identifiers (part of names)."""
    parts = re.split(r'("(?:[^"]|"")*")', code)
    return "".join(
        part if index % 2 else re.sub(r"\s+", " ", part) for index, part in enumerate(parts)
    ).strip()


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in "_$"


def statements(sql: str) -> list[Statement]:
    """Split blanked SQL on semicolons outside quoted identifiers."""
    code = blank_non_code(sql)
    result: list[Statement] = []
    start, i, n = 0, 0, len(code)
    line, counted = 1, 0  # newlines counted up to ``counted``: one pass over the file
    while i <= n:
        if i < n and code[i] == '"':
            close = code.find('"', i + 1)
            while close != -1 and code.startswith('""', close):
                close = code.find('"', close + 2)
            i = n if close == -1 else close + 1
            continue
        if i == n or code[i] == ";":
            chunk = code[start:i]
            stripped = chunk.lstrip()
            if stripped.strip():
                offset = start + len(chunk) - len(stripped)
                text = _squash_whitespace(stripped)
                line += code.count("\n", counted, offset)
                counted = offset
                result.append(Statement(text, line, sql[offset:i]))
            start = i + 1
        i += 1
    return result


def table_key(name: str) -> tuple[str, str]:
    """(schema, table) with PostgreSQL case folding: unquoted names are lower-cased."""
    parts = re.findall(_IDENT, name)
    folded = [p[1:-1].replace('""', '"') if p.startswith('"') else p.lower() for p in parts]
    return ("public", folded[0]) if len(folded) == 1 else (folded[0], folded[1])


def _unqualified(name: str) -> bool:
    return len(re.findall(_IDENT, name)) == 1


def _fold(ident: str) -> str:
    return ident[1:-1].replace('""', '"') if ident.startswith('"') else ident.lower()


def _without_quoted_names(text: str) -> str:
    """Drop quoted identifiers, whose content is a name and never an SQL keyword."""
    return re.sub(r'"(?:[^"]|"")*"', '""', text)


def _norm(clause: str) -> str:
    return " ".join(clause.lower().split())


def _clauses(text: str) -> tuple[set[str], set[str]]:
    """(clauses present, clauses that are always true) in a policy definition."""
    code = _without_quoted_names(text)
    present: set[str] = set()
    always: set[str] = set()
    budget = 20 * MAX_CLAUSE  # characters examined per statement, however many clauses it has
    for m in _CLAUSE.finditer(code):
        present.add(_norm(m.group("clause")))
        if budget > 0 and _is_true(code, m.end()):
            always.add(_norm(m.group("clause")))
        budget -= MAX_CLAUSE
    return present, always


def _is_true(code: str, start: int) -> bool:
    """Whether the parenthesised clause opened just before ``start`` is the constant true,
    in any number of balanced parentheses (``(true)``, ``(((true)))``). A bounded scan."""
    depth, end = 1, start
    limit = min(len(code), start + MAX_CLAUSE)
    while end < limit and depth:
        depth += {"(": 1, ")": -1}.get(code[end], 0)
        end += 1
    if depth:
        return False
    inner = code[start : end - 1]
    # Matching parentheses, found once; then outer pairs are peeled while one encloses it all.
    match: dict[int, int] = {}
    stack: list[int] = []
    for index, char in enumerate(inner):
        if char == "(":
            stack.append(index)
        elif char == ")" and stack:
            match[stack.pop()] = index
    lo, hi = 0, len(inner)
    while True:
        while lo < hi and inner[lo].isspace():
            lo += 1
        while hi > lo and inner[hi - 1].isspace():
            hi -= 1
        if lo < hi and inner[lo] == "(" and match.get(lo) == hi - 1:
            lo, hi = lo + 1, hi - 1
            continue
        return inner[lo:hi].lower() == "true"


class Policies:
    """Open policies by table, then by policy name.

    Renaming or dropping a table moves or drops its policies in one step, so many policies and
    many renames or drops cannot make the replay quadratic.
    """

    def __init__(self) -> None:
        self._tables: dict[TableKey, dict[str, _OpenPolicy]] = {}
        self._restrictive: dict[TableKey, set[str]] = {}  # restrictive policies, by table

    def restrictive(self, key: tuple[TableKey, str]) -> bool:
        return key[1] in self._restrictive.get(key[0], set())

    def set_restrictive(self, key: tuple[TableKey, str], value: bool) -> None:
        if value:
            self._restrictive.setdefault(key[0], set()).add(key[1])
        else:
            self._restrictive.get(key[0], set()).discard(key[1])

    def __contains__(self, key: tuple[TableKey, str]) -> bool:
        return key[1] in self._tables.get(key[0], {})

    def __getitem__(self, key: tuple[TableKey, str]) -> _OpenPolicy:
        return self._tables[key[0]][key[1]]

    def __setitem__(self, key: tuple[TableKey, str], value: _OpenPolicy) -> None:
        self._tables.setdefault(key[0], {})[key[1]] = value

    def pop(self, key: tuple[TableKey, str], *default: Any) -> Any:
        names = self._tables.get(key[0], {})
        return names.pop(key[1], *default)

    def move(self, old: TableKey, new: TableKey) -> None:
        marked = self._restrictive.pop(old, None)
        if marked:
            self._restrictive.setdefault(new, set()).update(marked)
        moved = self._tables.pop(old, None)
        if not moved:
            return
        if new in self._tables:
            self._tables[new].update(moved)
        else:
            self._tables[new] = moved

    def drop(self, table: TableKey) -> None:
        self._tables.pop(table, None)
        self._restrictive.pop(table, None)

    def items(self) -> Iterator[tuple[tuple[TableKey, str], _OpenPolicy]]:
        for table, names in self._tables.items():
            for name, policy in names.items():
                yield (table, name), policy


def _apply(
    tables: dict[TableKey, _Table],
    policies: Policies,
    stmt: Statement,
    where: Any,
    *,
    ambiguous: bool = False,
    seq: int = 0,
    shadowed: set[str] | None = None,
) -> bool:
    """Update the replayed state with one statement; True when a temporary table made it unsure.

    ``ambiguous`` means the search_path was changed, so an unqualified name may not be ``public``.
    Such names may create a public table (reported, for review), but never remove, rename,
    protect or restrict one: the public state is kept and the recorded doubt sends it to review.
    A temporary table of the same name (``shadowed``) is looked up first, with the same effect.
    """

    temp_names = shadowed if shadowed is not None else set()
    hit = False

    def unsure(name: str) -> bool:
        nonlocal hit
        if not _unqualified(name):
            return False
        if table_key(name)[1] in temp_names:
            hit = True
            return True
        return ambiguous

    if m := _CREATE.match(stmt.text):
        key = table_key(m.group("name"))
        # "if not exists" on a table that already exists is a no-op and keeps its RLS state.
        exists = key in tables and (m.group("ine") or (ambiguous and _unqualified(m.group("name"))))
        if m.group("temp"):
            temp_names.add(key[1])
        elif not exists:
            tables[key] = _Table(created=where)
    elif m := _ALTER.match(stmt.text):
        key, rest = table_key(m.group("name")), m.group("rest")
        if unsure(m.group("name")):
            if hit and (rename := _RENAME.match(rest)):  # the temporary table takes the new name
                temp_names.discard(key[1])
                temp_names.add(table_key(rename.group("new"))[1])
            return hit
        table = tables.get(key)
        if table is None:
            return hit
        new_key = None
        if actions := list(_RLS.finditer(_without_quoted_names(rest))):
            # ALTER TABLE accepts several actions; the last RLS action decides the final state.
            enabled = actions[-1].group("mode").lower() == "enable"
            table.rls_enabled = enabled
            table.disabled_at = None if enabled else where
            table.disabled_seq = seq
        elif rename := _RENAME.match(rest):
            new_key = (key[0], table_key(rename.group("new"))[1])
        elif moved := _SET_SCHEMA.match(rest):
            new_key = (table_key(moved.group("schema"))[1], key[1])
        if new_key:
            tables[new_key] = tables.pop(key)
            policies.move(key, new_key)
    elif m := _DROP.match(stmt.text):
        # Match whole (possibly quoted) names: a comma inside quotes is part of a name.
        for target in re.finditer(rf"{_IDENT}(?:\s*\.\s*{_IDENT})?", drop_names(m.group("names"))):
            name = target.group(0)
            if unsure(name):
                temp_names.discard(table_key(name)[1])  # the temporary table goes first
                continue
            key = table_key(name)
            tables.pop(key, None)
            policies.drop(key)
    elif m := _POLICY.match(stmt.text):
        if unsure(m.group("name")) and table_key(m.group("name"))[1] in temp_names:
            return hit  # on the temporary table
        pkey = (table_key(m.group("name")), _fold(m.group("policy")))
        _, always = _clauses(m.group("rest"))
        # A restrictive policy only narrows what permissive ones grant: it opens no row. The
        # grammar puts AS RESTRICTIVE right after the table name.
        restrictive = bool(_RESTRICTIVE.match(m.group("rest")))
        if not unsure(m.group("name")):  # an uncertain name must not close the public policy
            policies.set_restrictive(pkey, restrictive)
        if always and not restrictive:
            policies[pkey] = _OpenPolicy(m.group("policy"), where, always)
        elif not unsure(m.group("name")):
            policies.pop(pkey, None)
    elif (m := _ALTER_POLICY.match(stmt.text)) and not unsure(m.group("name")):
        pkey = (table_key(m.group("name")), _fold(m.group("policy")))
        rest = m.group("rest")
        if rename := _RENAME.match(rest):
            new_pkey = (pkey[0], _fold(rename.group("new")))
            policies.set_restrictive(new_pkey, policies.restrictive(pkey))
            policies.set_restrictive(pkey, False)
            if pkey in policies:
                renamed = policies.pop(pkey)
                renamed.name = rename.group("new")
                policies[new_pkey] = renamed
            return hit
        if policies.restrictive(pkey):
            return hit  # ALTER POLICY cannot make a restrictive policy permissive
        present, always = _clauses(rest)
        open_now = (policies[pkey].clauses if pkey in policies else set()) - present | always
        if open_now:
            policies[pkey] = _OpenPolicy(m.group("policy"), where, open_now)
        else:
            policies.pop(pkey, None)
    elif (m := _DROP_POLICY.match(stmt.text)) and not unsure(m.group("name")):
        pkey = (table_key(m.group("name")), _fold(m.group("policy")))
        policies.pop(pkey, None)
        policies.set_restrictive(pkey, False)
    return hit


def drop_names(names: str) -> str:
    """The table list of DROP TABLE without a trailing CASCADE or RESTRICT. Linear time."""
    stripped = names.rstrip()
    for word in ("cascade", "restrict"):
        cut = len(stripped) - len(word)
        if cut > 0 and stripped[cut:].lower() == word and stripped[cut - 1].isspace():
            return stripped[:cut].rstrip()
    return stripped


@dataclass
class Replay:
    """The state the migrations leave, and what the static reading could not follow."""

    tables: dict[TableKey, _Table] = field(default_factory=dict)
    policies: Policies = field(default_factory=Policies)
    doubts: list[str] = field(default_factory=list)
    dynamic_disable: list[str] = field(default_factory=list)


def replay(files: list[tuple[str, str]], where: Callable[[str, int], Any]) -> Replay:
    """Replay ``(relative path, SQL)`` files in migration order.

    ``where(path, line)`` builds the location recorded for a statement.
    """
    state = Replay()
    seq = last_dynamic = 0
    # Kept across files: migrations may run on one session, where a session-level search_path
    # and temporary tables persist. Assuming so only sends more findings to review.
    search_path_changed = False  # from here on, unqualified names are ambiguous
    shadowed: set[str] = set()  # names of temporary tables created so far
    for rel, sql in files:
        for stmt in statements(sql):
            seq += 1
            literals: list[str] = []
            blank_non_code(stmt.source, literals)
            if any(_RLS_TEXT.search(text) for text in literals):
                state.doubts.append(f"{rel}:{stmt.line} changes tables or RLS in dynamic SQL")
                last_dynamic = seq  # explicit disables before this may have been undone
            if any(_DYNAMIC_DISABLE.search(text) for text in literals):
                state.dynamic_disable.append(f"{rel}:{stmt.line}")
            if _SEARCH_PATH.match(stmt.text):
                state.doubts.append(f"{rel}:{stmt.line} changes search_path")
                search_path_changed = True
            if _apply(
                state.tables,
                state.policies,
                stmt,
                where(rel, stmt.line),
                ambiguous=search_path_changed,
                seq=seq,
                shadowed=shadowed,
            ):
                state.doubts.append(f"{rel}:{stmt.line} may refer to a temporary table")
    for table in state.tables.values():
        table.disable_in_doubt = table.disabled_at is not None and table.disabled_seq < last_dynamic
    return state
