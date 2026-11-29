"""Supabase tables exposed without row level security, read statically from SQL migrations.

Supabase serves every table in the ``public`` schema through its REST API. A table without row
level security (RLS) can be read and written by anyone holding the public anon key.

This is a lexical reader, not a SQL parser: comments, string literals and dollar-quoted bodies are
blanked first, then statements are matched one by one in migration order.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from assayly import __version__
from assayly.checks import Check, CheckContext
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._tools import cwe, iter_files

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
_DROP = re.compile(
    r"^drop\s+table\s+(?:if\s+exists\s+)?(?P<names>.*?)(?:\s+(?:cascade|restrict))?$",
    re.IGNORECASE | re.DOTALL,
)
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
_ALWAYS_TRUE = re.compile(
    # The whole clause must be the constant, "(true)" or "((true))", with balanced parentheses.
    r"\b(?P<clause>using|with\s+check)\s*\(\s*(?:true|\(\s*true\s*\))\s*\)",
    re.IGNORECASE,
)
_DYNAMIC_DISABLE = re.compile(r"disable\s+row\s+level\s+security", re.IGNORECASE)

TOOL = ToolInfo(name="assayly", version=__version__)


@dataclass
class _Table:
    created: Location
    rls_enabled: bool = False
    disabled_at: Location | None = None
    # Dynamic SQL ran after the explicit disable and may have re-enabled RLS.
    disable_in_doubt: bool = False


@dataclass
class _OpenPolicy:
    """A policy with at least one always-true clause, as left by the latest migration."""

    name: str
    where: Location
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
            and (tag := re.match(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$", sql[i:]))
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
                line = code.count("\n", 0, offset) + 1
                result.append(Statement(text, line, sql[offset:i]))
            start = i + 1
        i += 1
    return result


def table_key(name: str) -> tuple[str, str]:
    """(schema, table) with PostgreSQL case folding: unquoted names are lower-cased."""
    parts = re.findall(_IDENT, name)
    folded = [p[1:-1].replace('""', '"') if p.startswith('"') else p.lower() for p in parts]
    return ("public", folded[0]) if len(folded) == 1 else (folded[0], folded[1])


class SupabaseRlsCheck(Check):
    id = "app.supabase-rls"
    title = "Supabase tables without row level security"
    description = (
        "Reads supabase/migrations/*.sql in order and reports public tables that never enable row "
        "level security, tables where it is disabled again, and policies that allow every row."
    )

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        for migrations in _migration_dirs(ctx.target):
            findings.extend(self._scan(ctx, migrations))
        return findings

    def _scan(self, ctx: CheckContext, migrations: Path) -> list[Finding]:
        """Replay the migrations in order, then report the final state."""
        tables: dict[TableKey, _Table] = {}
        policies: dict[tuple[TableKey, str], _OpenPolicy] = {}
        doubts: list[str] = []
        dynamic_disable: list[str] = []
        files = [p for p in iter_files(migrations, pattern="*.sql") if p.parent == migrations]
        for path in files:
            rel = path.relative_to(ctx.target).as_posix()
            sql = path.read_text(encoding="utf-8-sig", errors="replace")
            search_path_changed = False  # from here on, unqualified names are ambiguous
            for stmt in statements(sql):
                literals: list[str] = []
                blank_non_code(stmt.source, literals)
                if any(_RLS_TEXT.search(text) for text in literals):
                    doubts.append(f"{rel}:{stmt.line} changes tables or RLS in dynamic SQL")
                    for table in tables.values():  # earlier explicit disables may be undone
                        table.disable_in_doubt = table.disabled_at is not None
                if any(_DYNAMIC_DISABLE.search(text) for text in literals):
                    dynamic_disable.append(f"{rel}:{stmt.line}")
                if _SEARCH_PATH.match(stmt.text):
                    doubts.append(f"{rel}:{stmt.line} changes search_path")
                    search_path_changed = True
                where = Location(path=rel, start_line=stmt.line, end_line=stmt.line)
                _apply(tables, policies, stmt, where, ambiguous=search_path_changed)

        findings: list[Finding] = []
        for (schema, name), table in tables.items():
            if schema != "public":
                continue
            if not table.rls_enabled:
                findings.append(self._unprotected(ctx, schema, name, table, doubts))
            elif dynamic_disable:
                findings.append(self._maybe_disabled(ctx, schema, name, table, dynamic_disable))
        for (table_name, _), policy in policies.items():
            findings.append(self._open_policy(ctx, policy, table_name))
        return findings

    @staticmethod
    def _maybe_disabled(
        ctx: CheckContext, schema: str, name: str, table: _Table, files: list[str]
    ) -> Finding:
        return ctx.finding(
            rule_id="supabase-table-without-rls",
            title="Supabase table may have row level security disabled",
            message=(
                f"Row level security is enabled on {schema}.{name}, but dynamic SQL in "
                f"{', '.join(files)} disables it for some table. Confirm which tables it affects."
            ),
            severity=Severity.HIGH,
            tool=TOOL,
            locations=[table.created],
            classifications=[cwe(862)],
            remediation=f"Make sure row level security stays enabled on {schema}.{name}.",
        )

    @staticmethod
    def _unprotected(
        ctx: CheckContext, schema: str, name: str, table: _Table, doubts: list[str]
    ) -> Finding:
        where = table.disabled_at or table.created
        why = (
            "row level security is disabled again by a later migration"
            if table.disabled_at
            else "no migration enables row level security on it"
        )
        message = (
            f"Table {schema}.{name} is in the API-exposed public schema and {why}, so anyone "
            "with the anon key can read and change its rows."
        )
        # An explicit 'disable' is positive evidence. "Never enabled" only holds if the static
        # reading saw every statement; dynamic SQL or a changed search_path breaks that.
        evidence = []
        if (table.disabled_at and not table.disable_in_doubt) or (
            not table.disabled_at and not doubts
        ):
            evidence.append(
                ctx.evidence(
                    f"{schema}.{name} created at {table.created.path}:{table.created.start_line}; "
                    + why,
                    location=where,
                )
            )
        else:
            message += f" Static reading is incomplete ({'; '.join(doubts)}); confirm manually."
        return ctx.finding(
            rule_id="supabase-table-without-rls",
            title="Supabase table without row level security",
            message=message,
            severity=Severity.HIGH,
            tool=TOOL,
            locations=[where],
            evidence=evidence,
            classifications=[cwe(862)],
            remediation=(
                f"Add a migration with 'alter table {schema}.{name} enable row level security;' "
                "and policies for the access each role needs."
            ),
        )

    @staticmethod
    def _open_policy(ctx: CheckContext, policy: _OpenPolicy, table: TableKey) -> Finding:
        schema, name = table
        clauses = " and ".join(f"'{c} (true)'" for c in sorted(policy.clauses))
        # Always-true policies are often intended (public read); a reviewer has to confirm intent.
        return ctx.finding(
            rule_id="supabase-policy-allows-all-rows",
            title="Supabase policy allows every row",
            message=(
                f"Policy {policy.name} on {schema}.{name} has {clauses}, so it applies to every "
                "row. Confirm the table is meant to be open to the roles it targets."
            ),
            severity=Severity.MEDIUM,
            tool=TOOL,
            locations=[policy.where],
            classifications=[cwe(863)],
            remediation="Restrict the policy, for example 'using (auth.uid() = user_id)'.",
        )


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
    present = {_norm(m.group("clause")) for m in _CLAUSE.finditer(code)}
    always = {_norm(m.group("clause")) for m in _ALWAYS_TRUE.finditer(code)}
    return present, always


def _apply(
    tables: dict[TableKey, _Table],
    policies: dict[tuple[TableKey, str], _OpenPolicy],
    stmt: Statement,
    where: Location,
    *,
    ambiguous: bool = False,
) -> None:
    """Update the replayed state with one statement.

    ``ambiguous`` means the search_path was changed, so an unqualified name may not be ``public``.
    Such names may create a public table (reported, for review), but never remove, rename,
    protect or restrict one: the public state is kept and the recorded doubt sends it to review.
    """

    def unsure(name: str) -> bool:
        return ambiguous and _unqualified(name)

    if m := _CREATE.match(stmt.text):
        key = table_key(m.group("name"))
        # "if not exists" on a table that already exists is a no-op and keeps its RLS state.
        exists = key in tables and (m.group("ine") or unsure(m.group("name")))
        if not m.group("temp") and not exists:
            tables[key] = _Table(created=where)
    elif m := _ALTER.match(stmt.text):
        key, rest = table_key(m.group("name")), m.group("rest")
        table = tables.get(key)
        if table is None or unsure(m.group("name")):
            return
        new_key = None
        if actions := list(_RLS.finditer(_without_quoted_names(rest))):
            # ALTER TABLE accepts several actions; the last RLS action decides the final state.
            enabled = actions[-1].group("mode").lower() == "enable"
            table.rls_enabled = enabled
            table.disabled_at = None if enabled else where
            table.disable_in_doubt = False
        elif rename := _RENAME.match(rest):
            new_key = (key[0], table_key(rename.group("new"))[1])
        elif moved := _SET_SCHEMA.match(rest):
            new_key = (table_key(moved.group("schema"))[1], key[1])
        if new_key:
            tables[new_key] = tables.pop(key)
            for tkey, pname in [k for k in policies if k[0] == key]:
                policies[(new_key, pname)] = policies.pop((tkey, pname))
    elif m := _DROP.match(stmt.text):
        # Match whole (possibly quoted) names: a comma inside quotes is part of a name.
        for target in re.finditer(rf"{_IDENT}(?:\s*\.\s*{_IDENT})?", m.group("names")):
            name = target.group(0)
            if unsure(name):
                continue
            key = table_key(name)
            tables.pop(key, None)
            for gone in [k for k in policies if k[0] == key]:
                del policies[gone]
    elif m := _POLICY.match(stmt.text):
        pkey = (table_key(m.group("name")), _fold(m.group("policy")))
        _, always = _clauses(m.group("rest"))
        if always:
            policies[pkey] = _OpenPolicy(m.group("policy"), where, always)
        elif not unsure(m.group("name")):
            policies.pop(pkey, None)
    elif (m := _ALTER_POLICY.match(stmt.text)) and not unsure(m.group("name")):
        pkey = (table_key(m.group("name")), _fold(m.group("policy")))
        rest = m.group("rest")
        if rename := _RENAME.match(rest):
            if pkey in policies:
                renamed = policies.pop(pkey)
                renamed.name = rename.group("new")
                policies[(pkey[0], _fold(renamed.name))] = renamed
            return
        present, always = _clauses(rest)
        open_now = (policies[pkey].clauses if pkey in policies else set()) - present | always
        if open_now:
            policies[pkey] = _OpenPolicy(m.group("policy"), where, open_now)
        else:
            policies.pop(pkey, None)
    elif (m := _DROP_POLICY.match(stmt.text)) and not unsure(m.group("name")):
        policies.pop((table_key(m.group("name")), _fold(m.group("policy"))), None)


def _migration_dirs(target: Path) -> list[Path]:
    dirs = {
        path.parent
        for path in iter_files(target, pattern="*.sql")
        if path.parent.name == "migrations" and path.parent.parent.name == "supabase"
    }
    return sorted(dirs)
