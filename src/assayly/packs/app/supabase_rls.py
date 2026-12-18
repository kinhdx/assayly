"""Supabase tables exposed without row level security, read statically from SQL migrations.

Supabase serves every table in the ``public`` schema through its REST API. A table without row
level security (RLS) can be read and written by anyone holding the public anon key.

This is a lexical reader, not a SQL parser: comments, string literals and dollar-quoted bodies are
blanked first, then statements are matched one by one in migration order.
"""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._sql_replay import (
    TableKey,
    _OpenPolicy,
    _Table,
    blank_non_code,
    replay,
    statements,
    table_key,
)
from assayly.packs.app._tools import cwe, iter_files

# Re-exported for callers that read migrations with the same rules.
__all__ = ["SupabaseRlsCheck", "blank_non_code", "statements", "table_key"]

TOOL = ToolInfo(name="assayly", version=__version__)


class SupabaseRlsCheck(Check):
    id = "app.supabase-rls"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Supabase tables without row level security"
    description = (
        "Reads supabase/migrations/*.sql in order and reports public tables that never enable row "
        "level security, tables where it is disabled again, and policies that allow every row."
    )
    reports_inputs: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        for migrations in _migration_dirs(ctx.target):
            findings.extend(self._scan(ctx, migrations))
        return findings

    def _scan(self, ctx: CheckContext, migrations: Path) -> list[Finding]:
        """Replay the migrations in order, then report the final state."""
        files = [p for p in iter_files(migrations, pattern="*.sql") if p.parent == migrations]
        for p in files:
            ctx.note_input(p.relative_to(ctx.target).as_posix())
        state = replay(
            [
                (p.relative_to(ctx.target).as_posix(), p.read_text("utf-8-sig", errors="replace"))
                for p in files
            ],
            lambda rel, line: Location(path=rel, start_line=line, end_line=line),
        )
        tables, policies = state.tables, state.policies
        doubts, dynamic_disable = state.doubts, state.dynamic_disable

        findings: list[Finding] = []
        for (schema, name), table in tables.items():
            if schema != "public":
                continue
            if not table.rls_enabled:
                finding = self._unprotected(ctx, schema, name, table, doubts)
                migrations_dir = migrations.relative_to(ctx.target).as_posix()
                findings.append(
                    ctx.add_proof(
                        finding,
                        "supabase_rls_enabled",
                        migrations=migrations_dir,
                        schema=schema,
                        table=name,
                    )
                )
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
                f"{_listed(files, ', ')} disables it for some table. Confirm which tables it "
                "affects."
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
            message += f" Static reading is incomplete ({_listed(doubts, '; ')}); confirm manually."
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


def _listed(items: list[str], separator: str, limit: int = 5) -> str:
    """The first few items, and how many more: one finding per table must not repeat them all."""
    more = len(items) - limit
    return separator.join(items[:limit]) + (f"{separator}and {more} more" if more > 0 else "")


def _migration_dirs(target: Path) -> list[Path]:
    dirs = {
        path.parent
        for path in iter_files(target, pattern="*.sql")
        if path.parent.name == "migrations" and path.parent.parent.name == "supabase"
    }
    return sorted(dirs)
