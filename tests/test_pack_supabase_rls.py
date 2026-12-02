from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest

from assayly.config import RunConfig
from assayly.models import CheckOutcome, FindingStatus, Report, Severity
from assayly.packs.app.supabase_rls import SupabaseRlsCheck, blank_non_code, statements, table_key
from conftest import FakeRunner, run_checks


def _migrations(target: Path, *files: str, base: str = "supabase/migrations") -> None:
    folder = target / base
    folder.mkdir(parents=True)
    for index, sql in enumerate(files, 1):
        (folder / f"2026010{index}000000_m{index}.sql").write_text(sql, encoding="utf-8")


def _run(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, FakeRunner(), SupabaseRlsCheck())


def test_table_without_rls_is_a_confirmed_finding(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(config.target, "-- profiles\n\ncreate table public.profiles (id uuid);\n")

    report = _run(config, clock)

    [finding] = report.findings
    assert finding.status is FindingStatus.CONFIRMED
    assert finding.severity is Severity.HIGH
    assert "public.profiles" in finding.message
    [where] = finding.locations
    assert where.path == "supabase/migrations/20260101000000_m1.sql"
    assert where.start_line == 3
    assert finding.classifications[0].id == "CWE-862"


def test_rls_enabled_in_a_later_migration_is_clean(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        'create table "Todos" (id int);\ncreate table notes (id int);',
        'alter table public."Todos" enable row level security;\n'
        "alter table if exists only NOTES enable row level security;",
    )

    report = _run(config, clock)

    assert report.findings == []
    assert report.run.checks[0].outcome is CheckOutcome.PASSED


def test_quoted_names_keep_their_case(config: RunConfig, clock: Iterator[datetime]) -> None:
    _migrations(
        config.target, 'create table "Todos" (id int);\nalter table todos enable row level security'
    )

    [finding] = _run(config, clock).findings
    assert "public.Todos" in finding.message


def test_rls_text_in_comments_and_strings_does_not_count(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table items (id int, note text default 'alter table items enable row level "
        "security;');\n"
        "-- alter table items enable row level security;\n"
        "/* alter table items /* nested */ enable row level security; */\n"
        "create function f() returns void as $body$ alter table items enable row level security; "
        "$body$ language sql;\n",
    )

    [finding] = _run(config, clock).findings
    assert "public.items" in finding.message
    # The string and the function body switch RLS in text only: not enabled, but not certain either.
    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_rls_disabled_again_is_reported_at_the_disabling_statement(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table orders (id int);\nalter table orders enable row level security;",
        "\n\nalter table orders disable row level security;",
    )

    [finding] = _run(config, clock).findings
    assert "disabled again" in finding.message
    assert finding.locations[0].path.endswith("_m2.sql")
    assert finding.locations[0].start_line == 3


def test_renamed_and_dropped_tables_are_tracked(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table draft (id int);\ncreate table scratch (id int);",
        "alter table draft rename to posts;\ndrop table if exists scratch, other cascade;",
        "alter table posts enable row level security;",
    )

    assert _run(config, clock).findings == []


def test_non_public_and_temporary_tables_are_ignored(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table private.secrets (id int);\ncreate temporary table tmp_rows (id int);",
    )

    assert _run(config, clock).findings == []


def test_policy_allowing_every_row_needs_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table posts (id int);\nalter table posts enable row level security;\n"
        'create policy "read all" on posts for select to anon using ( true );\n'
        "create policy own on posts for update using (auth.uid() = owner);",
    )

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert finding.rule_id == "supabase-policy-allows-all-rows"
    assert finding.locations[0].start_line == 3


def test_migrations_in_nested_projects_are_found(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(config.target, "create table a (id int);", base="apps/web/supabase/migrations")

    [finding] = _run(config, clock).findings
    assert finding.locations[0].path.startswith("apps/web/supabase/migrations/")


def test_target_without_migrations_passes(config: RunConfig, clock: Iterator[datetime]) -> None:
    (config.target / "schema.sql").write_text("create table loose (id int);", encoding="utf-8")

    report = _run(config, clock)

    assert report.findings == []
    assert report.run.checks[0].outcome is CheckOutcome.PASSED


def test_blanking_keeps_offsets_and_lines() -> None:
    sql = "select 'a;b'; -- c;\n/* d; */ select 1;"
    blanked = blank_non_code(sql)
    assert len(blanked) == len(sql)
    assert blanked.count("\n") == 1
    assert [(s.text, s.line) for s in statements(sql)] == [("select", 1), ("select 1", 2)]


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("profiles", ("public", "profiles")),
        ("Public.Profiles", ("public", "profiles")),
        ('"App"."User"', ("App", "User")),
        ('public . "a""b"', ("public", 'a"b')),
    ],
)
def test_table_key_folds_like_postgres(name: str, key: tuple[str, str]) -> None:
    assert table_key(name) == key


def test_escape_strings_and_dollar_signs_in_names_do_not_hide_statements() -> None:
    sql = (
        "insert into t values (E'it\\'s');\n"
        "create table public.a$b$c (id int);\n"
        "create table secrets (id int);"
    )
    texts = [s.text for s in statements(sql)]
    assert texts[1] == "create table public.a$b$c (id int)"
    assert texts[2] == "create table secrets (id int)"


def test_create_if_not_exists_keeps_rls_state(config: RunConfig, clock: Iterator[datetime]) -> None:
    _migrations(
        config.target,
        "create table public.a (id int);\nalter table public.a enable row level security;",
        "create table if not exists public.a (id int);",
    )

    assert _run(config, clock).findings == []


@pytest.mark.parametrize(
    "extra",
    [
        "do $$ begin execute format('alter table %I enable row level security', 'items'); end $$;",
        "set search_path = private;",
    ],
    ids=["dynamic-sql", "search-path"],
)
def test_incomplete_static_reading_downgrades_to_review(
    config: RunConfig, clock: Iterator[datetime], extra: str
) -> None:
    _migrations(config.target, "create table items (id int);", extra)

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert "confirm manually" in finding.message


def test_explicit_disable_stays_confirmed_despite_dynamic_sql(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table items (id int);\nalter table items disable row level security;",
        "set search_path = public, extensions;",
    )

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.CONFIRMED


def test_table_moved_out_of_public_is_not_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(config.target, "create table items (id int);\nalter table items set schema app;")

    assert _run(config, clock).findings == []


def test_bom_at_start_of_migration_is_ignored(config: RunConfig, clock: Iterator[datetime]) -> None:
    folder = config.target / "supabase" / "migrations"
    folder.mkdir(parents=True)
    (folder / "1_init.sql").write_text("﻿create table items (id int);", encoding="utf-8")

    [finding] = _run(config, clock).findings
    assert "public.items" in finding.message


def test_symlinked_migration_files_are_not_read(
    config: RunConfig, clock: Iterator[datetime], tmp_path: Path
) -> None:
    _migrations(config.target, "create table a (id int);\nalter table a enable row level security;")
    outside = tmp_path / "outside.sql"
    outside.write_text("create table leaked (id int);", encoding="utf-8")
    try:
        (config.target / "supabase" / "migrations" / "2_link.sql").symlink_to(outside)
    except OSError:
        pytest.skip("creating symlinks needs extra rights here")

    assert _run(config, clock).findings == []


def test_rls_statement_between_string_literals_is_not_dynamic_sql(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table a (s text default 'x');\n"
        "alter table a enable row level security;\n"
        "create policy p on a using (s = 'y');\n"
        "-- don't forget b\n"
        "create table b (id int);",
    )

    [finding] = _run(config, clock).findings
    assert "public.b" in finding.message
    assert finding.status is FindingStatus.CONFIRMED


def test_comments_never_downgrade_a_finding(config: RunConfig, clock: Iterator[datetime]) -> None:
    _migrations(
        config.target,
        "/* TODO: alter table items enable row level security */\n"
        "-- create table later (id int);\n"
        "create table items (id int);",
    )

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.CONFIRMED


def test_table_ddl_in_dynamic_sql_downgrades_to_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table items (id int);\ndo $$ begin execute 'drop table items'; end $$;",
    )

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_set_schema_statement_downgrades_to_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(config.target, "set schema 'private';\ncreate table items (id int);")

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_dynamic_disable_makes_protected_tables_need_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table items (id int);\nalter table items enable row level security;",
        "do $$ begin execute 'alter table public.items disable row level security'; end $$;",
    )

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert "may have row level security disabled" in finding.title


@pytest.mark.parametrize(
    "later",
    [
        'drop policy if exists "read all" on posts;',
        'alter policy "read all" on posts using (auth.uid() = owner);',
        "drop table posts;",
    ],
    ids=["dropped", "restricted", "table-dropped"],
)
def test_open_policies_fixed_by_later_migrations_are_not_reported(
    config: RunConfig, clock: Iterator[datetime], later: str
) -> None:
    _migrations(
        config.target,
        "create table posts (id int);\nalter table posts enable row level security;\n"
        'create policy "read all" on posts for select using (true);',
        later,
    )

    assert _run(config, clock).findings == []


def test_policy_altered_to_always_true_or_renamed_is_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table posts (id int);\nalter table posts enable row level security;\n"
        "create policy own on posts using (auth.uid() = owner);",
        "alter policy own on posts with check (true);\nalter policy own on posts rename to open;\n"
        "alter table posts rename to articles;",
    )

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert "Policy open on public.articles" in finding.message
    assert finding.locations[0].path.endswith("_m2.sql")


def test_unqualified_enable_after_search_path_change_is_not_proof(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table public.items (id int);\ncreate table private.items (id int);\n"
        "set search_path = private;\nalter table items enable row level security;",
    )

    [finding] = _run(config, clock).findings
    assert "public.items" in finding.message
    assert finding.status is FindingStatus.NEEDS_REVIEW


@pytest.mark.parametrize(
    "ambiguous",
    [
        "drop table items;",
        "alter table items rename to gone;",
        "alter table items set schema app;",
    ],
)
def test_unqualified_changes_after_search_path_change_keep_the_public_table(
    config: RunConfig, clock: Iterator[datetime], ambiguous: str
) -> None:
    _migrations(
        config.target,
        "create table public.items (id int);\ncreate table private.items (id int);\n"
        f"set search_path = private;\n{ambiguous}",
    )

    [finding] = _run(config, clock).findings
    assert "public.items" in finding.message
    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_last_rls_action_of_a_combined_alter_wins(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table items (id int);\n"
        "alter table items enable row level security, disable row level security;",
    )

    [finding] = _run(config, clock).findings
    assert "disabled again" in finding.message


def test_keywords_inside_quoted_names_are_not_actions(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table items (id int);\n"
        'alter table items add column "enable row level security" text;\n'
        "create table posts (id int);\nalter table posts enable row level security;\n"
        'create policy p on posts using ("using (true)" = owner);',
    )

    [finding] = _run(config, clock).findings
    assert "public.items" in finding.message


@pytest.mark.parametrize(
    ("clause", "open_policy"),
    [
        ("using ((true))", True),
        ("with check ( true )", True),
        ("using ((true) and auth.uid() = owner)", False),
        ("using ((true) = false)", False),
    ],
)
def test_only_whole_true_clauses_count_as_open(
    config: RunConfig, clock: Iterator[datetime], clause: str, open_policy: bool
) -> None:
    _migrations(
        config.target,
        "create table posts (id int);\nalter table posts enable row level security;\n"
        f"create policy p on posts {clause};",
    )

    assert bool(_run(config, clock).findings) is open_policy


def test_whitespace_inside_quoted_names_keeps_tables_apart(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        'create table public."a  b" (id int);\ncreate table public."a b" (id int);\n'
        'alter   table   public."a b"   enable row level security;',
    )

    [finding] = _run(config, clock).findings
    assert "public.a  b" in finding.message


def test_drop_target_with_a_comma_inside_quotes_is_one_table(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        'create table public.items (id int);\ncreate table public."scratch,items" (id int);\n'
        'alter table public."scratch,items" enable row level security;\n'
        'drop table public."scratch,items";',
    )

    [finding] = _run(config, clock).findings
    assert "public.items" in finding.message


def test_explicit_disable_followed_by_dynamic_sql_needs_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table items (id int);\nalter table items disable row level security;",
        "do $$ begin execute 'alter table public.items enable row level security'; end $$;",
    )

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_explicit_disable_after_dynamic_sql_stays_confirmed(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table items (id int);\n"
        "do $$ begin execute 'alter table public.items enable row level security'; end $$;\n"
        "alter table items disable row level security;",
    )

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.CONFIRMED


@pytest.mark.parametrize(
    "sql",
    [
        "x;" * 200_000,  # many statements: line numbers are counted in one pass
        "$ " * 400_000,  # many dollar signs: tags are matched in place, not on slices
        'drop table "' + " " * 40_000 + 'x";',  # long whitespace inside a quoted name
        "create table t (i int);"
        + "".join(f"create policy p{i} on t using (true);" for i in range(5_000))
        + "drop table u;" * 5_000,  # drops do not scan every policy
        "create table t (i int); alter table t disable row level security;"
        + "do $$ begin execute 'alter table x enable row level security'; end $$;" * 5_000,
    ],
)
def test_hostile_migrations_are_read_in_linear_time(
    config: RunConfig, clock: Iterator[datetime], sql: str
) -> None:
    import time

    _migrations(config.target, sql)

    started = time.monotonic()
    _run(config, clock)
    assert time.monotonic() - started < 10


def test_many_tables_and_doubts_keep_messages_short(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    sql = "".join(f"create table t{i} (i int);" for i in range(2_000))
    sql += "select 'row level security';" * 2_000

    _migrations(config.target, sql)
    report = _run(config, clock)

    assert len(report.findings) == 2_000
    assert max(len(f.message) for f in report.findings) < 2_000


def test_renaming_a_table_back_and_forth_is_linear(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    import time

    sql = "create table t (i int);"
    sql += "".join(f"create policy p{i} on t using (true);" for i in range(10_000))
    sql += "alter table t rename to u; alter table u rename to t;" * 10_000
    _migrations(config.target, sql)

    started = time.monotonic()
    report = _run(config, clock)
    assert time.monotonic() - started < 10
    assert sum(f.rule_id == "supabase-policy-allows-all-rows" for f in report.findings) == 10_000


def test_a_search_path_change_carries_over_to_later_files(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table profiles (id int); set search_path = private;",
        "alter table profiles enable row level security;",
    )

    [finding] = _run(config, clock).findings
    assert finding.rule_id == "supabase-table-without-rls"
    assert finding.status is FindingStatus.NEEDS_REVIEW


def test_a_temporary_table_shadows_the_public_one(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table items (id int); create temp table items (id int);"
        " alter table items enable row level security;",
    )

    [finding] = _run(config, clock).findings
    assert finding.rule_id == "supabase-table-without-rls"


def test_restrictive_always_true_policies_open_no_rows(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table t (id int); alter table t enable row level security;"
        " create policy p on t as restrictive for select using (true);",
    )

    assert _run(config, clock).findings == []


@pytest.mark.parametrize("clause", ["using (((true)))", "with check ( ( true ) )", "using(true)"])
def test_always_true_clauses_in_any_parentheses(
    config: RunConfig, clock: Iterator[datetime], clause: str
) -> None:
    _migrations(
        config.target,
        f"create table t (id int); alter table t enable row level security;"
        f" create policy p on t {clause};",
    )

    [finding] = _run(config, clock).findings
    assert finding.rule_id == "supabase-policy-allows-all-rows"


@pytest.mark.parametrize("clause", ["using ((true) and owner = auth.uid())", "using (true or (x))"])
def test_clauses_that_only_contain_true_are_not_always_true(
    config: RunConfig, clock: Iterator[datetime], clause: str
) -> None:
    _migrations(
        config.target,
        f"create table t (id int); alter table t enable row level security;"
        f" create policy p on t {clause};",
    )

    assert _run(config, clock).findings == []


def test_restrictive_as_an_alias_does_not_hide_an_open_policy(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table t (id int); alter table t enable row level security;"
        " create policy p on t using (true)"
        " with check (exists (select 1 from r as restrictive));",
    )

    [finding] = _run(config, clock).findings
    assert finding.rule_id == "supabase-policy-allows-all-rows"


def test_alter_policy_cannot_open_a_restrictive_policy(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table t (id int); alter table t enable row level security;"
        " create policy p on t as restrictive using (owner = auth.uid());",
        "alter policy p on t using (true);",
    )

    assert _run(config, clock).findings == []


def test_statements_a_temporary_table_may_capture_are_for_review(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create temp table items (id int) on commit drop;",
        "create table items (id int); alter table items enable row level security;",
    )

    [finding] = _run(config, clock).findings
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert "temporary table" in finding.message


def test_restrictive_on_an_uncertain_name_does_not_close_the_public_policy(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table t (id int); alter table t enable row level security;"
        " set search_path = app, public;"
        " create policy p on t as restrictive using (true);"
        " alter policy p on public.t using (true);",
    )

    assert "supabase-policy-allows-all-rows" in {f.rule_id for f in _run(config, clock).findings}


def test_a_renamed_temporary_table_keeps_shadowing(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _migrations(
        config.target,
        "create table x (id int); create temp table t (id int); alter table t rename to x;"
        " alter table x enable row level security;",
    )

    [finding] = _run(config, clock).findings
    assert finding.rule_id == "supabase-table-without-rls"
    assert finding.status is FindingStatus.NEEDS_REVIEW
