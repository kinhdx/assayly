"""Scheduled jobs of Render, Netlify and Supabase Cron, as `ai.automations` reads them."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest

from assayly.config import RunConfig
from assayly.models import Automation, AutomationInventory, Report
from assayly.packs.ai import _automation_hosted as hosted
from assayly.packs.ai import _cron
from assayly.packs.ai._automation_sources import _Context
from assayly.packs.ai.automations import AutomationsCheck
from conftest import FakeRunner, run_checks

# Built at test time so that no credential-like literal is committed.
SECRET = "synthetic-" + "value-" + "7306"


def _write(target: Path, rel: str, text: str) -> None:
    path = target / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(config: RunConfig, clock: Iterator[datetime]) -> Report:
    return run_checks(config, clock, FakeRunner(), AutomationsCheck())


def _automations(report: Report) -> dict[str, Automation]:
    [inventory] = report.inventories
    assert isinstance(inventory, AutomationInventory)
    return {a.name: a for a in inventory.automations}


def _rules(report: Report) -> list[str]:
    return sorted(f.rule_id for f in report.findings)


# --- cron dialects ---------------------------------------------------------------------------


def test_render_reads_the_schedule_of_its_own_documentation() -> None:
    schedule = _cron.parse("*/60 * * * MON-FRI", _cron.RENDER)
    assert schedule is not None
    assert _cron.stats([schedule]).runs_per_day == pytest.approx(24 * 5 / 7, abs=0.01)


def test_netlify_takes_the_macros_it_lists_and_no_others() -> None:
    hourly = _cron.parse("@hourly", _cron.NETLIFY)
    assert hourly is not None and _cron.stats([hourly]).runs_per_day == 24
    for refused in ("@annually", "@reboot", "@midnight"):
        with pytest.raises(_cron.CronError):
            _cron.parse(refused, _cron.NETLIFY)


def test_pg_cron_seconds_and_last_day_of_the_month() -> None:
    fast = _cron.parse("30 seconds", _cron.PG_CRON)
    assert fast is not None
    assert _cron.stats([fast]) == _cron.Stats(runs_per_day=2880, min_interval_minutes=0)
    last = _cron.parse("0 12 $ * *", _cron.PG_CRON)
    assert last is not None
    assert _cron.stats([last]).runs_per_day == pytest.approx(48 / 1461)  # 48 months in the cycle
    for refused in ("60 seconds", "0 seconds", "30 seconds 1", "5 minutes"):
        with pytest.raises(_cron.CronError):
            _cron.parse(refused, _cron.PG_CRON)
    for dialect in (_cron.CRONTAB, _cron.RENDER, _cron.NETLIFY):  # pg_cron only
        for expression in ("30 seconds", "0 12 $ * *"):
            with pytest.raises(_cron.CronError):
                _cron.parse(expression, dialect)


# --- Render ----------------------------------------------------------------------------------

_RENDER = """\
services:
  - type: web
    name: site
    runtime: node
    schedule: "* * * * *"
    startCommand: node server.js
  - type: cron
    name: triage
    runtime: python
    rootDir: jobs
    schedule: "*/2 * * * *"
    buildCommand: pip install -r requirements.txt
    startCommand: python triage.py --limit 20
    envVars:
      - key: TRIAGE_MODEL
        value: claude-fable-5-2
ungrouped:
  services:
    - type: cron
      name: digest
      runtime: node
      schedule: "0 6 * * MON"
      startCommand: node digest.js
projects:
  - name: shop
    environments:
      - name: production
        services:
          - type: cron
            name: prune
            runtime: docker
            schedule: "30 3 * * *"
            dockerCommand: python prune.py --all
"""


def test_render_cron_services_wherever_a_blueprint_lists_them(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "render.yaml", _RENDER)
    _write(config.target, "jobs/triage.py", "import anthropic\n")
    # The command runs in the service's rootDir: this file of the same name is not its script.
    _write(config.target, "triage.py", 'MODEL = "gpt-6.2-astra"\n')

    report = _run(config, clock)

    jobs = _automations(report)
    assert sorted(jobs) == ["digest", "prune", "triage"]  # the web service is not a cron job
    triage = jobs["triage"]
    assert (triage.source, triage.id) == ("render", "render.yaml#triage")
    assert (triage.runs, triage.models, triage.uses_llm) == (
        "python triage.py",
        ["claude-fable-5-2"],
        True,
    )
    assert (triage.runs_per_day, triage.min_interval_minutes, triage.config.start_line) == (
        720,
        2,
        8,
    )
    assert jobs["digest"].runs_per_day == pytest.approx(1 / 7, abs=0.001)
    assert (jobs["prune"].runs, jobs["prune"].runs_per_day) == ("python prune.py", 1)
    assert _rules(report) == ["automation-frequent-schedule", "automation-frontier-model-frequent"]
    assert all(f.locations[0].path == "render.yaml" for f in report.findings)


def test_a_quiet_blueprint_has_no_findings(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        "render.yaml",
        "services:\n  - type: cron\n    name: backup\n    runtime: python\n"
        '    schedule: "0 2 * * *"\n    startCommand: python backup.py\n'
        "  - type: worker\n    name: queue\n    startCommand: python worker.py\n",
    )

    report = _run(config, clock)

    assert list(_automations(report)) == ["backup"]
    assert report.findings == []


@pytest.mark.parametrize(
    "text",
    [
        "services: [unclosed\n",
        "- just\n- a list\n",
        "services:\n  - type: cron\n    name: a\n    schedule: '99 * * * *'\n",
        "services: {type: cron}\nprojects: 3\nungrouped: [1]\n",
        "services:\n  - &a\n    type: cron\n    name: loop\n"
        "    schedule: '0 * * * *'\n    self: *a\n",
    ],
)
def test_a_malformed_blueprint_is_reported_not_an_error(
    config: RunConfig, clock: Iterator[datetime], text: str
) -> None:
    _write(config.target, "render.yaml", text + f"# {SECRET}\n")

    report = _run(config, clock)

    assert set(_rules(report)) <= {"automation-config-unreadable", "automation-schedule-unreadable"}
    assert SECRET not in report.model_dump_json()
    assert report.run.checks[0].outcome.value in {"passed", "failed"}


# --- Netlify ---------------------------------------------------------------------------------


def test_netlify_schedules_from_the_configuration_file_and_from_functions(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "netlify.toml",
        '[build]\n  command = "npm run build"\n\n'
        '[functions]\n  node_bundler = "esbuild"\n\n'
        '[functions."nightly-report"]\n  schedule = "@daily"\n\n'
        '[functions."missing"]\n  schedule = "0 4 * * *"\n',
    )
    # Scheduled in both places: one job, taken from the configuration file.
    _write(
        config.target,
        "netlify/functions/nightly-report.mts",
        'import OpenAI from "openai";\n'
        'export default async () => new OpenAI().responses.create({ model: "gpt-6.2-astra" });\n'
        'export const config = { schedule: "@hourly" };\n',
    )
    _write(
        config.target,
        "netlify/functions/sync/index.ts",
        'import type { Config } from "@netlify/functions";\n'
        "export default async () => {};\n\n"
        "export const config: Config = {\n  schedule: '*/10 * * * *',\n};\n",
    )
    # Not entry files, and not schedules: a helper, a route, a schedule built in code.
    _write(
        config.target,
        "netlify/functions/sync/helper.ts",
        'export const config = { schedule: "* * * * *" };\n',
    )
    _write(
        config.target,
        "netlify/functions/hello.mjs",
        'export const config = { path: "/hello", note: "a \\" } b" };\n'
        'const schedule = "* * * * *";\n'
        'export const other = { schedule: "* * * * *" };\n',
    )
    _write(
        config.target,
        "netlify/functions/built.mjs",
        "export const config = { schedule: `*/${STEP} * * * *` };\n",
    )
    _write(
        config.target,
        "netlify/functions/typed.ts",
        'export const config: { schedule: string } = { schedule: "@yearly" };\n',
    )
    _write(
        config.target,
        "netlify/functions/nested.mjs",
        'export const config = { meta: { schedule: "* * * * *" }, path: "/n" };\n',
    )
    _write(
        config.target,
        "netlify/functions/changed.mjs",
        'export const config = { schedule: "* * * * *".replace("*", "0") };\n',
    )
    _write(config.target, "src/jobs.ts", 'export const config = { schedule: "* * * * *" };\n')
    # A declaration quoted in a string is not one; a quoted key is the same key.
    _write(
        config.target,
        "netlify/functions/docs.mjs",
        "const help = 'export const config = { schedule: \"* * * * *\" }';\n",
    )
    _write(
        config.target,
        "netlify/functions/quoted.mjs",
        'export const config = { note: "a \\" } b", "interval": "* * * * *",\n'
        '  "schedule": "@weekly" };\n',
    )
    _write(
        config.target,
        "netlify/functions/retired.mjs",
        '// export const config = { schedule: "* * * * *" };\nexport default async () => {};\n'
        '/*\nexport const config = { schedule: "* * * * *" };\n*/\n'
        'const url = "https://example.test/*"; // export const config = { schedule: "@daily" }\n',
    )
    _write(
        config.target,
        "netlify/functions/quiet.mjs",
        'export const config = {\n  // schedule: "* * * * *",\n'
        '  note: "https://example.test", schedule: "@monthly",\n};\n',
    )
    _write(
        config.target,
        "netlify/functions/plain.mjs",
        'const options = { schedule: "* * * * *" };\nexport default async () => options;\n',
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert sorted(jobs) == ["missing", "nightly-report", "quiet", "quoted", "sync", "typed"]
    assert jobs["quoted"].schedules == ["@weekly"]
    assert (jobs["quiet"].schedules, jobs["quiet"].config.start_line) == (["@monthly"], 3)
    nightly = jobs["nightly-report"]
    assert (nightly.source, nightly.id, nightly.schedules) == (
        "netlify",
        "netlify.toml#nightly-report",
        ["@daily"],
    )
    assert (nightly.runs, nightly.models, nightly.config.start_line) == (
        "function nightly-report",
        ["gpt-6.2-astra"],
        8,
    )
    sync = jobs["sync"]
    assert (sync.id, sync.runs_per_day, sync.config.start_line) == (
        "netlify/functions/sync/index.ts#sync",
        144,
        5,
    )
    assert report.findings == []


def test_netlify_functions_in_a_directory_the_configuration_file_names(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "site/netlify.toml", '[functions]\n  directory = "fns/"\n')
    _write(
        config.target,
        "site/fns/poll/poll.mjs",
        'export const config = { schedule: "* * * * *" };\n',
    )
    # The default directory is not this site's functions directory.
    _write(
        config.target,
        "site/netlify/functions/old.mjs",
        'export const config = { schedule: "* * * * *" };\n',
    )
    # A second site without a configuration file uses the default directory.
    _write(
        config.target,
        "docs/netlify/functions/ping.js",
        'export const config = { schedule: "@weekly" };\n',
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert sorted(jobs) == ["ping", "poll"]
    assert jobs["poll"].id == "site/fns/poll/poll.mjs#poll"
    assert _rules(report) == ["automation-frequent-schedule"]
    assert report.findings[0].locations[0].path == "site/fns/poll/poll.mjs"


def test_a_malformed_netlify_file_is_reported_and_its_functions_left_alone(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "netlify.toml", f'[functions\nschedule = "{SECRET}"\n')
    _write(
        config.target,
        "netlify/functions/tick.mjs",
        'export const config = { schedule: "* * * * *" };\n',
    )
    _write(
        config.target,
        "other/netlify.toml",
        'functions = "a string"\n[build]\nfunctions = 3\n',
    )
    _write(config.target, "third/netlify.toml", '[functions.odd]\nschedule = "@annually"\n')

    report = _run(config, clock)

    assert list(_automations(report)) == ["odd"]
    assert _rules(report) == [
        "automation-config-unreadable",  # not TOML
        "automation-config-unreadable",  # `functions` is not a table
        "automation-schedule-unreadable",
    ]
    assert sorted(f.locations[0].path for f in report.findings)[:2] == [
        "netlify.toml",
        "other/netlify.toml",
    ]
    assert SECRET not in report.model_dump_json()
    assert report.run.checks[0].outcome.value in {"passed", "failed"}


# --- Supabase Cron ---------------------------------------------------------------------------

_MIGRATION = f"""\
create extension if not exists pg_cron;

-- select cron.schedule('commented-out', '* * * * *', 'select 1');
select cron.schedule('nightly-vacuum', '0 3 * * *', 'VACUUM');
select cron.schedule(
  'triage',
  '30 seconds',
  $$
  select net.http_post(
    url := 'https://project-ref.supabase.co/functions/v1/triage-tickets',
    headers := jsonb_build_object('apikey', '{SECRET}'),
    body := jsonb_build_object('time', now())
  ) as request_id;
  $$
);
select cron.schedule('0 0 $ * *', $job$ call monthly_close(); $job$);
select cron.schedule('old-export', '*/5 * * * *', 'select export_rows()');
select cron.schedule('paused', '* * * * *', 'select heartbeat()');
select 'cron.schedule(''in-a-string'', ''* * * * *'', ''select 1'')';
select cron.schedule_in_database('reports', '0 1 * * *', 'select 1', 'analytics', null, false);
"""

_LATER = """\
select cron.unschedule('old-export');
select cron.schedule('nightly-vacuum', '0 4 * * 0', 'VACUUM ANALYZE');
select cron.alter_job(
  job_id := (select jobid from cron.job where jobname = 'paused'),
  active := false
);
select cron.alter_job(42, '* * * * *');
"""


def test_supabase_cron_jobs_left_after_the_migrations(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "supabase/migrations/20260101000000_jobs.sql", _MIGRATION)
    _write(config.target, "supabase/migrations/20260201000000_change.sql", _LATER)
    _write(
        config.target,
        "supabase/functions/triage-tickets/index.ts",
        'import Anthropic from "npm:@anthropic-ai/sdk";\nconst MODEL = "claude-fable-5-2";\n',
    )
    # Outside supabase/migrations: not read.
    _write(config.target, "db/jobs.sql", "select cron.schedule('elsewhere', '* * * * *', 'x');\n")

    report = _run(config, clock)

    jobs = _automations(report)
    assert sorted(jobs) == ["line 16", "nightly-vacuum", "paused", "reports", "triage"]
    assert (jobs["reports"].suspended, jobs["reports"].runs_per_day) == (True, None)
    vacuum = jobs["nightly-vacuum"]  # scheduled again: the later migration counts
    assert (vacuum.source, vacuum.id, vacuum.schedules, vacuum.runs) == (
        "supabase-cron",
        "supabase/migrations/20260201000000_change.sql#nightly-vacuum",
        ["0 4 * * 0"],
        "VACUUM",
    )
    triage = jobs["triage"]
    assert (triage.runs, triage.models, triage.config.start_line) == (
        "edge function triage-tickets",
        ["claude-fable-5-2"],
        5,
    )
    assert (triage.runs_per_day, triage.min_interval_minutes) == (2880, 0)
    assert (jobs["line 16"].runs, jobs["line 16"].schedules) == (
        "call monthly_close",
        ["0 0 $ * *"],
    )
    assert (jobs["paused"].suspended, jobs["paused"].runs_per_day) == (True, None)
    assert _rules(report) == ["automation-frequent-schedule", "automation-frontier-model-frequent"]
    assert {f.locations[0].start_line for f in report.findings} == {5}
    assert "several times a minute" in next(
        f.message for f in report.findings if f.rule_id == "automation-frequent-schedule"
    )
    assert SECRET not in report.model_dump_json()
    assert "project-ref" not in report.model_dump_json()


def test_migrations_without_jobs_are_quiet(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        "supabase/migrations/20260101000000_init.sql",
        "create table cron_log (id bigint primary key, schedule text);\n"
        "comment on table cron_log is 'see cron.schedule(''a'', ''* * * * *'', ''x'')';\n"
        "select cron.unschedule('never-there');\n",
    )

    report = _run(config, clock)

    assert _automations(report) == {}
    assert report.findings == []


@pytest.mark.parametrize(
    "sql",
    [
        "select cron.schedule('a', '* * * * *', 'select 1'",  # never closed
        "select cron.schedule();\nselect cron.schedule(,,,);\nselect cron.unschedule();\n",
        "select cron.schedule('a', interval_text(), 'select 1');\n",  # not a literal
        "select cron.schedule('a', 'every now and then', $$ select 1 $$);\n",
        "select cron.schedule(job_name => 'a', command => 'x', schedule => '61 * * * *');\n",
        "select cron.alter_job(job_id := (select 1 where jobname = 'a'), schedule := 3);\n",
        "select cron.schedule('a', $x$ * * * * *",  # dollar quote never closed
        "select cron.schedule(\"a)\", '* * * * *', 'x');\n",
        "select cron.schedule(" * 2000,
    ],
)
def test_malformed_cron_calls_are_not_an_error(
    config: RunConfig, clock: Iterator[datetime], sql: str
) -> None:
    _write(config.target, "supabase/migrations/1_a.sql", sql + f"\n-- {SECRET}\n")

    report = _run(config, clock)

    assert set(_rules(report)) <= {"automation-schedule-unreadable", "automation-frequent-schedule"}
    assert SECRET not in report.model_dump_json()
    assert report.run.checks[0].outcome.value in {"passed", "failed"}


def test_two_supabase_projects_keep_their_jobs_apart(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    for project in ("shop", "blog"):
        _write(
            config.target,
            f"{project}/supabase/migrations/1_jobs.sql",
            "select cron.schedule('sweep', '0 * * * *', 'select sweep()');\n",
        )
    _write(
        config.target,
        "blog/supabase/migrations/2_drop.sql",
        "select cron.unschedule('sweep');\n",
    )

    report = _run(config, clock)

    [job] = _automations(report).values()
    assert job.id == "shop/supabase/migrations/1_jobs.sql#sweep"
    assert report.findings == []


def test_a_cron_call_ends_with_its_statement_and_a_name_is_one_literal(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        # Never closed: the next statement is not part of its arguments.
        "select cron.schedule('open', '* * * * *', 'select 1'\n;\n"
        "select cron.schedule('daily', '0 0 * * *', 'select 1');\n"
        # A name built from two strings is not known.
        "select cron.schedule('a' || 'b', '0 1 * * *', 'select 2');\n",
    )

    report = _run(config, clock)

    assert sorted(_automations(report)) == ["daily", "line 4"]
    assert report.findings == []


def test_cron_calls_in_capitals_and_with_comments_between_arguments(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        "SELECT CRON.SCHEDULE(\n"
        "  /* name */ 'sweep', -- it's the name\n"
        "  -- every hour\n"
        "  '0 * * * *' /* a /* nested */ note */,\n"
        "  $$ select sweep() $$ -- what runs\n"
        ");\n"
        "SELECT CRON.SCHEDULE('gone', '* * * * *', 'select 1');\n"
        "SELECT CRON.SCHEDULE('two', '0 0 * * *' '', 'select 1');\n",
    )
    _write(config.target, "supabase/migrations/2_drop.sql", "SELECT CRON.UNSCHEDULE('gone');\n")

    report = _run(config, clock)

    jobs = _automations(report)
    assert sorted(jobs) == ["sweep", "two"]
    assert (jobs["sweep"].schedules, jobs["sweep"].runs) == (["0 * * * *"], "select sweep")
    # Two literals side by side are not one value this check reads.
    assert _rules(report) == ["automation-schedule-unreadable"]
    assert report.findings[0].locations[0].start_line == 8


def test_jobs_past_the_limit_are_not_read_from_migrations_or_functions(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("assayly.packs.ai._automation_sources.MAX_JOBS", 3)
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        "".join(f"select cron.schedule('job{i}', '0 {i} * * *', 'select 1');\n" for i in range(9)),
    )
    for index in range(9):
        _write(
            config.target,
            f"netlify/functions/fn{index}.mjs",
            'export const config = { schedule: "@daily" };\n',
        )

    report = _run(config, clock)

    assert len(_automations(report)) == 3
    [finding] = report.findings
    assert (finding.rule_id, "more than 3 jobs" in finding.message) == (
        "automation-config-unreadable",
        True,
    )


def test_reading_stops_at_the_job_budget(tmp_path: Path) -> None:
    sql = "".join(f"select cron.schedule('job{i}', '0 {i} * * *', 'select 1');\n" for i in range(9))
    migrations = [f"supabase/migrations/{n}_jobs.sql" for n in (1, 2)]
    functions = [f"netlify/functions/fn{i}.mjs" for i in range(9)]
    for rel in migrations:
        _write(tmp_path, rel, sql.replace("job", f"job{rel[20]}_"))
    for rel in functions:
        _write(tmp_path, rel, 'export const config = { schedule: "@daily" };\n')

    # One more than the budget is enough to know that the limit was passed.
    assert len(hosted.pg_cron(_Context(tmp_path), migrations, [], [], 3)) == 4
    assert len(hosted.netlify_inline(_Context(tmp_path), functions, 3)) == 3


def test_unnamed_jobs_on_one_line_are_all_kept_and_commands_compared_as_written(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        "select cron.schedule('0 * * * *', 'select a()'); "
        "select cron.schedule('0 0 * * *', 'select b()');\n"
        # The same schedule, and commands that differ only inside a literal: not the same work.
        "select cron.schedule('one', '5 * * * *', $$select send('a b')$$);\n"
        "select cron.schedule('two', '5 * * * *', $$select send('a  b')$$);\n",
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert sorted(jobs) == ["line 1", "line 1 (2)", "one", "two"]
    assert sorted(j.runs or "" for j in jobs.values())[:2] == ["select a", "select b"]
    assert report.findings == []


def test_the_same_command_at_the_same_minute_overlaps(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        "select cron.schedule('one', '5 * * * *', 'select send()');\n"
        "select cron.schedule('two', '5 * * * *', ' select send() ');\n",
    )

    report = _run(config, clock)

    assert _rules(report) == ["automation-overlap"]


def test_render_services_with_other_settings_do_other_work(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    service = (
        "  - type: cron\n    name: {name}\n    runtime: python\n    schedule: '0 5 * * *'\n"
        "    startCommand: python process.py\n    envVars:\n"
        "      - key: TENANT\n        value: {tenant}\n"
    )
    _write(
        config.target,
        "render.yaml",
        "services:\n"
        + service.format(name="north", tenant="north")
        + service.format(name="south", tenant="south")
        + service.format(name="south-again", tenant="south"),
    )

    report = _run(config, clock)

    [overlap] = report.findings
    assert overlap.rule_id == "automation-overlap"
    assert "north" not in overlap.message.replace("render", "")


def test_the_same_statement_in_another_database_is_other_work(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        "select cron.schedule_in_database('a', '0 3 * * *', 'VACUUM', 'db_a');\n"
        "select cron.schedule_in_database('b', '0 3 * * *', 'VACUUM', 'db_b');\n"
        "select cron.schedule_in_database('c', '0 3 * * *', 'VACUUM', 'db_c');\n"
        "select cron.schedule_in_database('d', '0 3 * * *', 'VACUUM', 'db_d');\n"
        "select cron.schedule_in_database('e', '0 3 * * *', 'VACUUM', 'db  a');\n"
        "select cron.schedule_in_database('f', '0 3 * * *', 'VACUUM', 'db a');\n"
        # Moved to the database of job c: now the same work as c.
        "select cron.alter_job(job_id := (select jobid from cron.job where jobname = 'd'),\n"
        "  database := 'db_c');\n",
    )

    report = _run(config, clock)

    [overlap] = report.findings
    assert overlap.rule_id == "automation-overlap"
    assert sorted(loc.start_line for loc in overlap.locations) == [3, 4]


def test_a_render_root_directory_is_read_from_the_repository_root(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "infra/render.yaml",
        "services:\n  - type: cron\n    name: triage\n    runtime: python\n    rootDir: jobs\n"
        "    schedule: '0 6 * * *'\n    startCommand: python triage.py\n",
    )
    _write(config.target, "jobs/triage.py", 'MODEL = "claude-haiku-5-5"\n')
    _write(config.target, "infra/jobs/triage.py", 'MODEL = "gpt-6.2-astra"\n')

    report = _run(config, clock)

    [job] = _automations(report).values()
    assert (job.id, job.models) == ("infra/render.yaml#triage", ["claude-haiku-5-5"])


def test_a_migration_that_cannot_be_read_is_reported_where_cron_jobs_are_replayed(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        "select cron.schedule('sweep', '0 * * * *', 'select sweep()');\n",
    )
    (config.target / "supabase/migrations/2_drop.sql").write_bytes(b"\xff\xfe select 1;")
    # A project without cron calls: its unreadable migration says nothing about jobs.
    _write(config.target, "other/supabase/migrations/1_init.sql", "create table a (id int);\n")
    (config.target / "other/supabase/migrations/2_more.sql").write_bytes(b"\xff\xfe")

    report = _run(config, clock)

    assert list(_automations(report)) == ["sweep"]
    [finding] = report.findings
    assert finding.rule_id == "automation-config-unreadable"
    assert finding.locations[0].path == "supabase/migrations/2_drop.sql"
    assert report.run.checks[0].inputs == 2  # the migration with the job and the unread one


def test_an_unread_migration_is_reported_past_the_job_limit_too(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("assayly.packs.ai._automation_sources.MAX_JOBS", 2)
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        "".join(f"select cron.schedule('job{i}', '0 {i} * * *', 'select 1');\n" for i in range(5)),
    )
    (config.target / "supabase/migrations/0_old.sql").write_bytes(b"\xff\xfe")

    report = _run(config, clock)

    assert len(_automations(report)) == 2
    assert sorted(f.locations[0].path for f in report.findings) == [
        "supabase/migrations/0_old.sql",
        "supabase/migrations/1_jobs.sql",
    ]


def test_an_escape_string_with_an_escape_is_not_taken_as_written(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        "select cron.schedule(E'dai\\154y', '0 0 * * *', 'select 1');\n"
        "select cron.schedule(E'plain', '0 1 * * *', 'select 2');\n",
    )

    report = _run(config, clock)

    assert sorted(_automations(report)) == ["line 1", "plain"]


@pytest.mark.parametrize(
    ("declaration", "read"),
    [
        ('export const config = { schedule: "@daily" };', True),
        ('export const config: Config = { schedule: "@daily" };', True),
        ('export const config: { schedule: string } = { schedule: "@daily" };', True),
        (
            'export const config: { run: () => void; schedule: string } = { schedule: "@daily" };',
            True,
        ),
        ('export const config = <Config>{ schedule: "@daily" };', True),
        ('export const config = <{ schedule: string }>{ schedule: "@daily" };', True),
        ('export const config = <Record<string, () => void>>{ schedule: "@daily" };', True),
        ('export const config: Record<string, string> = { schedule: "@daily" };', True),
        ('export const config: () => Config = { schedule: "@daily" };', True),
        # No semicolons: the object of the next statement is not the config.
        ('export const config = other\nconst later = { schedule: "@daily" }', False),
        ('export const config: Config = other\nconst later = { schedule: "@daily" }', False),
        ('export const config = <Config>other\nconst later = { schedule: "@daily" }', False),
        ('export const config == { schedule: "@daily" };', False),
        ('export const config: Config;\nlater = { schedule: "@daily" };', False),
        ('export const config = { schedule: "@daily" } satisfies Config;', True),
        ('export const config = { schedule: "@daily" } as Config;', True),
        ('export const config =\n  {\n    schedule: "@daily",\n  };', True),
        # Not an object written here: what the call or the other name gives is not known.
        ('export const config = define({ schedule: "@daily" });', False),
        ('export const config = other;\nconst later = { schedule: "@daily" };', False),
        ('export const config;\nconst later = { schedule: "@daily" };', False),
        ('export const config = a === b ? { schedule: "@daily" } : {};', False),
    ],
)
def test_the_config_object_of_a_function_is_found_in_each_way_it_is_declared(
    config: RunConfig, clock: Iterator[datetime], declaration: str, read: bool
) -> None:
    _write(config.target, "netlify/functions/job.ts", declaration + "\n")

    report = _run(config, clock)

    assert [job.schedules for job in _automations(report).values()] == (
        [["@daily"]] if read else []
    )


def test_a_commented_out_job_name_is_not_the_job_that_is_altered(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "supabase/migrations/1_jobs.sql",
        "select cron.schedule('paused', '0 1 * * *', 'select 1');\n"
        "select cron.schedule('daily', '0 2 * * *', 'select 2');\n"
        "select cron.alter_job((select jobid from cron.job\n"
        "  where /* jobname = 'paused' */ jobname = 'daily'), active := false);\n"
        "select cron.schedule('weekly', '0 3 * * 1', 'select 3');\n"
        "select cron.alter_job((select jobid from cron.job\n"
        "  where jobname = /* the weekly one */ -- really\n 'weekly'), active := false);\n",
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert (jobs["paused"].suspended, jobs["daily"].suspended) == (False, True)
    assert jobs["weekly"].suspended
