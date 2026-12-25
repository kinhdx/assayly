from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest

from assayly.config import ConfigError, RunConfig, build_config
from assayly.models import (
    Automation,
    AutomationInventory,
    FindingStatus,
    Report,
    Severity,
    TokenEstimate,
)
from assayly.packs.ai import _cron
from assayly.packs.ai._automation_sources import find_jobs
from assayly.packs.ai.automations import (
    DEFAULT_TOKENS,
    AutomationsCheck,
    find_models,
    load_prices,
)
from conftest import FakeRunner, run_checks

# Built at test time so that no credential-like literal is committed.
SECRET = "synthetic-" + "value-" + "4821"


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


# --- cron ----------------------------------------------------------------------------------


CYCLE = [_cron.CYCLE_START + timedelta(days=n) for n in range(_cron.CYCLE_DAYS)]


def _days(predicate: Callable[[date], bool]) -> float:
    """Expected runs per day for a once-a-day schedule, counted independently of the parser."""
    return sum(1 for d in CYCLE if predicate(d)) / len(CYCLE)


def _last_of_month(d: date) -> bool:
    return (d + timedelta(days=1)).month != d.month


@pytest.mark.parametrize(
    ("expression", "dialect", "per_day", "interval"),
    [
        ("*/5 * * * *", _cron.CRONTAB, 288, 5),
        ("0 * * * *", _cron.GITHUB, 24, 60),
        ("@hourly", _cron.KUBERNETES, 24, 60),
        ("@daily", _cron.CRONTAB, 1, 1440),
        ("0 9 * * MON-FRI", _cron.GITHUB, _days(lambda d: d.weekday() < 5), 1440),
        ("0 9 * * 1-5", _cron.VERCEL, _days(lambda d: d.weekday() < 5), 1440),
        ("0 0 * * 7", _cron.CRONTAB, _days(lambda d: d.weekday() == 6), 10080),
        ("0 0 * * 1", _cron.CLOUDFLARE, _days(lambda d: d.weekday() == 6), 10080),
        ("0 0 ? * MON", _cron.KUBERNETES, _days(lambda d: d.weekday() == 0), 10080),
        ("0 0 L * *", _cron.CLOUDFLARE, _days(_last_of_month), 40320),
        ("0 0 29 2 *", _cron.CRONTAB, 1 / len(CYCLE), None),  # leap days count
    ],
)
def test_cron_frequency(
    expression: str, dialect: _cron.Dialect, per_day: float, interval: int | None
) -> None:
    schedule = _cron.parse(expression, dialect)
    assert schedule is not None
    stats = _cron.stats([schedule])
    assert stats.runs_per_day == pytest.approx(per_day)
    assert stats.min_interval_minutes == interval


def test_cron_day_of_month_or_day_of_week() -> None:
    # Both fields restricted: a day matches either, as in Vixie cron.
    schedule = _cron.parse("0 9 1 * MON")
    assert schedule is not None
    expected = sum(1 for d in CYCLE if d.day == 1 or d.weekday() == 0)
    assert _cron.stats([schedule]).runs_per_day * len(CYCLE) == pytest.approx(expected)
    assert _cron.common_runs([schedule], [schedule]) == expected


@pytest.mark.parametrize(
    ("expression", "dialect"),
    [
        ("* * * *", _cron.CRONTAB),
        ("61 * * * *", _cron.CRONTAB),
        ("*/0 * * * *", _cron.CRONTAB),
        ("0 0 * * FOO", _cron.CRONTAB),
        ("\u00b2 * * * *", _cron.CRONTAB),
        ("1" * 5000 + " * * * *", _cron.CRONTAB),
        ("@daily", _cron.GITHUB),  # macros are crontab and Kubernetes only
        ("@sometimes", _cron.CRONTAB),
        ("0 0 * JAN *", _cron.VERCEL),  # Vercel takes no names
        ("0 0 1 * 1", _cron.VERCEL),  # nor both day fields
        ("0 0 ? * 1", _cron.CLOUDFLARE),  # "?" is Kubernetes only
        ("? 0 * * *", _cron.CRONTAB),
        ("0 0 L * *", _cron.CRONTAB),  # L, W and # are Cloudflare only
        ("0 0 * * 5#2", _cron.GITHUB),
    ],
)
def test_cron_rejects_what_the_scheduler_rejects(expression: str, dialect: _cron.Dialect) -> None:
    with pytest.raises(_cron.CronError) as caught:
        _cron.parse(expression, dialect)
    assert "FOO" not in str(caught.value) and "11111" not in str(caught.value)


def test_cloudflare_extensions_and_cycle_wrap() -> None:
    def per_day(expression: str) -> float:
        schedule = _cron.parse(expression, _cron.CLOUDFLARE)
        assert schedule is not None
        return _cron.stats([schedule]).runs_per_day

    def last_weekday(d: date) -> bool:
        following = [d + timedelta(days=n) for n in range(1, 4)]
        later = [x for x in following if x.month == d.month and x.weekday() < 5]
        return d.weekday() < 5 and not later

    assert per_day("0 0 LW * *") == pytest.approx(_days(last_weekday))
    # 6 is Friday when 1 is Sunday
    assert per_day("0 0 * * 6L") == pytest.approx(
        _days(lambda d: d.weekday() == 4 and (d + timedelta(days=7)).month != d.month)
    )
    assert per_day("0 0 * * 6#2") == pytest.approx(
        _days(lambda d: d.weekday() == 4 and 8 <= d.day <= 14)
    )
    assert per_day("0 0 * * L") == pytest.approx(_days(lambda d: d.weekday() == 5))
    assert per_day("0 0 15W * *") == pytest.approx(12 / 365.25)
    # "*/2" counts as unrestricted (Vixie), so both fields must match: odd days that are Mondays.
    schedule = _cron.parse("0 0 */2 * MON")
    assert schedule is not None
    assert _cron.stats([schedule]).runs_per_day == pytest.approx(
        _days(lambda d: d.day % 2 == 1 and d.weekday() == 0)
    )
    wrap = [_cron.parse("59 23 31 12 *"), _cron.parse("0 0 1 1 *")]
    assert _cron.stats([s for s in wrap if s]).min_interval_minutes == 1


def test_every_minute_schedules_stay_cheap() -> None:
    schedule = _cron.parse("* * * * *")
    assert schedule is not None
    assert _cron.stats([schedule] * 50).runs_per_day == 1440
    assert _cron.common_runs([schedule], [schedule]) == 1440 * len(CYCLE)


def test_reboot_has_no_schedule() -> None:
    assert _cron.parse("@reboot") is None


# --- models --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ('model="gpt-5-mini"', ["gpt-5-mini"]),
        ("model: gpt-5", ["gpt-5"]),
        ("gpt-4o-2024-08-06", ["gpt-4o"]),
        ("CLAUDE-OPUS-5-5", ["claude-opus-5-5"]),
        ("claude-opus-5-6 or claude-sonnet-5-6", ["claude-opus-5-6", "claude-sonnet-5-6"]),
        ("gpt-6.3-astra and gemini-helium", ["gemini-helium", "gpt-6.3-astra"]),
        ("claude-sonnet-4-6-20260101", ["claude-sonnet-4-6"]),
        ("gpt-5.4-nano and gemini-3.5-flash-lite", ["gemini-3.5-flash-lite", "gpt-5.4-nano"]),
        ("gpt-5x or my-gpt-5 or gpt-5.9", []),
        ('POLLUTANTS = ["no2", "O3"]; path = "/o3/"', []),
        ('model="o3"', ["o3"]),
        ("--model o3-pro", ["o3-pro"]),
        ("MODEL: o3", ["o3"]),
    ],
)
def test_model_ids_match_whole_names(text: str, found: list[str]) -> None:
    assert sorted(m.id for m in find_models(load_prices(), text)) == found


def test_price_table_is_complete() -> None:
    prices = load_prices()
    assert prices.version == "2026-12-25"
    assert {m.tier for m in prices.models.values()} == {"frontier", "mid", "small"}
    assert all(m.input > 0 and m.output > 0 for m in prices.models.values())


# --- sources and findings ------------------------------------------------------------------


_WORKFLOW = """\
name: Nightly triage
on:
  schedule:
    - cron: "0 * * * *"
      timezone: Europe/Berlin
  workflow_dispatch:
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python scripts/triage.py --limit 20
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
"""


def test_github_hourly_frontier_model_is_flagged_with_an_estimate(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, ".github/workflows/triage.yml", _WORKFLOW)
    _write(config.target, "scripts/triage.py", "from .llm import ask\n")
    _write(config.target, "scripts/llm.py", 'MODEL = "gpt-6.2-astra"\n')

    report = _run(config, clock)

    [job] = _automations(report).values()
    assert (job.source, job.id) == ("github-actions", ".github/workflows/triage.yml#Nightly triage")
    assert (job.schedules, job.timezone, job.runs) == (
        ["0 * * * *"],
        "Europe/Berlin",
        "jobs: triage",
    )
    assert (job.runs_per_day, job.min_interval_minutes) == (24, 60)
    assert (job.uses_llm, job.models, job.model_tier) == (True, ["gpt-6.2-astra"], "frontier")
    assert (job.token_estimate, job.token_estimate_source) == (DEFAULT_TOKENS, "default")
    # 24 runs x (20k x $8 + 2k x $40) / 1M
    assert job.estimated_cost_usd_per_day == pytest.approx(24 * 0.24)
    assert job.config.start_line == 4
    [finding] = report.findings
    assert (finding.rule_id, finding.status, finding.severity) == (
        "automation-frontier-model-frequent",
        FindingStatus.NEEDS_REVIEW,
        Severity.MEDIUM,
    )
    assert "about $5.76 a day" in finding.message
    assert "assumed" in finding.message
    assert [c.id for c in finding.classifications] == ["LLM10:2025"]


def test_token_estimates_come_from_the_run_configuration(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, ".github/workflows/triage.yml", _WORKFLOW)
    _write(config.target, "scripts/triage.py", 'client.responses.create(model="gpt-6-luna")\n')
    tuned = config.model_copy(
        update={
            "automation_token_estimates": {
                ".github/workflows/triage.yml#Nightly triage": TokenEstimate(
                    input_tokens=1_000_000, output_tokens=0
                ),
                "default": TokenEstimate(input_tokens=1, output_tokens=1),
            }
        }
    )

    report = _run(tuned, clock)

    [job] = _automations(report).values()
    assert (job.model_tier, job.token_estimate_source) == ("small", "config")
    assert job.estimated_cost_usd_per_day == pytest.approx(24 * 0.10)
    assert report.findings == []


def test_token_estimates_are_read_from_a_config_mapping(tmp_path: Path) -> None:
    config = build_config(
        {"automation_token_estimates": {"default": {"input_tokens": 10, "output_tokens": 5}}},
        {"target": tmp_path, "output_dir": tmp_path / "out"},
    )
    assert config.automation_token_estimates["default"] == TokenEstimate(
        input_tokens=10, output_tokens=5
    )
    with pytest.raises(ConfigError):
        build_config(
            {"automation_token_estimates": {"default": {"input_tokens": -1, "output_tokens": 0}}},
            {"target": tmp_path, "output_dir": tmp_path / "out"},
        )


def test_quiet_project_has_an_empty_inventory(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        ".github/workflows/ci.yml",
        "on: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n",
    )
    _write(config.target, "deploy/app.yaml", "apiVersion: apps/v1\nkind: Deployment\n")
    _write(config.target, "chart/templates/cron.yaml", "kind: CronJob\n{{ .Values.x }}: [\n")

    report = _run(config, clock)

    assert report.findings == []
    assert _automations(report) == {}


def test_vercel_crons_and_schedules(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        "vercel.json",
        json.dumps(
            {
                "crons": [{"path": "/api/cron/digest?key=x", "schedule": "0 5 * * *"}],
                "schedules": {
                    "cleanup": {
                        "schedule": "*/15 * * * *",
                        "timezone": "Asia/Tokyo",
                        "function": "jobs/cleanup.ts",
                    }
                },
            },
            indent=2,
        ),
    )
    _write(
        config.target,
        "app/api/cron/digest/route.ts",
        'import Anthropic from "@anthropic-ai/sdk";\n'
        'import { MODEL } from "../../../../lib/model";\n',
    )
    _write(config.target, "lib/model.ts", 'export const MODEL = "claude-haiku-5-5";\n')
    _write(config.target, "jobs/cleanup.ts", "export default async () => {};\n")

    report = _run(config, clock)

    jobs = _automations(report)
    digest = jobs["/api/cron/digest"]
    assert (digest.runs, digest.models, digest.runs_per_day) == (
        "/api/cron/digest",
        ["claude-haiku-5-5"],
        1,
    )
    cleanup = jobs["cleanup"]
    assert (cleanup.timezone, cleanup.runs, cleanup.uses_llm) == (
        "Asia/Tokyo",
        "jobs/cleanup.ts",
        False,
    )
    assert cleanup.runs_per_day == 96
    assert report.findings == []


def test_llm_without_a_known_model_is_flagged(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        "vercel.json",
        json.dumps({"crons": [{"path": "/api/summary", "schedule": "0 6 * * *"}]}),
    )
    _write(config.target, "api/summary.py", "import openai\nmodel = os.environ['MODEL']\n")

    report = _run(config, clock)

    [finding] = report.findings
    assert (finding.rule_id, finding.status) == (
        "automation-model-unknown",
        FindingStatus.NEEDS_REVIEW,
    )
    [job] = _automations(report).values()
    assert (job.uses_llm, job.models, job.estimated_cost_usd_per_day) == (True, [], None)


def test_cloudflare_triggers_per_environment(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        "worker/wrangler.toml",
        'name = "reports"\nmain = "src/index.ts"\n\n[triggers]\ncrons = ["0 0 * * 1"]\n\n'
        '[env.staging.triggers]\ncrons = ["*/2 * * * *"]\n',
    )
    _write(config.target, "worker/src/index.ts", 'const model = "gemini-4-carbon";\n')

    report = _run(config, clock)

    jobs = _automations(report)
    weekly = jobs["reports"]
    assert (weekly.source, weekly.runs, weekly.models) == (
        "cloudflare-workers",
        "src/index.ts",
        ["gemini-4-carbon"],
    )
    assert weekly.runs_per_day == pytest.approx(1 / 7, abs=1e-3)  # 1 is Sunday here
    staging = jobs["reports (staging)"]
    assert (staging.runs_per_day, staging.min_interval_minutes) == (720, 2)
    assert _rules(report) == ["automation-frequent-schedule", "automation-frontier-model-frequent"]


def test_kubernetes_cronjobs_in_multi_document_files(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "k8s/jobs.yaml",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n---\n"
        "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: report\nspec:\n"
        "  schedule: '@weekly'\n  timeZone: Etc/UTC\n  jobTemplate:\n    spec:\n      template:\n"
        "        spec:\n          containers:\n            - name: report\n"
        "              image: ghcr.io/example/report:1.2.0\n"
        "              command: [python, /app/jobs/report.py]\n"
        f"              env:\n                - name: TOKEN\n                  value: {SECRET}\n",
    )
    _write(config.target, "jobs/report.py", "from anthropic import Anthropic\n")

    report = _run(config, clock)

    [job] = _automations(report).values()
    assert (job.name, job.source, job.timezone, job.runs) == (
        "report",
        "kubernetes",
        "Etc/UTC",
        "example/report:1.2.0",  # without the registry host
    )
    assert job.config.start_line == 9
    assert job.uses_llm is True
    assert _rules(report) == ["automation-model-unknown"]
    assert SECRET not in report.model_dump_json()


def test_crontab_lines_overlap_and_keep_secrets_out(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "ops/app.cron",
        "# maintenance\nCRON_TZ=America/New_York\nMAILTO=ops\n"
        f"*/2 * * * * TOKEN={SECRET} curl -fsS https://user:{SECRET}@example.com/hook\n"
        "0 3 * * * /usr/bin/python3 /srv/app/jobs/sync.py --all\n"
        "@reboot /usr/bin/python3 /srv/app/jobs/warm.py\n",
    )
    _write(
        config.target,
        "ops/backup.cron",
        "CRON_TZ=America/New_York\n0 */3 * * * /usr/bin/python3 /srv/app/jobs/sync.py --all\n",
    )
    _write(config.target, "jobs/sync.py", "print('sync')\n")

    report = _run(config, clock)

    assert SECRET not in report.model_dump_json()
    [inventory] = report.inventories
    assert isinstance(inventory, AutomationInventory)
    jobs = {(a.config.path, a.name): a for a in inventory.automations}
    curl = jobs[("ops/app.cron", "line 4")]
    assert (curl.runs, curl.timezone, curl.min_interval_minutes) == ("curl", "America/New_York", 2)
    sync = jobs[("ops/app.cron", "line 5")]
    assert sync.runs == "python3 /srv/app/jobs/sync.py"
    warm = jobs[("ops/app.cron", "line 6")]
    assert (warm.schedules, warm.runs_per_day) == (["@reboot"], None)
    backup = jobs[("ops/backup.cron", "line 2")]
    assert backup.runs == "python3 /srv/app/jobs/sync.py"
    assert _rules(report) == ["automation-frequent-schedule", "automation-overlap"]
    overlap = next(f for f in report.findings if f.rule_id == "automation-overlap")
    assert [loc.path for loc in overlap.locations] == ["ops/app.cron", "ops/backup.cron"]


def test_unreadable_files_and_schedules_are_reported(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "vercel.json", '{"crons": [' + SECRET)
    _write(
        config.target,
        ".github/workflows/odd.yml",
        'on:\n  schedule:\n    - cron: "0 25 * * *"\njobs: {}\n',
    )

    report = _run(config, clock)

    assert _rules(report) == ["automation-config-unreadable", "automation-schedule-unreadable"]
    assert SECRET not in report.model_dump_json()
    assert all(f.status is FindingStatus.NEEDS_REVIEW for f in report.findings)


def test_crontab_values_never_reach_the_report(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "ops/jobs.cron",
        f"OPENAI_API_KEY = {SECRET}\n"
        f"export TOKEN={SECRET}\n"
        "CRON_TZ = Asia/Tokyo\n"
        f"0 3 * * TOKEN={SECRET} /usr/bin/run\n"
        f'*/5 * * * * AUTH="Bearer {SECRET}" /usr/bin/curl https://example.com\n'
        f"0 4 * * * AUTH='unbalanced {SECRET} /usr/bin/curl\n",
    )

    report = _run(config, clock)

    assert SECRET not in report.model_dump_json()
    jobs = _automations(report)
    assert sorted(jobs) == ["line 4", "line 5", "line 6"]
    assert (jobs["line 4"].schedules, jobs["line 4"].runs_per_day) == (["[unreadable]"], None)
    assert (jobs["line 5"].runs, jobs["line 5"].timezone) == ("curl", "Asia/Tokyo")
    assert jobs["line 6"].runs is None
    # OPENAI_API_KEY is set but no command or script uses it, so no job counts as an LLM job.
    [finding] = report.findings
    assert "schedule 1: day of week field" in finding.message


def test_cron_d_skips_other_files_and_system_crontabs_have_a_user(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "deploy/cron.d/README.md", "1. Copy the files\n")
    _write(config.target, "deploy/cron.d/backup", "0 1 * * * root /usr/local/bin/backup.sh\n")
    _write(config.target, "deploy/etc/crontab", "0 2 * * * www-data /usr/bin/php /srv/cron.php\n")

    report = _run(config, clock)

    [inventory] = report.inventories
    assert isinstance(inventory, AutomationInventory)
    jobs = {a.config.path: a for a in inventory.automations}
    assert sorted(jobs) == ["deploy/cron.d/backup", "deploy/etc/crontab"]
    assert jobs["deploy/cron.d/backup"].runs == "backup.sh"
    assert jobs["deploy/etc/crontab"].runs == "php /srv/cron.php"
    assert report.findings == []


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        (".github/workflows/a.yml", "on:\n  schedule: 5\n"),
        (".github/workflows/b.yml", 'on:\n  schedule:\n    - cron: "\u00b2 * * * *"\n'),
        (
            "k8s/a.yaml",
            "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: x}\n"
            "spec:\n  schedule: '@daily'\n"
            "  jobTemplate: {spec: {template: {spec: {containers: 5}}}}\n",
        ),
        ("k8s/b.yaml", "apiVersion: batch/v1\nkind: CronJob\nreleased: 2026-13-45\n"),
        ("vercel.json", '{"crons": 5, "schedules": [1]}'),
        ("wrangler.jsonc", '{"triggers": {"crons": "0 0 * * *"}, "env": [1]}'),
    ],
)
def test_odd_shapes_do_not_break_the_check(
    config: RunConfig, clock: Iterator[datetime], rel: str, text: str
) -> None:
    _write(config.target, rel, text)

    report = _run(config, clock)

    assert report.run.checks[0].outcome.value in {"passed", "failed"}
    assert all(f.status is FindingStatus.NEEDS_REVIEW for f in report.findings)


def test_yaml_alias_bombs_in_commands_are_not_expanded(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    levels = ["a: &a [x, x, x, x, x, x, x, x, x, x]"]
    for i in range(1, 8):
        prev, name = chr(ord("a") + i - 1), chr(ord("a") + i)
        levels.append(f"{name}: &{name} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]")
    _write(
        config.target,
        "k8s/bomb.yaml",
        "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: bomb}\n"
        + "\n".join(f"# {line}" for line in levels)
        + "\nx:\n"
        + "\n".join(f"  {line}" for line in levels)
        + "\nspec:\n  schedule: '@daily'\n  jobTemplate: {spec: {template: {spec: {containers:"
        " [{image: busybox, command: [*h]}]}}}}\n",
    )

    report = _run(config, clock)

    # The alias graph expands far past the file size, so the manifest is not read at all.
    assert _automations(report) == {}


def test_overlap_needs_the_same_inputs(config: RunConfig, clock: Iterator[datetime]) -> None:
    def workflow(prompt: str) -> str:
        return (
            'on:\n  schedule:\n    - cron: "0 9 * * *"\njobs:\n  ai:\n    steps:\n'
            "      - uses: anthropics/claude-code-action@v1\n"
            f"        with:\n          prompt: {prompt}\n"
        )

    _write(config.target, ".github/workflows/a.yml", workflow("triage issues"))
    _write(config.target, ".github/workflows/b.yml", workflow("summarise PRs"))
    _write(config.target, ".github/workflows/c.yml", workflow("triage issues"))
    _write(
        config.target,
        "vercel.json",
        json.dumps(
            {
                "crons": [
                    {"path": "/api/cron?task=a", "schedule": "0 1 * * *"},
                    {"path": "/api/cron?task=b", "schedule": "0 1 * * *"},
                ]
            }
        ),
    )

    report = _run(config, clock)

    overlaps = [f for f in report.findings if f.rule_id == "automation-overlap"]
    assert [[loc.path for loc in f.locations] for f in overlaps] == [
        [".github/workflows/a.yml", ".github/workflows/c.yml"]
    ]
    ids = [a.id for a in _automations(report).values()]
    assert "vercel.json#/api/cron (2)" in ids and len(ids) == len(set(ids))


def test_followed_files_stay_inside_the_target(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    outside = config.target.parent / "outside.ts"
    outside.write_text('const m = "gpt-6.2-astra";\n', encoding="utf-8")
    _write(
        config.target,
        "vercel.json",
        json.dumps(
            {
                "schedules": {
                    "a": {"schedule": "0 0 * * *", "function": "api/a"},
                    "b": {"schedule": "0 0 * * *", "function": "../outside.ts"},
                }
            }
        ),
    )
    _write(
        config.target, "api/a.ts", 'import { x } from "../../outside";\nconst m = "gpt-6-luna";\n'
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert jobs["a"].models == ["gpt-6-luna"]  # found without its extension
    assert jobs["b"].models == []


def test_reusable_workflows_cloudflare_env_lines_and_k8s_lines(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".github/workflows/nightly.yml",
        'on:\n  schedule:\n    - cron: "0 2 * * *"\njobs:\n'
        "  run:\n    uses: ./.github/workflows/shared.yml\n",
    )
    _write(
        config.target, ".github/workflows/shared.yml", "on: workflow_call\n# model: gpt-5-mini\n"
    )
    _write(
        config.target,
        "wrangler.jsonc",
        '{\n  "name": "w",\n  // vars hold the model\n  "vars": {"MODEL": "claude-haiku-5-5"},\n'
        '  "triggers": {"crons": ["0 0 * * *"]},\n'
        '  "env": {\n    "prod": {\n      "triggers": {"crons": ["0 0 * * *"]}\n    }\n  }\n}\n',
    )
    _write(
        config.target,
        "k8s/all.yaml",
        "kind: ConfigMap\nmetadata:\n  name: report\n---\napiVersion: batch/v1\nkind: CronJob\n"
        "metadata:\n  name: report\nspec:\n  schedule: '@daily'\n",
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert jobs["nightly"].models == ["gpt-5-mini"]
    assert jobs["w"].models == ["claude-haiku-5-5"]
    assert (jobs["w"].config.start_line, jobs["w (prod)"].config.start_line) == (5, 8)
    assert jobs["report"].config.start_line == 8


def test_job_count_is_capped(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("assayly.packs.ai._automation_sources.MAX_JOBS", 3)
    _write(config.target, "a.cron", "".join(f"{i} * * * * /bin/job{i}\n" for i in range(5)))

    report = _run(config, clock)

    assert len(_automations(report)) == 3
    [finding] = report.findings
    assert finding.rule_id == "automation-config-unreadable"
    assert "more than 3 jobs" in finding.message


def test_worker_environments_keep_their_own_models(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "wrangler.toml",
        'name = "w"\n[vars]\nMODEL = "gpt-5-mini"\n[triggers]\ncrons = ["0 * * * *"]\n'
        '[env.big.vars]\nMODEL = "gpt-5-pro"\n[env.big.triggers]\ncrons = ["0 * * * *"]\n',
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert (jobs["w"].models, jobs["w (big)"].models) == (["gpt-5-mini"], ["gpt-5-pro"])
    assert _rules(report) == ["automation-frontier-model-frequent"]


def test_vercel_paths_keep_queries_internally_and_never_show_hosts(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "vercel.json",
        json.dumps(
            {
                "crons": [
                    {"path": f"https://user:{SECRET}@example.com/x", "schedule": "0 1 * * *"}
                ],
                "schedules": {
                    "a": {"schedule": "0 2 * * *", "path": "/api/job?tenant=a"},
                    "b": {"schedule": "0 2 * * *", "path": "/api/job?tenant=b"},
                },
            }
        ),
    )

    report = _run(config, clock)

    assert SECRET not in report.model_dump_json()
    assert "example.com" not in report.model_dump_json()
    jobs = _automations(report)
    assert (jobs["crons[0]"].runs, jobs["a"].runs) == (None, "/api/job")
    assert report.findings == []


def test_overlap_compares_clock_times_only_in_one_time_zone(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "a.cron", "CRON_TZ=Etc/UTC\n0 9 * * * /bin/report\n")
    _write(config.target, "b.cron", "CRON_TZ=Asia/Tokyo\n0 9 * * * /bin/report\n")

    report = _run(config, clock)

    assert report.findings == []


def test_one_unreadable_schedule_leaves_the_frequency_unknown(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".github/workflows/x.yml",
        'on:\n  schedule:\n    - cron: "*/1 * * * *"\n    - cron: "@daily"\njobs: {}\n',
    )

    report = _run(config, clock)

    [job] = _automations(report).values()
    assert (job.schedules, job.runs_per_day) == (["*/1 * * * *", "[unreadable]"], None)
    assert _rules(report) == ["automation-schedule-unreadable"]


def test_repeated_imports_are_read_once(tmp_path: Path) -> None:
    _write(tmp_path, "jobs/run.py", "from .lib import a\nfrom .lib import b\nfrom .lib import c\n")
    _write(tmp_path, "jobs/lib.py", "x = 1\n")
    _write(tmp_path, "x.cron", "0 0 * * * python jobs/run.py\n")

    [job] = find_jobs(tmp_path).jobs

    assert len(job.texts) == 4  # assignments, the command, run.py and lib.py once


def test_workflow_scripts_resolve_from_their_working_directory(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        ".github/workflows/x.yml",
        'on:\n  schedule:\n    - cron: "0 0 * * *"\n'
        "defaults:\n  run:\n    working-directory: ./jobs\n"
        "jobs:\n  a:\n    steps:\n      - run: python a.py\n"
        "      - run: python b.py\n        working-directory: worker\n",
    )
    _write(config.target, "a.py", 'm = "gpt-5-pro"\n')  # the root files must not be read
    _write(config.target, "b.py", 'm = "gpt-5-pro"\n')
    _write(config.target, "jobs/a.py", 'm = "gpt-6-luna"\n')
    _write(config.target, "worker/b.py", 'm = "gpt-5-mini"\n')

    report = _run(config, clock)

    [job] = _automations(report).values()
    assert job.models == ["gpt-5-mini", "gpt-6-luna"]


def test_vercel_projects_in_a_monorepo_do_not_overlap(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    for project in ("one", "two"):
        _write(
            config.target,
            f"{project}/vercel.json",
            json.dumps({"crons": [{"path": "/api/job", "schedule": "0 1 * * *"}]}),
        )

    report = _run(config, clock)

    [inventory] = report.inventories
    assert isinstance(inventory, AutomationInventory)
    assert len(inventory.automations) == 2
    assert report.findings == []


def test_suspended_cronjobs_are_listed_without_frequency(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    cronjob = (
        "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: {name}\nspec:\n"
        "  schedule: '*/2 * * * *'\n  suspend: {suspend}\n  jobTemplate: {{spec: {{template: "
        "{{spec: {{containers: [{{image: busybox, command: [sh, -c, 'model=gpt-5-pro']}}]}}}}}}}}\n"
    )
    _write(config.target, "k8s/a.yaml", cronjob.format(name="paused", suspend="true"))
    _write(config.target, "k8s/b.yaml", cronjob.format(name="paused-too", suspend="true"))

    report = _run(config, clock)

    jobs = _automations(report)
    paused = jobs["paused"]
    assert (paused.suspended, paused.runs_per_day, paused.estimated_cost_usd_per_day) == (
        True,
        None,
        None,
    )
    assert paused.models == ["gpt-5-pro"]
    assert report.findings == []


def test_workflow_overlap_keys_include_the_working_directory(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    for name, directory in (("a", "one"), ("b", "two"), ("c", "one")):
        _write(
            config.target,
            f".github/workflows/{name}.yml",
            'on:\n  schedule:\n    - cron: "0 3 * * *"\njobs:\n  x:\n    steps:\n'
            f"      - run: python job.py\n        working-directory: {directory}\n",
        )

    report = _run(config, clock)

    [overlap] = report.findings
    assert [loc.path for loc in overlap.locations] == [
        ".github/workflows/a.yml",
        ".github/workflows/c.yml",
    ]


def test_workflow_overlap_keys_include_the_environment(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    for name, tenant in (("a", "one"), ("b", "two"), ("c", "one")):
        _write(
            config.target,
            f".github/workflows/{name}.yml",
            f'on:\n  schedule:\n    - cron: "0 3 * * *"\nenv:\n  TENANT: {tenant}\n'
            "jobs:\n  x:\n    steps:\n      - run: python jobs/sync.py\n",
        )

    report = _run(config, clock)

    [overlap] = report.findings
    assert [loc.path for loc in overlap.locations] == [
        ".github/workflows/a.yml",
        ".github/workflows/c.yml",
    ]


def test_overlap_calculations_are_shared_and_capped(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("assayly.packs.ai.automations.MAX_OVERLAP_CALCULATIONS", 2)
    calls: list[int] = []
    real = _cron.common_runs

    def counting(a: list[_cron.Schedule], b: list[_cron.Schedule]) -> int:
        calls.append(1)
        return real(a, b)

    monkeypatch.setattr(_cron, "common_runs", counting)
    lines = [f"{m} * * * * /bin/sync\n" for m in (0, 0, 0, 0, 1, 2, 3)]
    _write(config.target, "a.cron", "".join(lines))

    report = _run(config, clock)

    # Pairs in order: three (0, 0) pairs share one calculation, (0, 1) is the second, and the
    # third distinct pair (0, 2) hits the cap. The four identical lines form one finding.
    assert len(calls) == 2
    rules = _rules(report)
    assert rules.count("automation-overlap") == 1
    [overlap] = [f for f in report.findings if f.rule_id == "automation-overlap"]
    assert overlap.message.startswith("4 jobs run the same work")
    assert "automation-overlap-incomplete" in rules


def _alias_bomb(levels: int = 8) -> list[str]:
    lines = ["a: &a [x, x, x, x, x, x, x, x, x, x]"]
    for i in range(1, levels):
        prev, name = chr(ord("a") + i - 1), chr(ord("a") + i)
        lines.append(f"{name}: &{name} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]")
    return lines


def test_alias_bombs_in_workflow_inputs_are_not_expanded(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    bomb = _alias_bomb()
    _write(
        config.target,
        ".github/workflows/x.yml",
        "x:\n"
        + "\n".join(f"  {line}" for line in bomb)
        + '\non:\n  schedule:\n    - cron: "0 0 * * *"\nenv:\n  DATA: *h\n'
        "jobs:\n  a:\n    steps:\n      - uses: some/action@v1\n        with:\n"
        "          data: *h\n",
    )

    report = _run(config, clock)

    assert _automations(report) == {}
    [finding] = report.findings
    assert finding.rule_id == "automation-config-unreadable"
    assert "YAML aliases expand too far" in finding.message


def test_kubernetes_overlap_keys_include_container_environments(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def cronjob(name: str, tenant: str) -> str:
        return (
            f"apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: {name}\nspec:\n"
            "  schedule: '0 3 * * *'\n  jobTemplate: {spec: {template: {spec: {containers: "
            "[{image: app:1, command: [python, sync.py], env: [{name: TENANT, value: "
            f"{tenant}}}]}}]}}}}}}}}\n"
        )

    _write(
        config.target,
        "k8s/jobs.yaml",
        cronjob("a", "one") + "---\n" + cronjob("b", "two") + "---\n" + cronjob("c", "one"),
    )

    report = _run(config, clock)

    [overlap] = report.findings
    assert overlap.rule_id == "automation-overlap"
    assert "'a'" in overlap.message and "'c'" in overlap.message


def test_readers_stop_loading_files_at_the_job_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import assayly.packs.ai._automation_sources as sources

    monkeypatch.setattr(sources, "MAX_JOBS", 3)
    calls: list[int] = []
    real = sources._scripts

    def counting(*args: object, **kwargs: object) -> list[tuple[str, str]]:
        calls.append(1)
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(sources, "_scripts", counting)
    _write(tmp_path, "a.cron", "".join(f"{i} * * * * python job.py\n" for i in range(50)))

    found = sources.find_jobs(tmp_path)

    assert len(found.jobs) == 3
    assert len(calls) == 4  # the limit plus the one job that shows it was exceeded
    assert [u.reason for u in found.unreadable] == [
        "more than 3 jobs in the target; the rest were not analysed"
    ]


def test_kubernetes_documents_keep_their_own_models(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def cronjob(name: str, command: str) -> str:
        return (
            f"---\napiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: {name}\nspec:\n"
            "  schedule: '0 * * * *'\n  jobTemplate: {spec: {template: {spec: {containers: "
            f"[{{image: app:1, command: [sh, -c, '{command}']}}]}}}}}}}}\n"
        )

    _write(
        config.target,
        "k8s/jobs.yaml",
        cronjob("cleanup", "rm -rf /tmp/x") + cronjob("triage", "run --model gpt-5-pro"),
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert (jobs["cleanup"].models, jobs["triage"].models) == ([], ["gpt-5-pro"])
    assert (jobs["cleanup"].config.start_line, jobs["triage"].config.start_line) == (5, 13)


def test_workflow_keys_keep_line_breaks_between_commands(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    for name, run in (
        ("a", "|\n          python one.py\n          python two.py"),
        ("b", "python one.py python two.py"),
    ):
        _write(
            config.target,
            f".github/workflows/{name}.yml",
            'on:\n  schedule:\n    - cron: "0 3 * * *"\n'
            f"jobs:\n  x:\n    steps:\n      - run: {run}\n",
        )

    report = _run(config, clock)

    assert len(_automations(report)) == 2
    assert report.findings == []


def _workflow(steps: str, extra: str = "") -> str:
    return f'on:\n  schedule:\n    - cron: "0 3 * * *"\njobs:\n  x:\n{extra}    steps:\n{steps}'


def test_workflow_overlap_needs_identical_jobs(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    write_then_send = "      - run: echo hi > payload.txt\n      - run: python send.py\n"
    send_then_write = "      - run: python send.py\n      - run: echo hi > payload.txt\n"
    matrix = "    strategy:\n      matrix:\n        tenant: [{0}]\n"
    sync = "      - run: python sync.py --tenant ${{{{ matrix.tenant }}}}\n"
    _write(config.target, ".github/workflows/a.yml", _workflow(write_then_send))
    _write(config.target, ".github/workflows/b.yml", _workflow(send_then_write))
    _write(config.target, ".github/workflows/c.yml", _workflow(sync, matrix.format("one")))
    _write(config.target, ".github/workflows/d.yml", _workflow(sync, matrix.format("two")))
    _write(config.target, ".github/workflows/e.yml", _workflow(sync, matrix.format("one")))

    report = _run(config, clock)

    [overlap] = report.findings
    assert [loc.path for loc in overlap.locations] == [
        ".github/workflows/c.yml",
        ".github/workflows/e.yml",
    ]


def test_crontab_assignments_select_work_and_models(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "jobs.cron",
        "TENANT=one\n0 3 * * * python sync.py\nTENANT=two\n0 3 * * * python sync.py\n"
        f"MODEL=gpt-5-pro\nAPI_KEY={SECRET}\n0 * * * * python triage.py\n0 * * * * logrotate\n",
    )
    _write(config.target, "triage.py", "import os\nclient(model=os.environ['MODEL'])\n")
    _write(config.target, "sync.py", "import os\nsync(os.environ['TENANT'])\n")

    report = _run(config, clock)

    assert SECRET not in report.model_dump_json()
    jobs = _automations(report)
    assert jobs["line 7"].models == ["gpt-5-pro"]
    assert (jobs["line 8"].models, jobs["line 8"].uses_llm) == ([], False)  # MODEL is not used
    assert _rules(report) == ["automation-frontier-model-frequent"]


def test_kubernetes_overlap_keeps_argument_boundaries(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def cronjob(name: str, args: str) -> str:
        return (
            f"---\napiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: {name}\nspec:\n"
            "  schedule: '0 3 * * *'\n  jobTemplate: {spec: {template: {spec: {containers: "
            f"[{{image: app:1, command: [python], args: {args}}}]}}}}}}}}\n"
        )

    _write(
        config.target,
        "k8s/jobs.yaml",
        cronjob("a", '[sync.py, --tenant, "one two"]')
        + cronjob("b", "[sync.py, --tenant, one, two]")
        + cronjob("c", '[sync.py, --tenant, "one two"]'),
    )

    report = _run(config, clock)

    [overlap] = report.findings
    assert "'a'" in overlap.message and "'c'" in overlap.message


def test_crontab_standard_input_selects_the_work(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "jobs.cron",
        "0 3 * * * python ingest.py%tenant-one\n"
        "0 3 * * * python ingest.py%tenant-two\n"
        "0 3 * * * date +\\%F > /tmp/day\n",
    )

    report = _run(config, clock)

    assert report.findings == []
    jobs = _automations(report)
    assert (jobs["line 1"].runs, jobs["line 3"].runs) == ("python ingest.py", "date")
    assert "tenant-one" not in report.model_dump_json()


def test_kubernetes_overlap_compares_the_whole_job_template(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def cronjob(name: str, config_map: str) -> str:
        return (
            f"---\napiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: {name}\nspec:\n"
            "  schedule: '0 3 * * *'\n  jobTemplate: {spec: {template: {spec: {"
            "containers: [{image: app:1, command: [python, sync.py]}], "
            f"volumes: [{{name: cfg, configMap: {{name: {config_map}}}}}]}}}}}}}}\n"
        )

    _write(
        config.target,
        "k8s/jobs.yaml",
        cronjob("a", "tenant-one") + cronjob("b", "tenant-two") + cronjob("c", "tenant-one"),
    )

    report = _run(config, clock)

    [overlap] = report.findings
    assert "'a'" in overlap.message and "'c'" in overlap.message


def test_system_crontab_users_are_different_work(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "etc/cron.d/sync",
        "0 3 * * * alice python sync.py\n0 3 * * * bob python sync.py\n"
        "0 3 * * * alice python sync.py\n",
    )

    report = _run(config, clock)

    [overlap] = report.findings
    assert "'line 1'" in overlap.message and "'line 3'" in overlap.message
    assert {a.runs for a in _automations(report).values()} == {"python sync.py"}


def test_kubernetes_namespaces_and_crontab_quoting_keep_work_apart(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def cronjob(name: str, namespace: str) -> str:
        return (
            f"---\napiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: {name}\n"
            f"  namespace: {namespace}\nspec:\n  schedule: '0 3 * * *'\n  jobTemplate: "
            "{spec: {template: {spec: {containers: [{image: app:1, envFrom: "
            "[{configMapRef: {name: tenant-config}}]}]}}}}\n"
        )

    _write(config.target, "k8s/jobs.yaml", cronjob("a", "one") + cronjob("b", "two"))
    _write(
        config.target,
        "jobs.cron",
        '0 3 * * * python sync.py --tenant "one two"\n'
        '0 3 * * * python sync.py --tenant "one  two"\n',
    )

    report = _run(config, clock)

    assert report.findings == []


# --- limits and hostile input ----------------------------------------------------------------


def test_hostile_files_stay_fast(config: RunConfig, clock: Iterator[datetime]) -> None:
    import time

    _write(config.target, "deep.cron", "* * * * * python /" + "a/" * 100_000 + "x.py\n")
    _write(config.target, "blank.yml", "\n" * 500_000 + "kind: Deployment\n")
    _write(
        config.target,
        "jobs/run.py",
        "\n" * 200_000 + "from " + "." * 100_000 + "x import y\nmodel" + " " * 200_000 + "\n",
    )
    _write(config.target, "run.cron", "0 0 * * * python jobs/run.py\n")
    _write(
        config.target,
        ".github/workflows/w.yml",
        " " * 300_000 + '\non:\n  schedule:\n    - cron: "0 0 * * *"\njobs: {}\n',
    )

    started = time.monotonic()
    report = _run(config, clock)

    assert time.monotonic() - started < 20
    assert report.run.checks[0].outcome.value in {"passed", "failed"}


def test_alias_bombs_through_pairs_and_api_versions(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    bomb = "\n".join(_alias_bomb(9)) + "\n"
    _write(
        config.target,
        ".github/workflows/x.yml",
        bomb + 'on:\n  schedule:\n    - cron: "0 0 * * *"\n'
        "jobs:\n  a:\n    env: !!pairs [{k: *i}]\n    steps:\n      - run: echo\n",
    )
    _write(
        config.target,
        "k8s/a.yaml",
        bomb + "kind: CronJob\napiVersion: *i\nspec:\n  schedule: '@daily'\n",
    )

    report = _run(config, clock)

    assert _automations(report) == {}
    assert _rules(report) == ["automation-config-unreadable"]  # the workflow; the manifest is quiet


def test_identical_copies_make_one_overlap_finding(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(config.target, "a.cron", "* * * * * /x.sh\n" * 300)

    report = _run(config, clock)

    [overlap] = report.findings[-1:]
    assert overlap.rule_id == "automation-overlap"
    assert overlap.message.startswith("300 jobs run the same work")
    assert len(overlap.locations) == 20
    assert _rules(report).count("automation-overlap") == 1


def test_too_many_schedules_are_reported_not_computed(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    crons = "".join(f'    - cron: "{m} {h} * * *"\n' for h in range(3) for m in range(20))
    _write(
        config.target,
        ".github/workflows/x.yml",
        f"on:\n  schedule:\n{crons}" + '    - cron: "0 0 * * *"\n' * 5 + "jobs: {}\n",
    )

    report = _run(config, clock)

    [job] = _automations(report).values()
    assert (len(job.schedules), job.runs_per_day) == (50, None)
    [finding] = report.findings
    assert "more than 50 schedules" in finding.message


def test_cloudflare_environments_inherit_triggers(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "wrangler.toml",
        'name = "w"\nmain = "src/index.ts"\n[triggers]\ncrons = ["0 * * * *"]\n'
        '[env.production]\nroute = "example.com/*"\n',
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert sorted(jobs) == ["w", "w (production)"]
    assert (jobs["w (production)"].runs_per_day, jobs["w (production)"].runs) == (
        24,
        "src/index.ts",
    )


def test_github_entries_without_a_zone_run_in_utc(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    jobs = "jobs:\n  x:\n    steps:\n      - run: python sync.py\n"
    _write(
        config.target,
        ".github/workflows/a.yml",
        'on:\n  schedule:\n    - cron: "0 14 * * *"\n    - cron: "0 9 * * *"\n'
        "      timezone: America/New_York\n" + jobs,
    )
    _write(
        config.target,
        ".github/workflows/b.yml",
        'on:\n  schedule:\n    - cron: "0 14 * * *"\n      timezone: America/New_York\n' + jobs,
    )

    report = _run(config, clock)

    assert _automations(report)["a"].timezone == "America/New_York, UTC"
    assert report.findings == []


def test_copies_in_other_directories_are_not_compared(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    cronjob = (
        "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: r\nspec:\n"
        "  schedule: '0 3 * * *'\n"
        "  jobTemplate: {spec: {template: {spec: {containers: [{image: app:1}]}}}}\n"
    )
    for env in ("staging", "prod"):
        _write(config.target, f"k8s/{env}/cron.yaml", cronjob)
        _write(config.target, f"deploy/{env}/crontab", "0 3 * * * /bin/report\n")

    report = _run(config, clock)

    assert report.findings == []


def test_kubernetes_and_vercel_dialect_details(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    def cronjob(name: str, schedule: str) -> str:
        return (
            f"---\napiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: {name}\nspec:\n"
            f"  schedule: '{schedule}'\n"
        )

    _write(
        config.target,
        "k8s/a.yaml",
        cronjob("or", "0 0 */2 * 1") + cronjob("seven", "0 0 * * 7") + cronjob("boot", "@reboot"),
    )
    _write(
        config.target,
        "vercel.json",
        json.dumps(
            {
                "crons": [{"path": "/api/a", "schedule": "0 0 */2 * 1"}],
                "schedules": {"b": {"schedule": "0 0 * * *", "path": "/api/a"}},
            }
        ),
    )

    report = _run(config, clock)

    jobs = _automations(report)
    # robfig: "*/2" restricts, so the day fields combine with OR
    assert jobs["or"].runs_per_day == pytest.approx(
        _days(lambda d: d.day % 2 == 1 or d.weekday() == 0), abs=1e-4
    )
    assert jobs["seven"].runs_per_day is None  # weekdays are 0-6
    assert jobs["boot"].runs_per_day is None  # @reboot is not accepted
    assert jobs["/api/a"].runs_per_day is None  # Vercel: the other day field must be "*"
    assert _rules(report).count("automation-schedule-unreadable") == 3


def test_crontab_details(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        "x.cron",
        "TZ=Europe/Paris\n-*/10 * * * * /bin/quiet\nCRON_TZ=Not a zone!\n0 1 * * * /bin/b\n",
    )

    report = _run(config, clock)

    jobs = _automations(report)
    assert (jobs["line 2"].timezone, jobs["line 2"].runs) == (None, "quiet")
    assert jobs["line 4"].timezone == "[unreadable]"


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("OPENAI_MODEL=o3", ["o3"]),
        ('model="o3-2025-04-16"', ["o3"]),
        ("gemini-2.5-pro", ["gemini-2.5-pro"]),
    ],
)
def test_more_model_spellings(text: str, found: list[str]) -> None:
    assert sorted(m.id for m in find_models(load_prices(), text)) == found


def test_report_fields_are_bounded(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        "k8s/a.yaml",
        "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: r\nspec:\n  schedule: '@daily'\n"
        "  timeZone: 'x y'\n  jobTemplate: {spec: {template: {spec: {containers: "
        "[{image: 123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:1}]}}}}\n",
    )
    _write(
        config.target,
        ".github/workflows/w.yml",
        f'name: "{"n" * 500}"\non:\n  schedule:\n    - cron: "0 0 * * *"\njobs: {{a: {{}}}}\n',
    )

    report = _run(config, clock)

    dumped = report.model_dump_json()
    assert "123456789012" not in dumped
    jobs = {a.source: a for a in _automations(report).values()}
    assert (jobs["kubernetes"].runs, jobs["kubernetes"].timezone) == ("app:1", "[unreadable]")
    assert len(jobs["github-actions"].name) == 120


def test_unique_names_never_collide(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        "vercel.json",
        json.dumps(
            {
                "crons": [
                    {"path": "/a", "schedule": "0 0 * * *"},
                    {"path": "/a", "schedule": "0 1 * * *"},
                ],
                "schedules": {"/a (2)": {"schedule": "0 2 * * *", "path": "/b"}},
            }
        ),
    )

    report = _run(config, clock)

    [inventory] = report.inventories
    ids = [a.id for a in inventory.automations]
    assert len(ids) == len(set(ids)) == 3


def test_indented_documents_and_skipped_cronjobs_keep_lines(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "k8s/a.yaml",
        "---\n  apiVersion: v1beta\n  kind: CronJob\n  metadata:\n    name: old\n"
        "---\n  apiVersion: batch/v1\n  kind: CronJob\n  metadata:\n    name: new\n"
        "  spec:\n    schedule: '@daily'\n",
    )

    report = _run(config, clock)

    [job] = _automations(report).values()
    assert (job.name, job.config.start_line) == ("new", 10)


def test_more_hostile_inputs_stay_fast(config: RunConfig, clock: Iterator[datetime]) -> None:
    import time

    long_string = "y" * 40_000
    aliases = ", ".join(["*s"] * 3000)
    _write(
        config.target,
        "k8s/alias.yaml",
        f'x: &s "{long_string}"\napiVersion: batch/v1\nkind: CronJob\nmetadata: {{name: a}}\n'
        "spec:\n  schedule: '@daily'\n  jobTemplate: {spec: {template: {spec: {containers: "
        f"[{{image: a, args: [{aliases}]}}]}}}}}}}}\n",
    )
    _write(
        config.target,
        "k8s/many.yaml",
        (
            "---\napiVersion: batch/v1\nkind: CronJob\nmetadata: {name: a}\n"
            "spec: {schedule: '@daily'}\n"
        )
        * 3000,
    )
    _write(config.target, "scripts/m.py", "model_" * 20_000)
    _write(config.target, "m.cron", "0 0 * * * python scripts/m.py\n")
    _write(
        config.target,
        "vars.cron",
        "".join(f"V{n}=1\n" for n in range(20_000)) + "0 * * * * python scripts/m.py\n" * 200,
    )

    started = time.monotonic()
    report = _run(config, clock)

    assert time.monotonic() - started < 30
    assert report.run.checks[0].outcome.value in {"passed", "failed"}


def test_long_cron_expressions_are_rejected() -> None:
    with pytest.raises(_cron.CronError, match="longer than 256"):
        _cron.parse("0 0 " + ",".join(["2"] * 20_000) + " * *")


def test_robfig_details() -> None:
    def per_day(expression: str) -> float | None:
        schedule = _cron.parse(expression, _cron.KUBERNETES)
        return _cron.stats([schedule]).runs_per_day if schedule else None

    # "*/1" keeps its star in robfig, so only Mondays match (AND), as with "*"
    assert per_day("0 0 */1 * 1") == pytest.approx(_days(lambda d: d.weekday() == 0))
    assert per_day("? 0 * * *") == 60  # "?" is "*" in every field
    assert per_day("@every 90m") == 16
    assert per_day("@every 48h") == pytest.approx(0.5, abs=1e-3)
    with pytest.raises(_cron.CronError):
        _cron.parse("@every soon", _cron.KUBERNETES)


def test_namespace_and_directory_keys_do_not_collide(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    template = (
        "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: r\n{ns}spec:\n"
        "  schedule: '0 3 * * *'\n"
        "  jobTemplate: {{spec: {{template: {{spec: {{containers: [{{image: app:1}}]}}}}}}}}\n"
    )
    _write(config.target, "k8s/a.yaml", template.format(ns=""))
    _write(config.target, "other/b.yaml", template.format(ns="  namespace: k8s\n"))

    report = _run(config, clock)

    assert report.findings == []


def test_github_zones_are_compared_per_schedule(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    jobs = "jobs:\n  x:\n    steps:\n      - run: python sync.py\n"
    _write(
        config.target,
        ".github/workflows/a.yml",
        'on:\n  schedule:\n    - cron: "0 9 * * *"\n      timezone: America/New_York\n'
        '    - cron: "0 3 * * *"\n' + jobs,
    )
    _write(
        config.target,
        ".github/workflows/b.yml",
        'on:\n  schedule:\n    - cron: "0 3 * * *"\n      timezone: America/New_York\n'
        '    - cron: "0 9 * * *"\n' + jobs,
    )
    _write(
        config.target,
        ".github/workflows/c.yml",
        'on:\n  schedule:\n    - cron: "0 3 * * *"\n      timezone: UTC\n' + jobs,
    )

    report = _run(config, clock)

    # a and b never fire at the same instant; a (03:00 UTC) and c (03:00 UTC) do.
    [overlap] = report.findings
    assert [loc.path for loc in overlap.locations] == [
        ".github/workflows/a.yml",
        ".github/workflows/c.yml",
    ]


def test_vercel_request_methods_are_different_work(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    _write(
        config.target,
        "vercel.json",
        json.dumps(
            {
                "schedules": {
                    "a": {"schedule": "0 2 * * *", "path": "/api/x"},
                    "b": {"schedule": "0 2 * * *", "path": "/api/x", "requestMethod": "GET"},
                    "c": {"schedule": "0 2 * * *", "path": "/api/x", "requestMethod": "post"},
                }
            }
        ),
    )

    report = _run(config, clock)

    [overlap] = report.findings
    assert overlap.message.startswith("2 jobs") and "'a'" in overlap.message
    assert "'c'" in overlap.message


def test_gemini_routed_prices() -> None:
    prices = load_prices()
    assert (prices.models["gemini-2.5-pro"].input, prices.models["gemini-2.5-pro"].tier) == (
        0.75,
        "mid",
    )


def test_third_round_hostile_inputs_stay_fast(config: RunConfig, clock: Iterator[datetime]) -> None:
    import time

    # A long string repeated through aliases (the expansion guard rejects it before any walk).
    aliases = ", ".join(["*s"] * 100_000)
    _write(
        config.target,
        "k8s/alias.yaml",
        f'x: &s "{"y" * 400_000}"\napiVersion: batch/v1\nkind: CronJob\nmetadata: {{name: a}}\n'
        "spec:\n  schedule: '@daily'\n  jobTemplate: {spec: {template: {spec: {containers: "
        f"[{{image: a, args: [{aliases}]}}]}}}}}}}}\n",
    )
    # Many entries after a long run of blank lines (bounded line search).
    envs = "".join(f'[env.e{n}.triggers]\ncrons = ["0 0 * * *"]\n' for n in range(1000))
    _write(config.target, "wrangler.toml", 'name = "w"\n' + "#\n" * 400_000 + envs)
    # One long value used by every crontab line (shared, not copied per job).
    _write(
        config.target,
        "big.cron",
        f"X={'v' * 900_000}\n" + "* * * * * echo $X\n" * 999,
    )
    # The same local workflow called by many steps.
    _write(config.target, ".github/workflows/big.yml", "on: workflow_call\n" + "#" * 900_000)
    steps = "      - uses: ./.github/workflows/big.yml\n" * 20_000
    _write(
        config.target,
        ".github/workflows/many.yml",
        f'on:\n  schedule:\n    - cron: "0 0 * * *"\njobs:\n  a:\n    steps:\n{steps}',
    )

    started = time.monotonic()
    report = _run(config, clock)

    assert time.monotonic() - started < 60
    assert report.run.checks[0].outcome.value in {"passed", "failed"}


def test_frequency_work_is_budgeted(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("assayly.packs.ai.automations.FREQUENCY_WORK", 1440 * 1461 + 1)
    _write(config.target, "a.cron", "* * * * * /a\n*/2 * * * * /b\n*/3 * * * * /c\n")

    report = _run(config, clock)

    jobs = _automations(report)
    assert jobs["line 1"].runs_per_day == 1440
    assert (jobs["line 2"].runs_per_day, jobs["line 3"].runs_per_day) == (None, None)
    assert any("budget for this run is spent" in f.message for f in report.findings)


def test_robfig_question_marks_and_long_every() -> None:
    def per_day(expression: str) -> float | None:
        schedule = _cron.parse(expression, _cron.KUBERNETES)
        return _cron.stats([schedule]).runs_per_day if schedule else None

    assert per_day("?/5 * * * *") == 288
    assert per_day("1,? 0 * * *") == 60
    with pytest.raises(_cron.CronError, match="whole number of days"):
        _cron.parse("@every 36h", _cron.KUBERNETES)
    for uneven in ("@every 23h59m", "@every 7m", "@every 90s"):
        with pytest.raises(_cron.CronError, match="divide 24 hours"):
            _cron.parse(uneven, _cron.KUBERNETES)


def test_deep_alias_chains_do_not_break_the_check(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    chain = "\n".join(["  - &a0 [0]"] + [f"  - &a{n} [*a{n - 1}]" for n in range(1, 1200)])
    _write(
        config.target,
        ".github/workflows/deep.yml",
        "#" * 600_000 + "\nx:\n" + chain + '\non:\n  schedule:\n    - cron: "0 0 * * *"\n'
        "jobs:\n  j:\n    z: *a1199\n    steps:\n      - run: echo\n",
    )
    _write(config.target, "ok.cron", "0 0 * * * /bin/ok\n")

    report = _run(config, clock)

    assert report.run.checks[0].outcome.value in {"passed", "failed"}
    assert sorted(a.config.path for a in _automations(report).values()) == ["ok.cron"]
    assert any("nested too deeply" in f.message for f in report.findings)


def test_overlap_work_draws_on_the_budget(
    config: RunConfig, clock: Iterator[datetime], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Enough for both frequencies, not for comparing them as well.
    monkeypatch.setattr("assayly.packs.ai.automations.FREQUENCY_WORK", 3 * 1440 * 1461)
    _write(config.target, "a.cron", "* * * * * /x\n")
    _write(config.target, "b.cron", "*/1 * * * * /x\n")

    report = _run(config, clock)

    assert _rules(report) == ["automation-frequent-schedule"] * 2 + [
        "automation-overlap-incomplete"
    ]


def test_fourth_round_hostile_inputs_stay_fast(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    import time

    names = " ".join(f"A{n}" for n in range(100_000))
    _write(config.target, "big.py", names + "\n")
    _write(
        config.target,
        "vars.cron",
        "".join(f"A{n}=1\n" for n in range(40_000)) + "* * * * * python big.py\n" * 1000,
    )
    envs = ",".join(f'"env{n}":{{}}' for n in range(1000))
    _write(
        config.target,
        "w/wrangler.json",
        f'{{"name":"w","pad":"{"p" * 900_000}","triggers":{{"crons":["0 0 * * *"]}},'
        f'"env":{{{envs}}}}}',
    )
    _write(config.target, "lib.py", "from .x import y\n" * 50_000)
    _write(
        config.target,
        "imports.cron",
        "".join(f"0 0 * * * python lib.py s{n}.py\n" for n in range(500)),
    )

    started = time.monotonic()
    report = _run(config, clock)

    assert time.monotonic() - started < 60
    assert report.run.checks[0].outcome.value in {"passed", "failed"}


def test_schedules_in_two_zones_are_two_runs(config: RunConfig, clock: Iterator[datetime]) -> None:
    _write(
        config.target,
        ".github/workflows/x.yml",
        'on:\n  schedule:\n    - cron: "0 9 * * *"\n    - cron: "0 9 * * *"\n'
        "      timezone: Asia/Tokyo\n"
        '    - cron: "*/2 * * * *"\n      timezone: Asia/Tokyo\njobs:\n  a:\n'
        "    steps:\n      - run: python triage.py\n",
    )
    _write(config.target, "triage.py", 'model = "gpt-6-luna"\n')

    report = _run(config, clock)

    [job] = _automations(report).values()
    # UTC 09:00 once, plus Tokyo 09:00 and every two minutes there (09:00 counted once).
    assert job.runs_per_day == 1 + 720
    assert job.min_interval_minutes is None  # across zones the gap needs conversion
    assert _rules(report) == ["automation-frequent-schedule"]  # Tokyo alone runs every 2 min
