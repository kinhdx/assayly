"""Scheduled automations: inventory, frequency, model tier and estimated model cost.

Every scheduled job the project declares (GitHub Actions, Vercel, Cloudflare Workers, Kubernetes
CronJobs, crontab files) is listed with how often it runs. Model ids found in the job definition
or the local files it calls give a tier and an estimated daily cost: runs per day x tokens per
run x list price. Tokens per run cannot be read statically; they come from the run
configuration (``automation_token_estimates``) or a stated default, so the cost is an estimate.

Findings (all for review: they flag spend and load to look at, not proven defects):

- two jobs run the same thing at the same times;
- a schedule runs more often than every five minutes;
- a frontier-tier model runs 24 times a day or more;
- a job uses an LLM API but no known model id was found;
- a schedule or a scheduler file that cannot be read.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass
from importlib.resources import files
from typing import ClassVar, Literal

import yaml

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import (
    Automation,
    AutomationInventory,
    Finding,
    Location,
    ModelTier,
    Severity,
    TokenEstimate,
    ToolInfo,
)
from assayly.packs.ai import _cron
from assayly.packs.ai._automation_sources import Job, Unreadable, find_jobs
from assayly.taxonomies import llm

TOOL = ToolInfo(name="assayly", version=__version__)

DEFAULT_TOKENS = TokenEstimate(input_tokens=20_000, output_tokens=2_000)
MIN_INTERVAL_MINUTES = 5
UNREADABLE = "[unreadable]"
_SHORT_ID = 3
FRONTIER_RUNS_PER_DAY = 24
MAX_OVERLAP_CALCULATIONS = 1000
MAX_SCHEDULES = 50  # per job; more are reported instead of computed
FREQUENCY_WORK = 300_000_000  # schedule minutes x days per run (tens of seconds at most)
MAX_LISTED = 20  # jobs named and located in one overlap finding

_TIER_RANK: dict[ModelTier, int] = {"small": 0, "mid": 1, "frontier": 2}

# Signs that code calls an LLM API: SDKs, endpoints, agent actions and API key names.
_LLM_USE = re.compile(
    r"(?i)(?:\bopenai\b|\banthropic\b|@anthropic-ai/|google[-_.]genai|google\.generativeai"
    r"|generativelanguage\.googleapis\.com|\blangchain|\blitellm\b|claude-code-action"
    r"|codex-action|run-gemini-cli|\bclaude\s+(?:-p|--print)\b|\b(?:OPENAI|ANTHROPIC|GEMINI)_API_KEY\b)"
)


@dataclass(frozen=True)
class ModelPrice:
    id: str
    tier: ModelTier
    input: float  # USD per 1M tokens
    output: float

    def cost(self, tokens: TokenEstimate) -> float:
        return (tokens.input_tokens * self.input + tokens.output_tokens * self.output) / 1_000_000


@dataclass(frozen=True)
class PriceTable:
    version: str
    models: dict[str, ModelPrice]  # lower-case id
    pattern: re.Pattern[str]  # two groups: a long id, or a short id after a model key


def load_prices() -> PriceTable:
    data = yaml.safe_load(
        (files("assayly.packs.ai") / "data" / "models.yaml").read_text(encoding="utf-8")
    )
    models = {
        str(m["id"]).lower(): ModelPrice(
            str(m["id"]), m["tier"], float(m["input"]), float(m["output"])
        )
        for m in data["models"]
    }
    # Longest ids first so that `gpt-5-mini` is not read as `gpt-5`; a dated snapshot suffix is
    # allowed, any other continuation of the name is not.
    ordered = sorted(models, key=len, reverse=True)
    names = "|".join(re.escape(i) for i in ordered if len(i) > _SHORT_ID)
    short = "|".join(re.escape(i) for i in ordered if len(i) <= _SHORT_ID)
    pattern = rf"(?<![\w.-])({names})(?:-\d{{4}}-\d{{2}}-\d{{2}}|-\d{{8}})?(?![\w.-]*\w)"
    if short:
        # Ids like `o3` are common words elsewhere (ozone, page names): only after a model key.
        # One whitespace alternative at a time: overlapping \s* runs make the search quadratic.
        pattern += (
            # Bounded name tail: an unbounded \w* backtracks quadratically on "model_model_...".
            rf"|(?<![a-z0-9])model[a-z_]{{0,30}}[\"']?(?:\s*[:=]\s*|\s+)[\"'`]?({short})"
            rf"(?:-\d{{4}}-\d{{2}}-\d{{2}}|-\d{{8}})?(?![\w.-]*\w)"
        )
    return PriceTable(str(data["version"]), models, re.compile(f"(?i){pattern}"))


def find_models(prices: PriceTable, text: str) -> set[ModelPrice]:
    return {prices.models[(long or short).lower()] for long, short in prices.pattern.findall(text)}


@dataclass
class _Budget:
    left: int


@dataclass
class Analysed:
    job: Job
    automation: Automation
    schedules: list[_cron.Schedule]
    unreadable: list[str]
    zoned: dict[str | None, list[_cron.Schedule]]  # schedules by the time zone they run in
    signature: tuple[str, ...]  # dialect, zones and expressions: equal means the same times
    interval_bound: int | None = None  # shortest gap within any one time zone

    @property
    def size(self) -> int:
        """Run minutes of one day over all schedules, the unit of the work budget."""
        return sum(len(s.minutes) for s in self.schedules)


class AutomationsCheck(Check):
    id = "ai.automations"
    report_rules, report_covers = declared_rules("assayly.packs.ai", id)
    title = "Scheduled automations and model cost"
    description: ClassVar[str] = (
        "Lists scheduled jobs (GitHub Actions, Vercel, Cloudflare Workers, Kubernetes CronJobs, "
        "crontab) with their frequency, the models they call and an estimated daily cost, and "
        "flags overlapping jobs, very frequent schedules and frequent frontier-model runs."
    )
    reports_inputs: ClassVar[bool] = True

    def __init__(self, prices: PriceTable | None = None) -> None:
        self._prices = prices

    def run(self, ctx: CheckContext) -> list[Finding]:
        prices = self._prices or load_prices()
        found = find_jobs(ctx.target)
        for rel in found.inputs:
            ctx.note_input(rel)
        scans: dict[int, tuple[frozenset[ModelPrice], bool]] = {}  # shared texts scanned once
        frequencies: dict[tuple[str, ...], _cron.Stats] = {}  # same schedules, same numbers
        work = _Budget(FREQUENCY_WORK)
        analysed = [_analyse(ctx, job, prices, scans, frequencies, work) for job in found.jobs]
        findings = [_unreadable_file(ctx, item) for item in found.unreadable]
        for item in analysed:
            findings.extend(_job_findings(ctx, item))
        findings.extend(_overlaps(ctx, analysed, work))
        ctx.add_inventory(
            AutomationInventory(
                tenant_id=ctx.tenant_id,
                run_id=ctx.run_id,
                check_id=ctx.check_id,
                pricing_version=prices.version,
                automations=[item.automation for item in analysed],
            )
        )
        return findings


def _scan(
    text: str, prices: PriceTable, scans: dict[int, tuple[frozenset[ModelPrice], bool]]
) -> tuple[frozenset[ModelPrice], bool]:
    """Models named in a text and whether it references an LLM API, once per text object."""
    if id(text) not in scans:
        scans[id(text)] = (frozenset(find_models(prices, text)), bool(_LLM_USE.search(text)))
    return scans[id(text)]


def _analyse(
    ctx: CheckContext,
    job: Job,
    prices: PriceTable,
    scans: dict[int, tuple[frozenset[ModelPrice], bool]],
    frequencies: dict[tuple[str, ...], _cron.Stats],
    work: _Budget,
) -> Analysed:
    schedules: list[_cron.Schedule] = []
    unreadable: list[str] = []
    written: list[str] = []  # expressions that parse; others are not echoed (untrusted text)
    zoned: dict[str | None, list[_cron.Schedule]] = {}
    entries = list(
        dict.fromkeys(
            (" ".join(e.split()), zone)
            for e, zone in zip(job.schedules, job.schedule_zones(), strict=True)
        )
    )
    if len(entries) > MAX_SCHEDULES:
        unreadable.append(f"more than {MAX_SCHEDULES} schedules; frequency not computed")
        entries = entries[:MAX_SCHEDULES]
    for number, (expression, zone) in enumerate(entries, 1):
        try:
            schedule = _cron.parse(expression, job.dialect)
        except _cron.CronError as exc:
            unreadable.append(f"schedule {number}: {exc}")
            written.append(UNREADABLE)
            continue
        written.append(expression)
        if schedule is not None:
            schedules.append(schedule)
            zoned.setdefault(zone, []).append(schedule)
    # One unreadable schedule makes the whole frequency unknown rather than understated.
    active = schedules and not unreadable and not job.suspended
    signature = (repr(job.dialect), *sorted(f"{zone!r}|{expr}" for expr, zone in entries))
    if active and signature not in frequencies:
        needed = sum(len(s.minutes) for s in schedules) * _cron.CYCLE_DAYS
        if needed > work.left:  # distinct schedule sets are many and dense: stop computing
            unreadable.append("the frequency analysis budget for this run is spent")
            active = False
        else:
            work.left -= needed
            frequencies[signature] = _zoned_stats(zoned)
    stats = frequencies[signature] if active else None

    results = [_scan(text, prices, scans) for text in job.texts]
    models = sorted(set().union(*(found for found, _ in results)), key=lambda m: m.id)
    uses_llm = bool(models) or any(uses for _, uses in results)
    tier = max((m.tier for m in models), key=_TIER_RANK.__getitem__, default=None)

    estimates = ctx.config.automation_token_estimates
    tokens: TokenEstimate | None = None
    source: Literal["config", "default"] | None = None
    cost = None
    if models:
        configured = estimates.get(job.id) or estimates.get("default")
        source = "config" if configured else "default"
        tokens = configured or DEFAULT_TOKENS
        if stats is not None:
            per_run = max(m.cost(tokens) for m in models)
            cost = round(stats.runs_per_day * per_run, 4)

    automation = Automation(
        id=job.id,
        source=job.source,
        name=job.name,
        config=job.location,
        schedules=written,
        timezone=job.timezone,
        suspended=job.suspended,
        runs_per_day=round(stats.runs_per_day, 4) if stats else None,
        # Across time zones the true gap needs zone conversion, so it is left unknown.
        min_interval_minutes=stats.min_interval_minutes if stats and len(zoned) == 1 else None,
        runs=job.runs,
        uses_llm=uses_llm,
        models=[m.id for m in models],
        model_tier=tier,
        token_estimate=tokens,
        token_estimate_source=source,
        estimated_cost_usd_per_day=cost,
    )
    interval_bound = stats.min_interval_minutes if stats else None
    return Analysed(job, automation, schedules, unreadable, zoned, signature, interval_bound)


# --- findings -------------------------------------------------------------------------------


def _label(automation: Automation) -> str:
    return f"{automation.source} job {automation.name!r} in {automation.config.path}"


def _job_findings(ctx: CheckContext, item: Analysed) -> list[Finding]:
    automation = item.automation
    label = _label(automation)
    here = automation.config
    found: list[Finding] = []
    for problem in item.unreadable:
        found.append(
            ctx.finding(
                rule_id="automation-schedule-unreadable",
                title="Schedule could not be read",
                message=f"{label} has a schedule this check cannot read ({problem}); its "
                "frequency and cost are not estimated.",
                severity=Severity.LOW,
                tool=TOOL,
                locations=[here],
                remediation="Check the expression against the scheduler's cron syntax.",
            )
        )
    # The gap within one zone bounds the true gap from above: below five minutes there, the job
    # runs that often whatever the other zones do.
    interval = item.interval_bound
    if interval is not None and interval < MIN_INTERVAL_MINUTES:
        found.append(
            ctx.finding(
                rule_id="automation-frequent-schedule",
                title="Schedule runs more often than every five minutes",
                message=f"{label} runs as often as "
                f"{f'every {interval} minute(s)' if interval else 'several times a minute'} "
                f"({automation.runs_per_day:g} runs a day on average). Check that the work "
                "needs this frequency; many schedulers also enforce a minimum interval.",
                severity=Severity.LOW,
                tool=TOOL,
                locations=[here],
                classifications=[llm(10)] if automation.uses_llm else [],
                remediation="Run less often, or trigger the job from the event it waits for.",
            )
        )
    runs = automation.runs_per_day or 0
    if automation.model_tier == "frontier" and runs >= FRONTIER_RUNS_PER_DAY:
        cost = automation.estimated_cost_usd_per_day
        estimate = (
            f" Estimated cost: about ${cost:,.2f} a day ({_assumption(automation)})."
            if cost
            else ""
        )
        found.append(
            ctx.finding(
                rule_id="automation-frontier-model-frequent",
                title="Frontier-tier model on a frequent schedule",
                message=f"{label} calls {', '.join(automation.models)} about {runs:g} times a "
                f"day.{estimate} A smaller model or a lower frequency may do the same work.",
                severity=Severity.MEDIUM,
                tool=TOOL,
                locations=[here],
                classifications=[llm(10)],
                remediation="Evaluate a mid or small tier model for this job, batch the work, or "
                "run it less often.",
            )
        )
    if automation.uses_llm and not automation.models and not automation.suspended:
        found.append(
            ctx.finding(
                rule_id="automation-model-unknown",
                title="Scheduled job calls an LLM but its model was not identified",
                message=f"{label} references an LLM API, but no known model id was found in its "
                "definition or the local files it calls, so its tier and cost are unknown. The "
                "model may be set by a default, a variable or code this check does not follow.",
                severity=Severity.LOW,
                tool=TOOL,
                locations=[here],
                classifications=[llm(10)],
                remediation="Set the model explicitly in the job or its configuration.",
            )
        )
    return found


def _assumption(automation: Automation) -> str:
    tokens = automation.token_estimate
    if tokens is None:
        return "no token estimate"
    configured = automation.token_estimate_source == "config"  # noqa: S105 (not a secret)
    origin = "from the run configuration" if configured else "assumed"
    return (
        f"{tokens.input_tokens:,} input and {tokens.output_tokens:,} output tokens per run "
        f"{origin}, list prices"
    )


def _overlaps(ctx: CheckContext, items: list[Analysed], work: _Budget) -> list[Finding]:
    found: list[Finding] = []
    groups: dict[str, list[Analysed]] = {}
    for item in items:
        if item.job.key and item.schedules and not item.unreadable and not item.job.suspended:
            groups.setdefault(item.job.key, []).append(item)
    # Jobs with the same schedules share one calculation; distinct calculations are capped so a
    # target with many look-alike jobs cannot hold the audit.
    cache: dict[tuple[tuple[str, ...], tuple[str, ...]], int] = {}
    incomplete = False
    for group in groups.values():
        # Jobs joined by overlapping pairs form one finding, however many copies there are.
        parent = list(range(len(group)))
        most: dict[int, int] = {}
        for i, j in itertools.combinations(range(len(group)), 2):
            signature = (group[i].signature, group[j].signature)
            if signature not in cache:
                # Comparing costs about as much as computing both frequencies: it draws on the
                # same budget.
                needed = (group[i].size + group[j].size) * _cron.CYCLE_DAYS
                if len(cache) >= MAX_OVERLAP_CALCULATIONS or needed > work.left:
                    incomplete = True
                    break
                work.left -= needed
                cache[signature] = _common_runs(group[i], group[j])
            if cache[signature]:
                a, b = _root(parent, i), _root(parent, j)
                parent[b] = a
                most[a] = max(most.get(a, 0), most.pop(b, 0), cache[signature])
        members: dict[int, list[Analysed]] = {}
        for index in range(len(group)):
            members.setdefault(_root(parent, index), []).append(group[index])
        for top, jobs in members.items():
            if len(jobs) > 1:
                found.append(_overlap(ctx, jobs, most.get(top, 0)))
        if incomplete:
            break
    if incomplete:
        found.append(_overlap_incomplete(ctx))
    return found


def _root(parent: list[int], i: int) -> int:
    """Union-find root with path halving."""
    while parent[i] != i:
        parent[i] = parent[parent[i]]
        i = parent[i]
    return i


def _overlap(ctx: CheckContext, jobs: list[Analysed], common: int) -> Finding:
    labels = [_label(job.automation) for job in jobs[:MAX_LISTED]]
    more = f" and {len(jobs) - MAX_LISTED} more" if len(jobs) > MAX_LISTED else ""
    return ctx.finding(
        rule_id="automation-overlap",
        title="Scheduled jobs run the same work at the same times",
        message=f"{len(jobs)} jobs run the same work and fire together (up to about "
        f"{common / _cron.CYCLE_DAYS:.3g} times a day): {'; '.join(labels)}{more}. Duplicate "
        "runs multiply the load and any model cost.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[job.automation.config for job in jobs[:MAX_LISTED]],
        classifications=[llm(10)] if any(job.automation.uses_llm for job in jobs) else [],
        remediation="Keep one of the schedules, or make the job skip when another run is in "
        "progress.",
    )


def _zoned_stats(zoned: dict[str | None, list[_cron.Schedule]]) -> _cron.Stats:
    """Frequency of schedules that may run in different time zones: each zone is counted on its
    own clock and the runs are added (the same clock time in two zones is two runs). The gap is
    the shortest within one zone."""
    parts = [_cron.stats(schedules) for schedules in zoned.values()]
    gaps = [p.min_interval_minutes for p in parts if p.min_interval_minutes is not None]
    return _cron.Stats(
        runs_per_day=sum(p.runs_per_day for p in parts),
        min_interval_minutes=min(gaps, default=None),
    )


def _common_runs(a: Analysed, b: Analysed) -> int:
    """Runs at the same clock minute, compared only between schedules in the same time zone (or
    none declared on both sides): converting zones is not attempted."""
    return sum(
        _cron.common_runs(schedules, b.zoned[zone])
        for zone, schedules in a.zoned.items()
        if zone in b.zoned
    )


def _overlap_incomplete(ctx: CheckContext) -> Finding:
    return ctx.finding(
        rule_id="automation-overlap-incomplete",
        title="Overlap analysis stopped early",
        message=f"More than {MAX_OVERLAP_CALCULATIONS} distinct pairs of schedules run the same "
        "work; the remaining pairs were not compared.",
        severity=Severity.LOW,
        tool=TOOL,
        remediation="Review jobs that run the same work for duplicate schedules by hand.",
    )


def _unreadable_file(ctx: CheckContext, item: Unreadable) -> Finding:
    return ctx.finding(
        rule_id="automation-config-unreadable",
        title="Scheduler configuration could not be read",
        message=f"{item.location.path} could not be parsed ({item.reason}); its schedules were "
        "not analysed.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[Location(path=item.location.path)],
        remediation="Fix the file syntax so the scheduler and this check read the same jobs.",
    )
