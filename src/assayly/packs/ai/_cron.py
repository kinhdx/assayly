"""A small cron parser: how often a schedule runs, not when it runs next.

Five fields (minute, hour, day of month, month, day of week) with lists, ranges and steps; what
else a scheduler accepts is set by its :class:`Dialect` (vendor documentation, 2026-12-01;
Render, Netlify and pg_cron 2026-12-25), so an expression the scheduler would reject is reported
as unreadable instead of given a frequency.
When both day of month and day of week are restricted, a day matches if either does, as in Vixie
cron.

Counts come from a fixed four-year cycle (with one leap year), so they are averages: time zones
and daylight-saving shifts are ignored. Work is done day by day, so memory stays small for
every-minute schedules.

Error messages name the field, never its text: the expression comes from the audited project.
"""

from __future__ import annotations

import calendar
import itertools
import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import date, timedelta
from functools import lru_cache, partial

CYCLE_START = date(2025, 1, 1)
CYCLE_DAYS = (date(2029, 1, 1) - CYCLE_START).days  # four years, one of them a leap year

MACROS = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}
NEVER_SCHEDULED = {"@reboot"}  # runs at start-up only; not a recurring schedule

# English names, independent of the process locale.
_MONTHS = {
    name: number
    for number, name in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1
    )
}
_DAYS = {
    name: number for number, name in enumerate(("sun", "mon", "tue", "wed", "thu", "fri", "sat"))
}
_FIELDS = ("minute", "hour", "day of month", "month", "day of week")


MAX_LENGTH = 256  # characters of one expression


class CronError(ValueError):
    """The expression is not a schedule this parser can read."""


@dataclass(frozen=True)
class Dialect:
    names: bool = True  # JAN-DEC, SUN-SAT
    macros: bool = True  # @hourly ... and @reboot
    question_mark: bool = False  # "?" as "any" in the day fields
    quartz: bool = False  # L, W and # in the day fields
    sunday_is_one: bool = False  # day of week 1-7 from Sunday instead of 0-7
    both_days: bool = True  # day of month and day of week may both be restricted
    step_star_is_any: bool = True  # Vixie: "*/2" counts as unrestricted for the OR rule
    max_weekday: int = 7  # 7 is Sunday again
    reboot: bool = True  # @reboot accepted (no frequency)
    question_mark_anywhere: bool = False  # "?" as "*" in every field (robfig)
    every: bool = False  # @every <duration> (robfig)
    macro_names: frozenset[str] | None = None  # the macros accepted; None for all of MACROS
    last_day_dollar: bool = False  # "$" in the day of month: the last day of the month (pg_cron)
    seconds: bool = False  # "<1-59> seconds" in place of an expression (pg_cron)


CRONTAB = Dialect()
GITHUB = Dialect(macros=False)
VERCEL = Dialect(names=False, macros=False, both_days=False)
CLOUDFLARE = Dialect(macros=False, quartz=True, sunday_is_one=True)
# robfig/cron, which Kubernetes uses: "*/2" is a restriction, weekdays 0-6, no @reboot.
KUBERNETES = Dialect(
    question_mark=True,
    step_star_is_any=False,
    max_weekday=6,
    reboot=False,
    question_mark_anywhere=True,
    every=True,
)
# Render's documentation gives examples only ("*/60 * * * MON-FRI"), so nothing is refused here
# that a crontab accepts.
RENDER = Dialect()
# Netlify: "the extensions in the RFC, except for the @reboot and @annually specifications".
NETLIFY = Dialect(
    reboot=False,
    macro_names=frozenset({"@yearly", "@monthly", "@weekly", "@daily", "@hourly"}),
)
# pg_cron: the Vixie parser, plus "$" for the last day of the month and "<n> seconds".
PG_CRON = Dialect(last_day_dollar=True, seconds=True)


@dataclass(frozen=True)
class Schedule:
    minutes: frozenset[int]  # minute of the day
    day_matches: Callable[[date], bool]
    every_seconds: int | None = None  # runs this often all day; ``minutes`` then holds every minute


@dataclass(frozen=True)
class Stats:
    runs_per_day: float
    min_interval_minutes: int | None


def parse(expression: str, dialect: Dialect = CRONTAB) -> Schedule | None:
    """Parse one expression; None for ``@reboot``."""
    text = expression.strip()
    if len(text) > MAX_LENGTH:  # each list item becomes a check run on every day of the cycle
        raise CronError(f"longer than {MAX_LENGTH} characters")
    lowered = text.lower()
    if dialect.seconds and (seconds := _SECONDS.fullmatch(lowered)):
        return Schedule(frozenset(range(1440)), _always, every_seconds=int(seconds[1]))
    if text.startswith("@"):
        if not dialect.macros:
            raise CronError("macros such as @daily are not supported by this scheduler")
        if lowered in NEVER_SCHEDULED:
            if not dialect.reboot:
                raise CronError("@reboot is not supported by this scheduler")
            return None
        if lowered.startswith("@every ") and dialect.every:
            return _every(lowered.removeprefix("@every ").strip())
        if lowered not in MACROS:
            raise CronError("unknown macro")
        if dialect.macro_names is not None and lowered not in dialect.macro_names:
            raise CronError("this macro is not supported by this scheduler")
        text = MACROS[lowered]
    fields = text.split()
    if len(fields) != 5:
        raise CronError(f"expected 5 fields, found {len(fields)}")
    minute, hour, dom, month, dow = fields
    if dialect.question_mark_anywhere:  # robfig reads "?" as "*" wherever it appears
        fields = [f.replace("?", "*") for f in fields]
        minute, hour, dom, month, dow = fields
    for number, value in enumerate(fields):
        allowed = dialect.question_mark and number in (2, 4)
        if "?" in value and not (allowed and value == "?"):
            raise CronError(f"{_FIELDS[number]} field: '?' is not supported by this scheduler")
    index = 0
    try:
        minutes = _values(minute, 0, 59)
        index = 1
        hours = _values(hour, 0, 23)
        index = 2
        dom_match = _day_of_month(dom, dialect)
        index = 3
        months = set(_values(month, 1, 12, _MONTHS if dialect.names else None))
        index = 4
        dow_match = _day_of_week(dow, dialect)
    except CronError as exc:
        raise CronError(f"{_FIELDS[index]} field: {exc}") from None
    # Vixie cron: a field starting with "*" (also "*/2") counts as unrestricted here; robfig
    # (Kubernetes) and Vercel treat only a plain "*" or "?" so.
    # (robfig keeps "*/1" unrestricted: only a step above 1 clears its star bit).
    unrestricted: tuple[str, ...] = ("*", "?")
    plain = (*unrestricted, "*/1")
    dom_any = dom.startswith(unrestricted) if dialect.step_star_is_any else dom in plain
    dow_any = dow.startswith(unrestricted) if dialect.step_star_is_any else dow in plain
    if not dialect.both_days and dom != "*" and dow != "*":
        raise CronError("day of month and day of week cannot both be set for this scheduler")

    def day_matches(day: date) -> bool:
        if day.month not in months:
            return False
        if dom_any or dow_any:
            return dom_match(day) and dow_match(day)
        return dom_match(day) or dow_match(day)

    return Schedule(frozenset(h * 60 + m for h in hours for m in minutes), day_matches)


def _days() -> Iterator[tuple[int, date]]:
    for offset in range(CYCLE_DAYS):
        yield offset, CYCLE_START + timedelta(days=offset)


def _day_minutes(schedules: Sequence[Schedule], day: date) -> frozenset[int]:
    matching = [s.minutes for s in schedules if s.day_matches(day)]
    if len(matching) == 1:
        return matching[0]  # keeps the cached hash for _shape
    return frozenset().union(*matching)


@lru_cache(maxsize=4096)  # bounded: a long-running process audits many targets
def _shape(minutes: frozenset[int]) -> tuple[int, int, int, int | None]:
    """Count, first and last minute, and the shortest gap within one day."""
    ordered = sorted(minutes)
    gaps = [b - a for a, b in itertools.pairwise(ordered)]
    return len(ordered), ordered[0], ordered[-1], min(gaps, default=None)


def stats(schedules: Sequence[Schedule]) -> Stats:
    """Runs per day (averaged over the four-year cycle) and the shortest gap between runs.

    The cycle spans real year ends, so gaps across 31 December are counted."""
    fastest = min((s.every_seconds for s in schedules if s.every_seconds), default=None)
    if fastest is not None:  # below a minute: the interval is reported as 0 whole minutes
        return Stats(runs_per_day=86400 / fastest, min_interval_minutes=0)
    runs = 0
    last: int | None = None
    gaps: list[int] = []
    for offset, day in _days():
        minutes = _day_minutes(schedules, day)
        if not minutes:
            continue
        count, day_first, day_last, inner = _shape(minutes)
        runs += count
        if inner is not None:
            gaps.append(inner)
        if last is not None:
            gaps.append(offset * 1440 + day_first - last)
        last = offset * 1440 + day_last
    return Stats(runs_per_day=runs / CYCLE_DAYS, min_interval_minutes=min(gaps, default=None))


def common_runs(a: Sequence[Schedule], b: Sequence[Schedule]) -> int:
    """How many times in the four-year cycle both schedule sets fire at the same minute."""
    return sum(len(_day_minutes(a, day) & _day_minutes(b, day)) for _, day in _days())


# --- fields ----------------------------------------------------------------------------------


def _number(token: str, names: dict[str, int] | None) -> int:
    if names and token.lower() in names:
        return names[token.lower()]
    # ASCII digits only: str.isdigit() accepts characters int() rejects.
    if not (token.isascii() and token.isdecimal()) or len(token) > 4:
        raise CronError("not a number or name")
    return int(token)


def _values(field: str, low: int, high: int, names: dict[str, int] | None = None) -> list[int]:
    out: set[int] = set()
    for part in field.split(","):
        base, slash, step_text = part.partition("/")
        step = _number(step_text, None) if slash else None
        if step == 0:
            raise CronError("step must be positive")
        if base in {"*", "?"}:
            first, last = low, high
        elif "-" in base:
            a, b = base.split("-", 1)
            first, last = _number(a, names), _number(b, names)
        else:
            first = _number(base, names)
            last = high if step else first
        if not (low <= first <= high and low <= last <= high) or first > last:
            raise CronError("value out of range")
        out.update(range(first, last + 1, step or 1))
    return sorted(out)


def _day_of_month(field: str, dialect: Dialect) -> Callable[[date], bool]:
    if field in {"*", "?"}:
        return _always
    tests: list[Callable[[date], bool]] = []
    for part in field.split(","):
        upper = part.upper()
        if part == "$" and dialect.last_day_dollar:
            tests.append(_is_last_day)
            continue
        if not dialect.quartz and ("L" in upper or "W" in upper):
            raise CronError("L and W are not supported by this scheduler")
        if upper == "L":
            tests.append(_is_last_day)
        elif upper == "LW":
            tests.append(_is_last_weekday_of_month)
        elif upper.endswith("W"):
            target = _number(upper[:-1], None)
            if not 1 <= target <= 31:
                raise CronError("value out of range")
            tests.append(partial(_is_nearest_weekday, target=target))
        else:
            tests.append(partial(_day_in, days=frozenset(_values(part, 1, 31))))
    return partial(_any, tests=tuple(tests))


def _day_of_week(field: str, dialect: Dialect) -> Callable[[date], bool]:
    if field in {"*", "?"}:
        return _always
    shift = 1 if dialect.sunday_is_one else 0
    names = {name: number + shift for name, number in _DAYS.items()} if dialect.names else {}
    tests: list[Callable[[date], bool]] = []
    for part in field.split(","):
        nth = re.fullmatch(r"(\w+)#([1-5])", part) if dialect.quartz else None
        last = re.fullmatch(r"(\w*)L", part, re.IGNORECASE) if dialect.quartz else None
        if "#" in part and not nth:
            raise CronError("# is not supported here")
        if nth:
            weekday = _weekday(nth[1], shift, names)
            tests.append(partial(_is_nth_weekday, weekday=weekday, index=int(nth[2])))
        elif last and not last[1]:  # "L" alone: the last day of the week, Saturday
            tests.append(partial(_weekday_in, weekdays=frozenset({6})))
        elif last:
            weekday = _weekday(last[1], shift, names)
            tests.append(partial(_is_last_of_weekday, weekday=weekday))
        else:
            # 0-7 with 0 and 7 for Sunday, or 1-7 starting on Sunday.
            values = {(v - shift) % 7 for v in _values(part, shift, dialect.max_weekday, names)}
            tests.append(partial(_weekday_in, weekdays=frozenset(values)))
    return partial(_any, tests=tuple(tests))


def _weekday(token: str, shift: int, names: dict[str, int]) -> int:
    value = _number(token, names)
    if not shift <= value <= 7:
        raise CronError("value out of range")
    return (value - shift) % 7


_SECONDS = re.compile(r"([1-9]|[1-5][0-9]) seconds")  # pg_cron: 1-59, no other unit
_DURATION = re.compile(r"(?:(\d{1,4})h)?(?:(\d{1,6})m)?(?:(\d{1,8})s)?")


def _every(duration: str) -> Schedule:
    """``@every 90m`` as a schedule: runs every N minutes from midnight (whole minutes; robfig
    counts from when the controller starts, so clock times are an approximation)."""
    match = _DURATION.fullmatch(duration)
    if not duration or not match or not any(match.groups()):
        raise CronError("@every needs a duration such as 30m or 2h")
    hours, minutes, seconds = (int(g) if g else 0 for g in match.groups())
    total = hours * 3600 + minutes * 60 + seconds
    if total == 0 or total % 60:
        raise CronError("@every must divide 24 hours evenly in whole minutes")
    step = total // 60
    # Runs are laid out per day, so only intervals that fit whole days exactly keep their
    # spacing across midnight; others would be miscounted and are reported instead.
    if step >= 1440:
        if step % 1440:
            raise CronError("@every above a day must be a whole number of days")
        return Schedule(frozenset({0}), partial(_every_days, days=step // 1440))
    if 1440 % step:
        raise CronError("@every below a day must divide 24 hours evenly")
    return Schedule(frozenset(range(0, 1440, step)), _always)


def _every_days(day: date, days: int) -> bool:
    return (day - CYCLE_START).days % days == 0


# --- day predicates --------------------------------------------------------------------------


def _always(day: date) -> bool:
    return True


def _any(day: date, tests: tuple[Callable[[date], bool], ...]) -> bool:
    return any(test(day) for test in tests)


def _cron_weekday(day: date) -> int:
    return (day.weekday() + 1) % 7  # sunday = 0


def _last_day(day: date) -> int:
    return calendar.monthrange(day.year, day.month)[1]


def _is_last_day(day: date) -> bool:
    return day.day == _last_day(day)


def _is_last_weekday_of_month(day: date) -> bool:
    last = day.replace(day=_last_day(day))
    while last.weekday() > 4:
        last -= timedelta(days=1)
    return day == last


def _is_nearest_weekday(day: date, target: int) -> bool:
    last = _last_day(day)
    if target > last:
        return False
    wanted = day.replace(day=target)
    if wanted.weekday() == 5:  # Saturday: Friday, or Monday when the 1st
        wanted += timedelta(days=2) if target == 1 else timedelta(days=-1)
    elif wanted.weekday() == 6:  # Sunday: Monday, or Friday when the last day
        wanted += timedelta(days=-2) if target == last else timedelta(days=1)
    return day == wanted


def _day_in(day: date, days: frozenset[int]) -> bool:
    return day.day in days


def _is_nth_weekday(day: date, weekday: int, index: int) -> bool:
    return _cron_weekday(day) == weekday and (day.day - 1) // 7 + 1 == index


def _is_last_of_weekday(day: date, weekday: int) -> bool:
    return _cron_weekday(day) == weekday and day.day + 7 > _last_day(day)


def _weekday_in(day: date, weekdays: frozenset[int]) -> bool:
    return _cron_weekday(day) in weekdays
