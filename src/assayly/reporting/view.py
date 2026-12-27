"""The report view: everything a human report shows, computed from a ``Report`` and a profile.

Pure and deterministic: the same inputs give the same view, in the same order. Findings are read
once; rule lookups are cached per (check, rule).
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from functools import cache
from importlib.resources import files
from itertools import pairwise

import yaml

from assayly.coverage import CODE_TYPES
from assayly.models import (
    CheckOutcome,
    CheckResult,
    Classification,
    Effort,
    FileTypeCount,
    Finding,
    FindingStatus,
    Location,
    ProofTest,
    Report,
    RuleInfo,
    Severity,
)
from assayly.reporting.overrides import Overrides, ScoreOverride
from assayly.reporting.profile import Dimension, Profile, Taxonomy, TaxonomyItem

_RAN = frozenset({CheckOutcome.PASSED, CheckOutcome.FAILED})
FILE_TYPE_ROWS = 10
UNREAD_SHARE = 10  # percent of the code files a type must reach to be named
GROUP_DETAILS = 3  # appendix findings shown in full per group, plus any later one with a proof
SAME_PLACE = 5  # other fixes named as being about the same line
DO_NOW = 5  # fixes the first page names as urgent
_URGENT = frozenset({Severity.CRITICAL, Severity.HIGH})
# Report dimensions whose findings are of use to someone who tests the running system by hand.
_MANUAL_TEST = frozenset({"security", "permissions"})
# The messages of app.osv, whose findings on one package read better as a table.
_ADVISORY = re.compile(
    r".+? is affected by (?P<id>[^\s,]+)(?: \(also (?P<aliases>[^)]*)\))?, "
    r"(?:CVSS (?P<cvss>[\d.]+)|no CVSS score published; rated medium)\.(?: (?P<summary>.*))?",
    re.DOTALL,
)


def no_input(check: CheckResult) -> bool:
    """The check ran to the end, found no file it applies to, and so found nothing. Unknown
    (``inputs`` absent, as in older runs) is never "nothing to check"."""
    return check.outcome in _RAN and check.inputs == 0 and check.finding_count == 0


class RuleResolver:
    """First matching rule mapping: the profile's entries, then the check's own declarations."""

    def __init__(self, profile: Profile, checks: Iterable[CheckResult]) -> None:
        self._profile = profile.rules
        self._declared = {check.check_id: check.rules for check in checks}
        self._cache: dict[tuple[str, str], RuleInfo | None] = {}

    def resolve(self, check_id: str, rule_id: str) -> RuleInfo | None:
        key = (check_id, rule_id)
        if key not in self._cache:
            profile = (r for r in self._profile if r.check in (None, check_id))
            declared = next(
                (r for r in self._declared.get(check_id, ()) if matches(r.match, rule_id)), None
            )
            rule: RuleInfo | None = next((r for r in profile if matches(r.match, rule_id)), None)
            if rule is None:
                rule = declared
            elif declared is not None:
                # A profile entry that only maps a rule elsewhere keeps what the check says of it.
                kept: dict[str, object] = {
                    name: getattr(declared, name)
                    for name in ("why", "credential")
                    if name not in rule.model_fields_set
                }
                rule = rule.model_copy(update=kept)
            self._cache[key] = rule
        return self._cache[key]

    def dimensions_of(self, check_id: str) -> set[str]:
        """Dimensions a check informs: its declared rules as the profile resolves them, plus the
        profile entries naming the check. Profile entries without ``check`` classify findings but
        claim no coverage: they cannot tell which check would have looked."""
        effective = [self.resolve(check_id, r.match) for r in self._declared.get(check_id, ())]
        effective += [r for r in self._profile if r.check == check_id]
        return {
            r.dimension
            for r in effective
            if r is not None and r.dimension is not None and not r.coverage_gap
        }


def matches(pattern: str, rule_id: str) -> bool:
    if pattern.endswith("*"):
        return rule_id.startswith(pattern[:-1])
    return rule_id == pattern


@dataclass(frozen=True)
class DimensionScore:
    dimension: Dimension
    score: int | None  # None: no check informing this dimension ran
    confirmed: int
    review: int
    worst: Severity | None
    checks_ran: tuple[str, ...]
    checks_not_ran: tuple[str, ...]
    incomplete: tuple[str, ...]  # checks that reported part of the target as not analysed
    override: ScoreOverride | None = None  # the assessor's score and reason, if any
    # Every check informing it that ran found no file it applies to, and nothing was found:
    # the target has nothing of this kind, so a score would claim more than was checked.
    nothing_to_check: bool = False
    no_input: tuple[str, ...] = ()  # checks that ran but found no file they apply to
    # Most of the project's code was not opened and nothing was confirmed here: a computed score
    # would read as a good result.
    too_little_read: bool = False

    @property
    def checked(self) -> tuple[str, ...]:
        """Checks that ran and had files to check."""
        return tuple(c for c in self.checks_ran if c not in self.no_input)

    @property
    def partial(self) -> bool:
        return bool(self.checks_not_ran or self.incomplete)

    @property
    def final(self) -> int | None:
        """The score the report leads with: the assessor's when given, else the computed one."""
        return self.override.score if self.override else self.score


@dataclass(frozen=True)
class FixGroup:
    """Findings of one check and rule with one status and one title: one fix, or one question.

    The title names what the finding is about (a package and version, a table, a setting), so
    two vulnerable packages are two fixes while 30 locations of one problem are one.
    """

    check_id: str
    rule_id: str
    status: FindingStatus
    title: str
    severity: Severity
    effort: Effort
    dimension: str | None
    unscored: bool  # no rule mapping, no dimension, or one the profile does not define
    count: int
    severities: tuple[tuple[Severity, int], ...]  # findings per severity, most severe first
    locations: tuple[str, ...]
    more_locations: int
    remediation: str | None
    finding_ids: tuple[str, ...]
    priority: int
    bucket: str | None = None
    ref: str = ""  # F-01 for a confirmed fix, R-01 for a question to review, in report order
    why: str | None = None  # why it matters, in plain words
    credential: bool = False
    same_place: tuple[str, ...] = ()  # refs of other groups with a finding on the same line

    @property
    def confirmed(self) -> bool:
        return self.status is FindingStatus.CONFIRMED

    @property
    def urgent(self) -> bool:
        """Critical, or a serious finding of a credential others may read."""
        return self.confirmed and (
            self.severity is Severity.CRITICAL or (self.credential and self.severity in _URGENT)
        )


@dataclass(frozen=True)
class RegisterRow:
    item: TaxonomyItem
    confirmed: int
    review: int
    covered_by: tuple[str, ...]  # checks that look for this item and ran
    not_run: tuple[str, ...]  # checks that look for it but did not run
    incomplete: tuple[str, ...]  # covering checks that could not analyse every file
    no_input: tuple[str, ...] = ()  # covering checks that ran but found no file to check
    refs: tuple[str, ...] = ()  # the fixes and questions about it

    @property
    def nothing_to_check(self) -> bool:
        return bool(self.covered_by) and set(self.covered_by) <= set(self.no_input)


@dataclass(frozen=True)
class CheckRow:
    """One check of the run as the report lists it."""

    result: CheckResult
    label: str  # passed, found issues, nothing to check, skipped, error
    confirmed: int
    review: int


@dataclass(frozen=True)
class RegisterTable:
    taxonomy: Taxonomy
    rows: tuple[RegisterRow, ...]


@dataclass(frozen=True)
class OtherClassification:
    classification: Classification
    confirmed: int
    review: int


@dataclass(frozen=True)
class Advisory:
    """One published weakness of a vulnerable package."""

    finding_id: str
    id: str
    aliases: str
    cvss: str
    summary: str


@dataclass(frozen=True)
class EvidenceGroup:
    """The findings of one fix or question, most severe first."""

    fix: FixGroup
    findings: tuple[Finding, ...]
    detailed: tuple[Finding, ...]  # shown in full: the first few and any with a proof test
    classifications: tuple[Classification, ...]  # of any finding in the group, first seen first
    proofs: tuple[ProofTest, ...] = ()  # those that fail before the fix, so can show it is done
    advisories: tuple[Advisory, ...] = ()  # when every finding is a published weakness
    omitted: int = 0  # further findings, left out by the profile's limit

    @property
    def lead(self) -> Finding:
        return self.findings[0]

    @property
    def brief(self) -> tuple[tuple[str, str, str], ...]:
        """The findings not shown in full, as (id, location or "", message): the message can
        carry what tells them apart (a key name, a model id), so it is kept; their evidence is in
        findings.json."""
        shown = {f.id for f in self.detailed}
        return tuple((f.id, where(f), f.message) for f in self.findings if f.id not in shown)


@dataclass(frozen=True)
class Accuracy:
    """The published demo benchmark: measured on the demo project, not on the audited target."""

    assayly: str
    run_id: str
    network: bool
    expectations: int
    found: int
    false_positives: int
    decoy_hits: int


@cache
def load_accuracy() -> Accuracy:
    text = (files("assayly.reporting") / "data" / "accuracy.yaml").read_text(encoding="utf-8")
    return Accuracy(**yaml.safe_load(text))


def where(finding: Finding) -> str:
    """The first location of a finding, else of its evidence, as ``path:line`` or the path
    alone; "" when it has none."""
    places = _places(finding)
    if not places:
        return ""
    first = places[0]
    return f"{first.path}:{first.start_line}" if first.start_line else first.path


@dataclass(frozen=True)
class ReportView:
    report: Report
    profile: Profile
    totals: dict[FindingStatus, dict[Severity, int]]
    scorecard: tuple[DimensionScore, ...]
    top_fixes: tuple[FixGroup, ...]
    confirmed_fix_count: int
    review: tuple[FixGroup, ...]
    review_count: int
    roadmap: tuple[tuple[str, tuple[FixGroup, ...]], ...]
    coverage_gaps: tuple[FixGroup, ...]
    unscored: tuple[FixGroup, ...]
    register: tuple[RegisterTable, ...]
    other_classifications: tuple[OtherClassification, ...]
    appendix: tuple[Finding, ...]
    proofs: dict[str, ProofTest] = field(default_factory=dict)
    checks: tuple[CheckRow, ...] = ()
    file_types: tuple[FileTypeCount, ...] = ()  # most files first, at most FILE_TYPE_ROWS
    file_types_omitted: int = 0  # further types, not shown
    unread_code: tuple[FileTypeCount, ...] = ()  # main types of code, most files not read
    evidence: tuple[EvidenceGroup, ...] = ()  # the appendix findings, one entry per fix
    accuracy: Accuracy | None = None
    fixes: tuple[FixGroup, ...] = ()  # every confirmed fix, in the order to do them
    severities: tuple[tuple[Severity, int, int], ...] = ()  # (severity, confirmed, to review)
    code_files: int = 0  # files of code in the target, and how many of them a check opened
    code_read: int = 0
    gap_findings: int = 0  # findings that report a part of the target as not analysed

    @property
    def confirmed_count(self) -> int:
        """Confirmed findings, without those that only report a gap in coverage."""
        return sum(confirmed for _, confirmed, _ in self.severities)

    @property
    def review_finding_count(self) -> int:
        return sum(review for _, _, review in self.severities)

    @property
    def endpoint_tested(self) -> str:
        """Whether a check sent test prompts to a running system: "yes", "maybe" when it failed on
        the way, or empty, so the report never says "only files" when that may be untrue."""
        for check in self.report.run.checks:
            if check.check_id == "ai.promptfoo" and self.report.run.allow_network:
                if check.outcome in _RAN:
                    return "yes"
                if check.outcome is CheckOutcome.ERROR:
                    return "maybe"
        return ""

    @property
    def little_read(self) -> bool:
        """Checks opened less than half of the project's code files."""
        return self.code_read * 2 < self.code_files

    @property
    def not_run(self) -> tuple[CheckRow, ...]:
        return tuple(row for row in self.checks if row.result.outcome not in _RAN)

    @property
    def do_now(self) -> tuple[FixGroup, ...]:
        return tuple(g for g in self.fixes if g.urgent)[:DO_NOW]

    @property
    def do_now_omitted(self) -> int:
        return sum(g.urgent for g in self.fixes) - len(self.do_now)

    @property
    def urgent_review(self) -> tuple[FixGroup, ...]:
        """Questions that would be critical or high findings if they are real."""
        return tuple(g for g in self.review if g.severity in _URGENT)

    @property
    def manual_test(self) -> tuple[FixGroup, ...]:
        """What a person testing the running system could try first: the serious questions, then
        the serious fixes, about security and access."""
        return tuple(
            g
            for g in (*self.review, *self.fixes)
            if g.severity in _URGENT and g.dimension in _MANUAL_TEST
        )

    @property
    def register_size(self) -> int:
        return sum(len(table.rows) for table in self.register)

    @property
    def register_looked_at(self) -> int:
        """Items of the risk lists that a check looked for or a finding names."""
        return sum(
            bool(row.covered_by or row.refs) and not row.nothing_to_check
            for table in self.register
            for row in table.rows
        )

    @property
    def severity_decides(self) -> bool:
        """Whether, by the profile's weights, no short work puts a fix before a more severe one."""
        efforts = self.profile.effort_weights.values()
        weights = [self.profile.severity_weights[s] for s in sorted(Severity, key=lambda s: s.rank)]
        return all(low * max(efforts) < high * min(efforts) for low, high in pairwise(weights))

    @property
    def verdict(self) -> str:
        """The result in one or two sentences, for a reader who reads nothing else."""
        if not any(row.result.outcome in _RAN for row in self.checks):
            return "No check ran, so this report says nothing about the project."
        result = "The checks that ran reported no findings."
        if self.confirmed_count:
            count = {severity: confirmed for severity, confirmed, _ in self.severities}
            serious = [f"{count[s]} {s.value}" for s in _SEVERE_FIRST[:2] if count.get(s)]
            result = (
                f"{_plural(self.confirmed_count, 'confirmed finding')}, "
                f"{' and '.join(serious) or 'none critical or high'}. "
                f"{'It takes' if self.confirmed_count == 1 else 'They take'} "
                f"{_plural(len(self.fixes), 'fix', 'fixes')}."
            )
        elif self.review_finding_count:
            result = (
                "No confirmed finding, but "
                f"{_plural(self.review_count, 'question')} for a person to review."
            )
        if self.little_read:
            return (
                "This run says little about the project: its checks opened "
                f"{self.code_read:,} of {self.code_files:,} code files. {result}"
            )
        return result

    @property
    def undescribed_checks(self) -> tuple[str, ...]:
        """Checks that ran but recorded no rule descriptions (a run made before reports had
        them, or a check that declares none): their findings cannot be scored."""
        return tuple(
            c.check_id for c in self.report.run.checks if c.outcome in _RAN and not c.rules
        )

    @property
    def review_omitted(self) -> int:
        """Groups to review that the list does not show."""
        return self.review_count - len(self.review)

    @property
    def appendix_omitted(self) -> int:
        return len(self.report.findings) - self.gap_findings - len(self.appendix)


_SEVERE_FIRST = tuple(sorted(Severity, key=lambda s: -s.rank))


def _plural(count: int, one: str, many: str = "") -> str:
    return f"{count:,} {one if count == 1 else many or one + 's'}"


def build_view(report: Report, profile: Profile, overrides: Overrides | None = None) -> ReportView:
    """The report view; ``overrides`` must have been checked against ``profile``."""
    checks = report.run.checks
    resolver = RuleResolver(profile, checks)
    known_dimensions = {d.id for d in profile.dimensions}
    outcome = {c.check_id: c.outcome for c in checks}
    empty = {c.check_id for c in checks if no_input(c)}

    grouped: dict[tuple[str, str, FindingStatus, str], list[Finding]] = defaultdict(list)
    for finding in report.findings:
        grouped[(finding.check_id, finding.rule_id, finding.status, finding.title)].append(finding)

    groups: list[FixGroup] = []
    gap_items: dict[tuple[str, str, FindingStatus], list[Finding]] = defaultdict(list)
    incomplete: set[str] = set()
    for (check_id, rule_id, status, _title), items in grouped.items():
        rule = resolver.resolve(check_id, rule_id)
        if rule is not None and rule.coverage_gap:
            # Gaps describe coverage, not fixes: one line per rule, whatever the titles.
            gap_items[(check_id, rule_id, status)].extend(items)
            incomplete.add(check_id)
        else:
            groups.append(_group(profile, check_id, rule_id, status, items, rule, known_dimensions))
    gaps = [
        _group(profile, c, r, s, items, resolver.resolve(c, r), known_dimensions)
        for (c, r, s), items in gap_items.items()
    ]
    order = {name: i for i, name in enumerate(dict.fromkeys(r.bucket for r in profile.roadmap))}
    groups = [_with_bucket(profile, g) for g in groups]
    groups.sort(key=lambda g: (order.get(g.bucket or "", 0), *_rank(g)))
    gaps.sort(key=_rank)
    groups = _with_refs(groups, grouped)

    confirmed = [g for g in groups if g.status is FindingStatus.CONFIRMED]
    review = [g for g in groups if g.status is FindingStatus.NEEDS_REVIEW]
    buckets: dict[str, list[FixGroup]] = {rule.bucket: [] for rule in profile.roadmap}
    for group in groups:
        if group.bucket is not None:
            buckets[group.bucket].append(group)
    coverage = report.run.coverage
    types = coverage.file_types if coverage else []
    code = [t for t in types if CODE_TYPES.fullmatch(t.type)]
    code_files, code_read = sum(t.files for t in code), sum(t.read for t in code)
    proofs = {p.finding_id: p for p in report.proof_tests}
    evidence = _evidence([*confirmed, *review], grouped, proofs, profile.limits.appendix_findings)

    refs = {i: g.ref for g in (*confirmed, *review) for i in g.finding_ids}

    return ReportView(
        report=report,
        profile=profile,
        totals=_totals(report.findings),
        scorecard=tuple(
            replace(
                row,
                override=overrides.scores.get(row.dimension.id) if overrides else None,
                too_little_read=code_read * 2 < code_files
                and not row.confirmed
                and row.score is not None,
            )
            for row in (
                _score(profile, dim, groups, resolver, outcome, incomplete, empty)
                for dim in profile.dimensions
            )
        ),
        top_fixes=tuple(confirmed[: profile.limits.top_fixes]),
        confirmed_fix_count=len(confirmed),
        review=tuple(review[: profile.limits.review_items]),
        review_count=len(review),
        roadmap=tuple((name, tuple(items)) for name, items in buckets.items() if items),
        coverage_gaps=tuple(gaps),
        unscored=_per_rule(g for g in groups if g.unscored),
        register=tuple(
            _register(t, report, outcome, incomplete, empty, refs) for t in profile.taxonomies
        ),
        other_classifications=_others(report.findings, profile.taxonomies),
        appendix=tuple(f for group in evidence for f in group.findings),
        proofs=proofs,
        checks=_check_rows(report),
        file_types=tuple(types[:FILE_TYPE_ROWS]),
        file_types_omitted=max(0, len(types) - FILE_TYPE_ROWS),
        unread_code=_unread_code(types),
        evidence=evidence,
        accuracy=load_accuracy(),
        fixes=tuple(confirmed),
        severities=_severities(groups),
        code_files=code_files,
        code_read=code_read,
        gap_findings=sum(g.count for g in gaps),
    )


def _unread_code(types: Iterable[FileTypeCount]) -> tuple[FileTypeCount, ...]:
    """The types that make up much of the code, and of which checks read less than half."""
    code = [t for t in types if CODE_TYPES.fullmatch(t.type)]
    total = sum(t.files for t in code)
    return tuple(t for t in code if t.files * 100 >= total * UNREAD_SHARE and t.read * 2 < t.files)


_Grouped = dict[tuple[str, str, FindingStatus, str], list[Finding]]


def _findings_of(group: FixGroup, grouped: _Grouped) -> list[Finding]:
    return grouped[(group.check_id, group.rule_id, group.status, group.title)]


def _with_refs(groups: list[FixGroup], grouped: _Grouped) -> list[FixGroup]:
    """The groups in report order, numbered, each naming the others on one of its lines."""
    numbers: Counter[FindingStatus] = Counter()
    numbered = []
    for group in groups:
        numbers[group.status] += 1
        ref = f"{'F' if group.confirmed else 'R'}-{numbers[group.status]:02}"
        numbered.append(replace(group, ref=ref))
    lines = [
        {(p.path, p.start_line) for f in _findings_of(g, grouped) for p in _places(f)}
        for g in numbered
    ]
    # Without a line a place is a whole file, which says nothing about two findings in it.
    at: dict[tuple[str, int | None], dict[str, None]] = defaultdict(dict)
    for group, places in zip(numbered, lines, strict=True):
        for place in places:
            if place[1]:
                at[place][group.ref] = None
    result = []
    for group, places in zip(numbered, lines, strict=True):
        others = {ref for place in places for ref in at.get(place, ()) if ref != group.ref}
        position = sorted(others, key=lambda ref: (len(ref), ref))
        result.append(replace(group, same_place=tuple(position[:SAME_PLACE])))
    return result


def _evidence(
    groups: Iterable[FixGroup], grouped: _Grouped, proofs: dict[str, ProofTest], limit: int
) -> tuple[EvidenceGroup, ...]:
    """The findings of each group, in report order, until ``limit`` findings are shown."""
    result = []
    for group in groups:
        if limit <= 0:
            break
        every = sorted(_findings_of(group, grouped), key=_finding_order)
        items = every[:limit]
        limit -= len(items)
        # The first few, and every finding with a proof test after them.
        detailed = [f for i, f in enumerate(items) if i < GROUP_DETAILS or f.id in proofs]
        result.append(
            EvidenceGroup(
                fix=group,
                findings=tuple(items),
                detailed=tuple(detailed),
                classifications=tuple(dict.fromkeys(c for f in items for c in f.classifications)),
                proofs=tuple(
                    proofs[f.id] for f in items if f.id in proofs and proofs[f.id].fails_before_fix
                ),
                advisories=_advisories(items),
                omitted=len(every) - len(items),
            )
        )
    return tuple(result)


def _advisories(items: list[Finding]) -> tuple[Advisory, ...]:
    """The findings as published weaknesses, highest CVSS score first; none unless all are."""
    rows = []
    for finding in items:
        match = _ADVISORY.fullmatch(finding.message) if finding.check_id == "app.osv" else None
        if match is None:
            return ()
        rows.append(
            Advisory(
                finding_id=finding.id,
                id=match["id"],
                aliases=match["aliases"] or "",
                cvss=match["cvss"] or "",
                summary=match["summary"] or "",
            )
        )
    return tuple(sorted(rows, key=lambda a: -_number(a.cvss)))


def _number(text: str) -> float:
    try:
        return float(text)
    except ValueError:
        return 0.0


def _severities(groups: Iterable[FixGroup]) -> tuple[tuple[Severity, int, int], ...]:
    counts: dict[Severity, Counter[bool]] = defaultdict(Counter)
    for group in groups:
        for severity, count in group.severities:
            counts[severity][group.confirmed] += count
    return tuple((s, counts[s][True], counts[s][False]) for s in _SEVERE_FIRST if s in counts)


def _check_rows(report: Report) -> tuple[CheckRow, ...]:
    counts: dict[str, Counter[FindingStatus]] = defaultdict(Counter)
    for finding in report.findings:
        counts[finding.check_id][finding.status] += 1
    return tuple(
        CheckRow(
            result=check,
            label=_label(check),
            confirmed=counts[check.check_id][FindingStatus.CONFIRMED],
            review=counts[check.check_id][FindingStatus.NEEDS_REVIEW],
        )
        for check in report.run.checks
    )


def _label(check: CheckResult) -> str:
    if no_input(check):
        return "nothing to check"
    return "found issues" if check.outcome is CheckOutcome.FAILED else check.outcome.value


def _group(
    profile: Profile,
    check_id: str,
    rule_id: str,
    status: FindingStatus,
    items: list[Finding],
    rule: RuleInfo | None,
    known_dimensions: set[str],
) -> FixGroup:
    # The most severe finding speaks for the group: one rule may word its findings differently.
    lead = max(items, key=lambda f: f.severity.rank)
    severity = lead.severity
    effort = (rule.effort if rule else None) or profile.default_effort
    dimension = rule.dimension if rule else None
    unscored = rule is None or dimension is None or dimension not in known_dimensions
    places = _locations(items)
    limit = profile.limits.locations_per_fix
    return FixGroup(
        check_id=check_id,
        rule_id=rule_id,
        status=status,
        title=lead.title,
        severity=severity,
        effort=effort,
        dimension=None if unscored else dimension,
        unscored=unscored,
        count=len(items),
        severities=tuple(
            sorted(Counter(f.severity for f in items).items(), key=lambda kv: -kv[0].rank)
        ),
        locations=tuple(places[:limit]),
        more_locations=max(0, len(places) - limit),
        remediation=lead.remediation or next((f.remediation for f in items if f.remediation), None),
        finding_ids=tuple(f.id for f in items),
        priority=profile.severity_weights[severity] * profile.effort_weights[effort],
        why=rule.why if rule else None,
        credential=rule is not None and rule.credential,
    )


def _places(finding: Finding) -> list[Location]:
    return finding.locations or [e.location for e in finding.evidence if e.location]


def _locations(items: list[Finding]) -> list[str]:
    seen: set[tuple[str, int]] = set()
    for finding in items:
        seen.update((loc.path, loc.start_line or 0) for loc in _places(finding))
    return [f"{path}:{line}" if line else path for path, line in sorted(seen)]


def _rank(group: FixGroup) -> tuple[int, int, int, str, str, str]:
    # The title last, so groups of one rule are ordered the same whatever the finding order.
    return (
        -group.priority,
        -group.severity.rank,
        -group.count,
        group.check_id,
        group.rule_id,
        group.title,
    )


def _per_rule(groups: Iterable[FixGroup]) -> tuple[FixGroup, ...]:
    """One entry per check, rule and status, with the counts of its groups added up."""
    merged: dict[tuple[str, str, FindingStatus], FixGroup] = {}
    for group in groups:
        key = (group.check_id, group.rule_id, group.status)
        if key in merged:
            merged[key] = replace(merged[key], count=merged[key].count + group.count)
        else:
            merged[key] = group
    return tuple(merged.values())


def _with_bucket(profile: Profile, group: FixGroup) -> FixGroup:
    for rule in profile.roadmap:
        if (
            (rule.status is None or group.status in rule.status)
            and (rule.severity is None or group.severity in rule.severity)
            and (rule.effort is None or group.effort in rule.effort)
            and (rule.credential is None or group.credential is rule.credential)
        ):
            return replace(group, bucket=rule.bucket)
    return group


def _score(
    profile: Profile,
    dimension: Dimension,
    groups: list[FixGroup],
    resolver: RuleResolver,
    outcome: dict[str, CheckOutcome],
    incomplete: set[str],
    empty: set[str],
) -> DimensionScore:
    mine = [g for g in groups if g.dimension == dimension.id]
    feeding = {c for c in outcome if dimension.id in resolver.dimensions_of(c)}
    feeding |= {g.check_id for g in mine}
    ran = sorted(c for c in feeding if outcome.get(c) in _RAN)
    counts: Counter[Severity] = Counter()
    for group in mine:
        if group.status is FindingStatus.CONFIRMED:
            counts.update(dict(group.severities))  # each finding at its own severity
    review = sum(g.count for g in mine if g.status is FindingStatus.NEEDS_REVIEW)
    worst = max(counts, key=lambda s: s.rank) if counts else None
    score: int | None = None
    if ran:
        scoring = profile.scoring
        score = scoring.max_score
        for severity in counts:
            score = min(score, scoring.caps.get(severity, scoring.max_score))
        floor = scoring.floor
        if floor and counts[floor.severity] >= floor.count:
            score = min(score, floor.score)
        if review:
            score = min(score, scoring.review_cap)
    return DimensionScore(
        dimension=dimension,
        score=score,
        confirmed=sum(counts.values()),
        review=review,
        worst=worst,
        checks_ran=tuple(ran),
        checks_not_ran=tuple(sorted(feeding - set(ran))),
        incomplete=tuple(sorted(c for c in incomplete if c in feeding)),
        nothing_to_check=bool(ran) and set(ran) <= empty and not mine,
        no_input=tuple(c for c in ran if c in empty),
    )


def _register(
    taxonomy: Taxonomy,
    report: Report,
    outcome: dict[str, CheckOutcome],
    incomplete: set[str],
    empty: set[str],
    refs: dict[str, str],
) -> RegisterTable:
    found: dict[str, Counter[FindingStatus]] = defaultdict(Counter)
    named: dict[str, set[str]] = defaultdict(set)
    for finding in report.findings:
        for c in finding.classifications:
            if (c.taxonomy, c.taxonomy_version) == (taxonomy.name, taxonomy.version):
                found[c.id][finding.status] += 1
                if finding.id in refs:
                    named[c.id].add(refs[finding.id])
    covering: dict[str, set[str]] = defaultdict(set)
    for check in report.run.checks:
        for c in check.covers:
            if (c.taxonomy, c.taxonomy_version) == (taxonomy.name, taxonomy.version):
                covering[c.id].add(check.check_id)
    rows = tuple(
        RegisterRow(
            item=item,
            confirmed=found[item.id][FindingStatus.CONFIRMED],
            review=found[item.id][FindingStatus.NEEDS_REVIEW],
            covered_by=tuple(sorted(c for c in covering[item.id] if outcome[c] in _RAN)),
            not_run=tuple(sorted(c for c in covering[item.id] if outcome[c] not in _RAN)),
            incomplete=tuple(sorted(covering[item.id] & incomplete)),
            no_input=tuple(sorted(covering[item.id] & empty)),
            refs=tuple(sorted(named[item.id], key=lambda ref: (ref[0], len(ref), ref))),
        )
        for item in taxonomy.items
    )
    return RegisterTable(taxonomy=taxonomy, rows=rows)


def _others(findings: list[Finding], taxonomies: list[Taxonomy]) -> tuple[OtherClassification, ...]:
    registered = {(t.name, t.version) for t in taxonomies}
    counts: dict[Classification, Counter[FindingStatus]] = defaultdict(Counter)
    for finding in findings:
        for c in finding.classifications:
            if (c.taxonomy, c.taxonomy_version) not in registered:
                counts[c][finding.status] += 1
    return tuple(
        OtherClassification(
            classification=c,
            confirmed=n[FindingStatus.CONFIRMED],
            review=n[FindingStatus.NEEDS_REVIEW],
        )
        for c, n in sorted(
            counts.items(), key=lambda kv: (kv[0].taxonomy, kv[0].taxonomy_version, kv[0].id)
        )
    )


def _totals(findings: list[Finding]) -> dict[FindingStatus, dict[Severity, int]]:
    totals = {status: dict.fromkeys(Severity, 0) for status in FindingStatus}
    for finding in findings:
        totals[finding.status][finding.severity] += 1
    return totals


def _finding_order(finding: Finding) -> tuple[int, int, str, int, str]:
    check, _, number = finding.id.rpartition("/")
    return (
        0 if finding.status is FindingStatus.CONFIRMED else 1,
        -finding.severity.rank,
        check,
        int(number) if number.isascii() and number.isdigit() and len(number) < 19 else 0,
        finding.id,
    )
