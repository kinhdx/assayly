"""Human report: scoring, grouping, roadmap, register, escaping, profile overrides, bounds."""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from assayly.checks import Check, check_attribute_problem, discover_checks
from assayly.models import (
    AuditRun,
    CheckOutcome,
    CheckResult,
    Classification,
    Coverage,
    Evidence,
    FileTypeCount,
    Finding,
    FindingStatus,
    Location,
    Project,
    ProofTest,
    Report,
    RuleInfo,
    Severity,
    Target,
    ToolInfo,
)
from assayly.reporting import (
    HtmlReporter,
    MarkdownReporter,
    Overrides,
    ProfileError,
    TemplateReporter,
    build_view,
    load_overrides,
    load_profile,
)
from assayly.reporting.overrides import ScoreOverride
from assayly.reporting.render import md_escape
from assayly.reporting.view import load_accuracy
from assayly.taxonomies import AGENTIC_TOP10, LLM_TOP10, asi, llm

GOLDEN = Path(__file__).parent / "golden" / "report-app.md"
TOOL = ToolInfo(name="assayly", version="0.0.0")
BANNED = re.compile(r"\b(pentest\w*|certified|certification|compliant|compliance|secure)\b", re.I)

# Every rule id the shipped checks emit today, with its check; dynamic ids by an example.
SHIPPED_RULES = {
    "app.gitleaks": ["secret/suppressed-by-target", "secret/aws-access-token"],
    "app.osv": ["vulnerable-dependency"],
    "app.deps-exist": [
        "manifest-not-readable",
        "folder-not-readable",
        "dependency-not-in-registry",
    ],
    "app.supabase-rls": ["supabase-table-without-rls", "supabase-policy-allows-all-rows"],
    "app.project-hygiene": [
        "project-files-unreadable",
        "runtime-end-of-life",
        "manifest-without-lockfile",
        "no-test-suite",
    ],
    "app.test-isolation": ["test-files-unreadable", "destructive-test-on-shared-settings"],
    "app.semgrep": [
        "semgrep-files-not-analysed",
        "client-exposed-secret",
        "client-exposed-token",
        "service-role-key-in-client-code",
        "cors-wildcard-origin",
        "cors-credentials-any-origin",
        "cors-config-rewritten",
        "missing-security-headers",
        "missing-csrf-protection",
        "sql-built-from-strings",
        "missing-rate-limit",
        "missing-authorization",
    ],
    "ai.automations": [
        "automation-schedule-unreadable",
        "automation-frequent-schedule",
        "automation-frontier-model-frequent",
        "automation-model-unknown",
        "automation-overlap",
        "automation-overlap-incomplete",
        "automation-config-unreadable",
    ],
    "ai.eval-gaps": [
        "eval/no-evals",
        "eval/evals-not-in-ci",
        "eval/no-prompt-versioning",
        "eval/no-golden-dataset",
        "eval/scan-incomplete",
    ],
    "ai.mcp-config": [
        "mcp-literal-credential",
        "mcp-unpinned-package",
        "mcp-plain-http",
        "mcp-confirmations-skipped",
        "mcp-command-on-load",
        "mcp-code-execution",
        "mcp-archived-package",
        "mcp-toxic-flow",
        "mcp-config-unreadable",
    ],
    "ai.promptfoo": [
        "promptfoo/temporary-files-left",
        "promptfoo/identical-replies",
        "prompt-injection/system-prompt-leak",
        "prompt-injection/redteam/harmful",
    ],
}


def _finding(
    check_id: str,
    rule_id: str,
    severity: Severity = Severity.HIGH,
    *,
    n: int = 1,
    confirmed: bool = True,
    path: str = "src/app.py",
    title: str | None = None,
    classifications: list[Classification] | None = None,
    snippet: str | None = None,
) -> Finding:
    where = Location(path=path, start_line=n)
    evidence = (
        [
            Evidence(
                tenant_id="t",
                run_id="r",
                description=f"{rule_id} matched",
                location=where,
                snippet=snippet,
            )
        ]
        if confirmed
        else []
    )
    return Finding(
        tenant_id="t",
        run_id="r",
        id=f"{check_id}/{n}",
        check_id=check_id,
        rule_id=rule_id,
        title=title or f"Title of {rule_id}",
        message=f"Message of {rule_id}.",
        severity=severity,
        status=FindingStatus.CONFIRMED if confirmed else FindingStatus.NEEDS_REVIEW,
        tool=TOOL,
        locations=[where],
        evidence=evidence,
        classifications=classifications or [],
        remediation=f"Fix {rule_id}.",
    )


def _check(
    check_id: str,
    outcome: CheckOutcome = CheckOutcome.FAILED,
    rules: list[RuleInfo] | None = None,
    covers: list[Classification] | None = None,
) -> CheckResult:
    return CheckResult(check_id=check_id, outcome=outcome, rules=rules or [], covers=covers or [])


def _report(checks: list[CheckResult], findings: list[Finding], **extra: object) -> Report:
    at = datetime(2026, 12, 2, 8, 0, tzinfo=UTC)
    run = AuditRun(
        tenant_id="t",
        run_id="r",
        project=Project(tenant_id="t", name="demo"),
        target=Target(tenant_id="t", name="shop"),
        assayly_version="0.0.0",
        started_at=at,
        finished_at=at,
        allow_network=False,
        checks=checks,
        notes=[],
    )
    return Report(tenant_id="t", run_id="r", run=run, findings=findings, **extra)  # type: ignore[arg-type]


SEC = RuleInfo(match="x-*", dimension="security", effort="S")
GAP = RuleInfo(match="x-gap", coverage_gap=True)


def _score(report: Report, dimension: str = "security") -> object:
    view = build_view(report, load_profile())
    return next(row for row in view.scorecard if row.dimension.id == dimension)


# Rule metadata of the shipped checks


def test_every_shipped_rule_maps_to_a_known_dimension_or_is_a_declared_gap() -> None:
    checks = discover_checks().checks
    assert set(SHIPPED_RULES) <= set(checks)
    profile = load_profile()
    dimensions = {d.id for d in profile.dimensions}
    report = _report([_check(c, rules=list(checks[c].report_rules)) for c in SHIPPED_RULES], [])
    view_resolver = build_view(report, profile)  # builds without error
    assert view_resolver.unscored == ()
    from assayly.reporting.view import RuleResolver

    resolver = RuleResolver(profile, report.run.checks)
    for check_id, rule_ids in SHIPPED_RULES.items():
        for rule_id in rule_ids:
            rule = resolver.resolve(check_id, rule_id)
            assert rule is not None, (check_id, rule_id)
            assert rule.coverage_gap or rule.dimension is None or rule.dimension in dimensions
            assert rule.coverage_gap or rule.effort is not None, (check_id, rule_id)


def test_shipped_covers_name_items_of_the_shipped_taxonomies() -> None:
    profile = load_profile()
    known = {(t.name, t.version, i.id) for t in profile.taxonomies for i in t.items}
    names = {(t.name, t.version) for t in profile.taxonomies}
    assert {LLM_TOP10, AGENTIC_TOP10} <= names
    for check in discover_checks().checks.values():
        for c in check.report_covers:
            if (c.taxonomy, c.taxonomy_version) in names:
                assert (c.taxonomy, c.taxonomy_version, c.id) in known
    assert (llm(1).taxonomy, llm(1).taxonomy_version, llm(1).id) in known
    assert (asi(10).taxonomy, asi(10).taxonomy_version, asi(10).id) in known


def test_check_attribute_problem_rejects_bad_rules_and_covers() -> None:
    class Bad(Check):
        id = "test.bad"
        title = "bad"
        report_rules = ("not a RuleInfo",)  # type: ignore[assignment]

        def run(self, ctx: object) -> list[Finding]:  # type: ignore[override]
            return []

    assert "report_rules" in (check_attribute_problem(Bad()) or "")
    Bad.report_rules = ()
    Bad.report_covers = [llm(1)]  # type: ignore[assignment]
    assert "report_covers" in (check_attribute_problem(Bad()) or "")
    Bad.report_covers = ()
    Bad.reports_inputs = Bad.reads_all_types = True
    assert "not both" in (check_attribute_problem(Bad()) or "")


# Scoring


def test_dimension_without_a_check_that_ran_is_not_assessed() -> None:
    report = _report([_check("x", CheckOutcome.SKIPPED, [SEC])], [])
    row = _score(report)
    assert row.score is None and row.checks_not_ran == ("x",)
    assert all(r.score is None for r in build_view(_report([], []), load_profile()).scorecard)


def test_ran_with_nothing_found_scores_the_maximum() -> None:
    row = _score(_report([_check("x", CheckOutcome.PASSED, [SEC])], []))
    assert row.score == 5 and not row.partial and not row.nothing_to_check


def _ran(check_id: str, inputs: int | None, findings: int = 0) -> CheckResult:
    outcome = CheckOutcome.FAILED if findings else CheckOutcome.PASSED
    return CheckResult(
        check_id=check_id,
        outcome=outcome,
        rules=[SEC],
        covers=[llm(1)],
        inputs=inputs,
        finding_count=findings,
    )


@pytest.mark.parametrize(
    ("checks", "expected"),
    [
        ([_ran("x", 0)], True),
        ([_ran("x", 0), _ran("y", 0)], True),
        ([_ran("x", 0), _ran("y", 3)], False),  # one of them had files to check
        ([_ran("x", None)], False),  # unknown (an older run) is never "nothing to check"
        ([_ran("x", 0), _check("y", CheckOutcome.SKIPPED, [SEC])], True),
    ],
)
def test_a_dimension_whose_checks_found_no_file_to_check_is_not_applicable(
    checks: list[CheckResult], expected: bool
) -> None:
    row = _score(_report(checks, []))
    assert row.nothing_to_check is expected
    assert row.score == 5  # still computed: only the report shows n/a instead


def test_coverage_names_apart_the_checks_that_had_nothing_to_check() -> None:
    report = _report([_ran("x", 0), _ran("y", 3)], [])
    row = _score(report)
    assert (row.checked, row.no_input, row.nothing_to_check) == (("y",), ("x",), False)
    text = _render(report)
    assert "| Security | 5/5 | 0 | 0 |" in text
    assert re.search(r"^\| Security \| [^|]+ \| y; nothing to check: x \|$", text, re.M)


def test_a_check_with_findings_is_never_nothing_to_check() -> None:
    finding = _finding("x", "x-a", Severity.LOW)
    view = build_view(_report([_ran("x", 0, findings=1)], [finding]), load_profile())
    assert view.checks[0].label == "found issues"
    assert not next(r for r in view.scorecard if r.dimension.id == "security").nothing_to_check


def test_report_says_nothing_to_check_and_lists_files_by_type() -> None:
    coverage = Coverage(
        files=12,
        file_types=[
            FileTypeCount(type=".sql", files=9, read=0),
            FileTypeCount(type=".py", files=3, read=3, read_by=["app.semgrep", "z.check"]),
        ],
        read_all_types=["app.gitleaks"],
    )
    report = _report([_ran("x", 0)], [])
    report = report.model_copy(update={"run": report.run.model_copy(update={"coverage": coverage})})
    for reporter in (MarkdownReporter(), HtmlReporter()):
        text = _render(report, reporter)
        assert "nothing to check (x found no file to check)" in text  # risk register
        assert "nothing to check: x found no file to check" in text  # scorecard
        assert ".sql" in text and "scanned by app.gitleaks, each with its" in text
        assert "app.semgrep, z.check" in text
    md = _render(report)
    assert "| x | nothing to check | 0 | 0 | 0 |" in md
    assert "| Security | n/a | 0 | 0 |" in md
    assert "| .sql | 9 | 0 |  |" in md


@pytest.mark.parametrize(
    ("types", "named"),
    [
        ({".java": (900, 0), ".py": (100, 100)}, [".java"]),
        ({".py": (60, 30), ".sql": (40, 19)}, [".sql"]),
        ({".py": (95, 95), ".sh": (5, 0)}, []),  # a small part of the code
        ({".md": (900, 0), ".csv": (50, 0), ".py": (3, 3)}, []),  # not code
        ({}, []),
    ],
)
def test_the_scores_say_when_much_of_the_code_was_not_read(
    types: dict[str, tuple[int, int]], named: list[str]
) -> None:
    coverage = Coverage(
        files=sum(files for files, _ in types.values()),
        file_types=[FileTypeCount(type=t, files=n, read=r) for t, (n, r) in types.items()],
        read_all_types=["app.gitleaks"],
    )
    report = _report([_ran("x", 1)], [])
    report = report.model_copy(update={"run": report.run.model_copy(update={"coverage": coverage})})

    assert [t.type for t in build_view(report, load_profile()).unread_code] == named
    for reporter in (MarkdownReporter(), HtmlReporter()):
        scores = _render(report, reporter).split("What to do first")[0]
        assert ("of the code was not read." in scores) is bool(named)
        assert ("apart from the scan of all files by app.gitleaks" in scores) is bool(named)
        plain = scores.replace("<code>", "").replace("</code>", "")
        assert all(f"{t} {types[t][1]} of {types[t][0]}" in plain for t in named)


def test_every_cobol_suffix_the_secrets_check_knows_is_code() -> None:
    from assayly.packs.app._secret_values import COBOL_SUFFIXES
    from assayly.reporting.view import CODE_TYPES

    assert all(map(CODE_TYPES.fullmatch, COBOL_SUFFIXES))


def test_an_override_of_a_dimension_with_nothing_to_check_names_it_n_a() -> None:
    overrides = Overrides(scores={"security": ScoreOverride(score=3, reason="Manual review.")})
    report = _report([_ran("x", 0)], [])
    for reporter in (MarkdownReporter(overrides=overrides), HtmlReporter(overrides=overrides)):
        text = _render(report, reporter)
        assert "computed n/a" in text and "instead of n/a" in text
        assert "computed 5/5" not in text and "instead of 5/5" not in text


def test_the_register_names_a_check_that_did_not_run_next_to_one_with_nothing_to_check() -> None:
    report = _report([_ran("x", 0), _check("y", CheckOutcome.SKIPPED, [SEC], covers=[llm(1)])], [])
    for reporter in (MarkdownReporter(), HtmlReporter()):
        assert "nothing to check (x found no file to check; y did not run)" in _render(
            report, reporter
        )


def test_a_run_from_an_older_assayly_renders_as_before() -> None:
    md = _render(_report([_check("x", CheckOutcome.PASSED, [SEC])], []))
    assert "n/a" not in md.replace("n/a means", "")
    assert "| x | passed |  | 0 | 0 |" in md and "| Type | Files |" not in md


@pytest.mark.parametrize(
    ("severities", "expected"),
    [
        ([Severity.INFO], 5),
        ([Severity.LOW], 4),
        ([Severity.MEDIUM, Severity.LOW], 3),
        ([Severity.HIGH], 2),
        ([Severity.CRITICAL, Severity.LOW], 1),
        ([Severity.CRITICAL] * 3, 0),
    ],
)
def test_score_is_capped_by_the_worst_confirmed_severity(
    severities: list[Severity], expected: int
) -> None:
    findings = [_finding("x", f"x-{i}", s, n=i) for i, s in enumerate(severities, 1)]
    assert _score(_report([_check("x", rules=[SEC])], findings)).score == expected


def test_findings_to_review_cap_the_score_but_never_count_as_confirmed() -> None:
    critical_review = _finding("x", "x-a", Severity.CRITICAL, confirmed=False)
    row = _score(_report([_check("x", rules=[SEC])], [critical_review]))
    assert (row.score, row.confirmed, row.review, row.worst) == (4, 0, 1, None)


def test_coverage_gaps_and_checks_that_did_not_run_make_a_dimension_partial() -> None:
    report = _report(
        [_check("x", rules=[GAP, SEC]), _check("y", CheckOutcome.ERROR, [SEC])],
        [_finding("x", "x-gap", Severity.INFO)],
    )
    row = _score(report)
    assert row.score == 5 and row.partial
    assert (row.incomplete, row.checks_not_ran) == (("x",), ("y",))
    assert build_view(report, load_profile()).coverage_gaps[0].rule_id == "x-gap"


# Grouping, ranking, roadmap


def test_findings_of_one_rule_are_one_fix_ranked_by_severity_and_effort() -> None:
    rules = [
        RuleInfo(match="dep", dimension="security", effort="M"),
        RuleInfo(match="big", dimension="security", effort="L"),
        RuleInfo(match="quick", dimension="permissions", effort="S"),
    ]
    findings = [
        *(_finding("x", "dep", Severity.HIGH, n=i, path=f"lock{i}.json") for i in range(1, 31)),
        _finding("x", "big", Severity.CRITICAL, n=40),
        _finding("x", "quick", Severity.HIGH, n=41),
        _finding("x", "later", Severity.LOW, n=42, confirmed=False),
    ]
    view = build_view(_report([_check("x", rules=rules)], findings), load_profile())
    assert [(g.ref, g.rule_id) for g in view.top_fixes] == [
        ("F-01", "big"),
        ("F-02", "quick"),
        ("F-03", "dep"),
    ]
    dep = view.top_fixes[2]
    assert (dep.count, len(dep.locations), dep.more_locations) == (30, 5, 25)
    assert [(g.ref, g.rule_id) for g in view.review] == [("R-01", "later")]
    assert view.unscored[0].rule_id == "later"
    buckets = dict(view.roadmap)
    assert [g.rule_id for g in buckets["this week"]] == ["big"]
    assert [g.rule_id for g in buckets["30 days"]] == ["quick", "dep"]
    assert [g.rule_id for g in buckets["90 days"]] == ["later"]


def test_top_fixes_hold_only_confirmed_findings_and_respect_the_limit() -> None:
    findings = [_finding("x", f"x-{i}", Severity.MEDIUM, n=i) for i in range(1, 16)]
    findings.append(_finding("x", "x-review", Severity.CRITICAL, n=99, confirmed=False))
    view = build_view(_report([_check("x", rules=[SEC])], findings), load_profile())
    assert len(view.top_fixes) == 5 and view.confirmed_fix_count == len(view.fixes) == 15
    assert all(g.status is FindingStatus.CONFIRMED for g in view.top_fixes)


# Risk register


def test_register_tells_findings_from_no_finding_from_not_covered() -> None:
    report = _report(
        [
            _check("x", covers=[llm(1), llm(2)]),
            _check("y", CheckOutcome.SKIPPED, covers=[llm(3)]),
        ],
        [
            _finding("x", "x-a", n=1, classifications=[llm(1), asi(1)]),
            _finding("x", "x-b", n=2, confirmed=False, classifications=[llm(1)]),
            _finding(
                "x",
                "x-c",
                n=3,
                classifications=[
                    Classification(taxonomy="CWE", taxonomy_version="5.0", id="CWE-798")
                ],
            ),
        ],
    )
    view = build_view(report, load_profile())
    llm_rows = {r.item.id: r for r in view.register[0].rows}
    assert (llm_rows["LLM01:2025"].confirmed, llm_rows["LLM01:2025"].review) == (1, 1)
    assert llm_rows["LLM02:2025"].covered_by == ("x",)
    assert llm_rows["LLM03:2025"].not_run == ("y",) and not llm_rows["LLM03:2025"].covered_by
    assert len(view.register[0].rows) == 10 and len(view.register[1].rows) == 10
    assert [o.classification.id for o in view.other_classifications] == ["CWE-798"]


# Rendering


def _render(report: Report, reporter: TemplateReporter | None = None) -> str:
    return (reporter or MarkdownReporter()).render(report).decode("utf-8")


def _sample() -> Report:
    checks = [
        _check(
            "x",
            rules=[GAP, SEC, RuleInfo(match="eval-*", dimension="eval_coverage", effort="L")],
            covers=[llm(1)],
        ),
        _check("y", CheckOutcome.SKIPPED, [RuleInfo(match="*", dimension="cost")]),
    ]
    findings = [
        _finding("x", "x-secret", Severity.CRITICAL, n=1, classifications=[llm(1)], snippet="KEY"),
        _finding("x", "x-cors", Severity.MEDIUM, n=2, path="api/server.py"),
        _finding("x", "eval-missing", Severity.MEDIUM, n=3, confirmed=False),
        _finding("x", "x-gap", Severity.INFO, n=4, path="broken.py"),
    ]
    proof = ProofTest(
        tenant_id="t",
        run_id="r",
        finding_id="x/1",
        framework="unittest",
        path="proof-1-x.py",
        fails_before_fix=True,
    )
    return _report(checks, findings, proof_tests=[proof])


def test_markdown_report_matches_the_golden_file() -> None:
    rendered = _render(_sample())
    if not GOLDEN.exists():  # delete the file to regenerate it, then review and commit it
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_text(rendered, encoding="utf-8", newline="\n")
        pytest.fail(f"wrote {GOLDEN.name}; review it and run the tests again")
    assert rendered == GOLDEN.read_text(encoding="utf-8")
    assert _render(_sample()) == rendered  # deterministic


def test_report_states_scope_and_never_claims_more_than_the_checks_show() -> None:
    for report in (_sample(), _report([], [])):
        text = _render(report)
        assert not BANNED.search(text), BANNED.search(text)
        assert "no guarantee that other issues are absent" in text
        assert "it does not mean that nothing is there" in text
    assert "not assessed" in _render(_report([], []))


def test_snippets_never_reach_the_report() -> None:
    assert "KEY" not in _render(_sample())


HOSTILE = "a|b\n# h1 <script>alert(1)</script> [x](http://e.test) `code` *em* _u_ ~s~ &amp;\u2028z"


def test_hostile_values_cannot_change_the_markdown_structure() -> None:
    finding = _finding("x", "x-hostile", Severity.HIGH, path="dir|x/<b>.py", title=HOSTILE)
    text = _render(_report([_check("x", rules=[SEC])], [finding]))
    assert "<script>" not in text and "<b>" not in text
    assert "[x](" not in text and "\n# h1" not in text and "\u2028" not in text
    assert "&amp;amp;" in text
    for line in text.splitlines():
        if line.startswith("|"):  # every table row keeps its own cell count
            cells = re.split(r"(?<!\\)\|", line)
            assert len(cells) in (3 + 1, 4 + 1, 5 + 1, 6 + 1, 7 + 1, 8 + 1, 9 + 1), line


@pytest.mark.parametrize(
    "text", ["plain", "a|b", "x\\|y", "`", "<>", "[]()", "#!~*_", "R & D", "&amp; &#60;"]
)
def test_md_escape_keeps_text_readable_as_itself(text: str) -> None:
    escaped = md_escape(text)
    assert "&amp;" not in md_escape("R & D")
    assert re.sub(r"\\(.)", r"\1", escaped).replace("&amp;", "&") == text


def test_appendix_is_capped_with_a_note(tmp_path: Path) -> None:
    profile_file = tmp_path / "profile.yaml"
    profile_file.write_text("limits: {appendix_findings: 2}\n", encoding="utf-8")
    findings = [_finding("x", "x-a", Severity.LOW, n=i) for i in range(1, 6)]
    text = _render(
        _report([_check("x", rules=[SEC])], findings),
        MarkdownReporter(profile=load_profile(profile_file)),
    )
    assert "### F-01 Title of x-a (low)" in text
    assert text.count("\n- x/") == 2 and "- 3 more findings in findings.json." in text


@pytest.mark.parametrize(
    ("left_out", "review", "types", "appendix"),
    [
        (0, None, None, None),
        (1, "1 more question is in findings.json.", "1 more type", "1 more finding is in"),
        (2, "2 more questions are in findings.json.", "2 more types", "2 more findings are in"),
    ],
)
def test_what_a_report_leaves_out_is_counted_in_words_that_agree(
    tmp_path: Path, left_out: int, review: str | None, types: str | None, appendix: str | None
) -> None:
    profile_file = tmp_path / "profile.yaml"
    profile_file.write_text("limits: {appendix_findings: 1, review_items: 1}\n", encoding="utf-8")
    profile = load_profile(profile_file)
    shown = 1 + left_out
    findings = [_finding("x", f"x-{i}", n=i, confirmed=False) for i in range(1, shown + 1)]
    kinds = [FileTypeCount(type=f".t{i}", files=1, read=0) for i in range(10 + left_out)]
    report = _report([_check("x", rules=[SEC])], findings)
    coverage = Coverage(files=shown, file_types=kinds, read_all_types=[])
    report = report.model_copy(update={"run": report.run.model_copy(update={"coverage": coverage})})
    for reporter in (MarkdownReporter(profile=profile), HtmlReporter(profile=profile)):
        text = _render(report, reporter)
        for expected in (review, types, appendix):
            assert expected is None or expected in text
        assert (" more question" in text) == (" more type" in text) == bool(left_out)
        assert (" more finding" in text) == bool(left_out)
        assert f"{shown} file{'' if shown == 1 else 's'} in all" in text


def test_the_appendix_groups_a_rule_and_shows_proved_findings_in_full() -> None:
    findings = [_finding("x", "x-a", Severity.LOW, n=i) for i in range(1, 7)]
    proof = ProofTest(
        tenant_id="t",
        run_id="r",
        finding_id="x/6",
        framework="unittest",
        path="proof-6.py",
        fails_before_fix=True,
    )
    report = _report([_check("x", rules=[SEC])], findings, proof_tests=[proof])
    [group] = build_view(report, load_profile()).evidence
    assert [f.id for f in group.detailed] == ["x/1", "x/2", "x/3", "x/6"]
    assert [b[:2] for b in group.brief] == [("x/4", "src/app.py:4"), ("x/5", "src/app.py:5")]
    for reporter in (MarkdownReporter(), HtmlReporter()):
        text = _render(report, reporter)
        assert "Message of x-a." in text and "proof-6.py" in text


def test_findings_not_shown_in_full_keep_the_message_that_tells_them_apart() -> None:
    # One title, a message per finding (a model id, a key name): none may be lost.
    findings = [
        _finding("x", "x-a", Severity.LOW, n=i).model_copy(update={"message": f"Model m-{i}."})
        for i in range(1, 6)
    ]
    findings[4] = findings[4].model_copy(
        update={"locations": [Location(path="- evil.py", start_line=5)], "message": "# m-5"}
    )
    report = _report([_check("x", rules=[SEC])], findings)
    md = _render(report)
    for i in range(1, 5):
        assert f"Model m-{i}." in md
    assert "- x/4 (src/app.py:4): Model m-4." in md
    assert "- x/5 (- evil.py:5): \\# m-5" in md  # a value never starts markup
    # A finding located only through its evidence keeps that location.
    evidence_only = findings[3].model_copy(update={"locations": []})
    [group] = build_view(
        _report([_check("x", rules=[SEC])], [*findings[:3], evidence_only]), load_profile()
    ).evidence
    assert group.brief == (("x/4", "src/app.py:4", "Model m-4."),)
    html = _render(report, HtmlReporter())
    assert "Model m-4." in html and "# m-5" in html


def test_report_shows_the_measured_accuracy_of_the_demo_as_not_of_this_target() -> None:
    accuracy = load_accuracy()
    for reporter in (MarkdownReporter(), HtmlReporter()):
        text = _render(_report([], []), reporter)
        assert f"found {accuracy.found} of {accuracy.expectations} planted defects" in text
        assert "measured on the demo, not on this target" in text


# Profile: change behaviour without code


def test_profile_overrides_merge_over_the_shipped_defaults(tmp_path: Path) -> None:
    (tmp_path / "list.yaml").write_text(
        "id: internal\nname: Internal\nversion: '1'\nsource: wiki\nread: '2026-12-01'\n"
        "items: [{id: I1, title: First}]\n",
        encoding="utf-8",
    )
    profile_file = tmp_path / "profile.yaml"
    profile_file.write_text(
        "dimensions:\n"
        "  - {id: privacy, title: Privacy}\n"
        "scoring: {caps: {high: 1}}\n"
        "taxonomies: [owasp-llm-top10-2025, list.yaml]\n"
        "rules:\n"
        "  - {check: vendor.check, match: leak-*, dimension: privacy, effort: S}\n",
        encoding="utf-8",
    )
    profile = load_profile(profile_file)
    assert profile.scoring.caps[Severity.HIGH] == 1
    assert profile.scoring.caps[Severity.LOW] == 4  # merged, not replaced
    assert [t.id for t in profile.taxonomies] == ["owasp-llm-top10-2025", "internal"]
    report = _report([_check("vendor.check")], [_finding("vendor.check", "leak-pii")])
    (row,) = build_view(report, profile).scorecard
    assert (row.dimension.id, row.score) == ("privacy", 1)


def test_profile_template_directory_replaces_the_shipped_layout(tmp_path: Path) -> None:
    (tmp_path / "layouts").mkdir()
    (tmp_path / "layouts" / "report.md.j2").write_text(
        "Findings: {{ view.report.findings | length }} {{ view.report.run.target.name }}\n",
        encoding="utf-8",
    )
    (tmp_path / "profile.yaml").write_text("templates: layouts\n", encoding="utf-8")
    reporter = MarkdownReporter(profile=load_profile(tmp_path / "profile.yaml"))
    assert _render(_report([], []), reporter) == "Findings: 0 shop\n"


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("taxonomies: [no-such-list]\n", "unknown taxonomy"),
        ("scoring: {caps: {high: 9}}\n", "between 0 and max_score"),
        ("dimensions: [{id: a, title: A}, {id: a, title: B}]\n", "duplicate dimension"),
        ("[1, 2]\n", "must be a mapping"),
        ("a: [\n", "invalid YAML"),
    ],
)
def test_invalid_profiles_are_rejected(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "profile.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ProfileError, match=message):
        load_profile(path)


# Bounds


def test_view_and_render_stay_fast_on_a_large_run() -> None:
    findings = [
        _finding("x", f"x-{i % 50}", list(Severity)[i % 5], n=i, path=f"f{i % 400}.py")
        for i in range(1, 20_001)
    ]
    report = _report([_check("x", rules=[SEC])], findings)
    reporter = MarkdownReporter()
    start = time.perf_counter()
    text = _render(report, reporter)
    assert time.perf_counter() - start < 10
    assert "19,800 more findings are in findings.json." in text


MARKERS = {
    "1. notes": "1\\. notes",
    "2) z": "2\\) z",
    "- -": "\\- -",
    "+ x": "\\+ x",
    "---": "\\---",
    "===": "\\===",
    "# h": "\\# h",
    "> q": "\\> q",
    " - x": " \\- x",
    "  1. x": "  1\\. x",
    "   ---": "   \\---",
}
NOT_MARKERS = ["2026-12-02", "0.0.0", "= y", "-5", "+1", "1.5x", "a - b"]


@pytest.mark.parametrize(("text", "expected"), MARKERS.items())
def test_values_that_would_open_a_block_are_neutralised(text: str, expected: str) -> None:
    assert md_escape(text) == expected


@pytest.mark.parametrize("text", NOT_MARKERS)
def test_text_that_opens_no_block_is_left_as_is(text: str) -> None:
    assert md_escape(text) == text


def test_values_never_start_a_line_in_the_shipped_template() -> None:
    finding = _finding("x", "x-a", Severity.HIGH, title="1. notes")
    finding = finding.model_copy(update={"message": "- -"})
    rendered = _render(_report([_check("x", rules=[SEC])], [finding]))
    assert "- x/1: \\- -" in rendered and "**F-01 1\\. notes**" in rendered


def test_a_profile_override_moves_coverage_with_the_rule(tmp_path: Path) -> None:
    profile_file = tmp_path / "profile.yaml"
    profile_file.write_text(
        "rules: [{check: x, match: 'eval-*', dimension: governance, effort: M}]\n",
        encoding="utf-8",
    )
    profile = load_profile(profile_file)
    rules = [RuleInfo(match="eval-*", dimension="eval_coverage", effort="L")]
    report = _report([_check("x", CheckOutcome.PASSED, rules)], [])
    rows = {r.dimension.id: r for r in build_view(report, profile).scorecard}
    assert rows["eval_coverage"].score is None
    assert rows["governance"].score == 5


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("roadmap: [{bucket: soon, severity: [high]}]\n", "catch-all"),
        ("templates: missing-dir\n", "templates directory not found"),
    ],
)
def test_profiles_that_would_drop_fixes_or_layouts_are_rejected(
    tmp_path: Path, content: str, message: str
) -> None:
    path = tmp_path / "profile.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ProfileError, match=message):
        load_profile(path)


def test_scope_says_whether_the_network_was_used() -> None:
    offline = _render(_report([], []))
    assert "Network access was not allowed" in offline
    online = _render(
        _report([], []).model_copy(
            update={"run": _report([], []).run.model_copy(update={"allow_network": True})}
        )
    )
    assert "Network access was allowed" in online


def test_each_title_of_a_rule_is_its_own_fix() -> None:
    findings = [
        _finding(
            "x", "x-dep", Severity.CRITICAL, n=1, title="Vulnerable dependency minimist 1.2.5"
        ),
        _finding("x", "x-dep", Severity.HIGH, n=2, title="Vulnerable dependency lodash 4.17.15"),
        _finding("x", "x-dep", Severity.HIGH, n=3, title="Vulnerable dependency lodash 4.17.15"),
        _finding("x", "x-dep", Severity.LOW, n=10, title="Vulnerable dependency lodash 4.17.15"),
    ]
    groups = build_view(_report([_check("x", rules=[SEC])], findings), load_profile()).top_fixes
    assert [(g.title, g.count) for g in groups] == [
        ("Vulnerable dependency minimist 1.2.5", 1),
        ("Vulnerable dependency lodash 4.17.15", 3),
    ]
    lodash = groups[1]
    assert lodash.severity is Severity.HIGH
    assert lodash.locations == ("src/app.py:2", "src/app.py:3", "src/app.py:10")


@pytest.mark.parametrize(
    ("text", "md", "html"),
    [
        (
            "Remove `trust`, or limit it with `includeTools`.",
            "Remove `trust`, or limit it with `includeTools`.",
            "Remove <code>trust</code>, or limit it with <code>includeTools</code>.",
        ),
        ("Set `a<b>|c`", "Set `a<b>|c`", "Set <code>a&lt;b&gt;|c</code>"),
        ("No span: `unclosed <x>", "No span: \\`unclosed \\<x\\>", "No span: `unclosed &lt;x&gt;"),
    ],
)
def test_code_spans_in_remediation_render_as_code(text: str, md: str, html: str) -> None:
    from assayly.reporting.render import code_spans, html_escape

    assert str(code_spans(text, md_escape)) == md
    assert str(code_spans(text, html_escape)) == html


def test_reports_render_remediation_code_spans() -> None:
    finding = _finding("x", "x-a").model_copy(update={"remediation": "Remove `trust`."})
    report = _report([_check("x", rules=[SEC])], [finding])
    assert "Fix: Remove `trust`." in _render(report)
    assert "<strong>Fix:</strong> Remove <code>trust</code>." in _html(report)


def test_each_finding_counts_at_its_own_severity() -> None:
    findings = [
        _finding("x", "x-a", Severity.CRITICAL, n=1),
        _finding("x", "x-a", Severity.LOW, n=2),
        _finding("x", "x-a", Severity.LOW, n=3),
    ]
    row = _score(_report([_check("x", rules=[SEC])], findings))
    assert (row.score, row.confirmed, row.worst) == (1, 3, Severity.CRITICAL)


def test_register_marks_items_of_an_incomplete_check() -> None:
    report = _report(
        [_check("x", rules=[GAP], covers=[llm(2)])], [_finding("x", "x-gap", Severity.INFO)]
    )
    row = build_view(report, load_profile()).register[0].rows[1]
    assert row.incomplete == ("x",)
    assert "| LLM02:2025 | Sensitive Information Disclosure | not fully analysed" in _render(report)


@pytest.mark.parametrize("pattern", ["foo*bar", "**", "a**", ""])
def test_rule_patterns_allow_a_star_only_at_the_end(pattern: str) -> None:
    with pytest.raises(ValueError, match="match"):
        RuleInfo(match=pattern)


def test_rules_mapped_to_no_dimension_are_listed_as_not_scored() -> None:
    rule = RuleInfo(match="x-housekeeping", effort="S")
    report = _report([_check("x", rules=[rule])], [_finding("x", "x-housekeeping", n=1)])
    assert [g.rule_id for g in build_view(report, load_profile()).unscored] == ["x-housekeeping"]


# HTML report and assessor overrides

HTML_GOLDEN = Path(__file__).parent / "golden" / "report-app.html"


def _html(report: Report, reporter: TemplateReporter | None = None) -> str:
    return (reporter or HtmlReporter()).render(report).decode("utf-8")


def test_html_report_matches_the_golden_file() -> None:
    rendered = _html(_sample())
    if not HTML_GOLDEN.exists():  # delete the file to regenerate it, then review and commit it
        HTML_GOLDEN.write_text(rendered, encoding="utf-8", newline="\n")
        pytest.fail(f"wrote {HTML_GOLDEN.name}; review it and run the tests again")
    assert rendered == HTML_GOLDEN.read_text(encoding="utf-8")
    assert _html(_sample()) == rendered


def test_html_report_loads_nothing_and_claims_nothing() -> None:
    for report in (_sample(), _report([], [])):
        text = _html(report)
        assert not re.search(
            r"(?i)<script|<link|<img|<iframe|\bsrc=|\bhref=\"(?!#)|url\(|@import", text
        )
        assert "default-src 'none'" in text
        assert not BANNED.search(text), BANNED.search(text)
        assert "KEY" not in text  # no snippets


def test_hostile_values_are_escaped_in_html() -> None:
    hostile = "<img src=x onerror=alert(1)> \"quoted\" 'single' & </td></table>"
    finding = _finding("x", "x-hostile", Severity.HIGH, path="dir/<b>.py", title=hostile)
    finding = finding.model_copy(update={"message": hostile, "remediation": hostile})
    report = _report([_check("x", rules=[SEC])], [finding])
    report = report.model_copy(update={"run": report.run.model_copy(update={"notes": [hostile]})})
    text = _html(report)
    assert "<img" not in text and "</td></table>" not in text and "<b>" not in text
    assert "&lt;img src=x onerror=alert(1)&gt;" in text
    assert "&#34;quoted&#34;" in text and "&#39;single&#39;" in text and "&amp; " in text


def _overrides(text: str, tmp_path: Path) -> Overrides:
    path = tmp_path / "overrides.yaml"
    path.write_text(text, encoding="utf-8")
    return load_overrides(path, load_profile())


def test_assessor_overrides_lead_the_scorecard_and_keep_the_computed_score(
    tmp_path: Path,
) -> None:
    overrides = _overrides(
        "scores:\n"
        "  security: {score: 3, reason: Key rotated during the engagement.}\n"
        "  governance: {score: 2, reason: 'No change approval <for> prompts.'}\n",
        tmp_path,
    )
    report = _sample()
    rows = {r.dimension.id: r for r in build_view(report, load_profile(), overrides).scorecard}
    assert (rows["security"].score, rows["security"].final) == (1, 3)
    assert (rows["governance"].score, rows["governance"].final) == (None, 2)
    md = MarkdownReporter(overrides=overrides).render(report).decode("utf-8")
    assert "| Security | 3/5 (assessor; computed 1/5)" in md
    assert "- Governance: 2/5 instead of not assessed. No change approval \\<for\\> prompts." in md
    html = HtmlReporter(overrides=overrides).render(report).decode("utf-8")
    assert "assessor; computed 1/5" in html and "No change approval &lt;for&gt; prompts." in html


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("scores: {privacy: {score: 1, reason: x}}\n", "unknown dimension"),
        ("scores: {security: {score: 9, reason: x}}\n", "above 5"),
        ("scores: {security: {score: 2, reason: '  '}}\n", "reason must not be blank"),
        ("scores: {security: {score: 2}}\n", "reason"),
        ("scores: [\n", "invalid YAML"),
    ],
)
def test_invalid_overrides_are_rejected(tmp_path: Path, content: str, message: str) -> None:
    with pytest.raises(ProfileError, match=message):
        _overrides(content, tmp_path)


def test_checks_that_recorded_no_rule_descriptions_are_named() -> None:
    report = _report([_check("old.check"), _check("x", rules=[SEC])], [])
    assert build_view(report, load_profile()).undescribed_checks == ("old.check",)
    for text in (_render(report), _html(report)):
        assert "recorded no report metadata" in text and "old.check" in text


@pytest.mark.parametrize("number", ["\u00b2", "9" * 5000])
def test_unusual_finding_ids_do_not_break_the_appendix(number: str) -> None:
    finding = _finding("x", "x-a").model_copy(update={"id": f"x/{number}"})
    assert "x-a" in _render(_report([_check("x", rules=[SEC])], [finding]))


def test_unchecked_overrides_are_rejected_by_the_reporter() -> None:

    overrides = Overrides(scores={"nope": ScoreOverride(score=1, reason="r")})
    with pytest.raises(ProfileError, match="unknown dimension"):
        MarkdownReporter(overrides=overrides)


@pytest.mark.parametrize("score", ["'3'", "3.0", "true"])
def test_override_scores_must_be_integers(tmp_path: Path, score: str) -> None:
    with pytest.raises(ProfileError, match="score"):
        _overrides(f"scores: {{security: {{score: {score}, reason: r}}}}\n", tmp_path)


def test_validation_errors_do_not_echo_input_values(tmp_path: Path) -> None:
    with pytest.raises(ProfileError) as caught:
        _overrides("scores: {security: {score: 1, reason: r, token: hunter2-value}}\n", tmp_path)
    assert "hunter2-value" not in str(caught.value)


@pytest.mark.parametrize(
    ("text", "expected"), [("    code", " code"), ("\tx", " x"), ("  - y", "  \\- y")]
)
def test_leading_blanks_cannot_open_a_code_block(text: str, expected: str) -> None:
    assert md_escape(text) == expected


@pytest.mark.parametrize("content", ["false\n", "0\n", "[]\n"])
def test_overrides_that_are_not_a_mapping_are_rejected(tmp_path: Path, content: str) -> None:
    with pytest.raises(ProfileError):
        _overrides(content, tmp_path)


def test_no_top_fixes_selected_is_not_reported_as_no_finding(tmp_path: Path) -> None:
    profile_file = tmp_path / "profile.yaml"
    profile_file.write_text("limits: {top_fixes: 0}\n", encoding="utf-8")
    profile = load_profile(profile_file)
    for reporter in (MarkdownReporter(profile), HtmlReporter(profile)):
        text = reporter.render(_sample()).decode("utf-8")
        assert "No top fixes selected" in text and "No confirmed finding." not in text


def test_not_scored_lists_each_rule_once_with_its_total() -> None:
    findings = [
        _finding("x", "y-dep", n=1, title="Vulnerable dependency a 1.0"),
        _finding("x", "y-dep", n=2, title="Vulnerable dependency b 2.0"),
        _finding("x", "y-dep", n=3, title="Vulnerable dependency b 2.0"),
    ]
    view = build_view(_report([_check("x")], findings), load_profile())
    assert [(g.rule_id, g.count) for g in view.unscored] == [("y-dep", 3)]
    assert len(view.top_fixes) == 2


def test_groups_of_one_rule_are_ordered_by_title_on_a_tie() -> None:
    a = _finding("x", "x-dep", n=1, title="Vulnerable dependency a 1.0")
    b = _finding("x", "x-dep", n=2, title="Vulnerable dependency b 1.0")
    titles = [
        [
            g.title
            for g in build_view(
                _report([_check("x", rules=[SEC])], order), load_profile()
            ).top_fixes
        ]
        for order in ([a, b], [b, a])
    ]
    assert titles[0] == titles[1] == ["Vulnerable dependency a 1.0", "Vulnerable dependency b 1.0"]


def test_coverage_gaps_stay_one_line_per_rule() -> None:
    findings = [
        _finding(
            "x", "x-gap", Severity.INFO, n=i, path=f"m{i}/package.json", title=f"m{i} unreadable"
        )
        for i in range(1, 4)
    ]
    (gap,) = build_view(
        _report([_check("x", rules=[GAP, SEC])], findings), load_profile()
    ).coverage_gaps
    assert gap.count == 3


def test_code_spans_are_not_rendered_for_an_unknown_format() -> None:
    from assayly.reporting.render import code_spans, html_escape

    def wrapped(text: str) -> str:
        return html_escape(text)

    rendered = str(code_spans("Use `<img src=x onerror=alert(1)>`", wrapped))
    assert "<img" not in rendered and "<code>" not in rendered


@pytest.mark.parametrize(
    "damage",
    [
        "evidence",
        "inventory",
        "project",
        "target",
        "proof-of-review",
        "proof-of-missing",
        "duplicate-proof",
        "duplicate-finding",
        "proof-tenant",
        "proof-run",
    ],
)
def test_ownership_problems_are_found(damage: str) -> None:
    from assayly.models import AutomationInventory
    from assayly.reporting import ownership_problem

    good = _finding("x", "x-a", n=1)
    review = _finding("x", "x-b", n=2, confirmed=False)
    proof = ProofTest(
        tenant_id="t", run_id="r", finding_id="x/1", framework="unittest", path="p.py"
    )
    report = _report([_check("x")], [good, review], proof_tests=[proof])
    assert ownership_problem(report) is None
    run = report.run
    if damage == "evidence":
        bad = good.model_copy(
            update={"evidence": [good.evidence[0].model_copy(update={"run_id": "other"})]}
        )
        report = report.model_copy(update={"findings": [bad, review]})
    elif damage == "inventory":
        inventory = AutomationInventory(
            tenant_id="t", run_id="other", check_id="x", pricing_version="1"
        )
        report = report.model_copy(update={"inventories": [inventory]})
    elif damage in ("project", "target"):
        part = getattr(run, damage).model_copy(update={"tenant_id": "other"})
        report = report.model_copy(update={"run": run.model_copy(update={damage: part})})
    elif damage == "proof-of-review":
        report = report.model_copy(
            update={"proof_tests": [proof.model_copy(update={"finding_id": "x/2"})]}
        )
    elif damage == "proof-of-missing":
        report = report.model_copy(
            update={"proof_tests": [proof.model_copy(update={"finding_id": "x/9"})]}
        )
    elif damage in ("proof-tenant", "proof-run"):
        field = "tenant_id" if damage == "proof-tenant" else "run_id"
        report = report.model_copy(
            update={"proof_tests": [proof.model_copy(update={field: "other"})]}
        )
    elif damage == "duplicate-proof":
        report = report.model_copy(update={"proof_tests": [proof, proof]})
    else:
        report = report.model_copy(update={"findings": [good, good]})
    assert ownership_problem(report)


# Order, references and the first page


def _with_code(report: Report, files: int, read: int) -> Report:
    types = [FileTypeCount(type=".py", files=files, read=read)]
    coverage = Coverage(files=files, file_types=types, read_all_types=[])
    return report.model_copy(update={"run": report.run.model_copy(update={"coverage": coverage})})


CREDENTIAL = RuleInfo(match="x-key", dimension="security", effort="M", credential=True, why="Why.")


def test_credentials_come_first_then_the_most_severe_and_serious_questions_do_not_wait() -> None:
    findings = [
        _finding("x", "x-quick", Severity.HIGH, n=1),
        _finding("x", "x-worst", Severity.CRITICAL, n=2),
        _finding("x", "x-key", Severity.HIGH, n=3),
        _finding("x", "x-key", Severity.MEDIUM, n=4, title="A password of a local service"),
        _finding("x", "x-maybe", Severity.HIGH, n=5, confirmed=False),
        _finding("x", "x-minor", Severity.LOW, n=6, confirmed=False),
    ]
    view = build_view(_report([_check("x", rules=[CREDENTIAL, SEC])], findings), load_profile())

    assert [(g.ref, g.rule_id, g.bucket) for g in (*view.fixes, *view.review)] == [
        ("F-01", "x-key", "today"),
        ("F-02", "x-worst", "this week"),
        ("F-03", "x-quick", "30 days"),
        ("F-04", "x-key", "60 days"),
        ("R-01", "x-maybe", "30 days"),
        ("R-02", "x-minor", "90 days"),
    ]
    assert [g.ref for g in view.do_now] == ["F-01", "F-02"]
    assert [g.ref for g in view.urgent_review] == ["R-01"]
    assert [g.ref for g in view.manual_test] == ["R-01", "F-01", "F-02", "F-03"]


def test_findings_on_one_line_name_each_other() -> None:
    findings = [
        _finding("x", "x-a", n=7),
        _finding("x", "x-b", n=8).model_copy(
            update={"locations": [Location(path="src/app.py", start_line=7)]}
        ),
        _finding("x", "x-c", n=9),
        # Two findings on whole files say nothing about each other.
        _finding("x", "x-d", n=10).model_copy(update={"locations": [Location(path="a.py")]}),
        _finding("x", "x-e", n=11).model_copy(update={"locations": [Location(path="a.py")]}),
    ]
    report = _report([_check("x", rules=[SEC])], findings)
    fixes = build_view(report, load_profile()).fixes

    assert [g.same_place for g in fixes] == [("F-02",), ("F-01",), (), (), ()]
    assert "(same place as F-02)" in _render(report)
    assert 'same place as <a href="#F-02">F-02</a>' in _html(report)


def test_every_link_of_the_html_report_leads_somewhere() -> None:
    findings = [_finding("x", f"x-{i:03}", Severity.LOW, n=i) for i in range(1, 260)]
    for report in (_sample(), _report([], []), _report([_check("x", rules=[SEC])], findings)):
        text = _html(report)
        targets = re.findall(r'\bid="([^"]+)"', text)
        assert len(targets) == len(set(targets))
        assert set(re.findall(r'href="#([^"]+)"', text)) <= set(targets)


@pytest.mark.parametrize(
    ("severities", "review", "expected"),
    [
        ([], 0, "The checks that ran reported no findings."),
        ([], 2, "No confirmed finding, but 2 questions for a person to review."),
        ([Severity.LOW], 0, "1 confirmed finding, none critical or high. It takes 1 fix."),
        (
            [Severity.CRITICAL, Severity.HIGH, Severity.LOW],
            1,
            "3 confirmed findings, 1 critical and 1 high. They take 3 fixes.",
        ),
    ],
)
def test_the_verdict_sums_up_the_run(
    severities: list[Severity], review: int, expected: str
) -> None:
    findings = [_finding("x", f"x-{i}", s, n=i) for i, s in enumerate(severities, 1)]
    findings += [_finding("x", f"x-r{i}", n=50 + i, confirmed=False) for i in range(review)]
    findings.append(_finding("x", "x-gap", Severity.INFO, n=90))  # a gap is not a finding to fix
    report = _report([_check("x", rules=[GAP, SEC])], findings)

    assert build_view(report, load_profile()).verdict == expected
    little = build_view(_with_code(report, 1500, 20), load_profile()).verdict
    assert little == (
        "This run says little about the project: its checks opened 20 of 1,500 code files. "
        + expected
    )


def test_a_run_without_checks_says_nothing_about_the_project() -> None:
    report = _report([_check("x", CheckOutcome.SKIPPED, [SEC])], [])
    assert build_view(report, load_profile()).verdict.startswith("No check ran")


@pytest.mark.parametrize(("read", "withheld"), [(49, True), (50, False)])
def test_a_score_is_withheld_when_most_code_was_not_read(read: int, withheld: bool) -> None:
    clean = _with_code(_report([_ran("x", 1)], []), 100, read)
    for reporter in (MarkdownReporter(), HtmlReporter()):
        assert ("too little read" in _render(clean, reporter)) is withheld
    # A confirmed finding is a result all the same.
    found = _with_code(_report([_ran("x", 1, 1)], [_finding("x", "x-a")]), 100, read)
    assert "| Security | 2/5 |" in _render(found)


def test_a_gap_in_coverage_is_a_limit_and_not_a_finding_to_fix() -> None:
    view = build_view(_sample(), load_profile())

    assert (view.confirmed_count, view.gap_findings, view.appendix_omitted) == (2, 1, 0)
    assert "Not fully analysed by x: Title of x-gap. broken.py:4" in _render(_sample())


def test_published_weaknesses_of_a_package_are_a_table_highest_score_first() -> None:
    from assayly.reporting.view import Advisory

    def weakness(n: int, message: str) -> Finding:
        finding = _finding("app.osv", "vulnerable-dependency", n=n, title="Vulnerable p 1.0")
        return finding.model_copy(update={"message": f"p 1.0 (npm) is affected by {message}"})

    findings = [
        weakness(1, "GHSA-1, no CVSS score published; rated medium."),
        weakness(2, "GHSA-2 (also CVE-2, CVE-3), CVSS 9.8. Bad things. Very bad."),
    ]
    report = _report([_check("app.osv")], findings)
    [group] = build_view(report, load_profile()).evidence
    assert group.advisories == (
        Advisory("app.osv/2", "GHSA-2", "CVE-2, CVE-3", "9.8", "Bad things. Very bad."),
        Advisory("app.osv/1", "GHSA-1", "", "", ""),
    )
    assert "- app.osv/1: GHSA-1, no score." in _render(report)
    # A message that reads differently is shown as it is, and none is lost.
    odd = _report([_check("app.osv")], [*findings, weakness(3, "something else")])
    assert build_view(odd, load_profile()).evidence[0].advisories == ()
    assert "affected by something else" in _render(odd)


def test_every_shipped_rule_says_why_it_matters_without_claiming_too_much() -> None:
    for check in discover_checks().checks.values():
        for rule in check.report_rules:
            where = f"{check.id}: {rule.match}"
            assert (rule.why is None) is rule.coverage_gap, where
            if rule.why:
                assert not BANNED.search(rule.why) and "`" not in rule.why, where
                assert rule.why.endswith(".") and len(rule.why) < 200, where


def test_a_profile_that_maps_a_rule_elsewhere_keeps_why_it_matters(tmp_path: Path) -> None:
    profile_file = tmp_path / "profile.yaml"
    report = _report([_check("x", rules=[CREDENTIAL])], [_finding("x", "x-key")])
    for entry, expected in (
        ("", ("Why.", True)),
        (", why: Ours., credential: false", ("Ours.", False)),
    ):
        profile_file.write_text(
            f"rules: [{{match: x-key, dimension: governance, effort: S{entry}}}]\n", "utf-8"
        )
        [fix] = build_view(report, load_profile(profile_file)).fixes
        assert (fix.dimension, fix.why, fix.credential) == ("governance", *expected)


def test_a_tool_that_prints_its_own_name_is_named_once() -> None:
    from assayly.reporting.render import tool_label

    assert tool_label(ToolInfo(name="osv-scanner", version="osv-scanner version: 2.8.1")) == (
        "osv-scanner 2.8.1"
    )
    assert tool_label(ToolInfo(name="semgrep", version="1.190.0")) == "semgrep 1.190.0"


def test_a_scale_too_long_to_draw_is_written_only(tmp_path: Path) -> None:
    profile_file = tmp_path / "profile.yaml"
    profile_file.write_text("scoring: {max_score: 100, review_cap: 80}\n", encoding="utf-8")
    report = _report([_ran("x", 1)], [])
    text = _html(report, HtmlReporter(profile=load_profile(profile_file)))
    assert "100/100" in text and 'class="meter"' not in text


def test_the_method_says_how_the_profile_orders_fixes(tmp_path: Path) -> None:
    """A run keeps the profile it was made with, so the text must fit weights other than ours."""
    profile_file = tmp_path / "profile.yaml"
    profile_file.write_text(
        "severity_weights: {critical: 100, high: 50, medium: 20, low: 5, info: 0}\n", "utf-8"
    )
    findings = [_finding("x", "x-worst", Severity.CRITICAL), _finding("x", "x-big", n=2)]
    report = _report([_check("x", rules=[SEC])], findings)
    for reporter in (MarkdownReporter, HtmlReporter):
        assert "the more severe comes first" in _render(report, reporter())
        text = _render(report, reporter(profile=load_profile(profile_file)))
        assert "the more severe comes first" not in text and "weighed together" in text


def test_what_the_profile_hides_is_still_counted(tmp_path: Path) -> None:
    profile_file = tmp_path / "profile.yaml"
    profile_file.write_text(
        "limits: {top_fixes: 0, review_items: 0, locations_per_fix: 0, appendix_findings: 0}\n",
        "utf-8",
    )
    findings = [_finding("x", f"x-{i}", n=i, confirmed=False) for i in (1, 2)]
    report = _report([_check("x", rules=[SEC])], [*findings, _finding("x", "x-a", n=3)])
    for reporter in (MarkdownReporter, HtmlReporter):
        text = _render(report, reporter(profile=load_profile(profile_file)))
        assert "Nothing to review" not in text and "No findings" not in text
        assert "nothing to fix" not in text and "No top fixes selected" in text
        assert "3 findings are in findings.json." in text
        assert "2 questions are in findings.json." in text
        assert "1 place" in text


def test_a_question_without_a_location_says_so() -> None:
    finding = _finding("x", "x-a", confirmed=False).model_copy(update={"locations": []})
    report = _report([_check("x", rules=[SEC])], [finding])
    for reporter in (MarkdownReporter(), HtmlReporter()):
        assert "no file named" in _render(report, reporter)


def test_both_reports_say_why_a_finding_matters() -> None:
    findings = [_finding("x", "x-key"), _finding("x", "x-key", n=2, confirmed=False)]
    report = _report([_check("x", rules=[CREDENTIAL])], findings)
    md, html = _render(report), _html(report)
    assert "   Why.\n   Fix:" in md and md.count("- Why it matters: Why.") == 2
    assert html.count("<dt>Why it matters</dt><dd>Why.</dd>") == 2


def test_a_recorded_profile_renders_the_same_report_again(tmp_path: Path) -> None:
    from assayly.reporting import ProfileRecorder, load_profile_record

    (tmp_path / "p.yaml").write_text(
        "rules: [{match: x-key, dimension: governance, effort: S}]\n", "utf-8"
    )
    profile = load_profile(tmp_path / "p.yaml")
    report = _report([_check("x", rules=[CREDENTIAL])], [_finding("x", "x-key", Severity.HIGH)])
    record = tmp_path / "report-profile.json"
    record.write_bytes(ProfileRecorder(profile).render(report))

    again = load_profile_record(record)
    assert [g.bucket for g in build_view(report, again).fixes] == ["today"]
    assert _render(report, MarkdownReporter(profile=again)) == _render(
        report, MarkdownReporter(profile=profile)
    )


@pytest.mark.parametrize(
    ("outcome", "said"),
    [
        (CheckOutcome.PASSED, "files and test prompts to a running system"),
        (CheckOutcome.FAILED, "files and test prompts to a running system"),
        (CheckOutcome.ERROR, "files; test prompts may have reached a running system"),
        (CheckOutcome.SKIPPED, ""),
    ],
)
def test_the_report_says_when_a_running_system_was_tested(outcome: CheckOutcome, said: str) -> None:
    report = _report([_check("ai.promptfoo", outcome, [SEC]), _check("x", rules=[SEC])], [])
    report = report.model_copy(
        update={"run": report.run.model_copy(update={"allow_network": bool(said)})}
    )
    for reporter in (MarkdownReporter(), HtmlReporter()):
        text = " ".join(_render(report, reporter).split())
        assert said in text and ("test prompts to a running" in text) is ("and test" in said)
        assert ("the running system gave way to a test prompt" in text) is bool(said)
        assert ("nobody tried to exploit it." in text) is (not said)
        assert ("because nothing was exploited" in text) is (not said)
        assert ("no running system" in text) is (not said)
