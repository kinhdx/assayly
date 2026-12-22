"""The demo project and its manifest: consistent, and true for the checks that need no tool."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest
from demo_manifest import (
    MANIFEST as MANIFEST_PATH,
)
from demo_manifest import (
    build_fixed_tree,
    finding_paths,
    hits_decoy,
    load_manifest,
    matches,
    rule_matches,
)

from assayly.checks import discover_checks
from assayly.config import RunConfig
from assayly.models import CheckOutcome, FindingStatus, Report, Severity
from assayly.orchestrator import run_audit
from assayly.proofs.run import Verdict, verify_run
from assayly.reporting.view import load_accuracy
from assayly.runner import LocalRunner
from assayly.storage import LocalStorage
from conftest import needs_tool

if not MANIFEST_PATH.is_file():  # a source distribution leaves the demo out
    pytest.skip("the demo project is not present", allow_module_level=True)

# Checks that run without an external analyser or network access.
LOCAL = (
    "app.supabase-rls",
    "app.project-hygiene",
    "app.test-isolation",
    "ai.mcp-config",
    "ai.agent-config",
    "ai.automations",
    "ai.eval-gaps",
)
MANIFEST = load_manifest()


def test_manifest_names_real_files_checks_and_rules() -> None:
    checks = discover_checks().checks
    data = MANIFEST.data
    ids = [d["id"] for d in data["defects"]] + [d["id"] for d in data["decoys"]]
    assert len(ids) == len(set(ids))
    for exp in MANIFEST.expectations:
        assert (MANIFEST.app / exp.path).is_file(), exp
        assert exp.check in checks, exp
        declared = [r.match for r in checks[exp.check].report_rules]
        assert any(rule_matches(m, exp.rule) or rule_matches(exp.rule, m) for m in declared), exp
        assert exp.status in {s.value for s in FindingStatus}, exp
    for defect in data["defects"]:
        assert defect["severity"] in {s.value for s in Severity}, defect
    every_rule = [r.match for check in checks.values() for r in check.report_rules]
    for decoy in MANIFEST.decoys:
        assert (MANIFEST.app / decoy.path).is_file(), decoy
        for pattern in decoy.rules:  # a typo would make the decoy pass vacuously
            assert any(
                rule_matches(pattern, m.rstrip("*")) or rule_matches(m, pattern.rstrip("*"))
                for m in every_rule
            ), (decoy.id, pattern)
    for rel in MANIFEST.removed:
        assert (MANIFEST.app / rel).is_file(), rel
    assert any(MANIFEST.overlay.rglob("*"))


def test_every_planted_rule_has_a_decoy_unless_none_is_meaningful() -> None:
    decoy_rules = [r for d in MANIFEST.decoys for r in d.rules]
    for exp in MANIFEST.expectations:
        covered = any(rule_matches(r, exp.rule) for r in decoy_rules)
        # Live data, and project-level gaps (no evals, no tests) that no single file can decoy.
        project_level = exp.check == "ai.eval-gaps" or exp.rule == "no-test-suite"
        assert covered or project_level or exp.check in {"app.osv", "app.deps-exist"}, exp


def _audit(
    target: Path, out: Path, checks: tuple[str, ...] = LOCAL, env: dict[str, str] | None = None
) -> Report:
    """Run ``checks``; analysers are found on the PATH of ``env`` (none by default)."""
    config = RunConfig(target=target, output_dir=out, tenant_id="demo", enabled_checks=list(checks))
    storage = LocalStorage(out)
    outcome = run_audit(
        config, checks=discover_checks().checks, runner=LocalRunner(env=env or {}), storage=storage
    )
    return outcome.report


@pytest.fixture(scope="module")
def audited(tmp_path_factory: pytest.TempPathFactory) -> tuple[Report, Path, Path]:
    base = tmp_path_factory.mktemp("demo")
    app = base / "app"
    shutil.copytree(MANIFEST.app, app)
    report = _audit(app, base / "runs")
    fixed = build_fixed_tree(MANIFEST, base / "fixed")
    return report, base / "runs" / "demo" / report.run_id, fixed


def test_local_checks_find_every_planted_defect_and_nothing_else(
    audited: tuple[Report, Path, Path],
) -> None:
    report, _, _ = audited
    _assert_exactly_the_manifest(report, LOCAL)


def test_local_proof_tests_fail_on_the_demo_and_pass_on_the_fixed_tree(
    audited: tuple[Report, Path, Path],
) -> None:
    report, run_dir, fixed = audited
    proofs = {p.finding_id: p for p in report.proof_tests}
    for exp in (e for e in MANIFEST.expectations if e.check in LOCAL and e.proof):
        finding = next(f for f in report.findings if matches(f, exp))
        assert proofs[finding.id].fails_before_fix is True, exp
    results = verify_run(run_dir, fixed, LocalRunner(env={}), 60.0)
    assert results and all(r.verdict is Verdict.FIXED for r in results), results


def test_the_fixed_tree_has_no_finding_from_the_local_checks(
    audited: tuple[Report, Path, Path], tmp_path: Path
) -> None:
    _, _, fixed = audited
    _assert_clean(_audit(fixed, tmp_path / "runs"), LOCAL)


def _assert_exactly_the_manifest(report: Report, checks: tuple[str, ...]) -> None:
    """Every expectation of these checks is found, nothing else is, and no decoy is hit."""
    outcomes = {c.check_id: c.outcome for c in report.run.checks}
    assert set(outcomes) == set(checks)
    assert all(o in (CheckOutcome.PASSED, CheckOutcome.FAILED) for o in outcomes.values()), outcomes
    expected = [e for e in MANIFEST.expectations if e.check in checks]
    missed = [e for e in expected if not any(matches(f, e) for f in report.findings)]
    assert not missed
    unexpected = [f for f in report.findings if not any(matches(f, e) for e in expected)]
    assert not unexpected, [(f.rule_id, sorted(finding_paths(f))) for f in unexpected]
    assert not [f for f in report.findings for d in MANIFEST.decoys if hits_decoy(f, d)]


def _assert_clean(report: Report, checks: tuple[str, ...]) -> None:
    outcomes = {c.check_id: c.outcome for c in report.run.checks}
    assert outcomes == dict.fromkeys(checks, CheckOutcome.PASSED), outcomes
    assert report.findings == []


# Analysers that need no network: run in the CI `tools` job against pinned versions.
ANALYSERS = ("app.semgrep", "app.gitleaks")


@pytest.mark.tools
@needs_tool("semgrep")
@needs_tool("gitleaks")
def test_semgrep_and_gitleaks_find_exactly_the_planted_defects(tmp_path: Path) -> None:
    app = tmp_path / "app"
    shutil.copytree(MANIFEST.app, app)
    report = _audit(app, tmp_path / "runs", ANALYSERS, dict(os.environ))
    _assert_exactly_the_manifest(report, ANALYSERS)


@pytest.mark.tools
@needs_tool("semgrep")
@needs_tool("gitleaks")
def test_semgrep_and_gitleaks_find_nothing_in_the_fixed_tree(tmp_path: Path) -> None:
    fixed = build_fixed_tree(MANIFEST, tmp_path / "fixed")
    _assert_clean(_audit(fixed, tmp_path / "runs", ANALYSERS, dict(os.environ)), ANALYSERS)


def test_the_benchmark_passes_offline_and_writes_its_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    import benchmark

    # Only the checks that need no analyser: installed analysers of other versions could
    # change the findings. The CI tools job runs the benchmark with the pinned ones.
    monkeypatch.setenv("PATH", "")
    assert benchmark.main(["--out", str(tmp_path)]) == 0
    result = json.loads((tmp_path / "benchmark.json").read_text(encoding="utf-8"))
    summary = result["summary"]
    assert summary["found"] == summary["expectations"] > 0
    assert summary["proofs_fixed"] == summary["proofs_expected"] > 0
    assert result["below_thresholds"] == []
    # The accuracy every report shows still holds for the checks this run could use.
    accuracy = load_accuracy()
    assert (summary["false_positives"], summary["decoy_hits"]) == (
        accuracy.false_positives,
        accuracy.decoy_hits,
    )
    assert (summary["found"] == summary["expectations"]) is (
        accuracy.found == accuracy.expectations
    )
    for name in ("benchmark.md", "findings.json", "report.md", "report.html"):
        assert (tmp_path / name).is_file()
    findings = json.loads((tmp_path / "findings.json").read_text(encoding="utf-8"))
    proofs = findings["proof_tests"]
    assert proofs and all((tmp_path / p["path"]).is_file() for p in proofs)
    # The timing wrapper keeps the input census: checks that ran report the files they read.
    inputs = {c["check_id"]: c["inputs"] for c in findings["run"]["checks"]}
    assert inputs["ai.mcp-config"] and inputs["app.config-credentials"]
    assert any(t["read"] for t in findings["run"]["coverage"]["file_types"])


def test_the_accuracy_in_reports_is_the_published_benchmark() -> None:
    import json

    published = json.loads(
        (Path(__file__).parents[1] / "docs" / "demo" / "benchmark.json").read_text(encoding="utf-8")
    )
    summary = published["summary"]
    accuracy = load_accuracy()
    assert (accuracy.assayly, accuracy.run_id, accuracy.network) == (
        published["assayly"],
        published["run_id"],
        published["network"],
    )
    assert (
        accuracy.expectations,
        accuracy.found,
        accuracy.false_positives,
        accuracy.decoy_hits,
    ) == (
        summary["expectations"],
        summary["found"],
        summary["false_positives"],
        summary["decoy_hits"],
    )


def test_the_benchmark_names_each_threshold_it_misses() -> None:
    import benchmark

    summary = {
        "detection": 0.5,
        "false_positives": 2,
        "decoy_hits": 1,
        "proofs_fixed": 1,
        "proofs_expected": 2,
        "fixed_tree_findings": 3,
        "fixed_tree_checks_not_ran": ["app.semgrep"],
    }
    result = {
        "summary": summary,
        "checks": {"app.osv": {"outcome": "error"}},
        "load_errors": ["cannot load check entry point 'x'"],
    }
    thresholds = {"detection": 1.0, "false_positives": 0, "decoy_hits": 0}
    problems = benchmark.failures(result, thresholds)
    assert len(problems) == 8
    assert "app.osv" in problems[-3] and "failed to load" in problems[-2]
    assert "app.semgrep" in problems[-1]


def test_live_data_exempts_only_package_findings_about_unplanted_packages() -> None:
    import benchmark

    from test_reporting import _check, _finding, _report

    findings = [
        _finding(
            "app.osv",
            "vulnerable-dependency",
            n=1,
            path="requirements.txt",
            title="Vulnerable dependency anyio 4.9.0",
        ),
        _finding(
            "app.osv",
            "vulnerable-dependency",
            n=2,
            path="other/package-lock.json",
            title="Vulnerable dependency lodash 9.9.9",
        ),
        _finding(
            "app.deps-exist",
            "manifest-not-readable",
            n=3,
            path="broken/package.json",
            title="Dependency manifest broken/package.json could not be parsed",
        ),
    ]
    report = _report([_check("app.osv"), _check("app.deps-exist")], findings)
    audit = benchmark.Audit(report, Path("."), 0.0, {}, ())
    s = benchmark.score(MANIFEST, audit, audit, {})["summary"]
    assert (s["live_data_findings"], s["false_positives"]) == (1, 2)
    assert (s["fixed_tree_live_data_findings"], s["fixed_tree_findings"]) == (1, 2)


def test_a_planted_package_of_one_rule_does_not_gate_another_rule() -> None:
    import benchmark

    from test_reporting import _finding

    planted = [e for e in MANIFEST.expectations if e.contains == "lodash"]
    other_rule = _finding("app.osv", "another-live-rule", n=1, title="Package lodash 1.0")
    assert benchmark._planted(other_rule, planted) is False
    same_rule = _finding(
        "app.osv", "vulnerable-dependency", n=2, title="Vulnerable dependency lodash 1.0"
    )
    assert benchmark._planted(same_rule, planted) is True
