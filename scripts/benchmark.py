"""Benchmark Assayly's checks on the demo project against its manifest (demo/defects.yaml).

    uv run python scripts/benchmark.py --out bench            # local files and analysers only
    uv run python scripts/benchmark.py --out bench --network  # also app.osv and app.deps-exist

Audits a copy of demo/app with every installed check, matches the findings with the manifest
(found and missed defects, false positives, decoy hits), runs the proof tests against the fixed
tree (`assayly verify`), audits the fixed tree too, and times each check. Writes benchmark.json,
benchmark.md and the demo run's findings.json, report.md, report.html and proof tests to --out.
Exits with 1 when a result is below the manifest's thresholds, so CI can gate on it.

A development script, not part of the package: it reads the environment to find the analysers.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sys
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from demo_manifest import (
    Expectation,
    Manifest,
    build_fixed_tree,
    finding_paths,
    hits_decoy,
    load_manifest,
    matches,
)

from assayly import __version__
from assayly.checks import Check, CheckContext, discover_checks
from assayly.config import RunConfig
from assayly.models import CheckOutcome, Finding, Report
from assayly.orchestrator import run_audit
from assayly.proofs.run import Verdict, verify_run
from assayly.runner import LocalRunner
from assayly.storage import LocalStorage

TENANT = "demo"
TARGET_NAME = "ledgerly"
RAN = (CheckOutcome.PASSED, CheckOutcome.FAILED)
COPIED = ("findings.json", "report.md", "report.html")


class TimedCheck(Check):
    """Runs another check and records how long its `run` took."""

    def __init__(self, inner: Check) -> None:
        self.inner = inner
        self.id = inner.id  # type: ignore[misc]
        self.title = inner.title  # type: ignore[misc]
        self.description = inner.description  # type: ignore[misc]
        self.required_tools = inner.required_tools  # type: ignore[misc]
        self.needs_network = inner.needs_network  # type: ignore[misc]
        self.report_rules = inner.report_rules  # type: ignore[misc]
        self.report_covers = inner.report_covers  # type: ignore[misc]
        # Without these the run records no inputs and the coverage census reads nothing.
        self.reports_inputs = inner.reports_inputs  # type: ignore[misc]
        self.reads_all_types = inner.reads_all_types  # type: ignore[misc]
        self.seconds = 0.0

    def run(self, ctx: CheckContext) -> list[Finding]:
        start = time.perf_counter()
        try:
            return self.inner.run(ctx)
        finally:
            self.seconds = time.perf_counter() - start


@dataclass(frozen=True)
class Audit:
    report: Report
    run_dir: Path
    seconds: float
    check_seconds: dict[str, float]
    load_errors: tuple[str, ...]


def audit(target: Path, out: Path, network: bool, env: Mapping[str, str]) -> Audit:
    discovery = discover_checks()
    timed = {cid: TimedCheck(check) for cid, check in discovery.checks.items()}
    config = RunConfig(
        target=target,
        output_dir=out,
        tenant_id=TENANT,
        project="assayly-demo",
        target_name=TARGET_NAME,
        allow_network=network,
    )
    start = time.perf_counter()
    outcome = run_audit(
        config, checks=timed, runner=LocalRunner(env=dict(env)), storage=LocalStorage(out)
    )
    seconds = time.perf_counter() - start
    report = outcome.report
    return Audit(
        report=report,
        run_dir=LocalStorage(out).run_dir(TENANT, report.run_id),
        seconds=seconds,
        check_seconds={cid: check.seconds for cid, check in timed.items()},
        load_errors=tuple(discovery.errors),
    )


def score(
    manifest: Manifest, demo: Audit, fixed: Audit, verdicts: dict[str, str]
) -> dict[str, Any]:
    """Everything the benchmark reports, as plain data."""
    report = demo.report
    outcome = {c.check_id: c for c in report.run.checks}
    ran = {cid for cid, c in outcome.items() if c.outcome in RAN}
    proofs = {p.finding_id: p for p in report.proof_tests}

    expectations = []
    for exp in manifest.expectations:
        hit = next((f for f in report.findings if matches(f, exp)), None)
        state = "not run" if exp.check not in ran else ("found" if hit else "missed")
        proof = proofs.get(hit.id) if hit else None
        expectations.append(
            {
                "defect": exp.defect,
                "check": exp.check,
                "rule": exp.rule,
                "path": exp.path,
                "status": exp.status,
                "result": state,
                "finding": hit.id if hit else None,
                "proof_expected": exp.proof,
                "proof_fails_before_fix": proof.fails_before_fix if proof else None,
                "proof_verdict": verdicts.get(hit.id) if hit else None,
            }
        )

    live_rules = {(r["check"], r["rule"]) for r in manifest.data.get("live_data_rules") or ()}
    planted = [e for e in manifest.expectations if (e.check, e.rule) in live_rules and e.contains]

    def is_live(finding: Finding) -> bool:
        return (finding.check_id, finding.rule_id) in live_rules and not _planted(finding, planted)

    stray = [f for f in report.findings if not _expected(f, manifest.expectations)]
    unexpected = [f for f in stray if not is_live(f)]
    live_found = [f for f in stray if is_live(f)]
    fixed_live = [f for f in fixed.report.findings if is_live(f)]
    fixed_left = [f for f in fixed.report.findings if f not in fixed_live]
    decoy_hits = [
        {"decoy": d.id, "finding": f.id, "rule": f.rule_id}
        for f in report.findings
        for d in manifest.decoys
        if hits_decoy(f, d)
    ]
    counted = [e for e in expectations if e["result"] != "not run"]
    found = [e for e in counted if e["result"] == "found"]
    by_check: dict[str, dict[str, Any]] = {}
    for cid, check in sorted(outcome.items()):
        mine = [e for e in expectations if e["check"] == cid]
        by_check[cid] = {
            "outcome": check.outcome.value,
            "message": check.message,
            "tools": [f"{t.name} {t.version}" for t in check.tools],
            "seconds": round(demo.check_seconds.get(cid, 0.0), 2),
            "expected": len(mine),
            "found": sum(e["result"] == "found" for e in mine),
            "not_run": sum(e["result"] == "not run" for e in mine),
            "false_positives": sum(f.check_id == cid for f in unexpected),
        }
    proofs_expected = [e for e in found if e["proof_expected"]]
    return {
        "assayly": __version__,
        "network": report.run.allow_network,
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
        "run_id": report.run_id,
        "seconds": round(demo.seconds, 2),
        "checks": by_check,
        "summary": {
            "expectations": len(counted),
            "found": len(found),
            "found_confirmed": sum(e["status"] == "confirmed" for e in found),
            "found_review": sum(e["status"] == "needs_review" for e in found),
            "not_run": len(expectations) - len(counted),
            "detection": round(len(found) / len(counted), 4) if counted else None,
            "false_positives": len(unexpected),
            "decoy_hits": len(decoy_hits),
            "proofs_expected": len(proofs_expected),
            "proofs_failing_before_fix": sum(
                e["proof_fails_before_fix"] is True for e in proofs_expected
            ),
            "proofs_fixed": sum(e["proof_verdict"] == Verdict.FIXED.value for e in proofs_expected),
            "fixed_tree_findings": len(fixed_left),
            "live_data_findings": len(live_found),
            "fixed_tree_live_data_findings": len(fixed_live),
            "fixed_tree_checks_ran": sorted(
                c.check_id for c in fixed.report.run.checks if c.outcome in RAN
            ),
            # A check that ran on the demo but not on the fixed tree (an error, a timeout)
            # reports no findings there, which would otherwise read as a clean fixed tree.
            "fixed_tree_checks_not_ran": sorted(
                c.check_id
                for c in fixed.report.run.checks
                if c.check_id in ran and c.outcome not in RAN
            ),
        },
        "load_errors": list(demo.load_errors),
        "expectations": expectations,
        "false_positives": [
            {
                "finding": f.id,
                "check": f.check_id,
                "rule": f.rule_id,
                "title": f.title,
                "paths": sorted(finding_paths(f)),
            }
            for f in unexpected
        ],
        "decoy_hits": decoy_hits,
        "fixed_tree_findings": [_brief(f) for f in fixed_left],
        "live_data_findings": [_brief(f) for f in live_found],
        "fixed_tree_live_data_findings": [_brief(f) for f in fixed_live],
    }


def _planted(finding: Finding, planted: list[Expectation]) -> bool:
    """Whether a live-data finding is about a package the manifest plants (named in `contains`).

    Only findings about other packages are exempt: a wrong result about a planted package is a
    false positive (or, in the fixed tree, a defect the fix did not remove).
    """
    text = f"{finding.title} {finding.message}".lower()
    return any(
        (e.check, e.rule) == (finding.check_id, finding.rule_id) and str(e.contains).lower() in text
        for e in planted
    )


def _brief(finding: Finding) -> dict[str, Any]:
    return {
        "check": finding.check_id,
        "rule": finding.rule_id,
        "title": finding.title,
        "paths": sorted(finding_paths(finding)),
    }


def _expected(finding: Finding, expectations: tuple[Expectation, ...]) -> bool:
    return any(matches(finding, e) for e in expectations)


def failures(result: dict[str, Any], thresholds: Mapping[str, Any]) -> list[str]:
    """Why the benchmark fails its thresholds; empty when it passes."""
    s = result["summary"]
    problems = []
    if s["detection"] is None or s["detection"] < thresholds["detection"]:
        problems.append(f"detection {s['detection']} is below {thresholds['detection']}")
    if s["false_positives"] > thresholds["false_positives"]:
        problems.append(f"{s['false_positives']} false positive(s)")
    if s["decoy_hits"] > thresholds["decoy_hits"]:
        problems.append(f"{s['decoy_hits']} decoy hit(s)")
    if s["proofs_fixed"] != s["proofs_expected"]:
        problems.append(f"{s['proofs_fixed']} of {s['proofs_expected']} proof tests verified fixed")
    if s["fixed_tree_findings"]:
        problems.append(f"{s['fixed_tree_findings']} finding(s) in the fixed tree")
    not_ran = [c for c, v in result["checks"].items() if v["outcome"] == "error"]
    if not_ran:
        problems.append(f"check(s) errored: {', '.join(not_ran)}")
    if result.get("load_errors"):
        problems.append("check(s) failed to load: " + "; ".join(result["load_errors"]))
    if s["fixed_tree_checks_not_ran"]:
        problems.append(
            "check(s) did not run on the fixed tree: " + ", ".join(s["fixed_tree_checks_not_ran"])
        )
    return problems


def markdown(result: dict[str, Any], problems: list[str]) -> str:
    s = result["summary"]
    pct = "n/a" if s["detection"] is None else f"{s['detection']:.0%}"
    lines = [
        "# Benchmark: Assayly on the demo project",
        "",
        f"Assayly {result['assayly']}, network "
        f"{'allowed' if result['network'] else 'not allowed'}, "
        f"Python {result['python']} on {result['platform']}, run `{result['run_id']}`.",
        "",
        "| Measure | Result |",
        "|---|---|",
        f"| Planted expectations of the checks that ran | {s['expectations']} |",
        f"| Found | {s['found']} ({pct}): {s['found_confirmed']} confirmed, "
        f"{s['found_review']} for review |",
        f"| Expectations of checks that did not run | {s['not_run']} |",
        f"| False positives (findings matching no planted defect) | {s['false_positives']} |",
        f"| Decoys hit | {s['decoy_hits']} |",
        f"| Proof tests failing before the fix | {s['proofs_failing_before_fix']} of "
        f"{s['proofs_expected']} |",
        f"| Proof tests verified fixed (`assayly verify`) | {s['proofs_fixed']} of "
        f"{s['proofs_expected']} |",
        f"| Findings in the fixed tree | {s['fixed_tree_findings']} |",
        f"| Live-data findings, not planted (demo / fixed tree) | "
        f"{s['live_data_findings']} / {s['fixed_tree_live_data_findings']} |",
        f"| Audit time | {result['seconds']} s |",
        "",
        "## Per check",
        "",
        "| Check | Outcome | Tools | Planted | Found | False positives | Seconds |",
        "|---|---|---|---|---|---|---|",
    ]
    for cid, c in result["checks"].items():
        lines.append(
            f"| {cid} | {c['outcome']} | {', '.join(c['tools']) or '-'} | {c['expected']} | "
            f"{'not run' if c['not_run'] else c['found']} | {c['false_positives']} | "
            f"{c['seconds']} |"
        )
    missed = [e for e in result["expectations"] if e["result"] == "missed"]
    sections = [
        ("Missed", [f"{e['defect']} {e['check']} {e['rule']} at {e['path']}" for e in missed]),
        (
            "False positives",
            [
                f"{f['check']}: {f['title']} ({', '.join(f['paths'])})"
                for f in result["false_positives"]
            ],
        ),
        ("Decoys hit", [f"{d['decoy']}: {d['rule']}" for d in result["decoy_hits"]]),
        (
            "Findings in the fixed tree",
            [
                f"{f['check']}: {f['title']} ({', '.join(f['paths'])})"
                for f in result["fixed_tree_findings"]
            ],
        ),
        (
            "Live-data findings, demo and fixed tree (packages not planted; one line per package "
            "and version, which may have several advisories)",
            sorted(
                {
                    f"{f['title']} ({', '.join(f['paths'])})"
                    for f in result["live_data_findings"] + result["fixed_tree_live_data_findings"]
                }
            ),
        ),
        ("Below thresholds", problems),
    ]
    for title, items in sections:
        if items:
            lines += ["", f"## {title}", "", *(f"- {item}" for item in items)]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True, help="Directory for the results.")
    parser.add_argument(
        "--network", action="store_true", help="Allow app.osv and app.deps-exist to run."
    )
    args = parser.parse_args(argv)
    manifest = load_manifest()
    env = dict(os.environ)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        target = base / TARGET_NAME
        shutil.copytree(manifest.app, target)
        demo = audit(target, base / "runs", args.network, env)
        fixed_tree = build_fixed_tree(manifest, base / "fixed" / TARGET_NAME)
        fixed = audit(fixed_tree, base / "fixed-runs", args.network, env)
        verdicts: dict[str, str] = {}
        if any(p.fails_before_fix for p in demo.report.proof_tests):
            runner = LocalRunner(env=env)
            verdicts = {
                v.finding_id: v.verdict.value
                for v in verify_run(demo.run_dir, fixed_tree, runner, 60.0)
            }
        for name in COPIED:
            shutil.copyfile(demo.run_dir / name, out / name)
        # The proof tests findings.json lists, so they can be read and rerun with `assayly verify`.
        for stale in out.glob("proof-*.py"):  # from an earlier run into the same directory
            stale.unlink()
        for test in demo.report.proof_tests:
            shutil.copyfile(demo.run_dir / test.path, out / test.path)
        # The fixed tree's findings, to see why it is not clean.
        shutil.copyfile(fixed.run_dir / "findings.json", out / "fixed-findings.json")
    result = score(manifest, demo, fixed, verdicts)
    problems = failures(result, manifest.data["thresholds"])
    result["below_thresholds"] = problems
    (out / "benchmark.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (out / "benchmark.md").write_text(markdown(result, problems), encoding="utf-8")
    print(markdown(result, problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
