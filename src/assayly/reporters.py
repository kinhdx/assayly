"""Reporter interface and the machine-readable writers (JSON findings, SARIF 2.1.0)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import quote

from assayly.fingerprints import FINGERPRINT_KEY, fingerprints
from assayly.models import (
    REVIEW_RULE_SUFFIX,
    Finding,
    FindingStatus,
    Location,
    ProofTest,
    Report,
    Severity,
)
from assayly.storage import Storage

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

# SARIF ``level`` for confirmed findings. Findings that need review use kind "review" and
# level "none", as SARIF 2.1.0 (3.27.9, 3.27.10) requires level "none" whenever kind is not "fail".
_LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

# GitHub code scanning reads ``security-severity`` (0.0-10.0) from rule properties.
_SECURITY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def write_reports(
    report: Report, reporters: Sequence[Reporter], storage: Storage
) -> tuple[list[str], list[str]]:
    """Render and store each report; returns (artifact references, render errors).

    A reporter that fails to render (a custom template error) is skipped and reported, so the
    others are still written; a reporter marked ``after_all_written`` is then left out. A
    storage error is not caught: the caller decides.
    """
    artifacts: list[str] = []
    errors: list[str] = []
    for reporter in reporters:
        if errors and getattr(reporter, "after_all_written", False):
            # It describes the reports before it, which are not all on disk.
            errors.append(f"{reporter.filename} was not written: an earlier report failed")
            continue
        try:
            content = reporter.render(report)
        except Exception as exc:
            errors.append(f"{reporter.filename} was not written: {type(exc).__name__}: {exc}")
            continue
        artifacts.append(
            storage.write_artifact(report.tenant_id, report.run_id, reporter.filename, content)
        )
    return artifacts, errors


class Reporter(Protocol):
    @property
    def filename(self) -> str: ...

    def render(self, report: Report) -> bytes: ...


@dataclass(frozen=True)
class JsonReporter:
    filename: str = "findings.json"

    def render(self, report: Report) -> bytes:
        return (report.model_dump_json(indent=2) + "\n").encode("utf-8")


@dataclass(frozen=True)
class SarifReporter:
    filename: str = "findings.sarif"

    def render(self, report: Report) -> bytes:
        return (json.dumps(to_sarif(report), indent=2) + "\n").encode("utf-8")


def to_sarif(report: Report) -> dict[str, Any]:
    """One SARIF run per producing tool, so tool name and version stay attached to each result."""
    by_tool: dict[tuple[str, str], list[Finding]] = {}
    for finding in report.findings:
        by_tool.setdefault((finding.tool.name, finding.tool.version), []).append(finding)
    if not by_tool:
        by_tool[("assayly", report.run.assayly_version)] = []
    prints = fingerprints(report.findings)
    runs = [
        _sarif_run(report, name, version, items, prints)
        for (name, version), items in by_tool.items()
    ]
    return {"$schema": SARIF_SCHEMA_URI, "version": SARIF_VERSION, "runs": runs}


def sarif_rule_id(finding: Finding) -> str:
    """Findings that need review get their own rule, so they never inherit a confirmed severity."""
    if finding.status is FindingStatus.CONFIRMED:
        return finding.rule_id
    return f"{finding.rule_id}{REVIEW_RULE_SUFFIX}"


def _sarif_run(
    report: Report, tool: str, version: str, findings: list[Finding], prints: dict[str, str]
) -> dict[str, Any]:
    proofs = {test.finding_id: test for test in report.proof_tests}
    rule_index: dict[str, int] = {}
    rules: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = sarif_rule_id(finding)
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            rules.append(_sarif_rule(finding, rule_id))
        elif finding.status is FindingStatus.CONFIRMED:
            # A rule is ranked by its most severe confirmed result, independent of finding order.
            properties = rules[rule_index[rule_id]]["properties"]
            score = _SECURITY_SEVERITY[finding.severity]
            if float(score) > float(properties["security-severity"]):
                properties["security-severity"] = score
    driver: dict[str, Any] = {"name": tool, "version": version, "rules": rules}
    return {
        "tool": {"driver": driver},
        # GitHub uses the part before the last "/" as the analysis category.
        "automationDetails": {"id": f"assayly-{tool}/{report.run_id}"},
        "originalUriBaseIds": {
            "TARGETROOT": {"description": {"text": "Root of the audited target."}}
        },
        "results": [
            _sarif_result(f, rule_index[sarif_rule_id(f)], proofs, prints[f.id]) for f in findings
        ],
        "properties": {"tenantId": report.tenant_id, "runId": report.run_id},
    }


def _tag(taxonomy: str, item_id: str) -> str:
    if taxonomy.upper() == "CWE":  # GitHub code scanning convention, e.g. external/cwe/cwe-79
        number = item_id.upper().removeprefix("CWE-")
        return f"external/cwe/cwe-{number}"
    return f"{taxonomy}:{item_id}"


def _sarif_rule(finding: Finding, rule_id: str) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "tags": [_tag(c.taxonomy, c.id) for c in finding.classifications],
    }
    if finding.status is FindingStatus.CONFIRMED:
        # Only confirmed findings may be ranked as security alerts.
        properties["security-severity"] = _SECURITY_SEVERITY[finding.severity]
    rule: dict[str, Any] = {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": finding.title},
        "properties": properties,
    }
    if finding.remediation:
        rule["help"] = {"text": finding.remediation}
    return rule


def _sarif_result(
    finding: Finding, rule_index: int, proofs: dict[str, ProofTest], fingerprint: str
) -> dict[str, Any]:
    confirmed = finding.status is FindingStatus.CONFIRMED
    result: dict[str, Any] = {
        "ruleId": sarif_rule_id(finding),
        "ruleIndex": rule_index,
        "kind": "fail" if confirmed else "review",
        "level": _LEVELS[finding.severity] if confirmed else "none",
        "message": {"text": finding.message},
        # The same across runs (see fingerprints.py for when lines count); --baseline uses it.
        "partialFingerprints": {FINGERPRINT_KEY: fingerprint},
        "locations": [
            _sarif_location(loc.path, loc.start_line, loc.end_line)
            for loc in _result_locations(finding)
        ],
        "properties": {
            "assaylyId": finding.id,
            "checkId": finding.check_id,
            "severity": finding.severity.value,
            "status": finding.status.value,
            "classifications": [c.model_dump() for c in finding.classifications],
            # Snippets stay in findings.json only: SARIF is often uploaded, and a snippet may be a
            # secret.
            "evidence": [
                e.model_dump(include={"description", "location", "artifact"})
                for e in finding.evidence
            ],
        },
    }
    if proof := proofs.get(finding.id):
        result["properties"]["proofTest"] = {
            "path": proof.path,
            "framework": proof.framework,
            "failsBeforeFix": proof.fails_before_fix,
        }
    return result


def _result_locations(finding: Finding) -> list[Location]:
    """Finding locations, or the evidence locations when the finding names none itself."""
    if finding.locations:
        return finding.locations
    return [e.location for e in finding.evidence if e.location is not None]


def _sarif_location(path: str, start: int | None, end: int | None) -> dict[str, Any]:
    uri = quote(path, safe="/")
    physical: dict[str, Any] = {"artifactLocation": {"uri": uri, "uriBaseId": "TARGETROOT"}}
    if start is not None:
        region: dict[str, Any] = {"startLine": start}
        if end is not None and end >= start:
            region["endLine"] = end
        physical["region"] = region
    return {"physicalLocation": physical}
