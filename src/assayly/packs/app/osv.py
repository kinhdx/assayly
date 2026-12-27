"""Dependencies with known vulnerabilities, found by osv-scanner in the target's lockfiles."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any, ClassVar

from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._lockfiles import (
    normalise_name,
    normalise_version,
    read_pins,
    readable,
    versions_of,
)
from assayly.packs.app._tools import ToolError, cwe, data_file, load_json, location, run_tool
from assayly.packs.app._upgrades import Advisory, upgrade_advice

# 0: no vulnerabilities, 1: vulnerabilities found. 127 (general error) and 128 (nothing to scan,
# avoided with --allow-no-lockfiles) are failures.
_OK_CODES = {0, 1}

# Where a package is pinned, the package, one group of its advisories, and their records.
_Match = tuple[Location, dict[str, Any], dict[str, Any], list[dict[str, Any]]]


def severity_from_cvss(score: str | None) -> Severity | None:
    """Map a CVSS base score to a severity using the CVSS v3 qualitative bands."""
    try:
        value = float(score) if score else None
    except ValueError:
        return None
    if value is None or not 0.0 <= value <= 10.0:  # also rejects nan
        return None
    if value >= 9.0:
        return Severity.CRITICAL
    if value >= 7.0:
        return Severity.HIGH
    if value >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW if value > 0 else Severity.INFO


class OsvScannerCheck(Check):
    id = "app.osv"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Vulnerable dependencies"
    description = (
        "Runs osv-scanner over the target's lockfiles and manifests. Sends package names and "
        "versions to the OSV and deps.dev services, so it needs allow_network."
    )
    required_tools: ClassVar[tuple[str, ...]] = ("osv-scanner",)
    needs_network: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        with data_file("osv-scanner.toml") as config:
            result = run_tool(
                ctx,
                [
                    "osv-scanner",
                    "scan",
                    "source",
                    "--recursive",
                    "--allow-no-lockfiles",
                    # The target's .gitignore must not hide lockfiles from the audit; installed
                    # dependency trees are excluded: their lockfiles are the source of truth.
                    "--no-ignore",
                    "--x-exclude",
                    "node_modules",
                    "--x-exclude",
                    ".venv",
                    "--x-exclude",
                    "venv",
                    "--format",
                    "json",
                    "--verbosity",
                    "error",
                    "--config",
                    str(config),
                    "--no-call-analysis=all",
                    ".",
                ],
                ok_codes=_OK_CODES,
            )
        report = load_json(result.stdout, "osv-scanner")
        if not isinstance(report, dict) or not isinstance(report.get("results"), list):
            raise ToolError("osv-scanner report has no results list")
        tool = ctx.tool("osv-scanner")
        pins: dict[str, list[tuple[str, str]] | None] = {}  # each lockfile is parsed once
        matches = list(_matches(ctx.target, report["results"]))
        advice = _advice(matches)
        findings = [
            _with_proof(
                ctx,
                self._finding(ctx, tool, where, package, group, vulns, advice[_key(package)]),
                where,
                package,
                pins,
            )
            for where, package, group, vulns in matches
        ]
        if result.returncode == 1 and not findings:
            raise ToolError("osv-scanner reported vulnerabilities but none could be parsed")
        return findings

    @staticmethod
    def _finding(
        ctx: CheckContext,
        tool: ToolInfo,
        where: Location,
        package: dict[str, Any],
        group: dict[str, Any],
        vulns: list[dict[str, Any]],
        remediation: str,
    ) -> Finding:
        name, version = str(package.get("name")), str(package.get("version"))
        ecosystem = str(package.get("ecosystem") or "unknown")
        ids = [str(i) for i in group.get("ids") or []]
        aliases = [str(a) for a in group.get("aliases") or [] if str(a) not in ids]
        cvss = group.get("max_severity")
        severity = severity_from_cvss(str(cvss) if cvss is not None else None)
        score_note = f"CVSS {cvss}" if severity else "no CVSS score published; rated medium"
        known_as = f" (also {', '.join(aliases)})" if aliases else ""
        summary = next(
            (str(v["summary"]) for v in vulns if v.get("id") in ids and v.get("summary")), ""
        )
        return ctx.finding(
            rule_id="vulnerable-dependency",
            title=f"Vulnerable dependency {name} {version}",
            message=(
                f"{name} {version} ({ecosystem}) is affected by {ids[0]}{known_as}, "
                f"{score_note}." + (f" {summary}" if summary else "")
            ),
            severity=severity or Severity.MEDIUM,
            tool=tool,
            locations=[where],
            evidence=[
                ctx.evidence(
                    f"osv-scanner matched {name}@{version} in {where.path} to {', '.join(ids)}",
                    location=where,
                )
            ],
            classifications=[cwe(1395)],
            remediation=remediation,
        )


def _with_proof(
    ctx: CheckContext,
    finding: Finding,
    where: Location,
    package: dict[str, Any],
    pins: dict[str, list[tuple[str, str]] | None],
) -> Finding:
    """Ask for a proof test when the lockfile's format can be read and it pins name@version.

    A proof that could not see the version in the unfixed file would pass at once and prove
    nothing, so those findings get none. ``pins`` caches each lockfile's entries (None: unread).
    """
    rel = where.path
    name, version = str(package.get("name")), str(package.get("version"))
    ecosystem = str(package.get("ecosystem") or "unknown")
    if rel not in pins:
        pins[rel] = _read_pins(ctx.target / rel)
    entries = pins[rel]
    try:
        pinned = entries is not None and normalise_version(ecosystem, version) in versions_of(
            entries, ecosystem, name
        )
    except ValueError:
        return finding
    if not pinned:
        return finding
    return ctx.add_proof(
        finding,
        "vulnerable_version_removed",
        file=rel,
        ecosystem=ecosystem,
        name=name,
        version=version,
    )


def _read_pins(path: Path) -> list[tuple[str, str]] | None:
    if not readable(path.name):
        return None
    try:
        return read_pins(path.name, path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError):
        return None


def _matches(target: Path, results: list[Any]) -> Iterator[_Match]:
    for result in results:
        source = result.get("source") if isinstance(result, dict) else None
        raw = str(source.get("path") or "") if isinstance(source, dict) else ""
        for entry in result.get("packages") or []:
            package = entry.get("package") or {}
            vulns = [v for v in entry.get("vulnerabilities") or [] if isinstance(v, dict)]
            for group in entry.get("groups") or []:
                if not group.get("ids"):
                    continue
                where = location(target, raw)
                if where is None:
                    raise ToolError(f"osv-scanner reported a source outside the target: {raw!r}")
                line = _line_of(target / where.path, str(package.get("name", "")))
                yield (
                    where.model_copy(update={"start_line": line, "end_line": line}),
                    package,
                    group,
                    vulns,
                )


def _line_of(path: Path, name: str) -> int | None:
    """First line of the lockfile that mentions the package, to point the reader at it."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    needle = name.lower()
    return next((n for n, text in enumerate(lines, 1) if needle and needle in text.lower()), None)


def _key(package: dict[str, Any]) -> tuple[str, str, str]:
    ecosystem = str(package.get("ecosystem") or "unknown")
    return ecosystem, str(package.get("name")), str(package.get("version"))


def _advice(matches: list[_Match]) -> dict[tuple[str, str, str], str]:
    """One piece of advice per package version, over all its advisories in every lockfile: the
    report shows them as one fix, so the release named must fix them all."""

    def same(key: tuple[str, str, str]) -> tuple[str, str, str]:
        """One key for every spelling: Jinja2 2.10 in one lockfile, jinja2 2.10.0 in another."""
        ecosystem, name, version = key
        return ecosystem, normalise_name(ecosystem, name), normalise_version(ecosystem, version)

    advisories: dict[tuple[str, str, str], dict[str, Advisory]] = {}
    for _, package, group, vulns in matches:
        ids = [str(i) for i in group["ids"]]
        records = tuple(v for v in vulns if v.get("id") in ids)
        advisories.setdefault(same(_key(package)), {}).setdefault(ids[0], Advisory(ids[0], records))
    return {
        key: upgrade_advice(*key, list(advisories[same(key)].values()))
        for key in {_key(package) for _, package, _, _ in matches}
    }
