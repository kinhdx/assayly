"""Hard-coded secrets, found by gitleaks in the files of the target (not its git history)."""

from __future__ import annotations

import re
from typing import Any, ClassVar

from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Finding, Location, Severity, ToolInfo
from assayly.packs.app._tools import ToolError, cwe, data_file, load_json, location, run_tool


class GitleaksCheck(Check):
    id = "app.gitleaks"
    report_rules, report_covers = declared_rules("assayly.packs.app", id)
    title = "Hard-coded secrets"
    description = (
        "Runs gitleaks over the target's files with its default rules. The target's own gitleaks "
        "config, ignore file and gitleaks:allow comments are ignored, and secrets are redacted."
    )
    required_tools: ClassVar[tuple[str, ...]] = ("gitleaks",)

    def run(self, ctx: CheckContext) -> list[Finding]:
        with data_file("gitleaks.toml") as config:
            result = run_tool(
                ctx,
                [
                    "gitleaks",
                    "dir",
                    "--no-banner",
                    "--log-level",
                    "error",
                    "--redact",
                    "--config",
                    str(config),
                    # Points at our data directory, which has no .gitleaksignore of the target's.
                    "--gitleaks-ignore-path",
                    str(config.parent),
                    "--ignore-gitleaks-allow",
                    "--report-format",
                    "json",
                    "--report-path",
                    "-",
                    "--exit-code",
                    "0",
                    ".",
                ],
                ok_codes={0},
            )
        leaks = load_json(result.stdout, "gitleaks")
        if not isinstance(leaks, list):
            raise ToolError("gitleaks report is not a JSON list")
        tool = ctx.tool("gitleaks")
        findings = [self._finding(ctx, leak, tool) for leak in leaks]
        return findings + self._suppressed(ctx, tool)

    @staticmethod
    def _suppressed(ctx: CheckContext, tool: ToolInfo) -> list[Finding]:
        """Entries of the target's own ``.gitleaksignore``, which gitleaks always applies.

        gitleaks reads ``<scanned dir>/.gitleaksignore`` regardless of ``--gitleaks-ignore-path``,
        and no flag disables it. Each suppressed fingerprint is reported for review instead, so the
        target cannot hide a secret silently.
        """
        ignore = ctx.target / ".gitleaksignore"
        if ignore.is_symlink():
            # gitleaks follows it; its content may live outside the target, so it is not read.
            return [
                ctx.finding(
                    rule_id="secret/suppressed-by-target",
                    title="Secret findings may be suppressed by a symlinked .gitleaksignore",
                    message=(
                        ".gitleaksignore is a symlink, which gitleaks follows and applies. Its "
                        "entries were not read; confirm which secrets it hides."
                    ),
                    severity=Severity.HIGH,
                    tool=tool,
                    locations=[Location(path=".gitleaksignore")],
                    classifications=[cwe(798)],
                    remediation="Replace the symlink with the reviewed entries, or remove it.",
                )
            ]
        if not ignore.is_file():
            return []
        findings = []
        lines = ignore.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        for number, raw in enumerate(lines, 1):
            entry = raw.strip()
            if not entry or entry.startswith("#"):
                continue
            path, rule, line = _parse_fingerprint(entry)
            where = location(ctx.target, path, line) if path else None
            own = Location(path=ignore.name, start_line=number, end_line=number)
            findings.append(
                ctx.finding(
                    rule_id="secret/suppressed-by-target",
                    title="Secret finding suppressed by the target's .gitleaksignore",
                    message=(
                        f"{ignore.name} line {number} hides gitleaks rule {rule or 'unknown'!r}"
                        + (f" at {where.path}:{where.start_line}" if where else "")
                        + ". Confirm the value is not a real credential."
                    ),
                    severity=Severity.HIGH,
                    tool=tool,
                    locations=[where, own] if where else [own],
                    classifications=[cwe(798)],
                    remediation="Remove the entry and rotate the secret, or record why it is safe.",
                )
            )
        return findings

    @staticmethod
    def _finding(ctx: CheckContext, leak: Any, tool: ToolInfo) -> Finding:
        if not isinstance(leak, dict):
            raise ToolError("gitleaks report entry is not an object")
        rule = str(leak.get("RuleID") or "unknown")
        where = location(ctx.target, str(leak.get("File") or ""), leak.get("StartLine"))
        if where is None:
            raise ToolError(f"gitleaks reported a path outside the target: {leak.get('File')!r}")
        # Only the rule and the position are kept: Match and Secret are never copied, even redacted.
        evidence = ctx.evidence(
            f"gitleaks rule {rule!r} matched at {where.path}:{where.start_line} (value redacted)",
            location=where,
        )
        return ctx.finding(
            rule_id=f"secret/{rule}",
            title="Hard-coded secret",
            message=f"{leak.get('Description') or 'Possible secret'} ({where.path})",
            severity=Severity.HIGH,
            tool=tool,
            locations=[where],
            evidence=[evidence],
            classifications=[cwe(798)],
            remediation=(
                "Revoke and rotate the credential, load it from the environment or a secret "
                "manager, and remove it from the repository history."
            ),
        )


def _parse_fingerprint(entry: str) -> tuple[str | None, str | None, int | None]:
    """Split ``[commit:]file:rule:line`` into (file, rule, line); unknown parts are None."""
    parts = entry.split(":")
    if len(parts) < 3 or not parts[-1].isdigit():
        return None, None, None
    if len(parts) >= 4 and re.fullmatch(r"[0-9a-f]{7,40}", parts[0]):
        parts = parts[1:]
    return ":".join(parts[:-2]), parts[-2], int(parts[-1])
