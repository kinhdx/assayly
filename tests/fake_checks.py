"""Synthetic checks used by tests. They are loaded through real entry points, never installed."""

from __future__ import annotations

from assayly.checks import Check, CheckContext, CheckSkipped
from assayly.models import (
    Capability,
    Classification,
    Connector,
    ConnectorInventory,
    Finding,
    Location,
    Severity,
    ToolInfo,
)

TOOL = ToolInfo(name="assayly", version="test")


class MarkerCheck(Check):
    """Reports every line containing ``TODO-INSECURE`` in ``*.txt`` files of the target."""

    id = "test.marker"
    title = "Insecure marker"

    def run(self, ctx: CheckContext) -> list[Finding]:
        findings = []
        for path in sorted(ctx.target.rglob("*.txt")):
            rel = path.relative_to(ctx.target).as_posix()
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if "TODO-INSECURE" in line:
                    location = Location(path=rel, start_line=number, end_line=number)
                    findings.append(
                        ctx.finding(
                            rule_id="marker",
                            title="Insecure marker",
                            message=f"Marker found in {rel}",
                            severity=Severity.HIGH,
                            tool=TOOL,
                            locations=[location],
                            evidence=[ctx.evidence("marker line", location=location, snippet=line)],
                            classifications=[
                                Classification(taxonomy="CWE", taxonomy_version="4.16", id="CWE-1")
                            ],
                            remediation="Remove the marker.",
                        )
                    )
        return findings


class HunchCheck(Check):
    """Produces a finding without evidence, which must be reported as needs_review."""

    id = "test.hunch"
    title = "Hunch"

    def run(self, ctx: CheckContext) -> list[Finding]:
        return [
            ctx.finding(
                rule_id="hunch",
                title="Hunch",
                message="Might be an issue",
                severity=Severity.CRITICAL,
                tool=TOOL,
            )
        ]


class NeedsToolCheck(Check):
    id = "test.needs-tool"
    title = "Needs a missing tool"
    required_tools = ("definitely-not-installed-tool",)

    def run(self, ctx: CheckContext) -> list[Finding]:
        raise AssertionError("must not run without its tool")


class NetworkCheck(Check):
    id = "test.network"
    title = "Needs network"
    needs_network = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        return []


class SkippingCheck(Check):
    id = "test.skipping"
    title = "Skips itself"

    def run(self, ctx: CheckContext) -> list[Finding]:
        raise CheckSkipped("nothing to analyse")


class CrashingCheck(Check):
    id = "test.crashing"
    title = "Crashes"

    def run(self, ctx: CheckContext) -> list[Finding]:
        raise RuntimeError("boom")


class NotACheck:
    id = "test.not-a-check"


class EvidenceStrippingCheck(Check):
    """Bypasses the model validator to emit a confirmed finding without evidence."""

    id = "test.evidence-stripping"
    title = "Violates the evidence rule"

    def run(self, ctx: CheckContext) -> list[Finding]:
        finding = MarkerCheck().run(ctx)[0]
        finding.evidence.clear()
        return [finding]


class BadToolsCheck(Check):
    id = "test.bad-tools"
    title = "Declares tools as a string"
    required_tools = "git"  # type: ignore[assignment]

    def run(self, ctx: CheckContext) -> list[Finding]:
        return []


class FixedIdCheck(Check):
    """Emits a finding with a hard-coded id, which collides when two instances run."""

    title = "Fixed id"
    description = "Emits a finding whose id ignores the check id."

    def __init__(self, check_id: str) -> None:
        self.id = check_id

    def run(self, ctx: CheckContext) -> list[Finding]:
        finding = ctx.finding(
            rule_id="fixed",
            title="Fixed",
            message="m",
            severity=Severity.LOW,
            tool=ToolInfo(name="assayly", version="test"),
        )
        return [finding.model_copy(update={"id": "same-id"})]


def _inventory(ctx: CheckContext, run_id: str | None = None) -> ConnectorInventory:
    return ConnectorInventory(
        tenant_id=ctx.tenant_id,
        run_id=run_id or ctx.run_id,
        check_id=ctx.check_id,
        catalog_version="test",
        connectors=[
            Connector(
                client="test-client",
                name="files",
                config=Location(path="mcp.json", start_line=1),
                transport="stdio",
                command="npx",
                package="files-server@1.0.0",
                pinned=True,
                env_keys=["TOKEN"],
                capabilities=[Capability.READS_PRIVATE],
            )
        ],
    )


class InventoryCheck(Check):
    """Adds a connector inventory and no findings."""

    id = "test.inventory"
    title = "Inventory"

    def run(self, ctx: CheckContext) -> list[Finding]:
        ctx.add_inventory(_inventory(ctx))
        return []


class InventoryThenCrashCheck(Check):
    """Adds an inventory, then fails: the inventory must not reach the report."""

    id = "test.inventory-crash"
    title = "Inventory then crash"

    def run(self, ctx: CheckContext) -> list[Finding]:
        ctx.add_inventory(_inventory(ctx))
        raise RuntimeError("boom")


class ForeignInventoryCheck(Check):
    """Adds an inventory that claims another run."""

    id = "test.inventory-foreign"
    title = "Foreign inventory"

    def run(self, ctx: CheckContext) -> list[Finding]:
        ctx.add_inventory(_inventory(ctx, run_id="other-run"))
        return []
