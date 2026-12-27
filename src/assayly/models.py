"""Domain models.

Every model is a pydantic model so it can be serialised to JSON and exported as JSON Schema.
Documents written to disk carry ``schema_version``; run-scoped objects carry ``tenant_id`` and
``run_id`` so that a hosted, multi-tenant store can hold them without a schema change.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "0.5.0"

DEFAULT_TENANT = "local"


def _relative_posix_path(value: str) -> str:
    """Accept only a normalised POSIX path relative to the target root.

    Absolute paths, drive letters, URI schemes (anything with ``:``), backslashes, empty, ``.`` and
    ``..`` segments are rejected, so outputs stay portable and never leak local directories.
    """
    if not value or "\\" in value or ":" in value or value.startswith("/"):
        raise ValueError(f"path must be a POSIX path relative to the target root: {value!r}")
    if any(part in {"", ".", ".."} for part in value.split("/")):
        raise ValueError(f"path must be normalised and stay inside the target root: {value!r}")
    return value


# The same rule as ``_relative_posix_path``, for consumers that validate against the JSON Schema.
RELATIVE_PATH_PATTERN = r"^(?!/)(?!.*[\\:])(?!(?:.*/)?\.{1,2}(?:/|$))(?!.*//)(?!.*/$).+$"

# Suffix of the SARIF rule that holds findings needing review; reserved so it cannot collide.
REVIEW_RULE_SUFFIX = "/needs-review"

RelativePath = Annotated[
    str,
    AfterValidator(_relative_posix_path),
    Field(json_schema_extra={"pattern": RELATIVE_PATH_PATTERN}),
]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Ordering for thresholds: info is 0, critical is 4."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class FindingStatus(StrEnum):
    """``confirmed`` requires evidence; anything without it is reported as ``needs_review``."""

    CONFIRMED = "confirmed"
    NEEDS_REVIEW = "needs_review"


class CheckOutcome(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    ERROR = "error"


class TargetKind(StrEnum):
    APP = "app"
    AI_SYSTEM = "ai_system"


class Location(_Model):
    path: RelativePath = Field(description="POSIX path relative to the target root.")
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)


class ToolInfo(_Model):
    """The program that produced a finding: an external analyser or Assayly itself."""

    name: str
    version: str


class Classification(_Model):
    """A mapping to an external taxonomy, with the list version it refers to."""

    taxonomy: str = Field(description="For example 'CWE', 'OWASP Top 10', 'OWASP LLM Top 10'.")
    taxonomy_version: str
    id: str


class Evidence(_Model):
    tenant_id: str
    run_id: str
    description: str
    location: Location | None = None
    snippet: str | None = None
    artifact: str | None = Field(
        default=None, description="Storage reference of a stored artefact, such as raw tool output."
    )


class ProofTest(_Model):
    tenant_id: str
    run_id: str
    finding_id: str
    framework: str
    path: RelativePath
    fails_before_fix: bool | None = None
    sha256: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$", description="Digest of the test file as written."
    )


class Finding(_Model):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "if": {"properties": {"status": {"const": "confirmed"}}, "required": ["status"]},
            "then": {"properties": {"evidence": {"minItems": 1}}, "required": ["evidence"]},
        },
    )

    tenant_id: str
    run_id: str
    id: str = Field(description="Unique within a run.")
    check_id: str
    rule_id: str
    title: str
    message: str
    severity: Severity
    status: FindingStatus
    tool: ToolInfo
    locations: list[Location] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    classifications: list[Classification] = Field(default_factory=list)
    remediation: str | None = None

    @field_validator("rule_id")
    @classmethod
    def _rule_id_not_reserved(cls, value: str) -> str:
        if value.endswith(REVIEW_RULE_SUFFIX):
            raise ValueError(f"rule_id must not end with {REVIEW_RULE_SUFFIX!r}: {value!r}")
        return value

    @model_validator(mode="after")
    def _confirmed_needs_evidence(self) -> Finding:
        if self.status is FindingStatus.CONFIRMED and not self.evidence:
            raise ValueError("a confirmed finding must carry at least one evidence item")
        return self


class Capability(StrEnum):
    """What a connector can do, as far as a static reading can tell."""

    READS_PRIVATE = "reads_private"
    """Reads data that is not public: repositories, files, databases, mail, workspace pages."""
    READS_UNTRUSTED = "reads_untrusted"
    """Ingests content that outsiders can author: web pages, issues, messages, documents."""
    SENDS_OUTBOUND = "sends_outbound"
    """Can move data out of the system: HTTP requests, messages, comments, issues, emails."""
    WRITES = "writes"
    """Changes state in the connected system."""
    EXECUTES = "executes"
    """Runs commands or code."""


Transport = Literal["stdio", "http", "sse", "ws", "unknown"]


class Connector(_Model):
    """One MCP server entry of a client configuration file. Secret values are never stored:
    environment variables and headers are recorded by name only."""

    client: str = Field(description="The client whose configuration declares it, e.g. 'cursor'.")
    name: str
    config: Location
    transport: Transport
    command: str | None = Field(default=None, description="Executable name, without arguments.")
    package: str | None = Field(default=None, description="Package spec run by npx/uvx/etc.")
    pinned: bool | None = Field(
        default=None, description="Whether the package spec fixes an exact version."
    )
    url_host: str | None = Field(default=None, description="Host of a remote server's URL.")
    env_keys: list[str] = Field(default_factory=list)
    header_keys: list[str] = Field(default_factory=list)
    disabled: bool = False
    limited: bool = Field(
        default=False,
        description="Tool allow/deny lists or a read-only mode are configured, so not every "
        "catalog capability may apply.",
    )
    catalog_id: str | None = Field(
        default=None, description="Matching entry of the shipped catalog; None when unknown."
    )
    capabilities: list[Capability] = Field(
        default_factory=list, description="From the catalog; empty when the server is unknown."
    )


class ConnectorInventory(_Model):
    """The connector permission matrix: every configured MCP server and its capabilities."""

    # `kind` is always written, so consumers can rely on it to tell inventory kinds apart.
    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_serialization_defaults_required=True
    )

    kind: Literal["connectors"] = "connectors"
    tenant_id: str
    run_id: str
    check_id: str
    catalog_version: str = Field(description="Version (date) of the capability catalog used.")
    connectors: list[Connector] = Field(default_factory=list)


AutomationSource = Literal[
    "github-actions",
    "vercel",
    "cloudflare-workers",
    "kubernetes",
    "crontab",
    "render",
    "netlify",
    "supabase-cron",
]
ModelTier = Literal["frontier", "mid", "small"]


class TokenEstimate(_Model):
    """Tokens one run of an automation is assumed to use, summed over all its model calls."""

    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)


class Automation(_Model):
    """One scheduled job declared in the target, with what a static reading can tell about it."""

    id: str = Field(description="'<config path>#<name>'; keys `automation_token_estimates`.")
    source: AutomationSource
    name: str
    config: Location
    schedules: list[str] = Field(description="Schedule expressions as written.")
    timezone: str | None = Field(default=None, description="Declared time zone, if any.")
    suspended: bool = Field(
        default=False,
        description="Declared but not scheduled (Kubernetes `spec.suspend`, a pg_cron job set "
        "inactive); no frequency or cost.",
    )
    runs_per_day: float | None = Field(
        default=None,
        ge=0,
        description="Average over a reference year; None when no schedule could be read.",
    )
    min_interval_minutes: int | None = Field(
        default=None,
        ge=0,
        description="Shortest gap between two runs, in whole minutes (0: several runs a minute); "
        "None for one run or none.",
    )
    runs: str | None = Field(
        default=None, description="What the job runs (path, image or command name), no arguments."
    )
    uses_llm: bool = Field(description="The job or the files it calls reference an LLM API.")
    models: list[str] = Field(
        default_factory=list, description="Model ids found, as listed in the price table."
    )
    model_tier: ModelTier | None = Field(
        default=None, description="Highest tier among the models found."
    )
    token_estimate: TokenEstimate | None = None
    token_estimate_source: Literal["config", "default"] | None = None
    estimated_cost_usd_per_day: float | None = Field(
        default=None,
        ge=0,
        description="Estimate: runs per day x tokens per run x list price of the most expensive "
        "model found. None when no model was identified.",
    )


class AutomationInventory(_Model):
    """Scheduled automations and their estimated model cost."""

    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_serialization_defaults_required=True
    )

    kind: Literal["automations"] = "automations"
    tenant_id: str
    run_id: str
    check_id: str
    pricing_version: str = Field(description="Date the model price table was read.")
    automations: list[Automation] = Field(default_factory=list)


Inventory = Annotated[ConnectorInventory | AutomationInventory, Field(discriminator="kind")]
INVENTORY_TYPES = (ConnectorInventory, AutomationInventory)


class Project(_Model):
    tenant_id: str
    name: str


class Target(_Model):
    tenant_id: str
    name: str
    kind: TargetKind = TargetKind.APP


Effort = Literal["S", "M", "L"]


class RuleInfo(_Model):
    """How a check's findings are read in reports: which dimension a rule informs, the effort of a
    typical fix, and whether the rule reports a gap in coverage rather than a defect."""

    match: str = Field(
        min_length=1,
        pattern=r"^[^*]+\*?$|^\*$",
        description="A rule id, or a prefix ending in '*' that matches every rule id starting "
        "with it.",
    )
    dimension: str | None = Field(
        default=None, description="Report dimension id, such as 'security'; None for none."
    )
    effort: Effort | None = Field(
        default=None, description="Typical fix effort: S (hours), M (days), L (weeks)."
    )
    coverage_gap: bool = Field(
        default=False,
        description="The rule reports that part of the target could not be analysed, so the "
        "check's dimensions are only partly covered.",
    )
    credential: bool = Field(
        default=False,
        description="The rule reports a credential that others may be able to read, so a "
        "confirmed finding is dealt with before the rest.",
    )
    why: str | None = Field(
        default=None,
        description="Why a finding matters, in plain words, and under which condition.",
    )


class CheckResult(_Model):
    check_id: str
    outcome: CheckOutcome
    message: str | None = None
    finding_count: int = Field(default=0, ge=0)
    tools: list[ToolInfo] = Field(default_factory=list)
    rules: list[RuleInfo] = Field(
        default_factory=list, description="The check's rule descriptions, as it declares them."
    )
    covers: list[Classification] = Field(
        default_factory=list, description="Taxonomy items the check looks for."
    )
    inputs: int | None = Field(
        default=None,
        ge=0,
        description="Files of the target the check found it applies to; 0 means it found "
        "nothing to check. Absent when unknown: the check did not run to the end, does not "
        "report it, or the run was made with an older Assayly.",
    )


class FileTypeCount(_Model):
    """Files of one type in the target, and which checks read them."""

    type: str = Field(
        description="Lower-case suffix such as '.sql', or the file name if none; "
        "'(other types)' pools the types past 40, code last."
    )
    files: int = Field(ge=0)
    read: int = Field(
        ge=0,
        description="Files of this type that at least one check found it applies to; checks "
        "that read files of any type are listed in ``Coverage.read_all_types`` instead.",
    )
    read_by: list[str] = Field(
        default_factory=list, description="Checks that read at least one file of this type."
    )


class Coverage(_Model):
    """What the checks that ran read, by file type, so a report can say what was not looked at."""

    files: int = Field(ge=0, description="Files in the target, outside vendored directories.")
    file_types: list[FileTypeCount] = Field(
        default_factory=list,
        description="Most files first; a pooled '(other types)' entry comes last.",
    )
    read_all_types: list[str] = Field(
        default_factory=list,
        description="Checks that ran and read files of any type, with their own exclusions "
        "(a secrets scan, say); they say nothing of what a file holds beyond what they look for.",
    )


class AuditRun(_Model):
    schema_version: str = SCHEMA_VERSION
    tenant_id: str
    run_id: str
    project: Project
    target: Target
    assayly_version: str
    started_at: datetime
    finished_at: datetime
    allow_network: bool
    checks: list[CheckResult] = Field(default_factory=list)
    coverage: Coverage | None = Field(
        default=None, description="Absent for runs made with an older Assayly."
    )
    notes: list[str] = Field(default_factory=list)


class Report(_Model):
    """The document written as ``findings.json``."""

    schema_version: str = SCHEMA_VERSION
    tenant_id: str
    run_id: str
    run: AuditRun
    findings: list[Finding] = Field(default_factory=list)
    inventories: list[Inventory] = Field(
        default_factory=list, description="Structured inventories produced by checks."
    )
    proof_tests: list[ProofTest] = Field(default_factory=list)
