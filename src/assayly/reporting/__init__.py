"""Human reports: a scored, prioritised view of a run, rendered from templates.

Everything a report decides (dimensions, scoring, weights, roadmap buckets, taxonomies, rule
mappings, templates) comes from a report profile, so it can change without a code change.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import ClassVar

from jinja2 import Template, TemplateError

from assayly.models import FindingStatus, Report
from assayly.reporting.overrides import Overrides, load_overrides
from assayly.reporting.profile import (
    PROFILE_RECORD,
    Profile,
    ProfileError,
    load_profile,
    load_profile_record,
)
from assayly.reporting.render import environment, html_escape, md_escape
from assayly.reporting.view import ReportView, build_view

__all__ = [
    "PROFILE_RECORD",
    "HtmlReporter",
    "MarkdownReporter",
    "Overrides",
    "Profile",
    "ProfileError",
    "ProfileRecorder",
    "ReportView",
    "TemplateReporter",
    "build_view",
    "human_reporters",
    "load_overrides",
    "load_profile",
    "load_profile_record",
    "ownership_problem",
]


@dataclass(frozen=True)
class TemplateReporter:
    """A report rendered from a template; the profile and the compiled template are loaded once.

    Every value the template outputs goes through ``escape``, the boundary for the format.
    """

    filename: str
    template: str
    escape: Callable[[str], str]
    profile: Profile = field(default_factory=load_profile)
    overrides: Overrides | None = None

    def __post_init__(self) -> None:
        if self.overrides is not None:
            self.overrides.check(self.profile)
        try:
            compiled = environment(self.profile, self.escape).get_template(self.template)
        except TemplateError as exc:  # a custom template that does not compile
            raise ProfileError(f"invalid report template {self.template!r}: {exc}") from None
        object.__setattr__(self, "_compiled", compiled)

    def render(self, report: Report) -> bytes:
        compiled: Template = self.__dict__["_compiled"]
        view = build_view(report, self.profile, self.overrides)
        return compiled.render(view=view).encode("utf-8")


def MarkdownReporter(
    profile: Profile | None = None, overrides: Overrides | None = None
) -> TemplateReporter:
    """``report.md``: Markdown that pastes into a pull request or a ticket."""
    return TemplateReporter(
        "report.md", "report.md.j2", md_escape, profile or load_profile(), overrides
    )


def HtmlReporter(
    profile: Profile | None = None, overrides: Overrides | None = None
) -> TemplateReporter:
    """``report.html``: one self-contained page (inline styles, no scripts, nothing fetched)."""
    return TemplateReporter(
        "report.html", "report.html.j2", html_escape, profile or load_profile(), overrides
    )


@dataclass(frozen=True)
class ProfileRecorder:
    """``report-profile.json``: the resolved profile, so `assayly report` renders again with it.

    It names the template directory as an absolute path, so it stays with the run's local files;
    findings.json, which is shared, does not hold it.
    """

    profile: Profile = field(default_factory=load_profile)
    filename: str = PROFILE_RECORD
    # Written only when every report before it was: the record describes the reports on disk.
    after_all_written: ClassVar[bool] = True

    def render(self, report: Report) -> bytes:
        data = self.profile.model_dump(mode="json")
        # What a rule entry leaves out comes from the check; a default written here would win.
        data["rules"] = [r.model_dump(mode="json", exclude_unset=True) for r in self.profile.rules]
        return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def ownership_problem(report: Report) -> str | None:
    """Why a findings.json does not hold together: an object of another tenant or run, or a proof
    test of a finding that is not confirmed in it. None when it does."""
    key = (report.tenant_id, report.run_id)
    run = report.run
    if (run.tenant_id, run.run_id) != key or {run.project.tenant_id, run.target.tenant_id} != {
        report.tenant_id
    }:
        return "its run belongs to another tenant or run"
    for finding in report.findings:
        if (finding.tenant_id, finding.run_id) != key:
            return f"finding {finding.id!r} belongs to another tenant or run"
        if any((e.tenant_id, e.run_id) != key for e in finding.evidence):
            return f"evidence of finding {finding.id!r} belongs to another tenant or run"
    if any((i.tenant_id, i.run_id) != key for i in report.inventories):
        return "an inventory belongs to another tenant or run"
    if len({f.id for f in report.findings}) != len(report.findings):
        return "two findings share an id"
    confirmed = {f.id for f in report.findings if f.status is FindingStatus.CONFIRMED}
    if len({t.path for t in report.proof_tests}) != len(report.proof_tests):
        return "two proof tests share a path"
    for test in report.proof_tests:
        if (test.tenant_id, test.run_id) != key or test.finding_id not in confirmed:
            return f"proof test {test.path!r} does not belong to a confirmed finding of this run"
    return None


def human_reporters(
    profile: Profile | None = None, overrides: Overrides | None = None
) -> list[TemplateReporter]:
    """The human reports, sharing one loaded profile."""
    profile = profile or load_profile()
    return [MarkdownReporter(profile, overrides), HtmlReporter(profile, overrides)]
