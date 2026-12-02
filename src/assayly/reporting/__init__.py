"""Human reports: a scored, prioritised view of a run, rendered from templates.

Everything a report decides (dimensions, scoring, weights, roadmap buckets, taxonomies, rule
mappings, templates) comes from a report profile, so it can change without a code change.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from jinja2 import Template, TemplateError

from assayly.models import Report
from assayly.reporting.profile import Profile, ProfileError, load_profile
from assayly.reporting.render import environment
from assayly.reporting.view import ReportView, build_view

__all__ = [
    "MarkdownReporter",
    "Profile",
    "ProfileError",
    "ReportView",
    "build_view",
    "load_profile",
]


@dataclass(frozen=True)
class MarkdownReporter:
    """``report.md``; the profile and its compiled template are loaded once per reporter."""

    profile: Profile = field(default_factory=load_profile)
    filename: str = "report.md"
    template: str = "report.md.j2"

    def __post_init__(self) -> None:
        try:
            compiled = environment(self.profile).get_template(self.template)
        except TemplateError as exc:  # a custom template that does not compile
            raise ProfileError(f"invalid report template {self.template!r}: {exc}") from None
        object.__setattr__(self, "_compiled", compiled)

    def render(self, report: Report) -> bytes:
        compiled: Template = self.__dict__["_compiled"]
        return compiled.render(view=build_view(report, self.profile)).encode("utf-8")
