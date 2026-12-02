"""Human reports: a scored, prioritised view of a run, rendered from templates.

Everything a report decides (dimensions, scoring, weights, roadmap buckets, taxonomies, rule
mappings, templates) comes from a report profile, so it can change without a code change.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from jinja2 import Template, TemplateError

from assayly.models import Report
from assayly.reporting.overrides import Overrides, load_overrides
from assayly.reporting.profile import Profile, ProfileError, load_profile
from assayly.reporting.render import environment, html_escape, md_escape
from assayly.reporting.view import ReportView, build_view

__all__ = [
    "HtmlReporter",
    "MarkdownReporter",
    "Overrides",
    "Profile",
    "ProfileError",
    "ReportView",
    "TemplateReporter",
    "build_view",
    "human_reporters",
    "load_overrides",
    "load_profile",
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


def human_reporters(
    profile: Profile | None = None, overrides: Overrides | None = None
) -> list[TemplateReporter]:
    """The human reports, sharing one loaded profile."""
    profile = profile or load_profile()
    return [MarkdownReporter(profile, overrides), HtmlReporter(profile, overrides)]
