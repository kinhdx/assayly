"""Report profile: every choice a report makes, as data.

The shipped profile (``data/profile.yaml``) is the default. A profile file given by the operator is
merged over it: mappings merge key by key, lists and scalars replace. Dimensions, scoring caps,
weights, limits, roadmap buckets, taxonomies, extra rule mappings and the template directory can
all change per engagement without a code change.
"""

from __future__ import annotations

from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from assayly.models import Classification, Effort, FindingStatus, RuleInfo, Severity

DEFAULT_PROFILE = "profile.yaml"
TAXONOMY_DIR = "taxonomies"


class ProfileError(ValueError):
    """Raised when a report profile or a taxonomy file cannot be read or is invalid."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Dimension(_Model):
    id: str = Field(pattern=r"^[a-z0-9_]+$")
    title: str
    description: str = ""


class Floor(_Model):
    """Score given when a dimension has at least ``count`` confirmed findings of ``severity``."""

    severity: Severity
    count: int = Field(ge=1)
    score: int = Field(ge=0)


class Scoring(_Model):
    max_score: int = Field(ge=1)
    caps: dict[Severity, int] = Field(
        description="Highest score allowed when this is the worst confirmed severity; a "
        "severity left out does not lower the score."
    )
    floor: Floor | None = None
    review_cap: int = Field(ge=0, description="Highest score while findings need review.")

    @model_validator(mode="after")
    def _within_scale(self) -> Scoring:
        values = [*self.caps.values(), self.review_cap, *([self.floor.score] if self.floor else [])]
        if any(not 0 <= value <= self.max_score for value in values):
            raise ValueError(f"every score must be between 0 and max_score ({self.max_score})")
        return self


class Limits(_Model):
    top_fixes: int = Field(ge=0)
    review_items: int = Field(ge=0)
    locations_per_fix: int = Field(ge=0)
    appendix_findings: int = Field(ge=0)


class BucketRule(_Model):
    """A fix lands in the bucket of the first rule whose every given condition matches."""

    bucket: str = Field(min_length=1)
    status: list[FindingStatus] | None = None
    severity: list[Severity] | None = None
    effort: list[Effort] | None = None
    credential: bool | None = Field(
        default=None, description="Whether the rule reports a credential others may read."
    )


class ProfileRule(RuleInfo):
    """A rule mapping from the profile; ``check`` limits it to one check's findings."""

    check: str | None = None


class TaxonomyItem(_Model):
    id: str
    title: str


class Taxonomy(_Model):
    """One version of an external list, as findings name it in their classifications."""

    id: str
    name: str = Field(description="Equal to Classification.taxonomy.")
    version: str = Field(description="Equal to Classification.taxonomy_version.")
    source: str
    read: str = Field(description="Date the list was read from its source.")
    items: list[TaxonomyItem] = Field(min_length=1)

    def classification(self, item: TaxonomyItem) -> Classification:
        return Classification(taxonomy=self.name, taxonomy_version=self.version, id=item.id)


class Profile(_Model):
    dimensions: list[Dimension] = Field(min_length=1)
    scoring: Scoring
    severity_weights: dict[Severity, int]
    effort_weights: dict[Effort, int]
    default_effort: Effort
    limits: Limits
    roadmap: list[BucketRule]
    taxonomies: list[Taxonomy] = Field(default_factory=list)
    rules: list[ProfileRule] = Field(default_factory=list)
    templates: Path | None = Field(
        default=None, description="Directory whose templates replace the shipped ones."
    )

    @model_validator(mode="after")
    def _unique_ids(self) -> Profile:
        for kind, ids in (
            ("dimension", [d.id for d in self.dimensions]),
            ("taxonomy", [t.id for t in self.taxonomies]),
        ):
            if len(ids) != len(set(ids)):
                raise ValueError(f"duplicate {kind} id in the profile")
        missing = set(Severity) - set(self.severity_weights)
        if missing:
            raise ValueError(f"severity_weights is missing {sorted(missing)}")
        last = self.roadmap[-1] if self.roadmap else None
        if last is None or last.model_dump(exclude={"bucket"}, exclude_none=True):
            # Without a catch-all, a fix that matches no rule would silently leave the roadmap.
            raise ValueError("the last roadmap rule must have no conditions (a catch-all bucket)")
        return self


def load_profile(path: Path | None = None) -> Profile:
    """The shipped profile, with the file at ``path`` (if any) merged over it.

    Taxonomies are named by the id of a shipped list or by a path relative to the profile file;
    ``templates`` is relative to the profile file too.
    """
    data = _yaml(files(__package__).joinpath("data", DEFAULT_PROFILE).read_text("utf-8"), "")
    base: Path | None = None
    if path is not None:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ProfileError(f"cannot read report profile {path}: {exc}") from exc
        data = _merge(data, _yaml(text, str(path)))
        base = path.parent
    taxonomies = data.get("taxonomies") or []
    if not isinstance(taxonomies, list):
        raise ProfileError("taxonomies must be a list of taxonomy ids or file paths")
    data["taxonomies"] = [_taxonomy(str(name), base) for name in taxonomies]
    if base is not None and data.get("templates"):
        data["templates"] = base / str(data["templates"])
        if not data["templates"].is_dir():
            raise ProfileError(f"templates directory not found: {data['templates']}")
    try:
        return Profile.model_validate(data)
    except ValidationError as exc:
        raise ProfileError(f"invalid report profile: {quiet(exc)}") from None


def _taxonomy(name: str, base: Path | None) -> dict[str, Any]:
    shipped = files(__package__).joinpath("data", TAXONOMY_DIR, f"{name}.yaml")
    if shipped.is_file():
        data = _yaml(shipped.read_text("utf-8"), name)
    elif base is not None and (base / name).is_file():
        try:
            text = (base / name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ProfileError(f"cannot read taxonomy {name!r}: {type(exc).__name__}") from None
        data = _yaml(text, name)
    else:
        raise ProfileError(f"unknown taxonomy {name!r}: not shipped and no such file")
    try:
        return Taxonomy.model_validate(data).model_dump()
    except ValidationError as exc:
        raise ProfileError(f"invalid taxonomy {name!r}: {quiet(exc)}") from None


def quiet(exc: ValidationError) -> str:
    """Where and what failed, without echoing the input values."""
    return "; ".join(
        f"{'.'.join(str(p) for p in e['loc']) or '(top level)'}: {e['msg']}" for e in exc.errors()
    )


def _yaml(text: str, where: str) -> dict[str, Any]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        raise ProfileError(f"invalid YAML in {where or 'the shipped profile'}") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ProfileError(f"{where or 'the shipped profile'} must be a mapping")
    return data


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged


PROFILE_RECORD = "report-profile.json"


def load_profile_record(path: Path) -> Profile:
    """The resolved profile recorded with a run (taxonomies included).

    The record is data from the run directory, which others may have written or sent, so it
    never selects templates: Jinja templates run as code. A record that names a template
    directory is refused; the operator passes the profile again to use those templates.
    """
    try:
        profile = Profile.model_validate_json(path.read_bytes())
    except OSError as exc:
        raise ProfileError(f"cannot read {path.name}: {type(exc).__name__}") from None
    except ValidationError as exc:
        raise ProfileError(
            f"invalid {path.name} (an older or edited record?): {quiet(exc)}; pass --report-profile"
        ) from None
    if profile.templates is not None:
        raise ProfileError(
            f"the recorded profile uses custom templates ({profile.templates}), which are code; "
            "pass --report-profile to use them"
        )
    return profile
