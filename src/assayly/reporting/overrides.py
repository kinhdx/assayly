"""Assessor score overrides: a score per dimension with the reason, shown next to the computed one.

An overrides file belongs to one engagement (unlike a profile, which is reused)::

    scores:
      permissions:
        score: 2
        reason: Service-role key shared with the support tool (interview, 2026-12-02).
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from assayly.reporting.profile import Profile, ProfileError, quiet


class ScoreOverride(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    score: int = Field(ge=0, strict=True)
    reason: str = Field(min_length=1, description="Why the assessor's score differs.")

    @field_validator("reason")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("reason must not be blank")
        return value.strip()


class Overrides(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scores: dict[str, ScoreOverride] = Field(default_factory=dict)

    def check(self, profile: Profile) -> Overrides:
        """Raise ProfileError for an unknown dimension or a score above the profile's scale."""
        known = {d.id for d in profile.dimensions}
        for dimension, override in self.scores.items():
            if dimension not in known:
                raise ProfileError(f"score override for unknown dimension {dimension!r}")
            if override.score > profile.scoring.max_score:
                raise ProfileError(
                    f"score override for {dimension!r} is above {profile.scoring.max_score}"
                )
        return self


def load_overrides(path: Path, profile: Profile) -> Overrides:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ProfileError(f"cannot read overrides {path}: {type(exc).__name__}") from None
    except yaml.YAMLError:
        raise ProfileError(f"invalid YAML in overrides {path}") from None
    try:
        return Overrides.model_validate({} if data is None else data).check(profile)
    except ValidationError as exc:
        raise ProfileError(f"invalid overrides {path}: {quiet(exc)}") from None
