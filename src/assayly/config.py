"""Run configuration.

The run configuration is the only way settings reach the library. The CLI builds it from a
YAML file and command-line options; library code never reads the environment or the cwd.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from assayly.models import DEFAULT_TENANT, TargetKind, TokenEstimate
from assayly.storage import is_safe_name


class ConfigError(ValueError):
    """Raised when a run configuration file cannot be read or is invalid."""


class RunConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: Path = Field(
        description="Directory to audit. Resolved to an absolute path by the caller."
    )
    output_dir: Path = Field(description="Directory under which run directories are created.")
    tenant_id: str = DEFAULT_TENANT
    project: str = "default"
    target_name: str | None = None
    target_kind: TargetKind = TargetKind.APP
    enabled_checks: list[str] | None = Field(
        default=None, description="Check ids to run. None means every discovered check."
    )
    disabled_checks: list[str] = Field(default_factory=list)
    allow_network: bool = Field(
        default=False, description="Opt-in for checks that send data to third-party services."
    )
    tool_timeout_seconds: float = Field(default=600.0, gt=0)
    automation_token_estimates: dict[str, TokenEstimate] = Field(
        default_factory=dict,
        description="Tokens per run for the automation cost estimate, keyed by automation id "
        "('<config path>#<name>'), with 'default' for all others.",
    )

    @field_validator("tenant_id")
    @classmethod
    def _safe_tenant(cls, value: str) -> str:
        if not is_safe_name(value):
            raise ValueError(f"tenant_id must be letters, digits, '.', '_' or '-': {value!r}")
        return value

    @field_validator("target", "output_dir")
    @classmethod
    def _absolute(cls, value: Path) -> Path:
        # Relative paths would depend on the process working directory; the caller resolves them.
        if not value.is_absolute():
            raise ValueError(f"path must be absolute: {value}")
        return value

    @property
    def resolved_target_name(self) -> str:
        return self.target_name or self.target.name


def load_config_file(path: Path) -> dict[str, Any]:
    """Read a YAML run configuration file into a mapping of overrides."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"config {path} must be a mapping at the top level")
    return data


def build_config(file_values: dict[str, Any], overrides: dict[str, Any]) -> RunConfig:
    """Merge file values with command-line overrides (overrides win) and validate."""
    merged = {**file_values, **{k: v for k, v in overrides.items() if v is not None}}
    try:
        return RunConfig.model_validate(merged)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc
