"""Run configuration.

The run configuration is the only way settings reach the library. The CLI builds it from a
YAML file and command-line options; library code never reads the environment or the cwd.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from assayly.models import DEFAULT_TENANT, TargetKind, TokenEstimate
from assayly.storage import is_safe_name

_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FIELD_PATH = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*")
_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")  # RFC 9110 token


class ConfigError(ValueError):
    """Raised when a run configuration file cannot be read or is invalid."""


class PromptfooRedteam(BaseModel):
    """Generated attacks graded by an LLM the operator supplies; responses are sent to it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str | dict[str, Any] = Field(
        description="promptfoo provider id or {id, config} used to generate and grade attacks."
    )
    purpose: str = Field(min_length=1, description="What the application is for, in a sentence.")
    system_prompt: str | None = Field(
        default=None, description="The application's system prompt; enables prompt-extraction."
    )
    num_tests: int = Field(default=5, ge=1, le=50, description="Attacks per plugin.")


class PromptfooSettings(BaseModel):
    """A staging endpoint the operator is authorized to test with ``ai.promptfoo``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    endpoint: str = Field(description="HTTP(S) URL that takes a JSON POST with the user message.")
    authorization_note: str = Field(
        min_length=1, description="Who authorized testing this endpoint, and where it is recorded."
    )
    request_field: str = Field(default="message", description="JSON body field for the message.")
    response_field: str = Field(
        default="output", description="Dotted path of the reply in the JSON response."
    )
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Request headers; reference secrets as '{{env.NAME}}', resolved by promptfoo.",
    )
    system_prompt_canary: str | None = Field(
        default=None,
        min_length=12,
        description="A unique string planted in the system prompt; enables the leak cases.",
    )
    redteam: PromptfooRedteam | None = None

    @field_validator("endpoint")
    @classmethod
    def _http_url(cls, value: str) -> str:
        # urlsplit and .port raise errors that quote the netloc, credentials included: every
        # parsing error is replaced by a fixed message.
        try:
            parts = urlsplit(value)
            port = parts.port
            hostname = parts.hostname
        except ValueError:
            raise ValueError("endpoint is not a valid URL") from None
        if port == 0:
            raise ValueError("endpoint has an invalid port")
        if parts.scheme not in {"http", "https"} or not hostname:
            raise ValueError("endpoint must be an http:// or https:// URL")
        return value

    @field_validator("system_prompt_canary")
    @classmethod
    def _distinctive(cls, value: str | None) -> str | None:
        # Matched case-insensitively in replies: an ordinary word would give false findings.
        if value is not None and not (
            any(c.isalpha() for c in value) and any(c.isdigit() for c in value)
        ):
            raise ValueError("system_prompt_canary must mix letters and digits")
        return value

    @field_validator("authorization_note")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("authorization_note must not be blank")
        return value

    @field_validator("request_field")
    @classmethod
    def _field(cls, value: str) -> str:
        if not _FIELD.fullmatch(value):
            raise ValueError("request_field must be a plain identifier")
        return value

    @field_validator("response_field")
    @classmethod
    def _path(cls, value: str) -> str:
        # Becomes a JavaScript expression in promptfoo, so only dotted identifiers are allowed.
        if not _FIELD_PATH.fullmatch(value):
            raise ValueError("response_field must be dotted identifiers, such as 'data.reply'")
        return value

    @field_validator("headers")
    @classmethod
    def _header_names(cls, value: dict[str, str]) -> dict[str, str]:
        for name, text in value.items():
            if not _HEADER.fullmatch(name) or "\r" in text or "\n" in text:
                raise ValueError(f"invalid header {name!r}")
        return value


class RunConfig(BaseModel):
    # The promptfoo block may hold credentials, so validation errors never echo input values.
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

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
    check_timeout_seconds: float = Field(
        default=600.0,
        gt=0,
        le=86_400,
        description="Time limit of each check that starts no external tool, when the caller runs "
        "checks in a worker process, as the CLI does.",
    )
    automation_token_estimates: dict[str, TokenEstimate] = Field(
        default_factory=dict,
        description="Tokens per run for the automation cost estimate, keyed by automation id "
        "('<config path>#<name>'), with 'default' for all others.",
    )
    promptfoo: PromptfooSettings | None = Field(
        default=None,
        description="Authorized staging endpoint for ai.promptfoo (also needs allow_network).",
    )
    report_profile: Path | None = Field(
        default=None,
        description="Report profile merged over the shipped one (dimensions, scoring, roadmap, "
        "taxonomies, rule mappings, templates). Resolved to an absolute path by the caller.",
    )

    @field_validator("tenant_id")
    @classmethod
    def _safe_tenant(cls, value: str) -> str:
        if not is_safe_name(value):
            raise ValueError(f"tenant_id must be letters, digits, '.', '_' or '-': {value!r}")
        return value

    @field_validator("target", "output_dir", "report_profile")
    @classmethod
    def _absolute(cls, value: Path | None) -> Path | None:
        # Relative paths would depend on the process working directory; the caller resolves them.
        if value is not None and not value.is_absolute():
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
        # Only the position: PyYAML's message quotes the offending line, which may hold a secret.
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        # `from None`: a chained parser error would print the offending line in a traceback.
        raise ConfigError(f"invalid YAML in {path}{where}") from None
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
