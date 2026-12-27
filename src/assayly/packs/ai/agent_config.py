"""Coding-agent settings and commands that let an agent act without a human approving it.

Reads project files only, as listed in ``data/agent-settings.yaml``:

- agent settings files (Claude Code, Codex CLI, Gemini CLI; Cursor, VS Code and Aider for review):
  whole-shell pre-approval, approval or sandbox turned off, MCP servers approved automatically;
- scripts and CI files that run an agent with a bypass flag (``--dangerously-skip-permissions``,
  ``--yolo``), or a CI action anyone can trigger;
- personal settings files that do not belong in a repository.

Settings that the vendor documentation does not confirm, or that current versions ignore in a
project file, are reported for review. Nothing is executed.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any, ClassVar

import yaml
from pydantic import ValidationError

from assayly import __version__
from assayly.checks import Check, CheckContext, declared_rules
from assayly.models import Classification, Finding, Location, Severity, ToolInfo
from assayly.packs.ai._agent_reading import flag_hits, input_hits, setting_hits
from assayly.packs.ai._gitignore import ignored
from assayly.packs.ai._mcp_sources import MAX_BYTES, ConfigFile, Source, load_file
from assayly.packs.app._tools import cwe, iter_files
from assayly.taxonomies import asi, llm

TOOL = ToolInfo(name="assayly", version=__version__)
_WORKFLOWS = (".github/workflows/*.yml", ".github/workflows/*.yaml")


@cache
def load_catalog() -> dict[str, Any]:
    text = (files("assayly.packs.ai") / "data" / "agent-settings.yaml").read_text(encoding="utf-8")
    data: dict[str, Any] = yaml.safe_load(text)
    return data


def matches(rel: str, pattern: str) -> bool:
    """``pattern`` matches the last path parts of ``rel`` (so a sub-project's files count)."""
    parts, wanted = rel.split("/"), pattern.split("/")
    return len(parts) >= len(wanted) and all(
        fnmatch.fnmatchcase(part, want)
        for part, want in zip(parts[-len(wanted) :], wanted, strict=True)
    )


@dataclass
class _File:
    path: Path
    rel: str


class AgentConfigCheck(Check):
    id = "ai.agent-config"
    report_rules, report_covers = declared_rules("assayly.packs.ai", id)
    title = "Coding-agent approval settings"
    description: ClassVar[str] = (
        "Reports coding-agent settings and CI or script commands that let an agent run shell "
        "commands, edit files or use MCP tools without a human approving them."
    )
    reports_inputs: ClassVar[bool] = True

    def __init__(self, catalog: dict[str, Any] | None = None) -> None:
        self._catalog = catalog

    def run(self, ctx: CheckContext) -> list[Finding]:
        catalog = self._catalog or load_catalog()
        findings: list[Finding] = []
        for path in iter_files(ctx.target):
            rel = path.relative_to(ctx.target).as_posix()
            try:
                Location(path=rel)
            except ValidationError:  # a name the report cannot hold
                continue
            file = _File(path, rel)
            for agent in catalog["settings"]:
                if any(matches(rel, pattern) for pattern in agent["files"]):
                    ctx.note_input(rel)
                    findings.extend(_settings(ctx, catalog, agent, file))
            for local in catalog["local_files"]:
                if matches(rel, local["file"]):
                    ctx.note_input(rel)
                    if not ignored(ctx.target, rel):
                        findings.append(_local(ctx, catalog, local, file))
            if any(matches(rel, pattern) for pattern in catalog["commands"]["files"]):
                ctx.note_input(rel)
                findings.extend(_commands(ctx, catalog, file))
        return findings


# --- settings files -----------------------------------------------------------------------------


def _settings(
    ctx: CheckContext, catalog: dict[str, Any], agent: dict[str, Any], file: _File
) -> list[Finding]:
    config = ConfigFile(
        path=file.path, rel=file.rel, source=Source(agent["agent"], "", agent["syntax"])
    )
    error = load_file(config)
    if error is None and not isinstance(config.data, dict):
        error = "the top level is not a mapping"
    if error is not None:
        return [_unreadable(ctx, file.rel, error)]
    found: list[Finding] = []
    seen: set[tuple[str, int | None]] = set()
    for rule in agent["checks"]:
        hits = setting_hits(config.data, rule)
        if not hits:
            continue
        confirmed = rule.get("confirmed", agent.get("confirmed", True))
        setting = ".".join(rule["path"])
        line = _setting_line(config, rule["path"], hits[0])
        if (rule["rule"], line) in seen:  # two alternatives of one rule matched the same setting
            continue
        seen.add((rule["rule"], line))
        where = Location(path=file.rel, start_line=line, end_line=line)
        values = ", ".join(hits)
        message = (
            f"{file.rel} sets `{setting}` to {values} for {agent['agent']}, which {rule['effect']}."
        )
        if rule.get("note"):
            message += f" {rule['note']}"
        if not confirmed and not rule.get("note"):
            message += " The documentation could not confirm that the agent reads it from here."
        finding = _finding(
            ctx,
            catalog,
            rule["rule"],
            message,
            rule["severity"],
            where,
            snippet=f"{setting}: {values}" if confirmed else None,
        )
        if agent["syntax"] in ("json", "toml"):
            spec = {
                k: rule[k]
                for k in ("path", "values", "pattern", "when", "overridden_by")
                if k in rule
            }
            finding = ctx.add_proof(
                finding, "agent_setting_removed", file=file.rel, syntax=agent["syntax"], rule=spec
            )
        found.append(finding)
    return found


def _setting_line(config: ConfigFile, path: list[str], value: str) -> int | None:
    key = path[-1]
    if config.source.syntax == "json":
        line = config.key_line(key)
        if line is not None and value not in ("true", "false"):
            entry = config.line_of(re.escape(json.dumps(value)), after=line)
            return entry or line
        return line
    separator = "=" if config.source.syntax == "toml" else ":"
    return config.line_of(rf"^[ \t]*[\"']?{re.escape(key)}[\"']?[ \t]*{separator}")


def _local(
    ctx: CheckContext, catalog: dict[str, Any], local: dict[str, Any], file: _File
) -> Finding:
    return _finding(
        ctx,
        catalog,
        "agent-local-settings-committed",
        f"{file.rel} {local['effect']}. Check whether it is committed.",
        local["severity"],
        Location(path=file.rel),
    )


# --- scripts and CI files -----------------------------------------------------------------------


def _commands(ctx: CheckContext, catalog: dict[str, Any], file: _File) -> list[Finding]:
    try:
        if file.path.stat().st_size > MAX_BYTES:
            return [_unreadable(ctx, file.rel, f"larger than {MAX_BYTES // 1_000_000} MB")]
        text = file.path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        return [_unreadable(ctx, file.rel, f"cannot read the file ({exc.strerror or 'error'})")]
    name = Path(file.rel).name
    found: list[Finding] = []
    for agent in catalog["commands"]["agents"]:
        confirmed = agent.get("confirmed", True)
        keys = agent.get("keys", [])
        try:
            hits = flag_hits(text, name, agent["programs"], keys, agent["flags"])
        except ValueError as exc:  # package.json that is not JSON, or nested too deeply
            invalid = isinstance(exc, json.JSONDecodeError)
            return [_unreadable(ctx, file.rel, "invalid JSON" if invalid else str(exc))]
        for line, flag in hits:
            where = Location(path=file.rel, start_line=line, end_line=line)
            message = (
                f"{file.rel}:{line} runs {agent['agent']} with `{flag}`, so it acts without "
                "anyone approving its commands."
            )
            if not confirmed:
                message += " The documentation could not confirm what this flag does."
            finding = _finding(
                ctx,
                catalog,
                "agent-unattended-flag",
                message,
                agent["severity"],
                where,
                snippet=flag if confirmed else None,
            )
            found.append(
                ctx.add_proof(
                    finding,
                    "agent_flag_removed",
                    file=file.rel,
                    name=name,
                    programs=agent["programs"],
                    keys=keys,
                    flag=flag.split(" "),
                )
            )
    if any(matches(file.rel, pattern) for pattern in _WORKFLOWS):
        for item in catalog["commands"]["inputs"]:
            for line in input_hits(text, item["action"], item["input"], item["values"]):
                where = Location(path=file.rel, start_line=line, end_line=line)
                setting = f"{item['input']}: {', '.join(item['values'])}"
                finding = _finding(
                    ctx,
                    catalog,
                    item["rule"],
                    f"{file.rel}:{line} sets `{setting}` for {item['action']}, which "
                    f"{item['effect']}.",
                    item["severity"],
                    where,
                    snippet=setting,
                )
                found.append(
                    ctx.add_proof(
                        finding,
                        "agent_input_removed",
                        file=file.rel,
                        action=item["action"],
                        input=item["input"],
                        values=item["values"],
                    )
                )
    return found


# --- common ---------------------------------------------------------------------------------------


def _classifications(meta: dict[str, Any]) -> list[Classification]:
    out = [cwe(meta["cwe"])] if meta.get("cwe") else []
    out += [llm(n) for n in meta.get("llm", [])]
    out += [asi(n) for n in meta.get("asi", [])]
    return out


def _finding(
    ctx: CheckContext,
    catalog: dict[str, Any],
    rule_id: str,
    message: str,
    severity: str,
    where: Location,
    *,
    snippet: str | None = None,
) -> Finding:
    """Confirmed when a snippet is given (the setting as evidence), otherwise for review."""
    meta = catalog["rules"][rule_id]
    evidence = [ctx.evidence("Setting", location=where, snippet=snippet)] if snippet else []
    return ctx.finding(
        rule_id=rule_id,
        title=meta["title"],
        message=message,
        severity=Severity(severity),
        tool=TOOL,
        locations=[where],
        evidence=evidence,
        classifications=_classifications(meta),
        remediation=meta.get("remediation"),
    )


def _unreadable(ctx: CheckContext, rel: str, error: str) -> Finding:
    return ctx.finding(
        rule_id="agent-config-unreadable",
        title="Coding-agent configuration could not be read",
        message=f"{rel} could not be read ({error}); its agent settings were not analysed.",
        severity=Severity.LOW,
        tool=TOOL,
        locations=[Location(path=rel)],
        remediation="Fix the file so the agent and this check read the same settings.",
    )
