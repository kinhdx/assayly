"""Find MCP client configuration files in a target and read their server entries.

Only project-level files are read (never a user's home directory), and no server is started.
Formats checked against the vendor documentation on 2026-11-30:

- Claude Code and VS Code (portable form): ``.mcp.json``, key ``mcpServers``.
- Cursor: ``.cursor/mcp.json``, key ``mcpServers``.
- VS Code (editor-managed form): ``.vscode/mcp.json``, key ``servers`` (JSON with comments).
- Gemini CLI: ``.gemini/settings.json``, key ``mcpServers``; ``url`` is SSE, ``httpUrl`` HTTP.
- Codex CLI: ``.codex/config.toml``, tables ``[mcp_servers.<name>]``.
- Windsurf / Devin Desktop: ``.devin/mcp_config.json`` and ``.devin/mcp_config.local.json``.
- Continue: ``.continue/mcpServers/*.yaml`` (a list) or ``*.json`` (a mapping).

Claude Desktop and Cline have no project-level file; Zed is not read (project support for
``context_servers`` could not be confirmed).
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from assayly.models import Location
from assayly.packs.ai._jsonc import load_jsonc
from assayly.packs.app._tools import iter_files


@dataclass(frozen=True)
class Source:
    client: str
    servers_key: str
    syntax: str  # "json", "toml" or "yaml"


# Keyed by (parent directory name or "", file name).
_SOURCES: dict[tuple[str, str], Source] = {
    ("", ".mcp.json"): Source("claude-code", "mcpServers", "json"),
    (".cursor", "mcp.json"): Source("cursor", "mcpServers", "json"),
    (".vscode", "mcp.json"): Source("vscode", "servers", "json"),
    (".gemini", "settings.json"): Source("gemini-cli", "mcpServers", "json"),
    (".codex", "config.toml"): Source("codex", "mcp_servers", "toml"),
    (".devin", "mcp_config.json"): Source("windsurf", "mcpServers", "json"),
    (".devin", "mcp_config.local.json"): Source("windsurf", "mcpServers", "json"),
}
_CONTINUE_DIR = ("mcpServers", ".continue")
_CONTINUE_SUFFIXES = {".yaml": "yaml", ".yml": "yaml", ".json": "json"}
# Client configuration files are small; anything larger is not read.
MAX_BYTES = 1_000_000


@dataclass
class ConfigFile:
    path: Path
    rel: str
    source: Source
    text: str = ""
    data: Any = None
    servers: list[RawServer] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class RawServer:
    name: str
    entry: dict[str, Any]
    line: int | None


def find_config_files(target: Path) -> Iterator[ConfigFile]:
    for path in iter_files(target):
        source = _source_for(path)
        if source is None:
            continue
        rel = path.relative_to(target).as_posix()
        try:
            Location(path=rel)
        except ValidationError:  # a name the report cannot hold (such as one with ":")
            continue
        yield ConfigFile(path=path, rel=rel, source=source)


def _source_for(path: Path) -> Source | None:
    parent = path.parent.name
    if (path.parent.name, path.parent.parent.name) == _CONTINUE_DIR:
        syntax = _CONTINUE_SUFFIXES.get(path.suffix.lower())
        return Source("continue", "mcpServers", syntax) if syntax else None
    if path.name == ".mcp.json":
        return _SOURCES[("", ".mcp.json")]
    return _SOURCES.get((parent, path.name))


def read_config(config: ConfigFile) -> ConfigFile:
    """Parse the file and fill ``servers``, or set ``error`` when it cannot be read.

    Error texts never quote the file: parser messages can include the offending line, which may
    hold a credential.
    """
    config.error = _read(config)
    if config.error is not None:
        return config
    data = config.data
    if not isinstance(data, dict):
        config.error = "the top level is not a mapping"
        return config
    servers = data.get(config.source.servers_key)
    if servers is None:
        return config
    if isinstance(servers, list):  # Continue YAML: a list of entries with a name
        items = [
            (_name(item.get("name"), index), item)
            for index, item in enumerate(servers)
            if isinstance(item, dict)
        ]
    elif isinstance(servers, dict):
        items = [(str(name), entry) for name, entry in servers.items() if isinstance(entry, dict)]
    else:
        config.error = f"{config.source.servers_key!r} is neither a mapping nor a list"
        return config
    for name, entry in items:
        config.servers.append(RawServer(name, entry, server_line(config, name)))
    return config


def _read(config: ConfigFile) -> str | None:
    try:
        if config.path.stat().st_size > MAX_BYTES:
            return f"larger than {MAX_BYTES // 1_000_000} MB"
        config.text = config.path.read_text(encoding="utf-8-sig")
        config.data = _parse(config.text, config.source.syntax)
    except OSError as exc:
        return f"cannot read the file ({exc.strerror or type(exc).__name__})"
    except UnicodeDecodeError:
        return "not UTF-8 text"
    except RecursionError:
        return "nested too deeply"
    except json.JSONDecodeError as exc:
        return f"invalid JSON at line {exc.lineno}"
    except tomllib.TOMLDecodeError as exc:
        found = re.search(r"line (\d+)", str(exc))
        return "invalid TOML" + (f" at line {found[1]}" if found else "")
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        return "invalid YAML" + (f" at line {mark.line + 1}" if mark is not None else "")
    except ValueError:
        return "invalid syntax"
    return None


def _name(value: object, index: int) -> str:
    return value if isinstance(value, str) and value else f"#{index + 1}"


def _parse(text: str, syntax: str) -> Any:
    if syntax == "toml":
        return tomllib.loads(text)
    if syntax == "yaml":
        return yaml.safe_load(text)
    return load_jsonc(text)


def server_line(config: ConfigFile, name: str) -> int | None:
    """The line that names the server, found textually (parsers do not keep positions)."""
    quoted = re.escape(name)
    if config.source.syntax == "toml":
        pattern = rf"^\s*\[\s*mcp_servers\s*\.\s*(?:{quoted}|\"{quoted}\"|'{quoted}')\s*\]"
    elif config.source.syntax == "yaml":
        # Entries of the list under mcpServers (the block itself may also have a name).
        start = line_of(config.text, r"^\s*mcpServers\s*:")
        pattern = rf"^\s*(?:-\s*)?name\s*:\s*[\"']?{quoted}[\"']?(?:\s+#.*)?\s*$"
        return line_of(config.text, pattern, after=start)
    else:
        pattern = rf"\"{quoted}\"\s*:"
    return line_of(config.text, pattern)


def line_of(text: str, pattern: str, after: int | None = None) -> int | None:
    """1-based number of the first line matching ``pattern`` at or after line ``after``."""
    regex = re.compile(pattern)
    # split on newlines only: splitlines() also breaks at characters editors do not count.
    for number, line in enumerate(text.split("\n"), 1):
        if (after is None or number >= after) and regex.search(line):
            return number
    return None
