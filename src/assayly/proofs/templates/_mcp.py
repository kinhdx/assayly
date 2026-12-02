# Finding the MCP server entry again, the way the audit reads the file: strict UTF-8 (with an
# optional BOM), at most 1 MB, JSON with comments and trailing commas (load_jsonc, embedded
# above) or TOML, a mapping at the top, and servers as a mapping or a list of named entries.
import tomllib

from _jsonc import load_jsonc
from _mcp_reading import program, string, strings
from _proof_prelude import FACTS, target

MAX_BYTES = 1_000_000


def server_entry() -> "dict | None":
    """The server's entry, or None when the file, its server list or the server is gone.

    A file the audit could not read (too large, not UTF-8, not parseable, unexpected shape)
    raises: the test errors instead of passing.
    """
    path = target() / FACTS["file"]
    if not path.is_file():
        return None
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("configuration file larger than 1 MB")
    text = path.read_text(encoding="utf-8-sig")  # strict, with universal newlines, as the audit
    data = tomllib.loads(text) if FACTS["syntax"] == "toml" else load_jsonc(text)
    if not isinstance(data, dict):
        raise ValueError("the top level is not a mapping")
    servers = data.get(FACTS["servers_key"])
    if servers is None:
        return None
    if isinstance(servers, dict):
        entry = servers.get(FACTS["server"])
        return entry if isinstance(entry, dict) else None
    if not isinstance(servers, list):
        raise ValueError("the server list is neither a mapping nor a list")
    named = [s for s in servers if isinstance(s, dict) and s.get("name") == FACTS["server"]]
    if len(named) > 1:
        raise ValueError("several servers have this name")
    return named[0] if named else None


def command_line(entry: dict) -> "tuple[str | None, list[str], list[tuple[str, str]]]":
    """(program, arguments, NAME=value prefixes), as the audit reads the entry."""
    return program(string(entry.get("command")), strings(entry.get("args")))
