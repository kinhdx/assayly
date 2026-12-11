# Reading a coding-agent settings file again, the way the audit reads it: strict UTF-8 (with an
# optional BOM), at most 1 MB, JSON with comments and trailing commas (load_jsonc, embedded
# above) or TOML, and a mapping at the top.
import tomllib

from _jsonc import load_jsonc
from _proof_prelude import FACTS, target

MAX_BYTES = 1_000_000


def settings() -> "dict | None":
    """The parsed file, or None when it is gone. A file the audit could not read raises."""
    path = target() / FACTS["file"]
    if not path.is_file():
        return None
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("settings file larger than 1 MB")
    text = path.read_text(encoding="utf-8-sig")
    data = tomllib.loads(text) if FACTS["syntax"] == "toml" else load_jsonc(text)
    if not isinstance(data, dict):
        raise ValueError("the top level is not a mapping")
    return data
