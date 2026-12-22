"""Helpers shared by the app-pack checks: running tools strictly and mapping their paths."""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Collection, Iterator, Sequence
from contextlib import contextmanager
from importlib.resources import as_file, files
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from assayly.checks import CheckContext
from assayly.models import Classification, Location

# The file walk lives in _walk (embedded in proof tests); re-exported here for the checks.
from assayly.packs.app._walk import VENDORED_DIRS as VENDORED_DIRS
from assayly.packs.app._walk import is_reparse_point
from assayly.packs.app._walk import iter_files as iter_files
from assayly.runner import ProcessResult

# Paths of test code.
TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|e2e|fixtures?)/|\.(test|spec)\.[cm]?[jt]sx?$"
    r"|(^|/)(test_[^/]*|tests)\.py$|_test\.py$"
)

CWE_VERSION = "5.0"


class ToolError(RuntimeError):
    """A tool failed, timed out or printed output that cannot be trusted as a result."""


def cwe(number: int) -> Classification:
    return Classification(taxonomy="CWE", taxonomy_version=CWE_VERSION, id=f"CWE-{number}")


# A variable, key or setting name: what tells two secrets in one file apart, never their value.
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,99}")
# The name a value is assigned to, at the end of the text before the value:
# `token = `, `"apiKey": "`, `password => '`, `KEY:=`, `key: `. The name starts the text or
# follows a space or `{ , ; ( [ " '`: never `=`, `:`, `/` or `@`. A bare `:` assigns only after
# a closing quote or bracket, or before a blank (`"k":`, `k: `), so `id:secret` pairs (quoted,
# in a URL or after `-u`) are not names.
_ASSIGNED = re.compile(
    r"(?:^|(?<=[\s{,;(\[\"']))(" + IDENTIFIER.pattern + r")[\"'\]]?[ \t]*+"
    r"(?::=|=>|=|(?<=[\"'\]]):|:(?=[ \t]))[ \t]*+[\"'`]?[ \t]*+\Z"
)
# Only the end of the text before a value is read: bounded work on long (minified) lines.
_PREFIX_CHARS = 256
# A long run of letters and digits mixed (anywhere in a name) looks like a token, not a name:
# `sk_live_<run>`, `ghp_<run>`. Names such as AWS_SECRET_ACCESS_KEY have no such run.
_TOKEN_LIKE = re.compile(r"(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{16,}")
REDACTED = "REDACTED"


def assigned_name(before: str) -> tuple[str, int] | None:
    """The name a value is assigned to, from the text just before the value, with its offset.

    Callers drop a name that overlaps any secret (see ``plausible_name``).
    """
    # Searching from a position (not a slice) keeps `^` and the look-behind on the real text.
    found = _ASSIGNED.search(before, max(0, len(before) - _PREFIX_CHARS))
    if found is None or not plausible_name(found.group(1)):
        return None
    return found.group(1), found.start(1)


def plausible_name(name: str, secret: object = None) -> bool:
    """False for a name that looks like a token or holds (part of) a known secret value."""
    if _TOKEN_LIKE.search(name):
        return False
    if isinstance(secret, str) and secret and secret != REDACTED:
        return secret not in name and not (len(name) >= 8 and name in secret)
    return True


def identifier(raw: object) -> str | None:
    """``raw`` as a bare name (quotes removed), or None when it is anything else."""
    if not isinstance(raw, str):
        return None
    name = raw.strip().strip("\"'`")
    return name if IDENTIFIER.fullmatch(name) and plausible_name(name) else None


def run_tool(ctx: CheckContext, args: Sequence[str], *, ok_codes: Collection[int]) -> ProcessResult:
    """Run a tool and raise unless it finished with an exit code that means "scan completed".

    A failed scan must surface as a check error: reporting zero findings would be a false pass.
    """
    # PWD set to the target: Go tools derive absolute paths from it, and a stale value inherited
    # from the caller's shell (or a symlinked cwd) would make every path look outside the target.
    result = ctx.run(args, env={"PWD": str(ctx.target)})
    if result.timed_out:
        raise ToolError(f"{args[0]} timed out after {ctx.config.tool_timeout_seconds:g}s")
    if result.returncode not in ok_codes:
        detail = (result.stderr or result.stdout).strip().splitlines()
        last = detail[-1][:300] if detail else "no output"
        raise ToolError(f"{args[0]} exited with code {result.returncode}: {last}")
    return result


def load_json(text: str, tool: str) -> Any:
    if not text.strip():
        raise ToolError(f"{tool} printed no JSON output")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolError(f"{tool} printed invalid JSON: {exc}") from exc


def relative_path(target: Path, raw: str) -> str | None:
    """Map a path printed by a tool to a POSIX path relative to ``target``, or None if outside it.

    Tools print paths relative to their working directory (the target) or absolute, with either
    slash style; the comparison is case-insensitive on Windows.
    """
    if not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        path = target / path
    full = os.path.normpath(path)
    base = os.path.normpath(target)
    if os.path.normcase(full) == os.path.normcase(base):
        return None
    prefix = os.path.normcase(base).rstrip(os.sep) + os.sep
    if not os.path.normcase(full).startswith(prefix):
        return None
    return Path(full[len(prefix) :]).as_posix()


def location(
    target: Path, raw: str, start_line: object = None, end_line: object = None
) -> Location | None:
    """A validated location inside ``target``, or None when the path cannot be used.

    Line numbers come from tool output, so anything but a positive int is dropped.
    """
    rel = relative_path(target, raw)
    # The lexical check is not enough: a symlinked directory component can still lead outside.
    if rel is None or not _resolves_inside(target, rel):
        return None
    start = positive_int(start_line)
    end = positive_int(end_line)
    end = end if start is not None and end is not None and end >= start else start
    try:
        return Location(path=rel, start_line=start, end_line=end)
    except ValidationError:
        return None


def _resolves_inside(target: Path, rel: str) -> bool:
    real = os.path.normcase(os.path.realpath(target / rel))
    base = os.path.normcase(os.path.realpath(target))
    return real.startswith(base.rstrip(os.sep) + os.sep)


def positive_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


@contextmanager
def data_file(name: str) -> Iterator[Path]:
    """A file shipped in this pack's ``data`` directory, as a real path for the duration."""
    with as_file(files("assayly.packs.app") / "data" / name) as path:
        yield Path(path)


@contextmanager
def rules_dir() -> Iterator[Path]:
    """The Semgrep rules shipped with this pack, as a real directory for the duration."""
    resource = files("assayly.packs.app") / "rules"
    if isinstance(resource, Path):  # a normal (unzipped) installation
        yield resource
        return
    # A zipped package: copy the rule files out (as_file handles directories only from 3.12).
    with tempfile.TemporaryDirectory(prefix="assayly-rules-") as tmp:
        for entry in resource.iterdir():
            if entry.is_file():
                (Path(tmp) / entry.name).write_bytes(entry.read_bytes())
        yield Path(tmp)


def links_inside(target: Path) -> list[str]:
    """Target-relative POSIX paths of symlinks and junctions, which tools must not follow."""
    found: list[str] = []
    for root, dirs, filenames in os.walk(target, followlinks=False):
        for name in [*dirs, *filenames]:
            path = os.path.join(root, name)
            if os.path.islink(path) or is_reparse_point(path):
                found.append(Path(path).relative_to(target).as_posix())
        dirs[:] = [
            d
            for d in dirs
            if d not in VENDORED_DIRS
            and not os.path.islink(os.path.join(root, d))
            and not is_reparse_point(os.path.join(root, d))
        ]
    return sorted(found)
