"""Whether the ``.gitignore`` files of a target keep one file out of git."""

from __future__ import annotations

import fnmatch
from pathlib import Path

_MAX_BYTES = 1_000_000
_MAX_PATTERN_PARTS = 50


def ignored(target: Path, rel: str) -> bool:
    """Apply git's rules for the path ``rel``: the last pattern that matches decides, deeper files
    after those above, and nothing below an ignored folder comes back.

    Patterns with a backslash are passed over. Files above the target are not read.
    """
    parts = rel.split("/")
    rules: list[tuple[int, str]] = []
    for depth in range(len(parts)):
        folder = target.joinpath(*parts[:depth])
        rules += [(depth, line) for line in _lines(folder / ".gitignore")]
        path, state = parts[: depth + 1], False
        for base, line in rules:
            keep = line.startswith("!")
            if _matches(line[keep:], path[base:], is_folder=depth < len(parts) - 1):
                state = not keep
        if state:
            return True
    return False


def _lines(path: Path) -> list[str]:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_BYTES:
            return []
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return []
    lines = (line.rstrip() for line in text.split("\n"))
    return [line for line in lines if line and not line.startswith("#") and "\\" not in line]


def _matches(pattern: str, path: list[str], *, is_folder: bool) -> bool:
    if pattern.endswith("/"):
        if not is_folder:
            return False
        pattern = pattern.rstrip("/")
    wanted = pattern.split("/")
    if len(wanted) > _MAX_PATTERN_PARTS or not pattern:
        return False
    if len(wanted) == 1:  # no slash: any folder below the file
        return fnmatch.fnmatchcase(path[-1], pattern)
    if wanted[0] == "":
        wanted = wanted[1:]
    # Positions of the path that the pattern read so far can end at.
    reached = {0}
    for index, want in enumerate(wanted):
        if want == "**":
            low = min(reached, default=len(path) + 1)
            # At the end, `folder/**` means what is in the folder, not the folder.
            first = low + 1 if index == len(wanted) - 1 else low
            reached = set(range(first, len(path) + 1))
        else:
            reached = {
                at + 1 for at in reached if at < len(path) and fnmatch.fnmatchcase(path[at], want)
            }
    return len(path) in reached
