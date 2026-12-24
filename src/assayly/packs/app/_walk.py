"""Walking the files of an audited target: shared by the checks and the proof tests that embed
this file. Standard library only, and no import of assayly.

Symlinks and Windows junctions are never followed, and installed or generated code is skipped.
"""

import os
import stat
import sys
from collections.abc import Collection, Iterator
from pathlib import Path

# Directories that hold installed or generated code rather than the target's own source.
VENDORED_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "site-packages", "dist", "build", ".next"}
)


def iter_files(
    target: Path,
    names: Collection[str] = (),
    pattern: str = "*",
    unreadable: list[str] | None = None,
) -> Iterator[Path]:
    """Files under ``target`` matching ``pattern`` (and ``names`` if given), skipping vendored dirs.

    Symlinks and Windows junctions are not followed (``os.walk`` treats junctions as plain
    directories), so a target cannot point the scan at files outside itself. Directories that
    cannot be listed are skipped; their paths go to ``unreadable`` when it is given.
    """
    real_target = os.path.realpath(target)

    def skipped(error: OSError) -> None:
        if unreadable is not None:
            unreadable.append(str(error.filename))

    for root, dirs, filenames in os.walk(target, onerror=skipped, followlinks=False):
        uninspectable = set()
        for d in dirs:
            try:
                os.lstat(os.path.join(root, d))
            except OSError as error:  # cannot even be inspected: not read, and said so
                uninspectable.add(d)
                skipped(error)
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in VENDORED_DIRS
            and d not in uninspectable
            and _stays_inside(os.path.join(root, d), real_target)
        )
        for name in sorted(filenames):
            path = Path(root) / name
            if names and name not in names:
                continue
            if path.match(pattern) and _stays_inside(str(path), real_target):
                yield path


def walkable(target: Path, path: Path) -> bool:
    """Whether :func:`iter_files` would yield ``path``: a file inside ``target``, reached through
    no link, junction or vendored folder."""
    try:
        parts = Path(os.path.normpath(path)).relative_to(os.path.normpath(target)).parts
        if not parts or any(part in VENDORED_DIRS for part in parts[:-1]):
            return False
        real_target = os.path.realpath(target)
        current = Path(os.path.normpath(target))
        for part in parts:
            current = current / part
            if not _stays_inside(str(current), real_target):
                return False
        return current.is_file()
    except (OSError, ValueError):
        # Outside the target, or a path read from a file that no file can have: a NUL character,
        # a name longer than the file system allows. The calls raise for those.
        return False


def is_reparse_point(path: str) -> bool:
    """Windows junctions and other reparse points, which ``os.path.islink`` does not report.

    Pruning them also prevents loops through a junction that points back into the target.
    """
    if sys.platform != "win32":
        return False
    try:
        attributes = os.lstat(path).st_file_attributes
    except OSError:
        return True
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _stays_inside(path: str, real_target: str) -> bool:
    if os.path.islink(path) or is_reparse_point(path):
        return False
    real = os.path.normcase(os.path.realpath(path))
    base = os.path.normcase(real_target)
    return real == base or real.startswith(base.rstrip(os.sep) + os.sep)
