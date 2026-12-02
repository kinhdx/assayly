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


def iter_files(target: Path, names: Collection[str] = (), pattern: str = "*") -> Iterator[Path]:
    """Files under ``target`` matching ``pattern`` (and ``names`` if given), skipping vendored dirs.

    Symlinks and Windows junctions are not followed (``os.walk`` treats junctions as plain
    directories), so a target cannot point the scan at files outside itself.
    """
    real_target = os.path.realpath(target)
    for root, dirs, filenames in os.walk(target, followlinks=False):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in VENDORED_DIRS and _stays_inside(os.path.join(root, d), real_target)
        )
        for name in sorted(filenames):
            path = Path(root) / name
            if names and name not in names:
                continue
            if path.match(pattern) and _stays_inside(str(path), real_target):
                yield path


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
