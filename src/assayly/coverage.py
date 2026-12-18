"""What the checks of a run read: the target's files by type, and how many of each were analysed."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Set
from pathlib import Path

from assayly.models import Coverage, FileTypeCount

# The same walk the checks use, so "files in the target" means the files they could have read.
from assayly.packs.app._walk import iter_files

MAX_TYPES = 40
OTHER_TYPES = "(other types)"


def file_type(rel: str) -> str:
    """'.sql' for 'models/orders.SQL'; the lower-case name for files without a suffix."""
    name = rel.rpartition("/")[2].lower()
    suffix = Path(name).suffix
    return suffix if suffix else name


def census(target: Path, analysed: Set[str], read_every_file: Iterable[str]) -> Coverage:
    """Count the target's files by type; ``analysed`` holds the target-relative paths read by
    checks that select their files, ``read_every_file`` the checks that read them all."""
    files: Counter[str] = Counter()
    seen: Counter[str] = Counter()
    for path in iter_files(target):
        rel = path.relative_to(target).as_posix()
        kind = file_type(rel)
        files[kind] += 1
        if rel in analysed:
            seen[kind] += 1
    ranked = sorted(files.items(), key=lambda kv: (-kv[1], kv[0]))
    types = [
        FileTypeCount(type=kind, files=count, analysed=seen[kind])
        for kind, count in ranked[:MAX_TYPES]
    ]
    rest = ranked[MAX_TYPES:]
    if rest:  # many names without a suffix must not grow findings.json without bound
        types.append(
            FileTypeCount(
                type=OTHER_TYPES,
                files=sum(count for _, count in rest),
                analysed=sum(seen[kind] for kind, _ in rest),
            )
        )
    return Coverage(
        files=sum(files.values()), file_types=types, read_every_file=sorted(read_every_file)
    )
