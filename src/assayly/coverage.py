"""What the checks of a run read: the target's files by type, and which checks read each type."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Set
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


def census(
    target: Path, read: Mapping[str, Set[str]], read_all_types: Iterable[str] = ()
) -> Coverage:
    """Count the target's files by type. ``read`` maps each check that selects its files to the
    target-relative paths it applied to; ``read_all_types`` names the checks that read any file."""
    readers: dict[str, set[str]] = defaultdict(set)  # path -> checks
    for check_id, paths in read.items():
        for rel in paths:
            readers[rel].add(check_id)
    files: Counter[str] = Counter()
    seen: Counter[str] = Counter()
    by: dict[str, set[str]] = defaultdict(set)
    for path in iter_files(target):
        rel = path.relative_to(target).as_posix()
        kind = file_type(rel)
        files[kind] += 1
        if rel in readers:
            seen[kind] += 1
            by[kind] |= readers[rel]
    ranked = sorted(files.items(), key=lambda kv: (-kv[1], kv[0]))
    types = [
        FileTypeCount(type=kind, files=count, read=seen[kind], read_by=sorted(by[kind]))
        for kind, count in ranked[:MAX_TYPES]
    ]
    rest = [kind for kind, _ in ranked[MAX_TYPES:]]
    if rest:  # many names without a suffix must not grow findings.json without bound
        types.append(
            FileTypeCount(
                type=OTHER_TYPES,
                files=sum(files[kind] for kind in rest),
                read=sum(seen[kind] for kind in rest),
                read_by=sorted(set().union(*(by[kind] for kind in rest))),
            )
        )
    return Coverage(
        files=sum(files.values()), file_types=types, read_all_types=sorted(read_all_types)
    )
