"""What the checks of a run read: the target's files by type, and which checks read each type."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Set
from pathlib import Path

from assayly.models import Coverage, FileTypeCount

# The same walk the checks use, so "files in the target" means the files they could have read.
from assayly.packs.app._walk import iter_files

MAX_TYPES = 40
OTHER_TYPES = "(other types)"
# Types of file that hold a project's code, for telling when its main part was not read.
CODE_TYPES = re.compile(
    r"\.(c|cbl|cc|clj|cob|cobol|cpp|cpy|cs|cxx|dart|erl|exs?|f90|fs|go|groovy|h|hpp|hs|java|jl|[cm]?js"
    r"|jsx|kt|lua|mm?|pas|pco|php|pl|pli|plsql|pm|ps1|py|r|rb|rs|scala|sh|sol|sql|svelte|swift"
    r"|[cm]?ts|tsx|vb|vue)"
)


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
    # Code is pooled last: a report says how much of the code was read.
    code_first = sorted(ranked, key=lambda kv: CODE_TYPES.fullmatch(kv[0]) is None)
    rest = {kind for kind, _ in code_first[MAX_TYPES:]}
    types = [
        FileTypeCount(type=kind, files=count, read=seen[kind], read_by=sorted(by[kind]))
        for kind, count in ranked
        if kind not in rest
    ]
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
