# Finding: a Supabase table in the API-exposed public schema has no row level security.
# The migrations are replayed with the audit's own reader (embedded above), in the order the
# audit reads them. Passes once the table no longer exists, or has row level security enabled
# and no migration may disable it again through dynamic SQL.
import os
import stat
import unittest

from _proof_prelude import FACTS, target
from _sql_replay import replay


def reparse(path: "os.PathLike[str]") -> bool:
    """A Windows reparse point (junction, cloud placeholder...), which os.path.islink misses."""
    if os.name != "nt":
        return False
    try:
        return bool(os.lstat(path).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def migration_files() -> "list[tuple[str, str]]":
    """The migrations as the audit reads them: the folder's own *.sql files, by name."""
    root = target()
    folder = root / FACTS["migrations"]
    if not folder.is_dir():
        return []
    # The audit never follows a linked folder. A folder replaced by a link proves nothing either
    # way, so the test errors (it is never counted as fixed).
    part = root
    for name in folder.relative_to(root).parts:
        part = part / name
        if part.is_symlink() or reparse(part):
            raise RuntimeError(f"{FACTS['migrations']} is reached through a link")
    inside = os.path.normcase(os.path.realpath(folder))
    if not inside.startswith(os.path.normcase(os.path.realpath(root)).rstrip(os.sep) + os.sep):
        raise RuntimeError(f"{FACTS['migrations']} resolves outside the project")
    base = os.path.normcase(os.path.realpath(folder))
    found = []
    for path in sorted(folder.iterdir(), key=lambda p: p.name):
        # Links, junctions and other reparse points are skipped, as the audit skips them.
        if not path.match("*.sql") or not path.is_file() or path.is_symlink() or reparse(path):
            continue
        if os.path.normcase(os.path.dirname(os.path.realpath(path))) != base:
            continue
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        found.append((f"{FACTS['migrations']}/{path.name}", text))
    return found


class RowLevelSecurityEnabled(unittest.TestCase):
    def test_row_level_security_is_enabled(self) -> None:
        state = replay(migration_files(), lambda path, line: (path, line))
        key = (FACTS["schema"], FACTS["table"])
        table = state.tables.get(key)
        exposed = table is not None and (not table.rls_enabled or bool(state.dynamic_disable))
        self.assertFalse(
            exposed,
            f"{key[0]}.{key[1]} is not protected by row level security; add a migration with "
            f"'alter table {key[0]}.{key[1]} enable row level security;'",
        )


if __name__ == "__main__":
    unittest.main()
