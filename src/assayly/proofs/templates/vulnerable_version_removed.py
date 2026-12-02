# Finding: a lockfile pins a package version with a known vulnerability (reported by osv-scanner).
# The lockfile is read with the audit's own reader (embedded above). Passes once the file no longer
# pins that version of the package, or the file is gone. It does not look the new version up: an
# upgrade to another affected version passes here, and the next audit reports it.
import os
import unittest

from _lockfiles import normalise_version, pinned_versions
from _proof_prelude import FACTS, read_text, target


def lockfile_text() -> "str | None":
    path = target() / FACTS["file"]
    inside = os.path.normcase(os.path.realpath(path))
    if not inside.startswith(os.path.normcase(os.path.realpath(target())).rstrip(os.sep) + os.sep):
        raise RuntimeError(f"{FACTS['file']} resolves outside the project")
    if os.path.lexists(path) and not path.is_file():
        # A folder (or a broken link) in its place is not a removed lockfile.
        raise RuntimeError(f"{FACTS['file']} is no longer a file")
    return read_text(FACTS["file"])


class VulnerableVersionRemoved(unittest.TestCase):
    def test_vulnerable_version_is_not_pinned(self) -> None:
        text = lockfile_text()
        ecosystem, name, version = FACTS["ecosystem"], FACTS["name"], FACTS["version"]
        pinned = text is not None and normalise_version(ecosystem, version) in pinned_versions(
            os.path.basename(FACTS["file"]), text, ecosystem, name
        )
        self.assertFalse(
            pinned,
            f"{FACTS['file']} still pins {name} {version}; upgrade it to a fixed release",
        )


if __name__ == "__main__":
    unittest.main()
