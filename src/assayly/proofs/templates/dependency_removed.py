# Finding: a declared dependency does not exist in the public registry, so anyone could publish
# a package under its name. The manifests are read with the audit's own reader (embedded above).
# Passes once no manifest in the project declares the dependency. It does not ask the registry:
# the fix is to remove or rename the dependency, not to wait for someone to publish it.
import os
import unittest

from _deps_reading import declarations, normalise_pypi
from _proof_prelude import FACTS, target
from _walk import is_reparse_point


def key(ecosystem: str, name: str) -> "tuple[str, str]":
    return ecosystem, normalise_pypi(name) if ecosystem == "PyPI" else name


class DependencyRemoved(unittest.TestCase):
    def test_dependency_is_not_declared(self) -> None:
        unreadable: list[str] = []
        unwalked: list[str] = []
        wanted = key(FACTS["ecosystem"], FACTS["name"])
        found = sorted(
            {
                d.path
                for d in declarations(target(), unreadable, unwalked)
                if key(d.ecosystem, d.name) == wanted
            }
        )
        # A manifest that declared it and can no longer be read proves nothing either way: it
        # cannot be parsed, or it is now a link, junction or folder, which the reader skips.
        skipped = [
            rel
            for rel in FACTS["files"]
            if os.path.lexists(target() / rel)
            and (
                os.path.islink(target() / rel)
                or is_reparse_point(str(target() / rel))
                or not (target() / rel).is_file()
            )
        ]
        broken = sorted(set(unreadable) & set(FACTS["files"]) | set(skipped))
        # A folder that cannot be listed may still declare it.
        broken += sorted(unwalked)
        if broken:
            raise RuntimeError(f"cannot parse {', '.join(broken)}")
        self.assertFalse(
            found,
            f"{FACTS['name']} is still declared in {', '.join(found)}; remove it or replace it "
            "with the package that was intended",
        )


if __name__ == "__main__":
    unittest.main()
