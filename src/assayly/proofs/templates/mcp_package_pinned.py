# Finding: an MCP server fetches a package or image without an exact version, so every start may
# run a different release. The server's command is read with the audit's own reader (embedded
# above). Passes once the package the server's runner fetches has an exact version (pkg@1.2.3,
# pkg==1.2.3, image:tag other than latest, image@sha256:...), or the server fetches none.
import unittest

from _mcp import command_line, server_entry
from _mcp_reading import RUNNERS, package
from _proof_prelude import FACTS


def unpinned(entry: dict) -> bool:
    name, args, _ = command_line(entry)
    runner = RUNNERS.get(name) if name else None
    return runner is not None and package(name, runner, args)[1] is False


class PackagePinned(unittest.TestCase):
    def test_package_has_an_exact_version(self) -> None:
        entry = server_entry()
        self.assertFalse(
            entry is not None and unpinned(entry),
            f"MCP server {FACTS['server']!r} in {FACTS['file']} still fetches a package without "
            f"an exact version (it was {FACTS['package']!r})",
        )


if __name__ == "__main__":
    unittest.main()
