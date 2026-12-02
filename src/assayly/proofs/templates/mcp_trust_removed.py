# Finding: a Gemini CLI MCP server sets "trust": true, so its tools run without confirmation.
# Passes once the setting is gone or false, or the server is gone.
import unittest

from _mcp import server_entry
from _proof_prelude import FACTS


class ConfirmationsRequired(unittest.TestCase):
    def test_server_is_not_trusted(self) -> None:
        entry = server_entry()
        trusted = entry is not None and entry.get("trust") is True
        self.assertFalse(
            trusted, f"MCP server {FACTS['server']!r} in {FACTS['file']} still sets trust: true"
        )


if __name__ == "__main__":
    unittest.main()
