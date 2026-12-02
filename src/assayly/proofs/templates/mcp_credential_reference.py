# Finding: an MCP server entry holds a credential written literally. Settings are read with the
# audit's own reader (embedded above): NAME=value before the program, env, headers, OAuth
# settings, and the program's arguments. Passes once no setting of that name holds a literal value
# (it refers to a variable such as ${NAME}, $NAME or %NAME%, holds a placeholder, or is gone), or
# the server is gone. Rotate the credential too: the file's history still holds it.
import unittest

from _mcp import command_line, server_entry
from _mcp_reading import argument_credentials, assignment_credentials, setting_credentials
from _proof_prelude import FACTS


def literal_settings(entry: dict) -> "list[str]":
    _, args, assignments = command_line(entry)
    found = assignment_credentials(assignments) + setting_credentials(entry)
    return [label for label, _, _ in found + argument_credentials(args)]


class CredentialNotLiteral(unittest.TestCase):
    def test_setting_holds_no_literal_credential(self) -> None:
        entry = server_entry()
        self.assertNotIn(
            FACTS["key"],
            literal_settings(entry) if entry is not None else [],
            f"MCP server {FACTS['server']!r} in {FACTS['file']} still sets "
            f"{FACTS['key']!r} to a literal value",
        )


if __name__ == "__main__":
    unittest.main()
