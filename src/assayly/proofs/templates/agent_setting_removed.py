# Finding: a committed coding-agent setting lets the agent act without approval (a catch-all
# shell permission, approvals or the sandbox turned off, MCP servers approved automatically).
# Passes once the setting no longer holds a risky value, or the file is gone.
import unittest

from _agent import settings
from _proof_prelude import FACTS

from assayly.packs.ai._agent_reading import setting_hits


class ApprovalRequired(unittest.TestCase):
    def test_setting_is_gone(self) -> None:
        data = settings()
        hits = [] if data is None else setting_hits(data, FACTS["rule"])
        setting = ".".join(FACTS["rule"]["path"])
        self.assertEqual(hits, [], f"{FACTS['file']} still sets {setting} to {', '.join(hits)}")


if __name__ == "__main__":
    unittest.main()
