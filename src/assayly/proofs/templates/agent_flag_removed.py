# Finding: a script or CI file runs a coding agent with a flag that turns approvals off.
# Passes once no command in the file runs the agent with that flag, or the file is gone.
import unittest

from _proof_prelude import FACTS, read_text

from assayly.packs.ai._agent_reading import flag_hits


class ApprovalRequired(unittest.TestCase):
    def test_flag_is_gone(self) -> None:
        text = read_text(FACTS["file"]) or ""
        lines = [
            line
            for line, _ in flag_hits(
                text, FACTS["name"], FACTS["programs"], FACTS["keys"], [FACTS["flag"]]
            )
        ]
        flag = " ".join(FACTS["flag"])
        self.assertEqual(lines, [], f"{FACTS['file']} still runs the agent with {flag}")


if __name__ == "__main__":
    unittest.main()
