# Finding: a workflow lets anyone start a coding agent (an action input set to a wildcard).
# Passes once the input no longer holds the wildcard, or the workflow is gone.
import unittest

from _proof_prelude import FACTS, read_text

from assayly.packs.ai._agent_reading import input_hits


class TriggerRestricted(unittest.TestCase):
    def test_input_is_restricted(self) -> None:
        text = read_text(FACTS["file"]) or ""
        lines = input_hits(text, FACTS["action"], FACTS["input"], FACTS["values"])
        self.assertEqual(lines, [], f"{FACTS['file']} still sets {FACTS['input']} on line {lines}")


if __name__ == "__main__":
    unittest.main()
