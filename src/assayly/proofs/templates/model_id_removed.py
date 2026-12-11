# Finding: a file calls a model the provider has shut down, redirected or deprecated, or a
# floating "-latest" alias. Passes once the file no longer names that id, or the file is gone.
import unittest

from _proof_prelude import FACTS, read_text

from assayly.packs.ai._model_reading import id_pattern, model_hits


class ModelIdRemoved(unittest.TestCase):
    def test_model_id_is_gone(self) -> None:
        text = read_text(FACTS["file"]) or ""
        lines = [
            line
            for line, _ in model_hits(
                text, id_pattern([FACTS["id"]], keyed=[FACTS["id"]] if FACTS["keyed"] else [])
            )
        ]
        self.assertEqual(
            lines, [], f"{FACTS['file']} still names model {FACTS['id']!r} on lines {lines}"
        )


if __name__ == "__main__":
    unittest.main()
