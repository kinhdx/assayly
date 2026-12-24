"""Coverage-guided fuzzing of one target with Atheris (libFuzzer). Linux and macOS only.

    python fuzz/atheris_target.py TARGET CORPUS_DIR [libFuzzer options]

TARGET is a key of ``harness.TARGETS``. The start inputs are written to CORPUS_DIR first, and the
words of the target's formats next to it as libFuzzer's dictionary. An input
that breaks a property ends the run with the failure and is saved by libFuzzer (``crash-...``, or
``timeout-...`` for one that never returned); ``python fuzz/replay.py TARGET FILE`` reads it again
on any machine. ``.github/workflows/fuzz.yml`` runs this for every target.
"""

import sys
from pathlib import Path

import atheris

with atheris.instrument_imports(include=["assayly"]):
    import harness


def main() -> None:
    if len(sys.argv) < 3 or sys.argv[1] not in harness.TARGETS or sys.argv[2].startswith("-"):
        targets = ", ".join(sorted(harness.TARGETS))
        sys.exit(f"usage: atheris_target.py TARGET CORPUS_DIR [options]; targets: {targets}")
    target = sys.argv.pop(1)
    corpus = Path(sys.argv[1])
    count = harness.write_corpus(target, corpus)
    print(f"{target}: {count} start inputs in {corpus}", flush=True)
    if not any(option.startswith("-dict=") for option in sys.argv):
        words = corpus.with_name(corpus.name + ".dict")
        harness.write_dictionary(target, words)
        sys.argv.append(f"-dict={words}")
    atheris.Setup(sys.argv, lambda data: harness.one_input(target, data))
    atheris.Fuzz()


if __name__ == "__main__":
    main()
