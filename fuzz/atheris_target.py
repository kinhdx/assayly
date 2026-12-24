"""Coverage-guided fuzzing of one target with Atheris (libFuzzer). Linux and macOS only.

    python fuzz/atheris_target.py TARGET PROPERTY CORPUS_DIR [libFuzzer options]

TARGET is a key of ``harness.TARGETS``. PROPERTY is ``read`` (the input is read as a file, twice) or
``repeated`` (it is repeated to two sizes and the reading times compared, about a second an input).
The start inputs are written to CORPUS_DIR first, and the words of the target's formats next to it
as libFuzzer's dictionary. An input that breaks the property ends the run with the failure and is
saved by libFuzzer (``crash-...``, or ``timeout-...`` for one that never returned);
``python fuzz/replay.py TARGET PROPERTY FILE`` reads it again on any machine.
``.github/workflows/fuzz.yml`` runs this for every target.
"""

import sys
from pathlib import Path

import atheris

with atheris.instrument_imports(include=["assayly"]):
    import harness

    harness.load_checks()


def main() -> None:
    arguments = sys.argv[1:4]
    if (
        len(arguments) < 3
        or arguments[0] not in harness.TARGETS
        or arguments[1] not in harness.PROPERTIES
        or arguments[2].startswith("-")
    ):
        targets = ", ".join(sorted(harness.TARGETS))
        sys.exit(
            "usage: atheris_target.py TARGET read|repeated CORPUS_DIR [libFuzzer options]\n"
            f"targets: {targets}"
        )
    target, repeated = arguments[0], arguments[1] == "repeated"
    corpus = Path(arguments[2]).resolve()  # "." has no name to put the dictionary next to
    del sys.argv[1:3]  # libFuzzer gets the corpus folder and the options
    count = harness.write_corpus(target, corpus)
    print(f"{target}: {count} start inputs in {corpus}", flush=True)
    if not any(option.startswith("-dict=") for option in sys.argv):
        words = corpus.parent / f"{corpus.name}.dict"
        harness.write_dictionary(target, words)
        sys.argv.append(f"-dict={words}")
    atheris.Setup(sys.argv, lambda data: harness.one_input(target, data, repeated))
    atheris.Fuzz()


if __name__ == "__main__":
    main()
