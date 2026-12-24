"""Read saved fuzzer inputs again, without Atheris: on any machine, under a debugger if needed.

    python fuzz/replay.py TARGET PROPERTY FILE [FILE ...]

PROPERTY is ``read`` or ``repeated``, as in the run that saved the input. Prints the file name each
input stands for, then the failure or "ok". The exit code is 1 when an input fails.
"""

import sys
from pathlib import Path

import harness


def main() -> int:
    arguments = sys.argv[1:]
    if (
        len(arguments) < 3
        or arguments[0] not in harness.TARGETS
        or arguments[1] not in harness.PROPERTIES
    ):
        targets = ", ".join(sorted(harness.TARGETS))
        print(
            f"usage: replay.py TARGET read|repeated FILE [FILE ...]\ntargets: {targets}",
            file=sys.stderr,
        )
        return 2
    target, repeated, failed = arguments[0], arguments[1] == "repeated", 0
    for file in arguments[2:]:
        try:
            data = Path(file).read_bytes()
        except OSError as error:
            print(f"{file}: cannot read the file ({error.strerror or 'error'})", file=sys.stderr)
            return 2
        name, content = harness.from_bytes(target, data)
        print(f"{file}: {len(content)} bytes as {name}, {arguments[1]}")
        try:
            harness.one_input(target, data, repeated)
        except harness.Failure as failure:
            failed += 1
            print(f"  FAILED: {failure}")
        else:
            print("  ok")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
