"""Read saved fuzzer inputs again, without Atheris: on any machine, under a debugger if needed.

    python fuzz/replay.py TARGET FILE [FILE ...]

Prints the file name and the property each input stands for, then the failure or "ok". The exit
code is 1 when an input fails.
"""

import sys
from pathlib import Path

import harness


def main() -> int:
    if len(sys.argv) < 3 or sys.argv[1] not in harness.TARGETS:
        targets = ", ".join(sorted(harness.TARGETS))
        print(f"usage: replay.py TARGET FILE [FILE ...]; targets: {targets}", file=sys.stderr)
        return 2
    target, failed = sys.argv[1], 0
    for file in sys.argv[2:]:
        try:
            data = Path(file).read_bytes()
        except OSError as error:
            print(f"{file}: cannot read the file ({error.strerror or 'error'})", file=sys.stderr)
            return 2
        name, repeated, content = harness.from_bytes(target, data)
        what = "repeated" if repeated else "read twice"
        print(f"{file}: {len(content)} bytes as {name}, {what}")
        try:
            harness.one_input(target, data)
        except harness.Failure as failure:
            failed += 1
            print(f"  FAILED: {failure}")
        else:
            print("  ok")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
