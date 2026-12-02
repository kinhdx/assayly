"""Runs proof test files in a separate, isolated interpreter and prints one result line.

Started as ``python -I driver.py <file>...`` from a private temporary directory, so nothing from
the audited target (conftest, sitecustomize, .pth files, PYTHON* variables) is loaded. It uses the
standard library only and must not import assayly.

Each file is classified as ``failed`` (a proof assertion failed: the finding is still present),
``passed``, or ``error`` (the file could not be loaded, a test raised something other than an
assertion, or it holds no test).
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import unittest

SENTINEL = "ASSAYLY-PROOF-RESULTS "


def outcome(path: str, index: int) -> str:
    try:
        spec = importlib.util.spec_from_file_location(f"assayly_proof_{index}", path)
        if spec is None or spec.loader is None:
            return "error"
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        suite = unittest.defaultTestLoader.loadTestsFromModule(module)
        result = unittest.TestResult()
        suite.run(result)
    except Exception:  # anything but a clean run is an error, never a pass or a fail
        return "error"
    if result.errors or result.testsRun == 0 or result.skipped:
        return "error"
    return "failed" if result.failures else "passed"


def main(paths: list[str]) -> None:
    results = {}
    # The tests print nothing on purpose; anything they write must not mix with the result line.
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        for index, path in enumerate(paths):
            results[path] = outcome(path, index)
    sys.stdout.write(SENTINEL + json.dumps(results) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
