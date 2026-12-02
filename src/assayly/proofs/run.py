"""Running proof tests, each in its own isolated subprocess, through the Runner."""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import sys
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from importlib.resources import files
from pathlib import Path

from pydantic import ValidationError

from assayly import __version__
from assayly.models import ProofTest, Report
from assayly.proofs import parse
from assayly.runner import Runner
from assayly.storage import is_safe_name

_SENTINEL = "ASSAYLY-PROOF-RESULTS "
TEST_TIMEOUT = 60.0  # seconds per test file: one slow file must not cost the others


class Outcome(StrEnum):
    FAILED = "failed"  # the proof assertion failed: the finding is still present
    PASSED = "passed"
    ERROR = "error"  # the test could not run cleanly: proves nothing either way


def digest(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def run_proofs(
    sources: Mapping[str, str],
    target: Path,
    runner: Runner,
    timeout: float,
    *,
    total: float | None = None,
) -> dict[str, Outcome]:
    """Run each test file (name -> source) against ``target``; every name gets an outcome.

    The files and the driver are written to a private temporary directory, the working
    directory, and each file runs in its own isolated interpreter (``-I -B``), so the target, or
    an output directory inside it, cannot configure the run, and one hanging file cannot turn the
    others into errors. ``timeout`` caps each file (at most ``TEST_TIMEOUT``); ``total`` caps
    all of them, and files left when it runs out are errors.
    """
    if not _positive(timeout) or (total is not None and not _positive(total)):
        raise ValueError("proof test timeouts must be positive numbers")
    if not sources:
        return {}
    if not all(is_safe_name(name) and name.endswith(".py") for name in sources):
        raise ValueError("proof test names must be plain .py file names")
    outcomes: dict[str, Outcome] = {}
    workdir = Path(tempfile.mkdtemp(prefix="assayly-proofs-"))
    try:
        driver = workdir / "assayly_proof_driver.py"
        driver.write_text(
            (files("assayly.proofs") / "driver.py").read_text(encoding="utf-8"), encoding="utf-8"
        )
        for name, source in sources.items():
            (workdir / name).write_text(source, encoding="utf-8")
        deadline = None if total is None else time.monotonic() + total
        for name in sources:
            left = TEST_TIMEOUT if deadline is None else deadline - time.monotonic()
            if left <= 0:
                outcomes[name] = Outcome.ERROR
                continue
            result = runner.run(
                [sys.executable, "-I", "-B", str(driver), name],
                cwd=workdir,
                timeout=min(timeout, TEST_TIMEOUT, left),
                # Absolute: the child runs from the temporary directory, not the caller's.
                env={"ASSAYLY_TARGET": os.path.abspath(target)},
            )
            outcomes[name] = _read_outcome(result.stdout, name)
            if result.timed_out or result.returncode != 0:
                outcomes[name] = Outcome.ERROR
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return outcomes


def _read_outcome(stdout: str, name: str) -> Outcome:
    line = next((raw for raw in reversed(stdout.splitlines()) if raw.startswith(_SENTINEL)), None)
    if line is None:
        return Outcome.ERROR
    try:
        reported = json.loads(line[len(_SENTINEL) :])
    except ValueError:
        return Outcome.ERROR
    value = reported.get(name) if isinstance(reported, dict) else None
    return Outcome(value) if value in {o.value for o in Outcome} else Outcome.ERROR


# --- verify ----------------------------------------------------------------------------------


class Verdict(StrEnum):
    FIXED = "fixed"  # the proof failed before the fix and passes now
    REMOVED = "fixed: file removed"  # passes because the file it reads is gone: check by hand
    NOT_FIXED = "still failing"
    ERROR = "error"  # missing, edited, or could not run: cannot show the finding is fixed
    NOT_A_PROOF = "not a proof"  # it did not fail on the audited target, so it proves nothing


@dataclass(frozen=True)
class Verified:
    finding_id: str
    path: str
    verdict: Verdict


class VerifyError(ValueError):
    """The run cannot be verified as asked (missing run, wrong target, nothing to verify)."""


def verify_run(run_dir: Path, target: Path, runner: Runner, timeout: float) -> list[Verified]:
    """Re-run the proof tests of a run against the fixed project.

    Only a test that failed on the audited target can show a fix. Each file must be exactly what
    assayly wrote (the digest in findings.json, and a fresh rendering of its template and facts).
    Raises :class:`VerifyError` when the run or target cannot be used.
    """
    if not _positive(timeout):
        raise VerifyError("the timeout must be a positive number")
    if not target.is_dir():
        raise VerifyError(f"target {target} is not a directory")
    if _inside(run_dir, target):
        raise VerifyError(
            "the run directory is inside the target, where a change to the project could also "
            "change the proof tests; move it outside the target first"
        )
    try:
        report = Report.model_validate_json((run_dir / "findings.json").read_bytes())
    except (OSError, ValidationError) as exc:
        raise VerifyError(
            f"cannot read {run_dir / 'findings.json'} ({type(exc).__name__})"
        ) from exc
    confirmed = {f.id for f in report.findings if f.status.value == "confirmed"}
    paths_seen = [t.path for t in report.proof_tests]
    if len(set(paths_seen)) != len(paths_seen) or any(
        t.finding_id not in confirmed for t in report.proof_tests
    ):
        raise VerifyError("findings.json lists proof tests that do not match its findings")
    if report.run.assayly_version != __version__:
        # Proof tests embed this version's reading code; another version renders them differently.
        raise VerifyError(
            f"the run was made by assayly {report.run.assayly_version}; verify it with that "
            f"version (this is {__version__})"
        )
    proofs = [t for t in report.proof_tests if t.fails_before_fix is True]
    if not proofs:
        raise VerifyError("the run has no proof test that failed on the audited target")

    sources: dict[str, str] = {}
    reads: dict[str, list[str]] = {}  # test -> paths in the target it reads
    for test in proofs:
        source = _genuine(run_dir, test)
        if source is not None:
            sources[test.path] = source
            spec = parse(source, test.path)
            facts = spec.facts if spec else {}
            reads[test.path] = sorted(
                {str(v) for k, v in facts.items() if k in _PATHS}
                | {str(v) for v in facts.get("files", ()) if isinstance(v, str)}
            )
    paths = {p for found in reads.values() for p in found}
    if paths and not any(_present(target, p) for p in paths):
        raise VerifyError(
            f"none of the files the proof tests read exists under {target}: either it is the wrong "
            "target, or the fix removed them all (check that by hand)"
        )
    per_test = min(timeout, TEST_TIMEOUT)
    outcomes = run_proofs(sources, target, runner, per_test, total=per_test * 10)
    results = []
    for test in proofs:
        verdict = _verdict(outcomes.get(test.path, Outcome.ERROR))
        if verdict is Verdict.FIXED and not all(_present(target, p) for p in reads[test.path]):
            verdict = Verdict.REMOVED
        results.append(Verified(test.finding_id, test.path, verdict))
    skipped = [t for t in report.proof_tests if t.fails_before_fix is not True]
    results += [Verified(t.finding_id, t.path, Verdict.NOT_A_PROOF) for t in skipped]
    return results


_PATHS = ("file", "migrations")  # facts that name a path in the target ("files": a list of them)


def _present(target: Path, rel: str) -> bool:
    """The file a proof reads exists (for a migrations folder: holds an .sql file)."""
    path = target / rel
    if path.is_dir():
        return any(p.is_file() and not p.is_symlink() for p in path.glob("*.sql"))
    return path.is_file()


def _positive(value: float) -> bool:
    return math.isfinite(value) and value > 0


def _verdict(outcome: Outcome) -> Verdict:
    return {Outcome.PASSED: Verdict.FIXED, Outcome.FAILED: Verdict.NOT_FIXED}.get(
        outcome, Verdict.ERROR
    )


def _genuine(run_dir: Path, test: ProofTest) -> str | None:
    """The test's source when it is the file assayly wrote, else None."""
    try:
        source = (run_dir / test.path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    if test.sha256 is None or digest(source) != test.sha256 or parse(source, test.path) is None:
        return None
    return source


def _inside(path: Path, base: Path) -> bool:
    real, root = os.path.realpath(path), os.path.realpath(base)
    return os.path.normcase(real) == os.path.normcase(root) or os.path.normcase(real).startswith(
        os.path.normcase(root).rstrip(os.sep) + os.sep
    )
