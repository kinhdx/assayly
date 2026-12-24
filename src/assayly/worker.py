"""Runs in-process checks in a child process, so that one that hangs or crashes can be stopped.

The parent side is :class:`CheckWorker`; the child runs :func:`serve`. They exchange one JSON
document per line over the child's stdin and stdout. The child is a plain interpreter, not
``multiprocessing``, which would import the caller's main module again.
"""

from __future__ import annotations

import contextlib
import faulthandler
import json
import os
import queue
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Set
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from pydantic import TypeAdapter

from assayly.checks import Check, Discovery, discover_checks
from assayly.config import RunConfig
from assayly.models import CheckResult, Finding, Inventory
from assayly.proofs import ProofSpec, facts_problem
from assayly.runner import LocalRunner, kill_tree, new_process_group

START_TIMEOUT = 60.0  # seconds for the child to import the checks; not counted for any check
_BACKSTOP = 30.0  # the child ends itself this long after a limit its parent did not enforce
# The caller's import path arrives first, so the child loads the same code as the parent.
_BOOTSTRAP = (
    "import json, sys; sys.path[:] = json.loads(sys.stdin.buffer.readline()); "
    "from assayly.worker import serve; serve()"
)
_NOT_INSTALLED = "it is not an installed check with its default settings"
_INVENTORY: TypeAdapter[Inventory] = TypeAdapter(Inventory)

# The result, findings, inventories, proofs, and the paths the check applied to.
Outcome = tuple[CheckResult, list[Finding], list[Inventory], list[ProofSpec], set[str]]


class WorkerUnavailable(Exception):
    """The worker cannot run this check; the caller may run it without a limit."""


class CheckStopped(Exception):
    """The check ran and did not end by itself. The message is shown to the user."""


@dataclass
class CheckWorker:
    """One child process that runs checks in turn, replaced after a check that had to be stopped.

    ``env`` is the child's whole environment, given by the caller as for ``LocalRunner``.
    ``discovery`` is what ``discover_checks`` returned: only those very objects run here, because
    the child creates its own copies. A check built with other arguments would lose them.
    Checks that start processes must name them in ``required_tools``: they run in the parent, where
    the runner's own timeout stops the tool too. Here, processes of a check that crashes stay.
    """

    env: Mapping[str, str] = field(repr=False)  # may hold credentials
    discovery: Discovery = field(repr=False)
    start_timeout: float = START_TIMEOUT
    _process: subprocess.Popen[bytes] | None = field(default=None, init=False, repr=False)
    _answers: queue.Queue[bytes] = field(default_factory=queue.Queue, init=False, repr=False)
    _broken: str | None = field(default=None, init=False, repr=False)

    def __enter__(self) -> CheckWorker:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def run(self, check: Check, config: RunConfig, run_id: str, taken_ids: Set[str]) -> Outcome:
        """Run one check. Raises :class:`WorkerUnavailable` or :class:`CheckStopped`."""
        if self.discovery.checks.get(check.id) is not check:
            raise WorkerUnavailable(_NOT_INSTALLED)
        timeout = config.check_timeout_seconds
        process = self._start()
        _send(
            process,
            {
                "check": check.id,
                "type": _type_name(check),
                "config": config.model_dump(mode="json"),
                "run_id": run_id,
                "taken": sorted(taken_ids),
                "timeout": timeout,
            },
        )
        answer = self._receive(process, timeout)
        if answer is None:
            self._stop()
            raise CheckStopped(
                f"Stopped after {timeout:g} s (check_timeout_seconds); its findings are lost."
            )
        if answer.get("unknown"):
            raise WorkerUnavailable(_NOT_INSTALLED)
        return _decode(answer)

    def close(self) -> None:
        """End the child: an idle one leaves when its input closes, a busy one is killed."""
        process = self._process
        if process is None:
            return
        _close_input(process)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=2)
        self._stop()

    def _start(self) -> subprocess.Popen[bytes]:
        if self._broken:
            raise WorkerUnavailable(self._broken)
        if self._process is not None:
            return self._process
        try:
            process = subprocess.Popen(  # noqa: S603 - this interpreter, fixed code
                [sys.executable, "-I", "-c", _BOOTSTRAP],
                cwd=Path(sys.executable).parent,  # never the target or an implicit directory
                env=dict(self.env),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                **new_process_group(),
            )
        except OSError as exc:
            self._broken = f"the check worker did not start ({exc.strerror or 'error'})"
            raise WorkerUnavailable(self._broken) from exc
        self._process, self._answers = process, queue.Queue()
        threading.Thread(target=_pump, args=(process.stdout, self._answers), daemon=True).start()
        try:
            _send(process, [entry for entry in sys.path if os.path.isabs(entry)])
            ready = self._receive(process, self.start_timeout)
        except CheckStopped:
            ready = None
        if ready is None:
            self._stop()
            self._broken = "the check worker did not start"
            raise WorkerUnavailable(self._broken)
        return process

    def _receive(self, process: subprocess.Popen[bytes], timeout: float) -> dict[str, Any] | None:
        """The next answer, or None when the time is up."""
        deadline = time.monotonic() + timeout
        while True:
            # In short waits: on Windows, Ctrl+C does not interrupt a long one.
            left = deadline - time.monotonic()
            try:
                line = self._answers.get(timeout=min(max(left, 0), 0.5))
                break
            except queue.Empty:
                if left <= 0:
                    return None
        if not line:  # end of output: the process ended or closed it
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=2)
            code = process.returncode
            self._stop()
            raise CheckStopped(f"The process running this check ended (exit code {code}).")
        return dict(json.loads(line))

    def _stop(self) -> None:
        process, self._process = self._process, None
        if process is None:
            return
        if process.poll() is None:
            kill_tree(process, self.env)
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=10)
        _close_input(process)


def _send(process: subprocess.Popen[bytes], message: object) -> None:
    with contextlib.suppress(OSError):  # a child that is gone shows when its answer is read
        if process.stdin:
            process.stdin.write(_line(message))
            process.stdin.flush()


def _close_input(process: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(OSError):
        if process.stdin:
            process.stdin.close()


def _pump(stream: IO[bytes] | None, answers: queue.Queue[bytes]) -> None:
    if stream is not None:
        with contextlib.suppress(OSError, ValueError), stream:
            for line in stream:
                answers.put(line)
    answers.put(b"")


def _line(message: object) -> bytes:
    # ASCII only: file names that are not valid Unicode survive as escapes.
    return json.dumps(message).encode("ascii") + b"\n"


def _type_name(check: Check) -> str:
    return f"{type(check).__module__}:{type(check).__qualname__}"


def _encode(outcome: Outcome) -> dict[str, Any]:
    result, findings, inventories, proofs, read = outcome
    return {
        "result": result.model_dump(mode="json"),
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "inventories": [inventory.model_dump(mode="json") for inventory in inventories],
        # Facts that are not JSON cost the finding its proof test, not the check its result.
        "proofs": [
            [p.finding_id, p.template, None if facts_problem(p) else dict(p.facts)] for p in proofs
        ],
        "read": sorted(read),
    }


def _decode(answer: Mapping[str, Any]) -> Outcome:
    return (
        CheckResult.model_validate(answer["result"]),
        [Finding.model_validate(item) for item in answer["findings"]],
        [_INVENTORY.validate_python(item) for item in answer["inventories"]],
        [
            # An object() is not JSON either, so the caller reports the proof as unusable.
            ProofSpec(finding_id, template, {"unusable": object()} if facts is None else facts)
            for finding_id, template, facts in answer["proofs"]
        ],
        set(answer["read"]),
    )


def serve() -> None:
    """The child: answer requests until the parent closes the input or goes away."""
    from assayly.orchestrator import run_check  # it imports this module

    output = _private_stdout()
    requests: queue.Queue[bytes] = queue.Queue()
    threading.Thread(target=_read_requests, args=(requests,), daemon=True).start()
    checks = discover_checks().checks
    runner = LocalRunner(env=dict(os.environ))  # set by the parent for this process
    with open(os.devnull, "w", encoding="utf-8") as devnull:
        _write(output, {"ready": True})
        while True:
            request = json.loads(requests.get())
            check = checks.get(request["check"])
            if check is None or _type_name(check) != request["type"]:
                _write(output, {"unknown": True})
                continue
            # A regular expression that does not end holds the interpreter lock, so the thread
            # below cannot run. This timer needs no lock, in case the parent is gone.
            faulthandler.dump_traceback_later(
                request["timeout"] + _BACKSTOP, exit=True, file=devnull
            )
            config = RunConfig.model_validate(request["config"])
            outcome = run_check(check, config, runner, request["run_id"], set(request["taken"]))
            faulthandler.cancel_dump_traceback_later()
            _write(output, _encode(outcome))


def _private_stdout() -> IO[bytes]:
    """Keep the answers' channel to ourselves: what a check prints goes to stderr."""
    output = os.fdopen(os.dup(1), "wb")
    try:
        os.dup2(2, 1)
    except OSError:  # started without a stderr
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 1)
        os.close(null)
    return output


def _read_requests(requests: queue.Queue[bytes]) -> None:
    for line in sys.stdin.buffer:
        requests.put(line)
    os._exit(0)  # the parent is done or gone, whatever a check is doing


def _write(output: IO[bytes], message: object) -> None:
    output.write(_line(message))
    output.flush()
