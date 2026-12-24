# ADR 0002: Python checks run in a worker process

- Status: accepted
- Date: 2026-12-24

## Context

Checks read files of projects nobody has vetted. A crafted or unusual file can keep a check busy for
hours or crash the interpreter. External tools have had a time limit from the start; checks written in
Python had none, and Python cannot stop a thread.

## Decision

`CheckWorker` (`assayly/worker.py`) runs checks in one child process, in turn. When a check passes
`check_timeout_seconds` or its process ends, the check's outcome is `error`, and the next check gets a
new process.

- The child is started with `python -I -c`, not `multiprocessing`: that would import the caller's main
  module again, so every library user would have to guard it.
- The caller passes the worker to `run_audit`, with the environment for it (ADR 0001, rule 2). The CLI
  does. Without a worker, checks run in the calling process, with no limit.
- Requests and results are JSON lines of the domain models, so a hosted runner can use the same border.
- Checks with `required_tools` stay in the calling process. The runner already limits their tools, and
  killing a worker could leave a tool running.
- The child finds checks by entry point. A check object that is not installed runs in the calling
  process, and the run gets a note.

## Consequences

- An audit costs one more interpreter start (under a second), and one more after each stopped check.
- A stopped check loses all its findings: partial results would read as complete.
- The Python part of a check with an external tool (reading the tool's output) still has no limit.
- This is a limit on time and crashes, not a sandbox: the child has the same rights as its parent.
