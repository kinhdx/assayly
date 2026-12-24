"""Runner interface: how checks execute external analysers.

External analysers always run as separate processes. The local runner uses ``subprocess``
without a shell; a hosted runner can implement the same protocol with a container sandbox.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


@dataclass(frozen=True)
class ProcessResult:
    args: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class Runner(Protocol):
    def which(self, tool: str) -> str | None:
        """Return the executable path of ``tool`` or None when it is not installed."""
        ...

    def run(
        self,
        args: Sequence[str],
        *,
        cwd: Path,
        timeout: float,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        """Run a command and capture its output. Never raises on non-zero exit or timeout."""
        ...

    def tool_version(
        self, tool: str, args: Sequence[str] = ("--version",), *, cwd: Path | None = None
    ) -> str | None:
        """Return the first line printed by the tool's version command, or None."""
        ...


@dataclass(frozen=True)
class LocalRunner:
    """Runs commands on this machine with an explicit environment.

    ``env`` is passed in by the caller (normally the CLI) so that nothing here reads ``os.environ``.
    Tools are looked up only in absolute ``PATH`` entries, never in the current directory, which may
    be an untrusted target that ships a fake ``semgrep.bat``.
    """

    env: Mapping[str, str] = field(default_factory=dict, repr=False)  # may hold credentials
    version_timeout: float = 30.0

    def which(self, tool: str) -> str | None:
        return find_executable(tool, self.env)

    def run(
        self,
        args: Sequence[str],
        *,
        cwd: Path,
        timeout: float,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        argv = tuple(args)
        resolved = self.which(argv[0]) if argv else None
        if resolved is None:
            return ProcessResult(argv, -1, "", f"executable not found: {argv[:1]}")
        if sys.platform == "win32" and unsafe_batch_args(resolved, argv[1:]):
            return ProcessResult(
                argv, -1, "", "refusing to pass cmd.exe metacharacters to a batch file"
            )
        try:
            proc = subprocess.Popen(  # noqa: S603 - argv list, no shell
                [resolved, *argv[1:]],
                cwd=cwd,
                env=_child_env(self.env, env),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                **new_process_group(),
            )
        except OSError as exc:
            return ProcessResult(argv, -1, "", str(exc))
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            kill_tree(proc, self.env)
            try:
                stdout, stderr = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:  # grandchildren still hold the pipes
                stdout, stderr = "", ""
            return ProcessResult(argv, -1, stdout or "", stderr or "", timed_out=True)
        return ProcessResult(argv, proc.returncode, stdout, stderr)

    def tool_version(
        self, tool: str, args: Sequence[str] = ("--version",), *, cwd: Path | None = None
    ) -> str | None:
        resolved = self.which(tool)
        if resolved is None:
            return None
        # Default to the tool's own directory: never the target, never an implicit working dir.
        workdir = cwd if cwd is not None else Path(resolved).parent
        result = self.run([tool, *args], cwd=workdir, timeout=self.version_timeout)
        if result.returncode != 0 or result.timed_out:
            return None
        lines = (result.stdout or result.stderr).strip().splitlines()
        return lines[0].strip() if lines else None


def find_executable(tool: str, env: Mapping[str, str]) -> str | None:
    """Resolve ``tool`` using only absolute ``PATH`` entries from ``env``.

    Unlike ``shutil.which`` on Windows, the current directory is never searched. A tool given as an
    absolute path is accepted as is when it is a file.
    """
    candidate = Path(tool)
    if candidate.is_absolute():
        return str(candidate) if candidate.is_file() else None
    if candidate.name != tool:  # relative paths such as ./tool or sub/tool are refused
        return None
    extensions = [""]
    if sys.platform == "win32":
        pathext = env.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD"
        exts = [e for e in pathext.split(";") if e]
        has_ext = any(tool.lower().endswith(e.lower()) for e in exts)
        extensions = [""] if has_ext else exts
    for entry in env.get("PATH", "").split(os.pathsep):
        directory = Path(entry.strip('"'))
        if not entry or not directory.is_absolute():
            continue
        for ext in extensions:
            path = directory / f"{tool}{ext}"
            if path.is_file() and (sys.platform == "win32" or os.access(path, os.X_OK)):
                return str(path)
    return None


# cmd.exe parses the command line of a .bat/.cmd file itself, and Python cannot quote arguments
# safely for it; these characters could start a second command.
_CMD_METACHARACTERS = frozenset('"%!^&|<>()\r\n')


def unsafe_batch_args(executable: str, args: Sequence[str]) -> bool:
    """True when ``executable`` is a batch file and an argument could be re-parsed by cmd.exe."""
    if Path(executable).suffix.lower() not in {".bat", ".cmd"}:
        return False
    return any(_CMD_METACHARACTERS.intersection(arg) for arg in args)


def _child_env(base: Mapping[str, str], extra: Mapping[str, str] | None) -> dict[str, str]:
    env = {**base, **(extra or {})}
    if sys.platform == "win32":
        # Stop cmd.exe shims (npm, pip launchers) from resolving bare commands in the working
        # directory, which is often the untrusted target.
        env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def new_process_group() -> dict[str, Any]:
    """``Popen`` arguments that let :func:`kill_tree` stop the process with its children."""
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def kill_tree(proc: subprocess.Popen[Any], env: Mapping[str, str]) -> None:
    """Kill the process and its descendants so analyser subprocesses do not outlive a timeout."""
    if sys.platform == "win32":
        taskkill = Path(env.get("SYSTEMROOT", env.get("SystemRoot", r"C:\Windows")))
        taskkill = taskkill / "System32" / "taskkill.exe"
        if taskkill.is_file():
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                subprocess.run(  # noqa: S603 - fixed system binary, argv list
                    [str(taskkill), "/T", "/F", "/PID", str(proc.pid)],
                    capture_output=True,
                    check=False,
                    timeout=10,
                )
        with contextlib.suppress(OSError):
            proc.kill()
        return
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGKILL)
