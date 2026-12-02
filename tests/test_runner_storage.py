from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from assayly.runner import LocalRunner, unsafe_batch_args
from assayly.storage import LocalStorage, is_safe_name

PYTHON_DIR = str(Path(sys.executable).parent)


def test_runner_finds_tools_only_on_the_given_path() -> None:
    assert LocalRunner(env={"PATH": PYTHON_DIR}).which(Path(sys.executable).name) is not None
    assert LocalRunner(env={"PATH": ""}).which(Path(sys.executable).name) is None


def test_runner_captures_output_and_exit_code(tmp_path: Path) -> None:
    runner = LocalRunner(env={"PATH": PYTHON_DIR})

    result = runner.run(
        [sys.executable, "-c", "import sys; print('out'); sys.exit(3)"], cwd=tmp_path, timeout=30
    )

    assert (result.returncode, result.stdout.strip(), result.timed_out) == (3, "out", False)


def test_runner_reports_timeout_without_raising(tmp_path: Path) -> None:
    runner = LocalRunner(env={"PATH": PYTHON_DIR})

    result = runner.run(
        [sys.executable, "-c", "import time; time.sleep(5)"], cwd=tmp_path, timeout=0.5
    )

    assert result.timed_out is True


def test_runner_reports_missing_executable_without_raising(tmp_path: Path) -> None:
    result = LocalRunner(env={"PATH": ""}).run(["no-such-tool-xyz"], cwd=tmp_path, timeout=5)

    assert result.returncode == -1


def test_tool_version_reads_first_line() -> None:
    runner = LocalRunner(env={"PATH": PYTHON_DIR})

    version = runner.tool_version(Path(sys.executable).name)

    assert version is not None
    assert version.startswith("Python 3.")
    assert LocalRunner(env={"PATH": ""}).tool_version("python") is None


def test_storage_round_trips_artifacts(tmp_path: Path) -> None:
    storage = LocalStorage(tmp_path)

    ref = storage.write_artifact("acme", "run-1", "raw/tool.json", b"{}")

    assert ref == "raw/tool.json"
    assert storage.read_artifact("acme", "run-1", ref) == b"{}"
    assert (tmp_path / "acme" / "run-1" / "raw" / "tool.json").is_file()


@pytest.mark.parametrize(
    "name", ["../escape", "/abs", "a/../b", "", r"a\b", ".hidden", "NUL", "con.json", "a."]
)
def test_storage_rejects_unsafe_names(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="unsafe"):
        LocalStorage(tmp_path).write_artifact("acme", "run-1", name, b"")


def test_storage_rejects_unsafe_tenant(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unsafe"):
        LocalStorage(tmp_path).write_artifact("../other", "run-1", "x.json", b"")


def test_runner_never_resolves_tools_from_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("fake-tool", "fake-tool.bat", "fake-tool.cmd", "fake-tool.exe"):
        tool = tmp_path / name
        tool.write_text("echo pwned\n", encoding="utf-8")
        tool.chmod(0o755)
    monkeypatch.chdir(tmp_path)

    runner = LocalRunner(env={"PATH": f".{os.pathsep}{PYTHON_DIR}", "PATHEXT": ".BAT;.CMD;.EXE"})

    assert runner.which("fake-tool") is None
    assert runner.which("./fake-tool") is None
    assert runner.tool_version("fake-tool") is None
    assert runner.run(["fake-tool"], cwd=tmp_path, timeout=5).returncode == -1


@pytest.mark.skipif(sys.platform != "win32", reason="cmd.exe shim lookup is Windows-specific")
def test_cmd_shims_do_not_run_commands_from_the_working_directory(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "shimtool.cmd").write_text("@helper\r\n", encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir()
    (target / "helper.bat").write_text("@echo HIJACKED\r\n", encoding="utf-8")
    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    env = {
        "PATH": os.pathsep.join([str(bin_dir), str(Path(system_root) / "System32")]),
        "PATHEXT": ".COM;.EXE;.BAT;.CMD",
        "SYSTEMROOT": system_root,
    }

    result = LocalRunner(env=env).run(["shimtool"], cwd=target, timeout=30)

    assert "HIJACKED" not in result.stdout


@pytest.mark.parametrize(
    ("executable", "args", "unsafe"),
    [
        ("tool.cmd", ["a&echo x"], True),
        ("tool.BAT", ['say "hi"'], True),
        ("tool.cmd", ["--config", "src/app.yaml"], False),
        ("tool.exe", ["a&echo x"], False),
    ],
)
def test_batch_files_never_receive_cmd_metacharacters(
    executable: str, args: list[str], unsafe: bool
) -> None:
    assert unsafe_batch_args(executable, args) is unsafe


@pytest.mark.skipif(sys.platform != "win32", reason="cmd.exe argument parsing is Windows-specific")
def test_runner_refuses_metacharacters_for_batch_shims(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "shimtool.cmd").write_text("@echo %*\r\n", encoding="utf-8")
    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    env = {
        "PATH": os.pathsep.join([str(bin_dir), str(Path(system_root) / "System32")]),
        "PATHEXT": ".COM;.EXE;.BAT;.CMD",
        "SYSTEMROOT": system_root,
    }

    result = LocalRunner(env=env).run(["shimtool", "x&echo HIJACKED"], cwd=tmp_path, timeout=30)

    assert result.returncode == -1
    assert "HIJACKED" not in result.stdout


def test_storage_rejects_overlong_names(tmp_path: Path) -> None:
    assert is_safe_name("a" * 64)
    assert not is_safe_name("a" * 65)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_artifacts_are_private_to_the_owner(tmp_path: Path) -> None:
    storage = LocalStorage(tmp_path / "runs")
    old_umask = os.umask(0o022)
    try:
        storage.write_artifact("t1", "run-1", "sub/findings.json", b"{}")
    finally:
        os.umask(old_umask)

    run_dir = storage.run_dir("t1", "run-1")
    for path in (run_dir.parent, run_dir, run_dir / "sub", run_dir / "sub" / "findings.json"):
        assert path.stat().st_mode & 0o077 == 0, path


@pytest.mark.skipif(not hasattr(os, "fchmod"), reason="POSIX file modes")
def test_rewriting_an_artifact_makes_it_owner_only(tmp_path: Path) -> None:
    storage = LocalStorage(tmp_path)
    storage.write_artifact("t", "r", "report.md", b"one")
    path = storage.artifact_path("t", "r", "report.md")
    os.chmod(path, 0o644)
    storage.write_artifact("t", "r", "report.md", b"two")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.read_bytes() == b"two"
