from __future__ import annotations

import sys
from pathlib import Path

import pytest

from assayly.packs.app._tools import data_file, iter_files, location, relative_path


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("src/app.js", "src/app.js"),
        ("./src/app.js", "src/app.js"),
        ("src/../lib/x.py", "lib/x.py"),
        ("../outside.js", None),
        ("", None),
        (".", None),
    ],
)
def test_relative_paths_are_mapped_into_the_target(
    tmp_path: Path, raw: str, expected: str | None
) -> None:
    assert relative_path(tmp_path, raw) == expected


def test_absolute_paths_inside_and_outside_the_target(tmp_path: Path) -> None:
    target = tmp_path / "t"
    assert relative_path(target, (target / "a" / "b.txt").as_posix()) == "a/b.txt"
    assert relative_path(target, str(tmp_path / "t-other" / "b.txt")) is None
    assert relative_path(target, str(tmp_path / "x.txt")) is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows paths are case-insensitive")
def test_windows_paths_compare_case_insensitively(tmp_path: Path) -> None:
    target = tmp_path / "Target"
    raw = str(target).upper() + r"\Src\App.js"
    assert relative_path(target, raw) == "Src/App.js"


@pytest.mark.parametrize(
    ("start", "end", "lines"),
    [
        (3, 5, (3, 5)),
        (3, None, (3, 3)),
        (5, 3, (5, 5)),
        ("3", None, (None, None)),
        (0, None, (None, None)),
        (True, None, (None, None)),
    ],
)
def test_location_keeps_only_valid_line_numbers(
    tmp_path: Path, start: object, end: object, lines: tuple[int | None, int | None]
) -> None:
    where = location(tmp_path, "a.txt", start, end)
    assert where is not None
    assert (where.start_line, where.end_line) == lines


def test_iter_files_skips_vendored_dirs_and_symlinks(tmp_path: Path) -> None:
    for rel in ("a/package.json", "node_modules/x/package.json", ".git/package.json"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("{}", encoding="utf-8")
    outside = tmp_path.parent / f"{tmp_path.name}-outside.json"
    outside.write_text("{}", encoding="utf-8")
    try:
        (tmp_path / "linked").mkdir()
        (tmp_path / "linked" / "package.json").symlink_to(outside)
    except OSError:
        pass  # symlinks need extra rights on Windows

    found = [p.relative_to(tmp_path).as_posix() for p in iter_files(tmp_path, {"package.json"})]

    assert found == ["a/package.json"]


@pytest.mark.parametrize("name", ["gitleaks.toml", "osv-scanner.toml"])
def test_tool_configs_ship_with_the_package(name: str) -> None:
    with data_file(name) as path:
        assert path.is_file()


@pytest.mark.skipif(sys.platform != "win32", reason="junctions exist only on Windows")
def test_iter_files_does_not_enter_junctions(tmp_path: Path) -> None:
    import _winapi  # type: ignore[import-not-found]

    target, outside = tmp_path / "target", tmp_path / "outside"
    target.mkdir()
    outside.mkdir()
    (outside / "package.json").write_text("{}", encoding="utf-8")
    _winapi.CreateJunction(str(outside), str(target / "linked"))

    assert list(iter_files(target, {"package.json"})) == []


def test_location_rejects_paths_through_symlinked_directories(tmp_path: Path) -> None:
    target, outside = tmp_path / "target", tmp_path / "outside"
    target.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("x", encoding="utf-8")
    try:
        (target / "out").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("creating symlinks needs extra rights here")

    assert location(target, "out/secret.txt") is None


@pytest.mark.skipif(sys.platform != "win32", reason="junctions exist only on Windows")
def test_iter_files_does_not_loop_through_junctions_inside_the_target(tmp_path: Path) -> None:
    import _winapi  # type: ignore[import-not-found]

    target = tmp_path / "target"
    (target / "a").mkdir(parents=True)
    (target / "a" / "package.json").write_text("{}", encoding="utf-8")
    _winapi.CreateJunction(str(target / "a"), str(target / "a" / "loop"))

    found = [p.relative_to(target).as_posix() for p in iter_files(target, {"package.json"})]

    assert found == ["a/package.json"]


def test_rules_dir_extracts_rules_from_a_zipped_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import zipfile

    import assayly.packs.app._tools as tools

    archive = tmp_path / "pack.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("rules/one.yaml", "rules: []\n")
    monkeypatch.setattr(tools, "files", lambda _package: zipfile.Path(archive))

    with tools.rules_dir() as rules:
        assert (rules / "one.yaml").read_text(encoding="utf-8") == "rules: []\n"
    assert not rules.exists()
