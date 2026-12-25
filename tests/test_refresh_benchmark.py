"""Publishing a CI benchmark (scripts/refresh_benchmark.py), on a copy of the published files."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import refresh_benchmark
from refresh_benchmark import RefreshError

ROOT = Path(__file__).parents[1]
PUBLISHED = [
    "docs/benchmark.md",
    "pyproject.toml",
    "src/assayly/__init__.py",
    "src/assayly/reporting/data/accuracy.yaml",
    "tests/golden/report-app.md",
    "tests/golden/report-app.html",
]


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A copy of the files a refresh touches."""
    root = tmp_path / "root"
    shutil.copytree(ROOT / "docs/demo", root / "docs/demo")
    for name in PUBLISHED:
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, root / name)
    return root


@pytest.fixture
def bench(tmp_path: Path) -> Path:
    """An artifact as CI uploads it, made from the published files."""
    demo = ROOT / "docs/demo"
    network, offline = tmp_path / "bench/network", tmp_path / "bench/offline"
    (network / "proofs").mkdir(parents=True)
    offline.mkdir()
    for name in ("benchmark.json", "benchmark.md", "findings.json", "report.html", "report.md"):
        shutil.copyfile(demo / name, network / name)
    for proof in demo.glob("proof-*.py"):
        shutil.copyfile(proof, network / "proofs" / proof.name)
    for ext in ("json", "md"):
        shutil.copyfile(demo / f"benchmark-offline.{ext}", offline / f"benchmark.{ext}")
    return tmp_path / "bench"


def _files(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _ci_run(root: Path) -> str:
    [run] = set(refresh_benchmark._CI_RUN.findall((root / "docs/benchmark.md").read_text("utf-8")))
    return str(run)


def _change(path: Path, **values: object) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    for key, value in values.items():
        if key in data["summary"]:
            data["summary"][key] = value
        else:
            data[key] = value
    path.write_text(json.dumps(data), encoding="utf-8")


def test_publishing_what_is_published_changes_nothing(tree: Path, bench: Path) -> None:
    before = _files(tree)

    refresh_benchmark.refresh(tree, bench, _ci_run(tree))

    assert _files(tree) == before


def test_a_new_benchmark_reaches_every_place_that_shows_it(tree: Path, bench: Path) -> None:
    old_run = _ci_run(tree)
    measured = json.loads((bench / "network/benchmark.json").read_text(encoding="utf-8"))
    planted = measured["summary"]["expectations"]
    _change(bench / "network/benchmark.json", run_id="20270101T000000Z-0badc0de", found=54)
    table = "| Measure | Result |\n| --- | --- |\n| Planted defects found | 54 of many |\n"
    page = bench / "network/benchmark.md"
    tables = refresh_benchmark._TABLE.findall(page.read_text(encoding="utf-8"))
    page.write_text(page.read_text(encoding="utf-8").replace(tables[0], table), encoding="utf-8")
    (bench / "network/proofs/proof-001-vulnerable-version-removed.py").unlink()
    (bench / "network/report.md").write_text("# a new report\n", encoding="utf-8")

    refresh_benchmark.refresh(tree, bench, "777")

    accuracy = (tree / "src/assayly/reporting/data/accuracy.yaml").read_text(encoding="utf-8")
    assert "run_id: 20270101T000000Z-0badc0de\n" in accuracy and "found: 54\n" in accuracy
    assert accuracy.startswith("# The published demo benchmark")
    for golden in ("tests/golden/report-app.md", "tests/golden/report-app.html"):
        text = (tree / golden).read_text(encoding="utf-8")
        assert f" found 54 of {planted} planted defects" in text
    for page in ("docs/benchmark.md", "docs/demo/README.md"):
        text = (tree / page).read_text(encoding="utf-8")
        assert "actions/runs/777" in text and old_run not in text
    assert table in (tree / "docs/benchmark.md").read_text(encoding="utf-8")
    assert (tree / "docs/demo/report.md").read_text(encoding="utf-8") == "# a new report\n"
    assert not (tree / "docs/demo/proof-001-vulnerable-version-removed.py").exists()
    assert (tree / "docs/demo/proof-002-agent-setting-removed.py").exists()


@pytest.mark.parametrize(
    ("folder", "values", "message"),
    [
        ("network", {"assayly": "9.9.9"}, "the network benchmark is of Assayly 9.9.9"),
        ("offline", {"assayly": "9.9.9"}, "the offline benchmark is of Assayly 9.9.9"),
        ("network", {"network": False}, "not measured with network=True"),
        ("offline", {"network": True}, "not measured with network=False"),
        ("network", {"below_thresholds": ["detection"]}, "below its thresholds"),
        ("offline", {"load_errors": ["a check"]}, "did not load"),
    ],
)
def test_a_benchmark_that_must_not_be_published_is_refused(
    tree: Path, bench: Path, folder: str, values: dict[str, object], message: str
) -> None:
    before = _files(tree)
    _change(bench / folder / "benchmark.json", **values)

    with pytest.raises(RefreshError, match=message):
        refresh_benchmark.refresh(tree, bench, "777")

    assert _files(tree) == before


@pytest.mark.parametrize("field", ["below_thresholds", "load_errors"])
def test_a_benchmark_that_does_not_say_it_passed_is_refused(
    tree: Path, bench: Path, field: str
) -> None:
    path = bench / "network/benchmark.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data[field]
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(RefreshError, match="below its thresholds or did not load"):
        refresh_benchmark.refresh(tree, bench, "777")


@pytest.mark.parametrize(
    ("spoil", "message"),
    [
        ("docs/benchmark.md", "no Results and Limits sections"),
        ("tests/golden/report-app.html", "does not quote the accuracy once"),
        ("bench:network/report.md", "the artifact lacks"),
        ("bench:offline/benchmark.md", r"no offline/benchmark\.md"),
    ],
)
def test_a_refusal_late_in_the_work_leaves_the_tree_as_it_was(
    tree: Path, bench: Path, spoil: str, message: str
) -> None:
    if spoil.startswith("bench:"):
        (bench / spoil.removeprefix("bench:")).unlink()
    else:
        (tree / spoil).write_text("something else\n", encoding="utf-8")
    before = _files(tree)

    with pytest.raises(RefreshError, match=message):
        refresh_benchmark.refresh(tree, bench, "777")

    assert _files(tree) == before


def test_an_artifact_without_a_folder_is_refused(tree: Path, bench: Path) -> None:
    shutil.rmtree(bench / "offline")

    with pytest.raises(RefreshError, match=r"no offline/benchmark\.json"):
        refresh_benchmark.refresh(tree, bench, "777")


def test_the_command_reports_a_refusal(
    tree: Path, bench: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _change(bench / "network/benchmark.json", assayly="9.9.9")
    arguments = ["777", "--bench", str(bench), "--root", str(tree)]

    assert refresh_benchmark.main(arguments) == 1
    assert "the network benchmark is of Assayly 9.9.9" in capsys.readouterr().err
    _change(bench / "network/benchmark.json", assayly=refresh_benchmark._version(tree))
    assert refresh_benchmark.main(arguments) == 0
