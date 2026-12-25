"""Publish a demo benchmark measured by CI: docs/demo, docs/benchmark.md, the accuracy shown in
every report, and the golden reports.

    python scripts/refresh_benchmark.py 51400123839              # a CI run that has the artifact
    python scripts/refresh_benchmark.py 51400123839 --bench DIR  # the artifact, already downloaded

The artifact is `demo-benchmark` of the CI `tools` job: a `network` and an `offline` folder, as
scripts/benchmark.py writes them. A release takes two rounds, because the reports in the artifact
show the accuracy that was published when they were made: publish the artifact of the version's
first CI run, push, then publish the artifact of the run on that push. See docs/ci.md.

The script changes files and nothing else: review the diff, run the tests, commit.

A development script, not part of the package. Without --bench it needs the GitHub CLI (`gh`).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

REPO = "kinhdx/assayly"
ROOT = Path(__file__).resolve().parents[1]
_REPORT_FILES = ("benchmark.json", "benchmark.md", "findings.json", "report.html", "report.md")
_EXTS = ("json", "md")
_ACCURACY = "src/assayly/reporting/data/accuracy.yaml"
_GOLDENS = ("tests/golden/report-app.md", "tests/golden/report-app.html")
_TABLE = re.compile(r"(?:^\|.*\n)+", re.MULTILINE)
_CI_RUN = re.compile(r"actions/runs/(\d+)")


class RefreshError(Exception):
    """The artifact or the files to refresh are not what the script expects."""


def refresh(root: Path, bench: Path, ci_run: str) -> list[str]:
    """Publish the artifact in `bench` into the tree at `root`. Returns what was done, in words.

    Nothing is written before every input is known to fit: a refusal leaves the tree as it was.
    """
    network, offline = bench / "network", bench / "offline"
    version = _version(root)
    data = _data(network, version, network=True)
    _data(offline, version, network=False)
    demo = root / "docs/demo"
    texts: dict[Path, str] = {}  # file -> its new text

    # docs/benchmark.md: the measures with network, the checks with network, the measures without.
    page = root / "docs/benchmark.md"
    try:
        head, results = _read(page).split("## Results", 1)
        body, limits = results.split("## Limits", 1)
    except ValueError as error:
        raise RefreshError("docs/benchmark.md has no Results and Limits sections") from error
    with_network = _TABLE.findall(_read(network / "benchmark.md"))
    without = _TABLE.findall(_read(offline / "benchmark.md"))
    if len(with_network) < 2 or not without:
        raise RefreshError("the artifact's benchmark.md files do not hold the expected tables")
    new = [with_network[0], with_network[1], without[0]]
    old = _TABLE.findall(body)
    if [table.split("\n")[0] for table in old] != [table.split("\n")[0] for table in new]:
        raise RefreshError("the tables of docs/benchmark.md are not the ones the benchmark writes")
    for before, after in zip(old, new, strict=True):
        body = body.replace(before, after, 1)
    texts[page] = _with_ci_run(head + "## Results" + body + "## Limits" + limits, ci_run, page)
    texts[demo / "README.md"] = _with_ci_run(_read(demo / "README.md"), ci_run, demo / "README.md")

    # The accuracy every report shows, and the two golden reports that quote it.
    summary = data["summary"]
    try:
        values: dict[str, Any] = {
            "assayly": data["assayly"],
            "run_id": data["run_id"],
            "network": True,
            "expectations": summary["expectations"],
            "found": summary["found"],
            "false_positives": summary["false_positives"],
            "decoy_hits": summary["decoy_hits"],
        }
    except KeyError as error:
        raise RefreshError(f"network/benchmark.json has no {error}") from error
    text = _read(root / _ACCURACY)
    before = _sentence({key: _value(text, key) for key in values})
    for key, value in values.items():
        shown = f'"{value}"' if key == "assayly" else "true" if value is True else str(value)
        text, count = re.subn(rf"^{key}: .*$", f"{key}: {shown}", text, flags=re.MULTILINE)
        if count != 1:
            raise RefreshError(f"{_ACCURACY} has {count} lines for {key}")
    texts[root / _ACCURACY] = text
    after = _sentence({key: _value(text, key) for key in values})
    for name in _GOLDENS:
        golden = _read(root / name)
        if golden.count(before) != 1:
            raise RefreshError(f"{name} does not quote the accuracy once: {before!r}")
        texts[root / name] = golden.replace(before, after)

    # docs/demo: the kinds of file already published there, and no other.
    copies = {demo / name: network / name for name in _REPORT_FILES}
    copies |= {demo / f"benchmark-offline.{ext}": offline / f"benchmark.{ext}" for ext in _EXTS}
    proofs = sorted(network.rglob("proof-*.py"))
    copies |= {demo / proof.name: proof for proof in proofs}
    missing = [source.name for source in copies.values() if not source.is_file()]
    if missing:
        raise RefreshError(f"the artifact lacks {missing}")

    for stale in demo.glob("proof-*.py"):
        stale.unlink()
    for path, source in copies.items():
        shutil.copyfile(source, path)
    for path, text in texts.items():
        _write(path, text)
    return [
        f"Assayly {version}, benchmark run {data['run_id']}, CI run {ci_run}",
        f"docs/demo: {len(copies) - len(proofs)} files and {len(proofs)} proof tests",
        "docs/benchmark.md and docs/demo/README.md: tables and the CI run",
        f"{_ACCURACY} and the golden reports: {after}",
    ]


def _data(folder: Path, version: str, *, network: bool) -> Mapping[str, Any]:
    path = folder / "benchmark.json"
    for needed in (path, folder / "benchmark.md"):
        if not needed.is_file():
            raise RefreshError(f"no {folder.name}/{needed.name} in the artifact")
    data: Mapping[str, Any] = json.loads(_read(path))
    if data.get("assayly") != version:
        measured = data.get("assayly")
        raise RefreshError(f"the {folder.name} benchmark is of Assayly {measured}, not {version}")
    if data.get("network") is not network:
        raise RefreshError(f"{folder.name}/benchmark.json was not measured with network={network}")
    # Both lists must be there and empty: a file without them does not say the benchmark passed.
    if data.get("below_thresholds") != [] or data.get("load_errors") != []:
        raise RefreshError(f"{folder.name}: the benchmark is below its thresholds or did not load")
    return data


def _version(root: Path) -> str:
    project = tomllib.loads(_read(root / "pyproject.toml"))["project"]
    if "version" in project:
        return str(project["version"])
    found = re.search(r'^__version__ = "([^"]+)"', _read(root / "src/assayly/__init__.py"), re.M)
    if found is None:
        raise RefreshError("no version in pyproject.toml or src/assayly/__init__.py")
    return found[1]


def _with_ci_run(text: str, ci_run: str, path: Path) -> str:
    runs = set(_CI_RUN.findall(text))
    if len(runs) != 1:
        raise RefreshError(f"{path.name} names {len(runs)} CI runs, not one")
    return text.replace(runs.pop(), ci_run)


def _value(accuracy: str, key: str) -> str:
    found = re.search(rf'^{key}: "?([^"\n]*)"?$', accuracy, re.MULTILINE)
    if found is None:
        raise RefreshError(f"{_ACCURACY} has no line for {key}")
    return found[1]


def _sentence(values: Mapping[str, str]) -> str:
    """The accuracy as the report templates word it."""
    return (
        f"with{'' if values['network'] == 'true' else 'out'} network access, "
        f"Assayly {values['assayly']} found {values['found']} of {values['expectations']} "
        f"planted defects, with {values['false_positives']} false positives and "
        f"{values['decoy_hits']} decoys hit"
    )


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


def _download(ci_run: str, folder: Path) -> None:
    command = ["gh", "run", "download", ci_run, "--repo", REPO, "--name", "demo-benchmark"]
    try:
        done = subprocess.run(  # noqa: S603 - a fixed command, no shell
            [*command, "--dir", str(folder)], capture_output=True, text=True, timeout=300
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RefreshError(f"gh run download: {error}") from error
    if done.returncode != 0:
        raise RefreshError(f"gh run download: {done.stderr.strip()[-300:]}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("ci_run", help="id of the CI run that measured the benchmark")
    parser.add_argument(
        "--bench", type=Path, help="the demo-benchmark artifact, already downloaded"
    )
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"\d+", args.ci_run):
        parser.error(f"not a run id: {args.ci_run}")
    try:
        if args.bench is not None:
            done = refresh(args.root, args.bench, args.ci_run)
        else:
            with tempfile.TemporaryDirectory(prefix="assayly-benchmark-") as folder:
                _download(args.ci_run, Path(folder))
                done = refresh(args.root, Path(folder), args.ci_run)
    except RefreshError as error:
        print(f"refresh_benchmark: {error}", file=sys.stderr)
        return 1
    print("\n".join(done))
    return 0


if __name__ == "__main__":
    sys.exit(main())
