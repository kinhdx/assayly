"""The repository follows the pinning it asks of others: actions, images and analysers."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import harness
import pytest
import yaml

ROOT = Path(__file__).parents[1]
WORKFLOWS = [*sorted((ROOT / ".github" / "workflows").glob("*.y*ml")), ROOT / "action.yml"]


def _unpinned_images(dockerfile: str) -> list[str]:
    flags = re.MULTILINE | re.IGNORECASE
    # scratch is the empty base: there is nothing to pin.
    stages = {"scratch"} | {
        name.lower() for name in re.findall(r"^\s*FROM\s.*\sAS\s+(\S+)", dockerfile, flags)
    }
    used = re.findall(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", dockerfile, flags)
    used += re.findall(r"^\s*(?:COPY|ADD)\s.*?--from=(\S+)", dockerfile, flags)
    used += re.findall(r"--mount=\S*?\bfrom=([^\s,]+)", dockerfile, flags)
    return [
        image
        for image in used
        if image.lower() not in stages and not re.search(r"@sha256:[0-9a-f]{64}$", image)
    ]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_actions_are_pinned_to_a_commit_with_its_version(path: Path) -> None:
    used = re.findall(r"^\s*(?:- )?uses: (.+)$", path.read_text(encoding="utf-8"), re.MULTILINE)

    unpinned = [
        use
        for use in used
        # A path in the workspace is the code a checkout step of the same job put there.
        if not use.startswith("./")
        and not re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)+", use)
    ]
    assert used
    assert unpinned == []


def test_the_empty_base_needs_no_digest() -> None:
    assert _unpinned_images("FROM scratch\n") == []


def test_images_are_pinned_by_digest() -> None:
    assert _unpinned_images((ROOT / "Dockerfile").read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    ("line", "image"),
    [
        ("from python:latest", "python:latest"),
        ("FROM --platform=linux/amd64 python:3.12 AS app", "python:3.12"),
        ("COPY --chown=1:1 --from=busybox:1 /bin /bin", "busybox:1"),
        ("RUN --mount=type=bind,from=busybox:1,target=/x ls", "busybox:1"),
    ],
)
def test_an_unpinned_image_is_found(line: str, image: str) -> None:
    assert _unpinned_images(line + "\n") == [image]


def test_semgrep_is_locked_with_hashes_at_the_pinned_version() -> None:
    versions = (ROOT / "ci" / "analyser-versions.sh").read_text(encoding="utf-8")
    [version] = re.findall(r"^SEMGREP_VERSION=(\S+)$", versions, re.MULTILINE)
    locked = (ROOT / "ci" / "semgrep" / "requirements.txt").read_text(encoding="utf-8")
    source = (ROOT / "ci" / "semgrep" / "requirements.in").read_text(encoding="utf-8")

    assert source.strip() == f"semgrep=={version}"
    assert f"\nsemgrep=={version} " in locked
    packages = re.findall(r"^\S+==\S+", locked, re.MULTILINE)
    assert len(re.findall(r"^\S+==\S+.*\\\n\s+--hash=sha256:", locked, re.MULTILINE)) == len(
        packages
    )


def test_the_fuzzing_engine_is_locked_with_hashes() -> None:
    source = (ROOT / "ci" / "fuzz" / "requirements.in").read_text(encoding="utf-8")
    locked = (ROOT / "ci" / "fuzz" / "requirements.txt").read_text(encoding="utf-8")
    workflow = (ROOT / ".github" / "workflows" / "fuzz.yml").read_text(encoding="utf-8")

    [pin] = re.findall(r"^atheris==\S+$", source, re.MULTILINE)
    assert f"\n{pin} " in locked
    packages = re.findall(r"^\S+==\S+", locked, re.MULTILINE)
    assert len(re.findall(r"^\S+==\S+.*\\\n\s+--hash=sha256:", locked, re.MULTILINE)) == len(
        packages
    )
    assert "uv pip install --require-hashes -r ci/fuzz/requirements.txt" in workflow


def test_every_fuzz_target_runs_in_the_workflow() -> None:
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "fuzz.yml").read_text("utf-8"))

    assert workflow["jobs"]["fuzz"]["strategy"]["matrix"]["target"] == sorted(harness.TARGETS)


def test_the_fuzz_harness_is_not_shipped() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert project["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] == ["src/assayly"]
    assert not re.search(r"^COPY\b.*\bfuzz\b", dockerfile, re.MULTILINE)
    assert "hypothesis" not in "".join(project["project"]["dependencies"])


def test_the_semgrep_lockfile_has_the_overridden_versions() -> None:
    folder = ROOT / "ci" / "semgrep"
    overrides = re.findall(
        r"^\w\S*==\S+$", (folder / "overrides.txt").read_text(encoding="utf-8"), re.MULTILINE
    )
    locked = (folder / "requirements.txt").read_text(encoding="utf-8")

    assert overrides
    assert [pin for pin in overrides if f"\n{pin} " not in locked] == []


def test_the_action_runs_the_image_of_its_own_version() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))

    image = f"ghcr.io/kinhdx/assayly:{project['version']}-full"
    assert action["inputs"]["image"]["default"] == image
    assert len(action["description"]) < 125  # one short line on GitHub Marketplace


GO_ANALYSERS = [
    ("gitleaks", "GITLEAKS_VERSION", "github.com/zricethezav/gitleaks/v8"),
    ("osv-scanner", "OSV_SCANNER_VERSION", "github.com/google/osv-scanner/v2"),
]


@pytest.mark.parametrize(("folder", "variable", "name"), GO_ANALYSERS)
def test_go_analysers_are_compiled_from_the_pinned_version(
    folder: str, variable: str, name: str
) -> None:
    versions = (ROOT / "ci" / "analyser-versions.sh").read_text(encoding="utf-8")
    [version] = re.findall(rf"^{variable}=(\S+)$", versions, re.MULTILINE)
    module = f"{name} v{version}"

    assert f"\t{module} " in (ROOT / "ci" / folder / "go.mod").read_text(encoding="utf-8")
    assert f"\n{module} h1:" in (ROOT / "ci" / folder / "go.sum").read_text(encoding="utf-8")


@pytest.mark.parametrize("folder", [folder for folder, _, _ in GO_ANALYSERS])
def test_the_image_and_ci_compile_analysers_with_the_same_go(folder: str) -> None:
    module = (ROOT / "ci" / folder / "go.mod").read_text(encoding="utf-8")
    [version] = re.findall(r"^go (\S+)$", module, re.MULTILINE)

    assert f"\nFROM golang:{version}-" in (ROOT / "Dockerfile").read_text(encoding="utf-8")
