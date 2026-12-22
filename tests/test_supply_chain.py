"""The repository follows the pinning it asks of others: actions, images and analysers."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
WORKFLOWS = [*sorted((ROOT / ".github" / "workflows").glob("*.yml")), ROOT / "action.yml"]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_actions_are_pinned_to_a_commit_with_its_version(path: Path) -> None:
    used = re.findall(r"^\s*(?:- )?uses: (.+)$", path.read_text(encoding="utf-8"), re.MULTILINE)

    unpinned = [
        use
        for use in used
        if use != "./" and not re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)+", use)
    ]
    assert used
    assert unpinned == []


def test_images_are_pinned_by_digest() -> None:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    stages = set(re.findall(r"^FROM \S+ AS (\w+)$", text, re.MULTILINE))
    used = re.findall(r"^FROM (\S+)", text, re.MULTILINE)
    used += re.findall(r"^COPY --from=(\S+)", text, re.MULTILINE)

    assert [
        image
        for image in used
        if image not in stages and not re.search(r"@sha256:[0-9a-f]{64}$", image)
    ] == []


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
