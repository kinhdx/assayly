"""Reads the demo manifest (demo/defects.yaml) and matches findings against it.

The manifest is the ground truth of the demo project: planted defects, decoys and how the fixed
tree is built. Matching rules are described at the top of the manifest.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from assayly.models import Finding

DEMO = Path(__file__).resolve().parent.parent / "demo"  # scripts/ and demo/ share the repo root
MANIFEST = DEMO / "defects.yaml"


@dataclass(frozen=True)
class Expectation:
    defect: str
    check: str
    rule: str
    path: str
    status: str
    contains: str | None = None
    proof: bool = False


@dataclass(frozen=True)
class Decoy:
    id: str
    path: str
    rules: tuple[str, ...]
    contains: str | None = None


@dataclass(frozen=True)
class Manifest:
    data: dict[str, Any]
    expectations: tuple[Expectation, ...]
    decoys: tuple[Decoy, ...]

    @property
    def app(self) -> Path:
        return DEMO / self.data["app"]

    @property
    def overlay(self) -> Path:
        return DEMO / self.data["fixed"]["overlay"]

    @property
    def removed(self) -> tuple[str, ...]:
        return tuple(self.data["fixed"].get("remove") or ())


def load_manifest(path: Path = MANIFEST) -> Manifest:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    expectations = tuple(
        Expectation(
            defect=defect["id"],
            check=item["check"],
            rule=item["rule"],
            path=item.get("path", defect["path"]),
            status=item["status"],
            contains=item.get("contains"),
            proof=bool(item.get("proof", False)),
        )
        for defect in data["defects"]
        for item in defect["expect"]
    )
    decoys = tuple(
        Decoy(d["id"], d["path"], tuple(d["rules"]), d.get("contains")) for d in data["decoys"]
    )
    return Manifest(data, expectations, decoys)


def rule_matches(pattern: str, rule_id: str) -> bool:
    if pattern.endswith("*"):
        return rule_id.startswith(pattern[:-1])
    return rule_id == pattern


def finding_paths(finding: Finding) -> set[str]:
    places = [*finding.locations, *(e.location for e in finding.evidence if e.location)]
    return {loc.path for loc in places}


def _mentions(finding: Finding, text: str | None) -> bool:
    return text is None or text.lower() in f"{finding.title} {finding.message}".lower()


def matches(finding: Finding, exp: Expectation) -> bool:
    return (
        finding.check_id == exp.check
        and rule_matches(exp.rule, finding.rule_id)
        and exp.path in finding_paths(finding)
        and finding.status.value == exp.status
        and _mentions(finding, exp.contains)
    )


def hits_decoy(finding: Finding, decoy: Decoy) -> bool:
    return (
        decoy.path in finding_paths(finding)
        and any(rule_matches(r, finding.rule_id) for r in decoy.rules)
        and _mentions(finding, decoy.contains)
    )


def build_fixed_tree(manifest: Manifest, dest: Path) -> Path:
    """The app with the overlay copied over it and the removed files deleted."""
    shutil.copytree(manifest.app, dest)
    shutil.copytree(manifest.overlay, dest, dirs_exist_ok=True)
    for rel in manifest.removed:
        (dest / rel).unlink()
    return dest
