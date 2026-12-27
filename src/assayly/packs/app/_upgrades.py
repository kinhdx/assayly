"""Which release to upgrade a vulnerable package to, read from its OSV advisories.

A package often has several advisories, each fixed in a release of its own. The advice names one
release that none of them affects, or says plainly what it could not work out: upgrading to the
fix of one advisory leaves the others open.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import total_ordering
from typing import Any

from assayly.packs.app._lockfiles import normalise_name, normalise_version

_NUMERIC = re.compile(r"\d+(?:\.\d+)*")
_SEMVER = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9a-z.-]+))?")
# What normalise_version makes of a PEP 440 version.
_PYPI = re.compile(
    r"(?:(\d+)!)?(\d+(?:\.\d+)*)(?:(a|b|rc)(\d+))?(?:\.post(\d+))?(?:\.dev(\d+))?(?:\+(.+))?"
)
_SEMVER_ECOSYSTEMS = frozenset({"npm", "crates.io", "Go"})
_LISTED = 10  # advisories named one by one when no single release can be given


@total_ordering
@dataclass(frozen=True)
class Order:
    """A version's place among the versions of its ecosystem."""

    key: tuple[Any, ...]
    major: tuple[int, int]  # epoch and first number
    prerelease: bool

    def __lt__(self, other: Order) -> bool:
        return self.key < other.key


def order(ecosystem: str, version: str) -> Order | None:
    """The order of a version, or None when this module does not know how its ecosystem sorts it.

    PyPI (PEP 440) and semver ecosystems are read in full; in any other one, only versions made
    of numbers and dots, which sort the same everywhere.
    """
    text = normalise_version(ecosystem, version)
    if ecosystem == "PyPI":
        return _pypi(text)
    if ecosystem in _SEMVER_ECOSYSTEMS:
        return _semver(text.removeprefix("v").split("+", 1)[0].lower())
    if not _NUMERIC.fullmatch(text):
        return None
    release = _release(text)
    return Order((release,), (0, release[0]), False)


def _release(text: str) -> tuple[int, ...]:
    parts = [int(p) for p in text.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _pypi(text: str) -> Order | None:
    found = _PYPI.fullmatch(text)
    if not found:
        return None
    epoch, numbers, pre, pre_n, post, dev, local = found.groups()
    release = _release(numbers)
    # Before every pre-release: a bare .devN. After them all: the release itself.
    stage = (pre, int(pre_n)) if pre else ("", 0) if dev and post is None else ("z", 0)
    key = (
        int(epoch or 0),
        release,
        stage,
        int(post) if post is not None else -1,
        (0, int(dev)) if dev is not None else (1, 0),
        tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in (local or "").split(".") if p),
    )
    return Order(key, (int(epoch or 0), release[0]), bool(pre or dev))


def _semver(text: str) -> Order | None:
    found = _SEMVER.fullmatch(text)
    if not found:
        return None
    major, minor, patch, pre = found.groups()
    # A pre-release sorts before its release; numbers in it sort before words.
    names = tuple(
        (0, int(p), "") if p.isdigit() else (1, 0, p) for p in (pre.split(".") if pre else ())
    )
    key = (int(major), int(minor or 0), int(patch or 0), not pre, names)
    return Order(key, (0, int(major)), bool(pre))


@dataclass(frozen=True)
class Advisory:
    """One vulnerability of a package, as one or more databases describe it."""

    id: str
    records: tuple[Mapping[str, Any], ...]  # the OSV records of its ids


@dataclass(frozen=True)
class _Package:
    ecosystem: str
    name: str

    def records(self, advisory: Advisory) -> Iterator[tuple[list[Any], list[list[Any]]]]:
        """(versions listed one by one, events of each range) that each record has for this
        package. Ranges of commits are left out: a commit is not a release to upgrade to."""
        wanted = normalise_name(self.ecosystem, self.name).lower()
        for record in advisory.records:
            versions: list[Any] = []
            ranges: list[list[Any]] = []
            for affected in record.get("affected") or []:
                about = affected.get("package") or {}
                if normalise_name(self.ecosystem, str(about.get("name", ""))).lower() != wanted:
                    continue
                # "Debian:12" and "Debian" are one ecosystem; a record may cover several.
                ecosystem = str(about.get("ecosystem") or self.ecosystem)
                if ecosystem.split(":")[0].lower() != self.ecosystem.split(":")[0].lower():
                    continue
                versions += affected.get("versions") or []
                ranges += [
                    r.get("events") or []
                    for r in affected.get("ranges") or []
                    if r.get("type") != "GIT"
                ]
            yield versions, ranges

    def fixes(self, advisory: Advisory, version: str) -> list[str]:
        """The releases the advisory lists as fixed, lowest first where the order is known.
        Those below ``version`` are left out: they fix an older release line."""
        now = order(self.ecosystem, version)
        known: list[tuple[Order, str]] = []
        unknown: list[str] = []
        listed = {
            str(event["fixed"])
            for _, ranges in self.records(advisory)
            for events in ranges
            for event in events
            if "fixed" in event
        }
        for fix in sorted(listed):
            at = order(self.ecosystem, fix)
            if at is None:
                unknown.append(fix)
            elif now is None or at > now:
                known.append((at, fix))
        return [fix for _, fix in sorted(known)] + unknown

    def affects(self, advisory: Advisory, version: str) -> bool | None:
        """Whether the advisory affects the version; None when a version cannot be ordered."""
        at = order(self.ecosystem, version)
        if at is None:
            return None
        records = list(self.records(advisory))
        # One database can lack the end of a range that another one gives, so a record without
        # any end does not count where a record with one covers its start. A start of its own is
        # a release line that is still affected.
        closed: list[list[Any]] = []
        endless: list[list[Any]] = []
        for _, ranges in records:
            ends = any("introduced" not in event for events in ranges for event in events)
            (closed if ends else endless).extend(ranges)
        counted = closed + [r for r in endless if not closed or not self._covered(r, closed)]
        answers = [self._in_range(events, at) for events in counted]
        if None in answers:
            return None
        wanted = normalise_version(self.ecosystem, version)
        return any(answers) or any(
            normalise_version(self.ecosystem, str(v)) == wanted
            for versions, _ in records
            for v in versions
        )

    def _covered(self, events: list[Any], closed: list[list[Any]]) -> bool:
        """Whether every start of an endless range is the first version or in a closed range."""
        for event in events:
            start = str(event.get("introduced"))
            at = order(self.ecosystem, start)
            if start != "0" and not (at and any(self._in_range(r, at) for r in closed)):
                return False
        return True

    def _in_range(self, events: list[Any], at: Order) -> bool | None:
        points: list[tuple[Order, int, str]] = []
        inside = False
        for event in events:
            for kind, value in event.items():
                if kind == "introduced" and str(value) == "0":
                    inside = True  # before every version
                    continue
                if kind not in ("introduced", "fixed", "last_affected"):
                    continue
                point = order(self.ecosystem, str(value))
                if point is None:
                    return None
                points.append((point, kind == "introduced", kind))
        for point, _, kind in sorted(points):
            if kind == "introduced" and at >= point:
                inside = True
            elif (kind == "fixed" and at >= point) or (kind == "last_affected" and at > point):
                inside = False
        return inside


def upgrade_advice(ecosystem: str, name: str, version: str, advisories: Sequence[Advisory]) -> str:
    """What to upgrade ``name`` to so that none of the advisories affects it any more."""
    package = _Package(ecosystem, name)
    fixes = {a.id: package.fixes(a, version) for a in advisories}
    fixable = [a for a in advisories if fixes[a.id]]
    unfixed = [a.id for a in advisories if not fixes[a.id]]
    if not fixable:
        return f"No fixed version of {name} is published; replace it or mitigate."
    target = _target(package, version, fixable, fixes)
    if target is None:
        advice = _one_by_one(name, version, fixable, fixes)
    else:
        advice = f"Upgrade {name} to {target}, the lowest release listed as fixing "
        if len(advisories) == 1:
            advice += f"{fixable[0].id}."
        elif unfixed:
            advice += f"{len(fixable)} of the {len(advisories)} advisories found for {version}."
        else:
            advice += f"all {len(advisories)} advisories found for {version}."
        before, after = order(ecosystem, version), order(ecosystem, target)
        if before and after and before.major != after.major:
            advice += " It is a new major version: read its release notes for breaking changes."
    if unfixed:
        advice += f" No fixed version is listed for {_names(unfixed)}: replace {name} or mitigate."
    return f"{advice} Scan again afterwards: a newer release can have advisories of its own."


def _target(
    package: _Package, version: str, advisories: Sequence[Advisory], fixes: dict[str, list[str]]
) -> str | None:
    """The lowest listed fix above ``version`` that no advisory affects, a final release first."""
    now = order(package.ecosystem, version)
    # Reading the ranges must agree with the scanner that the version is affected, or the
    # answer for another version means nothing.
    if now is None or not all(package.affects(a, version) for a in advisories):
        return None
    candidates = []
    for fix in {f for a in advisories for f in fixes[a.id]}:
        at = order(package.ecosystem, fix)
        if at is not None and at > now:
            candidates.append((at.prerelease, at, fix))
    for _, _, fix in sorted(candidates):
        if all(package.affects(a, fix) is False for a in advisories):
            return fix
    return None


def _one_by_one(
    name: str, version: str, advisories: Sequence[Advisory], fixes: dict[str, list[str]]
) -> str:
    listed = "; ".join(f"{a.id} in {', '.join(fixes[a.id])}" for a in advisories[:_LISTED])
    if len(advisories) > _LISTED:
        listed += f"; and {len(advisories) - _LISTED} more"
    whole = "this advisory" if len(advisories) == 1 else f"all {len(advisories)} advisories"
    return (
        f"Upgrade {name} {version} to a release that fixes {whole}. Fixed versions listed: "
        f"{listed}. Check the affected ranges for the release line you use."
    )


def _names(ids: Sequence[str]) -> str:
    more = f" and {len(ids) - _LISTED} more" if len(ids) > _LISTED else ""
    return ", ".join(ids[:_LISTED]) + more
