"""Which release the dependency check tells the reader to upgrade to."""

from __future__ import annotations

from itertools import pairwise
from typing import Any

import pytest

from assayly.packs.app._upgrades import Advisory, order, upgrade_advice


def _record(*ranges: list[dict[str, str]], name: str = "pkg", **affected: Any) -> dict[str, Any]:
    entry = {
        "package": {"name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": events} for events in ranges],
    }
    return {"affected": [entry | affected]}


def _until(fixed: str, introduced: str = "0") -> list[dict[str, str]]:
    return [{"introduced": introduced}, {"fixed": fixed}]


def _advice(version: str, *records: Any, ecosystem: str = "PyPI") -> str:
    """Advice for one advisory per argument: a record, or a tuple of records of one advisory."""
    advisories = [
        Advisory(f"ADV-{n}", r if isinstance(r, tuple) else (r,)) for n, r in enumerate(records, 1)
    ]
    return upgrade_advice(ecosystem, "pkg", version, advisories)


def test_the_release_named_fixes_every_advisory() -> None:
    advice = _advice("1.0", _record(_until("1.0.9")), _record(_until("1.0.10")))

    assert advice.startswith(
        "Upgrade pkg to 1.0.10, the lowest release listed as fixing all 2 advisories found for 1.0."
    )
    assert "major" not in advice


def test_a_fix_on_an_older_line_is_not_enough_when_the_next_line_is_affected() -> None:
    # 1.26.17 fixes the first advisory but not the second; 2.0.0 is affected by the first again.
    both_lines = _record(_until("1.26.17"), _until("2.0.6", "2.0.0"))

    advice = _advice("1.24.1", both_lines, _record(_until("2.0.0")))

    assert "Upgrade pkg to 2.0.6," in advice
    assert "new major version" in advice


def test_an_advisory_without_a_fix_is_named() -> None:
    advice = _advice("1.0", _record(_until("1.1")), _record([{"introduced": "0"}]))

    assert "Upgrade pkg to 1.1, the lowest release listed as fixing 1 of the 2 advisories" in advice
    assert "No fixed version is listed for ADV-2: replace pkg or mitigate." in advice


@pytest.mark.parametrize(
    "record",
    [
        _record([{"introduced": "0"}]),
        _record([{"introduced": "0"}, {"last_affected": "9"}]),
        _record(_until("1.1"), name="other"),
        # The only fix is for an older release line.
        _record(_until("1.5"), [{"introduced": "2.0"}]),
        # A commit is not a release.
        {
            "affected": [
                {"package": {"name": "pkg"}, "ranges": [{"type": "GIT", "events": _until("ab12")}]}
            ]
        },
        {},
    ],
)
def test_no_release_is_made_up_when_none_is_listed(record: dict[str, Any]) -> None:
    assert _advice("2.1", record) == "No fixed version of pkg is published; replace it or mitigate."


def test_commits_are_not_listed_as_releases() -> None:
    record = _record(_until("1.1"))
    record["affected"][0]["ranges"].append({"type": "GIT", "events": _until("ab12cd")})

    assert "ab12cd" not in _advice("1.0", record)


def test_a_database_without_the_fix_does_not_hide_the_one_another_lists() -> None:
    open_ended = _record([{"introduced": "0"}], versions=["1.0"])

    assert "Upgrade pkg to 1.1," in _advice("1.0", (open_ended, _record(_until("1.1"))))


def test_the_same_name_in_another_ecosystem_is_another_package() -> None:
    record = _record(_until("1.1"))
    other = _record(_until("7.0"))
    record["affected"][0]["package"]["ecosystem"] = "PyPI"
    other["affected"][0]["package"]["ecosystem"] = "npm"
    both = {"affected": record["affected"] + other["affected"]}

    assert "Upgrade pkg to 1.1," in _advice("1.0", both)


def test_an_open_range_that_another_database_closes_does_not_count() -> None:
    records = _record([{"introduced": "2.0"}]), _record(_until("2.4", "2.0"))

    assert "Upgrade pkg to 2.4," in _advice("2.1", records)


@pytest.mark.parametrize(
    "reopened",
    [
        _record(_until("1.5"), [{"introduced": "2.0"}]),
        (_record(_until("1.5")), _record([{"introduced": "2.0"}])),  # said by another database
    ],
)
def test_a_release_line_without_a_fix_is_not_recommended(reopened: Any) -> None:
    # The first advisory is fixed in 1.5 and open again from 2.0 on; the second needs 2.1.
    advice = _advice("1.0", reopened, _record(_until("2.1")))

    assert "Upgrade pkg 1.0 to a release that fixes all 2 advisories" in advice
    assert "ADV-1 in 1.5; ADV-2 in 2.1." in advice


def test_a_version_listed_as_affected_is_not_recommended() -> None:
    records = _record(_until("1.1")), _record(_until("1.2"), versions=["1.0", "1.2"])

    assert "to 1.2," not in _advice("1.0", *records)


def test_a_final_release_is_preferred_to_a_prerelease() -> None:
    lines = _record(_until("2.0.0-rc.1"), _until("2.0.3", "2.0.1"))

    assert "Upgrade pkg to 2.0.3," in _advice("1.0.0", lines, ecosystem="npm")
    only = _record(_until("2.0.0-rc.1"))
    assert "Upgrade pkg to 2.0.0-rc.1," in _advice("1.0.0", only, ecosystem="npm")


def test_versions_that_cannot_be_ordered_are_listed_not_chosen() -> None:
    records = [_record(_until(f"{n}.0-jre")) for n in range(1, 13)]

    advice = _advice("1.0-jre", *records, ecosystem="Maven")

    assert advice.startswith("Upgrade pkg 1.0-jre to a release that fixes all 12 advisories.")
    assert "ADV-10 in 10.0-jre; and 2 more." in advice
    assert "ADV-11" not in advice


def test_a_version_the_ranges_do_not_cover_gets_no_single_release() -> None:
    # The scanner says 1.0 is affected, the ranges say it is not: they are read wrongly.
    advice = _advice("1.0", _record(_until("3.0", "2.0")))

    assert advice.startswith("Upgrade pkg 1.0 to a release that fixes this advisory.")


@pytest.mark.parametrize(
    ("ecosystem", "ascending"),
    [
        (
            "PyPI",
            "1.0.dev1 1.0a1.dev1 1.0a1 1.0b2 1.0rc1 1.0 1.0+local 1.0.post1.dev1 1.0.post1 "
            "1.0.1 1.9 1.10 1!0.1",
        ),
        (
            "npm",
            "1.0.0-alpha 1.0.0-alpha.1 1.0.0-alpha.beta 1.0.0-beta.2 1.0.0-beta.11 1.0.0 1.10.0",
        ),
        ("Go", "v0.0.0-20200101000000-abcdef v0.1.0 v0.9.0 v0.10.0"),
        ("RubyGems", "1.9 1.10 1.10.1 2"),
    ],
)
def test_versions_sort_as_their_ecosystem_sorts_them(ecosystem: str, ascending: str) -> None:
    orders = [order(ecosystem, v) for v in ascending.split()]

    for lower, higher in pairwise(orders):
        assert lower is not None
        assert higher is not None
        assert lower < higher


@pytest.mark.parametrize(
    ("ecosystem", "version"),
    [("PyPI", "latest"), ("npm", "1.x"), ("Maven", "1.0-jre"), ("RubyGems", "1.0.pre")],
)
def test_an_unknown_version_has_no_order(ecosystem: str, version: str) -> None:
    assert order(ecosystem, version) is None
