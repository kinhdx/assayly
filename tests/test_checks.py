from __future__ import annotations

from importlib.metadata import EntryPoint

from assayly.checks import ENTRY_POINT_GROUP, discover_checks


def _ep(name: str, value: str) -> EntryPoint:
    return EntryPoint(name=name, value=value, group=ENTRY_POINT_GROUP)


def test_discovers_checks_through_real_entry_points() -> None:
    discovery = discover_checks(
        [_ep("marker", "fake_checks:MarkerCheck"), _ep("hunch", "fake_checks:HunchCheck")]
    )

    assert list(discovery.checks) == ["test.hunch", "test.marker"]
    assert discovery.errors == []


def test_broken_entry_points_are_reported_not_fatal() -> None:
    discovery = discover_checks(
        [
            _ep("missing", "fake_checks:DoesNotExist"),
            _ep("bad-module", "no_such_module_xyz:Check"),
            _ep("not-a-check", "fake_checks:NotACheck"),
            _ep("marker", "fake_checks:MarkerCheck"),
            _ep("marker-again", "fake_checks:MarkerCheck"),
            _ep("bad-tools", "fake_checks:BadToolsCheck"),
        ]
    )

    assert list(discovery.checks) == ["test.marker"]
    assert len(discovery.errors) == 5
    assert any("required_tools" in error for error in discovery.errors)
    assert any("duplicate" in error for error in discovery.errors)


def test_default_discovery_reads_installed_distributions() -> None:
    discovery = discover_checks()

    assert discovery.errors == []
