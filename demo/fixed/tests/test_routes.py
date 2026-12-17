"""The report service registers its routes."""

from services.reports.main import api


def test_summary_route_is_registered() -> None:
    assert any(route.path == "/reports/{report_id}/summary" for route in api.routes)
