"""Admin routes: authenticated and rate limited."""

from fastapi import APIRouter, Depends

from .auth import get_current_user, limiter

router = APIRouter()


@router.delete("/admin/reports/{report_id}")
@limiter.limit("10/minute")
def delete_report_admin(report_id: int, user=Depends(get_current_user)) -> None:
    return None
