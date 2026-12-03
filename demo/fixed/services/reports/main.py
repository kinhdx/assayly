"""Report service: builds and summarises invoice reports."""

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm

from .auth import get_current_user, limiter
from .summarize import summarize

api = FastAPI()
api.add_middleware(
    CORSMiddleware, allow_origins=["https://app.ledgerly.test"], allow_credentials=True
)


@api.post("/auth/login")
@limiter.limit("5/minute")
async def login(form=Depends(OAuth2PasswordRequestForm)) -> dict:
    return {"token": "session"}


@api.delete("/reports/{report_id}")
def delete_report(report_id: int, user=Depends(get_current_user)) -> None:
    return None


@api.get("/reports/{report_id}/summary")
def report_summary(report_id: int) -> dict:
    return {"summary": summarize(f"report {report_id}")}
