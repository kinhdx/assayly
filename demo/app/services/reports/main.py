"""Report service: builds and summarises invoice reports."""

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm

from .summarize import summarize

api = FastAPI()
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)


@api.post("/auth/login")
async def login(form=Depends(OAuth2PasswordRequestForm)) -> dict:
    return {"token": "session"}


@api.delete("/reports/{report_id}")
def delete_report(report_id: int) -> None:
    return None


@api.get("/reports/{report_id}/summary")
def report_summary(report_id: int) -> dict:
    return {"summary": summarize(f"report {report_id}")}
