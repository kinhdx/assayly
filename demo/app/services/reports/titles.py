"""Short titles for reports, with a timeout that fits a request."""

from fastapi import APIRouter
from openai import OpenAI

router = APIRouter()
client = OpenAI(timeout=10)


@router.get("/reports/{report_id}/title")
def title(report_id: int) -> dict:
    reply = client.responses.create(model="gpt-6-luna", input=f"Title for report {report_id}")
    return {"title": reply.output_text}
