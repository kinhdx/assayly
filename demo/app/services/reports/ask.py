"""Questions about a report, answered by a model for the report API."""

import anthropic
from fastapi import APIRouter

router = APIRouter()
client = anthropic.Anthropic(timeout=None)


@router.get("/reports/{report_id}/ask")
def ask(report_id: int, question: str) -> dict:
    message = client.messages.create(
        model="claude-opus-5-5",
        max_tokens=300,
        messages=[{"role": "user", "content": f"Report {report_id}: {question}"}],
    )
    return {"answer": message.content[0].text}
