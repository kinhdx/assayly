"""Labels new support tickets with a model."""

import anthropic

client = anthropic.Anthropic()


def label(ticket: str) -> str:
    message = client.messages.create(
        model="claude-opus-5-5",
        max_tokens=200,
        messages=[{"role": "user", "content": f"Label this ticket: {ticket}"}],
    )
    return message.content[0].text
