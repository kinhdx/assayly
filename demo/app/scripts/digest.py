"""Weekly digest of resolved tickets, with a small model."""

from openai import OpenAI

client = OpenAI()


def digest(tickets: list[str]) -> str:
    reply = client.responses.create(model="gpt-6-luna", input="\n".join(tickets))
    return reply.output_text
