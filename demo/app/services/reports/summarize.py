"""Summaries written by a model; the prompt lives inline."""

from openai import OpenAI

client = OpenAI()


def summarize(text: str) -> str:
    reply = client.responses.create(
        model="gpt-5-nano",
        input=f"Summarise this invoice report in two sentences:\n{text}",
    )
    return reply.output_text
