# Synthetic fixture for py-llm-resilience.yaml.
import asyncio

import anthropic
import flask
import httpx
import openai
from anthropic import AsyncAnthropic
from fastapi import FastAPI
from flask import Flask
from openai import OpenAI
from tenacity import retry

api = FastAPI()
web = Flask(__name__)

client = OpenAI()
claude = anthropic.Anthropic()
bounded = OpenAI(timeout=20)
# ruleid: py-llm-timeout-disabled
unbounded = AsyncAnthropic(timeout=None)
# ruleid: py-llm-retries-disabled
no_retries = openai.OpenAI(max_retries=0, timeout=30)
# ok: py-llm-retries-disabled, py-llm-timeout-disabled
patient = anthropic.Anthropic(max_retries=5, timeout=60)


@api.get("/summary")
def summary(text: str) -> str:
    # ruleid: py-llm-call-default-timeout
    reply = client.responses.create(model="gpt-6-luna", input=text)
    return reply.output_text


@api.post("/answer")
async def answer(question: str) -> str:
    # ruleid: py-llm-call-default-timeout
    message = claude.messages.create(model="claude-opus-5-5", max_tokens=200, messages=[])
    # ok: py-llm-call-default-timeout
    quick = claude.messages.create(model="claude-opus-5-5", max_tokens=50, messages=[], timeout=15)
    # ok: py-llm-call-default-timeout
    capped = claude.with_options(timeout=15).messages.create(model="claude-opus-5-5", messages=[])
    return message.content[0].text + quick.content[0].text + capped.content[0].text


@web.route("/draft", methods=["POST"])
def draft() -> str:
    # ruleid: py-llm-call-default-timeout
    chat = client.chat.completions.create(model="gpt-6-luna", messages=[])
    # ok: py-llm-call-default-timeout
    fast = bounded.chat.completions.create(model="gpt-6-luna", messages=[])
    return chat.choices[0].message.content + fast.choices[0].message.content


@api.get("/forever")
def forever() -> str:
    # ruleid: py-llm-timeout-disabled
    reply = bounded.responses.create(model="gpt-6-luna", input="hi", timeout=None)
    # ruleid: py-llm-timeout-disabled
    slow = bounded.with_options(timeout=None)
    # ruleid: py-llm-retries-disabled
    once = bounded.with_options(max_retries=0)
    return reply.output_text + str(slow) + str(once)


# Not a request handler: a batch job may wait for the default timeout.
def nightly(text: str) -> str:
    # ok: py-llm-call-default-timeout
    return client.responses.create(model="gpt-6-luna", input=text).output_text


@retry
def with_own_retry(text: str) -> str:
    # ok: py-llm-call-default-timeout
    return no_retries.responses.create(model="gpt-6-luna", input=text).output_text


class Mailer:
    def send(self) -> None:
        # ok: py-llm-timeout-disabled
        self.smtp.messages.create(to="a", timeout=None)


# Other APIs that take model= or with_options(): not an SDK client made in this file.
class TrainingJob:
    def start(self, name: str) -> None:
        # ok: py-llm-timeout-disabled
        TrainingJob.objects.create(model=name, timeout=None)
        # ok: py-llm-timeout-disabled, py-llm-retries-disabled
        self.s3.with_options(timeout=None, max_retries=0)


app = flask.Flask(__name__)
derived = OpenAI().with_options(timeout=5)
via_http = OpenAI(http_client=httpx.Client(timeout=5))
bedrock = anthropic.AsyncAnthropicBedrock()
# ruleid: py-llm-timeout-disabled
vertex = anthropic.AsyncAnthropicVertex(timeout=None)


@app.route("/parse")
def parse() -> str:
    # ruleid: py-llm-call-default-timeout
    structured = client.responses.parse(model="gpt-6-luna", input="x")
    # ok: py-llm-call-default-timeout
    tuned = client.fine_tuning.jobs.create(model="gpt-6-luna", training_file="f")
    # ok: py-llm-call-default-timeout
    short = derived.responses.create(model="gpt-6-luna", input="x")
    # ok: py-llm-call-default-timeout
    pooled = via_http.responses.create(model="gpt-6-luna", input="x")
    # ruleid: py-llm-call-default-timeout
    hosted = bedrock.messages.create(model="claude-opus-5-5", max_tokens=10, messages=[])
    # ruleid: py-llm-timeout-disabled
    hung = claude.messages.stream(model="claude-opus-5-5", max_tokens=10, messages=[], timeout=None)
    return str((structured, tuned, short, pooled, hosted, hung))


@api.get("/bounded-by-wait")
async def bounded_by_wait(q: str) -> str:
    # ok: py-llm-timeout-disabled
    # ruleid: py-llm-call-default-timeout
    unlimited = await asyncio.wait_for(bedrock.messages.create(model="m", messages=[]), timeout=None)
    # ok: py-llm-call-default-timeout
    limited = await asyncio.wait_for(bedrock.messages.create(model="m", messages=[]), timeout=10)
    return str((unlimited, limited))
