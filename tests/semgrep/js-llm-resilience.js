// Synthetic fixture for js-llm-resilience.yaml.
import Anthropic from "@anthropic-ai/sdk";
import express from "express";
import OpenAI from "openai";

const app = express();
const router = express.Router();

const client = new OpenAI();
const claude = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
const bounded = new OpenAI({ timeout: 20_000 });
// ruleid: js-llm-retries-disabled
const once = new Anthropic({ maxRetries: 0, timeout: 30_000 });
// ok: js-llm-retries-disabled
const patient = new Anthropic({ maxRetries: 5 });
// ok: js-llm-retries-disabled
const queue = new Queue({ maxRetries: 0 });

app.get("/summary", async (req, res) => {
  // ruleid: js-llm-call-default-timeout
  const reply = await client.responses.create({ model: "gpt-6-luna", input: req.query.text });
  res.json({ text: reply.output_text });
});

router.post("/answer", async function (req, res) {
  // ruleid: js-llm-call-default-timeout
  const message = await claude.messages.create({ model: "claude-opus-5-5", max_tokens: 200, messages: [] });
  // ok: js-llm-call-default-timeout
  const quick = await claude.messages.create({ model: "claude-opus-5-5", max_tokens: 50, messages: [] }, { timeout: 15_000 });
  // ok: js-llm-call-default-timeout
  const capped = await claude.withOptions({ timeout: 15_000 }).messages.create({ model: "claude-opus-5-5", messages: [] });
  // ok: js-llm-call-default-timeout
  const fast = await bounded.chat.completions.create({ model: "gpt-6-luna", messages: [] });
  // ruleid: js-llm-retries-disabled, js-llm-call-default-timeout
  const single = await patient.messages.create({ model: "claude-opus-5-5", messages: [] }, { maxRetries: 0 });
  res.json({ message, quick, capped, fast, single });
});

export async function POST(request) {
  // ruleid: js-llm-call-default-timeout
  const chat = await client.chat.completions.create({ model: "gpt-6-luna", messages: [] });
  // ruleid: js-llm-retries-disabled
  const strict = client.withOptions({ maxRetries: 0 });
  return Response.json({ chat, strict });
}

// Not a request handler: a batch job may wait for the default timeout.
export async function nightly(text) {
  // ok: js-llm-call-default-timeout
  return client.responses.create({ model: "gpt-6-luna", input: text });
}

// Other libraries take maxRetries too: only an SDK client made in this file counts.
export async function enqueue(data) {
  // ok: js-llm-retries-disabled
  await queue.jobs.create(data, { maxRetries: 0 });
  // ok: js-llm-retries-disabled
  return worker.withOptions({ maxRetries: 0 });
}

let swapped = new OpenAI();
swapped = swapped.withOptions({ timeout: 5_000 });

app.get("/swapped", async (req, res) => {
  // ok: js-llm-call-default-timeout
  res.json(await swapped.responses.create({ model: "gpt-6-luna", input: "x" }));
});

export const PUT = async (request) => {
  // ruleid: js-llm-call-default-timeout
  const parsed = await client.responses.parse({ model: "gpt-6-luna", input: "x" });
  // ok: js-llm-call-default-timeout
  const tuned = await client.fineTuning.jobs.create({ model: "gpt-6-luna", training_file: "f" });
  return Response.json({ parsed, tuned });
};

export async function backoff(q) {
  // ok: js-llm-retries-disabled
  return withBackoff(client.responses.create({ model: "gpt-6-luna", input: q }), { maxRetries: 0 });
}

const nulled = new OpenAI({ timeout: null });
const renulled = bounded.withOptions({ timeout: null });

app.post("/nulled", async (req, res) => {
  // ruleid: js-llm-call-default-timeout
  const a = await nulled.responses.create({ model: "gpt-6-luna", input: "x" });
  // ruleid: js-llm-call-default-timeout
  const b = await client.responses.create({ model: "gpt-6-luna", input: "x" }, { timeout: undefined });
  res.json({ a, b, renulled });
});
