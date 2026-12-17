// Search suggestions from a model, with a short timeout and the SDK's retries.
const express = require("express");
const OpenAI = require("openai");

const router = express.Router();
const client = new OpenAI({ timeout: 8_000, maxRetries: 3 });

router.get("/api/suggest", async (req, res) => {
  const reply = await client.responses.create({ model: "gpt-6-luna", input: req.query.q });
  res.json({ suggestions: reply.output_text.split("\n") });
});

module.exports = router;
