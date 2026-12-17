// Support chat answered by a model, mounted by the public API.
const express = require("express");
const OpenAI = require("openai");

const router = express.Router();
const client = new OpenAI({ timeout: 20_000 });

router.post("/api/chat", async (req, res) => {
  const reply = await client.responses.create({ model: "gpt-6-luna", input: req.body.message });
  res.json({ answer: reply.output_text });
});

module.exports = router;
