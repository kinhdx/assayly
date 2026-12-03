// Public API used by the web front end.
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const session = require("express-session");
const csurf = require("csurf");
const rateLimit = require("express-rate-limit");
const { Project } = require("./models");

const app = express();
app.use(helmet());
app.use(cors({ origin: ["https://app.ledgerly.test"], credentials: true }));
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
app.use(csurf());
app.use(express.json());

const loginLimiter = rateLimit({ windowMs: 60_000, limit: 5 });

app.post("/api/login", loginLimiter, async (req, res) => {
  const user = await Project.login(req.body.email, req.body.password);
  req.session.userId = user.id;
  res.json({ ok: true });
});

app.delete("/api/projects/:id", async (req, res) => {
  await Project.deleteOne({ _id: req.params.id, owner: req.user.id });
  res.status(204).end();
});

app.listen(3001);
