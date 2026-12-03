// Public API used by the web front end.
const express = require("express");
const cors = require("cors");
const session = require("express-session");
const { Project } = require("./models");

const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
app.use(express.json());

app.post("/api/login", async (req, res) => {
  const user = await Project.login(req.body.email, req.body.password);
  req.session.userId = user.id;
  res.json({ ok: true });
});

app.delete("/api/projects/:id", async (req, res) => {
  await Project.findByIdAndDelete(req.params.id);
  res.status(204).end();
});

app.listen(3001);
