// Back-office API: hardened.
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const session = require("express-session");
const csurf = require("csurf");
const rateLimit = require("express-rate-limit");
const { Project } = require("./models");

const admin = express();
admin.use(helmet());
admin.use(cors({ origin: ["https://admin.ledgerly.test"], credentials: true }));
admin.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
admin.use(csurf());
admin.use(express.json());

const loginLimiter = rateLimit({ windowMs: 60_000, limit: 5 });

admin.post("/admin/login", loginLimiter, async (req, res) => {
  res.json(await Project.adminLogin(req.body.email, req.body.password));
});

admin.delete("/admin/projects/:id", async (req, res) => {
  await Project.deleteOne({ _id: req.params.id, owner: req.user.id });
  res.status(204).end();
});

module.exports = admin;
