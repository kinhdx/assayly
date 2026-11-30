// Synthetic fixture for js-missing-controls.yaml.
const express = require("express");
const session = require("express-session");

// ruleid: js-missing-security-headers
const app = express();

// ok: js-missing-security-headers
const router = express.Router();

// ruleid: js-missing-csrf-protection
app.use(session({ resave: false }));

// ok: js-missing-csrf-protection
app.use(express.json());

function csrfApps() {
  const csrf = require("csurf");
  const unprotected = express.Router();
  // ruleid: js-missing-csrf-protection
  unprotected.use(session({ resave: false }));

  const protectedApp = express.Router();
  // ok: js-missing-csrf-protection
  protectedApp.use(cookieSession({ name: "s" }));
  protectedApp.use(csurf({ cookie: false }));
  const late = express.Router();
  // ruleid: js-missing-csrf-protection
  late.use(session({ resave: false }));
  late.post("/profile", (req, res) => res.json({}));
  late.use(csurf());
  return [csrf, unprotected, protectedApp, late];
}

function headerApps() {
  const helmet = require("helmet");
  // ruleid: js-missing-security-headers
  const plain = express();
  // ok: js-missing-security-headers
  const hardened = express();
  hardened.use(helmet());
  hardened.get("/", (req, res) => res.send("ok"));
  // ruleid: js-missing-security-headers
  const late = express();
  late.get("/", (req, res) => res.send("ok"));
  late.use(helmet());
  return [helmet, plain, hardened, late];
}

// ruleid: js-missing-rate-limit
app.post("/api/login", (req, res) => res.json({}));

// ok: js-missing-rate-limit
app.post("/api/comments", (req, res) => res.json({}));

// ok: js-missing-rate-limit
app.post("/api/password/reset", resetLimiter, (req, res) => res.json({}));

// ok: js-missing-rate-limit
app.post("/api/register", rateLimit({ limit: 5 }), (req, res) => res.json({}));

// ruleid: js-missing-rate-limit
app.post("/api/signin", express.json({ limit: "1mb" }), (req, res) => res.json({}));

// ruleid: js-missing-rate-limit
app.post("/api/otp", express.json(), (req, res) => {
  const limit = req.body.limit; // TODO: add rate limiting
  res.json({ limit });
});

function limitedApps() {
  const api = express.Router();
  const other = express.Router();
  const limiter = rateLimit({ windowMs: 60000, limit: 5 });
  api.use(limiter);
  // ok: js-missing-rate-limit
  api.post("/login", (req, res) => res.json({}));
  // ruleid: js-missing-rate-limit
  other.post("/login", (req, res) => res.json({}));
  other.use("/admin", limiter);
  // ruleid: js-missing-rate-limit
  other.post("/signup", (req, res) => res.json({}));
  return [api, other];
}

// ruleid: js-missing-authorization
app.delete("/api/posts/:id", async (req, res) => {
  await Post.findByIdAndDelete(req.params.id);
  res.status(204).end();
});

// ruleid: js-missing-authorization
app.put("/api/posts/:id", async (req, res) => {
  // TODO: check req.user before release
  await Post.findByIdAndUpdate(req.params.id, req.body);
  res.status(204).end();
});

// ruleid: js-missing-authorization
app.patch("/api/posts/:id", async (req, res) => {
  /* TODO: check req.user
   * and req.auth before release */
  await Post.updateOne({ _id: req.params.id }, req.body);
  res.status(204).end();
});

// ok: js-missing-authorization
app.delete("/api/own-posts/:id", async (req, res) => {
  await Post.deleteOne({ _id: req.params.id, owner: req.user.id });
  res.status(204).end();
});

// ok: js-missing-authorization
app.delete("/api/notes/:id", async (request, response) => {
  await Note.deleteOne({ _id: request.params.id, owner: request.user.id });
  response.status(204).end();
});

// ok: js-missing-authorization
app.post("/api/cache", async (req, res) => {
  cache.delete(req.body.key);
  res.status(204).end();
});

// ok: js-missing-authorization
app.get("/api/posts", async (req, res) => {
  res.json(await Post.find({}));
});

// ruleid: js-missing-authorization
export async function POST(request) {
  const body = await request.json();
  await supabase.from("posts").insert(body);
  return Response.json({ ok: true });
}

// ok: js-missing-authorization
export async function PATCH(request) {
  const session = await getServerSession();
  await supabase.from("posts").update(await request.json()).eq("owner", session.user.id);
  return Response.json({ ok: true });
}

// ruleid: js-missing-authorization
export const DELETE = async (request) => {
  await prisma.post.delete({ where: { id: 1 } });
  return Response.json({ ok: true });
};

// ruleid: js-missing-authorization
app.delete("/api/posts/:id", async (req, res) => {
  console.log("requireAuth is not enabled", 'req.user missing', `getSession() skipped`);
  await Post.deleteOne({ _id: req.params.id });
  res.status(204).end();
});

// ok: js-missing-authorization
app.put("/api/posts/:id", async (req, res) => {
  const user = await requireUser(req, "editor");
  await Post.updateOne({ _id: req.params.id, owner: user.id }, req.body);
  res.status(204).end();
});

// ok: js-missing-authorization
app.patch("/api/posts/:id", async (req, res) => {
  console.log("begin"); const user = await requireUser(req);
  await Post.updateOne({ _id: req.params.id, owner: user.id }, req.body);
  res.status(204).end();
});

// ruleid: js-missing-authorization
app.post("/api/posts", async (req, res) => {
  console.log("escaped \" requireAuth");
  await Post.create(req.body);
  res.status(201).end();
});

// ok: js-missing-authorization
app.post("/api/docs", async (req, res) => {
  // Example: await Post.deleteOne({ _id: id });
  return res.json({ example: "Post.deleteOne(", query: `prisma.post.create(` });
});

// ruleid: js-missing-authorization
app.post("/api/notes", async (req, res) => {
  const label = "Post.deleteOne("; await Note.create({ label, body: req.body });
  res.status(201).end();
});

// ok: js-missing-authorization
app.post("/api/examples", async (req, res) => {
  const example = `
    Post.deleteOne({});
  `;
  /*
  await Post.deleteOne({ _id: id });
  */
  return res.json({ example });
});

// ruleid: js-missing-authorization
app.post("/api/imports", async (req, res) => {
  const note = `
    requireUser(req) is not called here
  `;
  await Post.insertMany(req.body);
  res.status(201).end();
});

// ok: js-missing-authorization
app.post("/api/divide", async (req, res) => {
  const ratio = req.body.a / req.body.b; const user = await requireUser(req);
  await Post.create({ ratio, owner: user.id });
  res.status(201).end();
});

// ruleid: js-missing-authorization
app.delete("/api/drafts/:id", async (req, res) => {
  const id = req.params.id;
  // TODO: requireAuth
  await Post.deleteOne({ _id: id });
  res.status(204).end();
});

// ok: js-missing-authorization
app.post("/api/preview", async (req, res) => {
  const body = req.body;
  // await Post.deleteOne({ _id: body.id });
  res.json(body);
});

// ruleid: js-missing-authorization
app.post("/api/archive", async (req, res) => {
  /* first */ const id = req.params.id; /* requireUser(req) later */
  await Post.updateOne({ _id: id }, { archived: true });
  res.status(204).end();
});

// ruleid: js-missing-authorization
app.delete("/api/templates/:id", async (req, res) => {
  const result = `${await Post.deleteOne({ _id: req.params.id })}`;
  res.send(result);
});

// ok: js-missing-authorization
app.put("/api/templates/:id", async (req, res) => {
  const owner = `${(await requireUser(req)).id}`;
  await Post.updateOne({ _id: req.params.id, owner }, req.body);
  res.status(204).end();
});

// ok: js-missing-authorization
app.post("/api/template-docs", async (req, res) => {
  res.send(`call ${"Post"}.deleteOne( only after review`);
});

// ruleid: js-missing-authorization
app.delete("/api/messages/:id", async (req, res) => {
  const msg = `${"requireAuth"} ${/* requireUser(req) */ ""}`;
  await Post.deleteOne({});
  res.send(msg);
});

// ok: js-missing-authorization
app.post("/api/message-docs", async (req, res) => {
  const example = `${"Post.deleteOne("} ${'prisma.post.create('}`;
  res.send(example);
});

// ruleid: js-missing-authorization
app.delete("/api/records/:id", async (req, res) => {
  const id = req.params.id;
  console.log(`${JSON.stringify({ record: { id, tags: { a: 1 } } })}`); await Post.deleteOne({});
  res.status(204).end();
});

// ok: js-missing-authorization
app.put("/api/records/:id", async (req, res) => {
  const owner = `${`nested ${(await requireUser(req)).id}`}`;
  await Post.updateOne({ _id: req.params.id, owner }, req.body);
  res.status(204).end();
});

function helmetWithOtherMiddleware() {
  const helmet = require("helmet");
  // ok: js-missing-security-headers
  const combined = express();
  combined.use(express.json(), helmet());
  return combined;
}

// ok: js-missing-rate-limit
app.post("/api/authors", (req, res) => res.json({}));

// ruleid: js-missing-rate-limit
app.post("/oauth/authorize", (req, res) => res.json({}));

// ok: js-missing-authorization
app.post("/api/passport", async (req, res) => {
  if (!req.isAuthenticated()) return res.sendStatus(401);
  await Post.create(req.body);
});

// ok: js-missing-authorization
export async function PATCH(request) {
  const token = await getToken({ req: request });
  await prisma.post.update({ where: { id: token.sub }, data: {} });
}

// ok: js-missing-authorization
export async function DELETE() {
  const { user } = await validateRequest();
  await prisma.post.delete({ where: { id: user.id } });
}

// ruleid: js-missing-authorization
app.post("/api/user-id", async (req, res) => {
  const currentUserId = req.body.userId;
  await Post.create({ owner: currentUserId });
});

function protectedRouters() {
  const secured = express.Router();
  secured.use(requireAuth);
  // ok: js-missing-authorization
  secured.post("/notes", async (req, res) => {
    await Note.create(req.body);
  });

  const viaPassport = express.Router();
  viaPassport.use(passport.authenticate("jwt", { session: false }));
  // ok: js-missing-authorization
  viaPassport.delete("/notes/:id", async (req, res) => {
    await Note.deleteOne({ _id: req.params.id });
  });

  const mounted = express.Router();
  mounted.use("/admin", requireAuth);
  // ruleid: js-missing-authorization
  mounted.post("/notes", async (req, res) => {
    await Note.create(req.body);
  });

  const routesOnly = express.Router();
  routesOnly.use(authRouter);
  // ruleid: js-missing-authorization
  routesOnly.post("/notes", async (req, res) => {
    await Note.create(req.body);
  });

  const late = express.Router();
  // ruleid: js-missing-authorization
  late.post("/notes", async (req, res) => {
    await Note.create(req.body);
  });
  late.use(requireAuth);

  const unrelated = express.Router();
  // ruleid: js-missing-authorization
  unrelated.post("/notes", async (req, res) => {
    await Note.create(req.body);
  });
  return [secured, viaPassport, mounted, routesOnly, late, unrelated];
}

function helmetOnOnePath() {
  const helmet = require("helmet");
  // ruleid: js-missing-security-headers
  const mounted = express();
  mounted.use("/admin", helmet());
  return mounted;
}

function namedLikeAuth() {
  const optional = express.Router();
  optional.use(optionalAuth);
  // ruleid: js-missing-authorization
  optional.post("/notes", async (req, res) => {
    await Note.create(req.body);
  });
  return optional;
}

plugins.use(requireAuth);
// ruleid: js-missing-authorization
export async function PUT(request) {
  await prisma.note.update({ where: { id: 1 }, data: {} });
}

function anonymousStrategy() {
  const open = express.Router();
  open.use(passport.authenticate("anonymous", { session: false }));
  // ruleid: js-missing-authorization
  open.post("/notes", async (req, res) => {
    await Note.create(req.body);
  });
  return open;
}

function clerkRouters() {
  // clerkMiddleware() only attaches the auth state; it does not reject anonymous requests.
  const attached = express.Router();
  attached.use(clerkMiddleware());
  // ruleid: js-missing-authorization
  attached.delete("/posts/:id", async (req, res) => {
    await Post.deleteOne({ _id: req.params.id });
  });

  const enforced = express.Router();
  enforced.use(requireAuth());
  // ok: js-missing-authorization
  enforced.delete("/posts/:id", async (req, res) => {
    await Post.deleteOne({ _id: req.params.id });
  });
  return [attached, enforced];
}
