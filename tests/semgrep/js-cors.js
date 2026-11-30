// Synthetic fixture for js-cors.yaml (run with: semgrep --test --config <rules> tests/semgrep).
const express = require("express");
const cors = require("cors");

const app = express();

// ruleid: js-cors-wildcard-origin
app.use(cors());

// ruleid: js-cors-wildcard-origin
app.use(cors({ origin: "*" }));

// ruleid: js-cors-wildcard-origin
app.use(cors({ credentials: true, origin: "*" }));

// ruleid: js-cors-credentials-any-origin
app.use(cors({ origin: true, credentials: true }));

// ruleid: js-cors-credentials-any-origin
app.use(cors({ credentials: true, origin: (origin, callback) => callback(null, true) }));

// ruleid: js-cors-wildcard-origin
app.use(cors({ origin: true }));

// ruleid: js-cors-wildcard-origin
app.use(cors({ maxAge: 86400, methods: ["GET", "POST"] }));

const corsOptions = { origin: "https://app.example.com" };
// ok: js-cors-wildcard-origin
app.use(cors({ ...corsOptions, credentials: true }));

// ok: js-cors-credentials-any-origin
app.use(cors({ origin: true, credentials: true, ...corsOptions }));

// ok: js-cors-wildcard-origin, js-cors-credentials-any-origin
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));

app.get("/data", (req, res) => {
  // Replaced before the response is sent: the wildcard is never sent.
  // ok: js-cors-wildcard-origin
  res.setHeader("Access-Control-Allow-Origin", "*");
  // ok: js-cors-wildcard-origin
  res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
  res.json({});
});

app.get("/profile", (req, res) => {
  res.set("Access-Control-Allow-Credentials", "true");
  // ruleid: js-cors-reflected-origin-credentials
  res.header("Access-Control-Allow-Origin", req.headers.origin);
  res.json({});
});

app.get("/account", (req, res) => {
  res.setHeader("Access-Control-Allow-Credentials", "true");
  // ruleid: js-cors-reflected-origin-credentials
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.json({});
});

module.exports = {
  async headers() {
    return [
      {
        source: "/api/:path*",
        // ruleid: js-cors-wildcard-origin
        headers: [{ key: "Access-Control-Allow-Origin", value: "*" }],
      },
    ];
  },
};

const ALLOWED = ["https://app.example.com"];

// ok: js-cors-wildcard-origin
app.use(cors({ origin: (origin, callback) => callback(null, ALLOWED.includes(origin)) }));

// ok: js-cors-wildcard-origin
app.use(cors({ origin: function (origin, callback) { callback(null, ALLOWED.includes(origin)); } }));

// ok: js-cors-wildcard-origin, js-cors-credentials-any-origin
app.use(cors({ origin(origin, callback) { callback(null, ALLOWED.includes(origin)); }, credentials: true }));

// ruleid: js-cors-wildcard-origin
app.use(cors({ origin: (origin, callback) => callback(null, origin) }));

// ruleid: js-cors-credentials-any-origin
app.use(cors({ origin: (origin, callback) => callback(null, origin), credentials: true }));

// ruleid: js-cors-credentials-any-origin
app.use(cors({ origin: (origin, callback) => { callback(null, true); }, credentials: true }));

// ruleid: js-cors-credentials-any-origin
app.use(cors({ origin: function (origin, callback) { callback(null, origin); }, credentials: true }));

app.get("/headers", (req, res) => {
  // ruleid: js-cors-wildcard-origin
  res.set({ "Access-Control-Allow-Origin": "*" });
  // ruleid: js-cors-wildcard-origin
  res.set("access-control-allow-origin", "*");
  // ruleid: js-cors-wildcard-origin
  res.append("Access-Control-Allow-Origin", "*");
  // ruleid: js-cors-wildcard-origin
  res.writeHead(200, { "Access-Control-Allow-Origin": "*" });
  res.end();
});

app.get("/guarded", (req, res) => {
  res.setHeader("Access-Control-Allow-Credentials", "true");
  if (ALLOWED.includes(req.headers.origin)) {
    // ruleid: js-cors-reflected-origin-credentials
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  }
  res.json({});
});

app.get("/early-return", (req, res) => {
  if (!ALLOWED.includes(req.headers.origin)) return res.status(403).end();
  res.setHeader("Access-Control-Allow-Credentials", "true");
  // ruleid: js-cors-reflected-origin-credentials
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.json({});
});

app.get("/unguarded", (req, res) => {
  if (!req.headers.origin) return res.end();
  res.setHeader("Access-Control-Allow-Credentials", true);
  // ruleid: js-cors-reflected-origin-credentials
  res.setHeader("Access-Control-Allow-Origin", req.get("origin"));
  res.json({});
});

app.get("/subscript", (req, res) => {
  res.header("Access-Control-Allow-Credentials", "true");
  // ruleid: js-cors-reflected-origin-credentials
  res.header("Access-Control-Allow-Origin", req.headers["origin"]);
  res.json({});
});

const headerOverrides = { value: "https://app.example.com" };
module.exports.headers = [
  // ok: js-cors-wildcard-origin
  { key: "Access-Control-Allow-Origin", value: "*", ...headerOverrides },
  // ruleid: js-cors-wildcard-origin
  { key: "access-control-allow-origin", value: "*" },
];

app.get("/blocklist", (req, res) => {
  if (BLOCKED.includes(req.headers.origin)) return res.status(403).end();
  res.setHeader("Access-Control-Allow-Credentials", "true");
  // ruleid: js-cors-reflected-origin-credentials
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.end();
});

app.get("/else-branch", (req, res) => {
  res.setHeader("access-control-allow-credentials", "true");
  if (ALLOWED.includes(req.headers.origin)) {
    res.setHeader("Vary", "Origin");
  } else {
    // ruleid: js-cors-reflected-origin-credentials
    res.setHeader("access-control-allow-origin", req.headers.origin);
  }
  res.end();
});

async function requestHeaders() {
  const headers = new Headers();
  // ok: js-cors-wildcard-origin
  headers.append("Access-Control-Allow-Origin", "*");
  return fetch("/x", { headers });
}

export async function OPTIONS() {
  // ruleid: js-cors-wildcard-origin
  return new Response(null, { headers: { "Access-Control-Allow-Origin": "*" } });
}

app.get("/exact-origin", (req, res) => {
  if (req.headers.origin !== EXACT_ORIGIN) {
    return res.status(403).end();
  }
  res.setHeader("Access-Control-Allow-Credentials", "true");
  // ruleid: js-cors-reflected-origin-credentials
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.end();
});

app.get("/combined", (req, res) => {
  if (ALLOWED.includes(req.headers.origin) || DEBUG) {
    res.setHeader("Access-Control-Allow-Credentials", "true");
    // ruleid: js-cors-reflected-origin-credentials
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  }
  res.end();
});

app.get("/allowlist-forms", (req, res) => {
  res.setHeader("Access-Control-Allow-Credentials", "true");
  if (req.headers.origin && ALLOWED.includes(req.headers.origin)) {
    // ruleid: js-cors-reflected-origin-credentials
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  }
  if (ALLOWED.indexOf(req.headers.origin) !== -1) {
    // ruleid: js-cors-reflected-origin-credentials
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  }
  res.end();
});

app.get("/held-origin", (req, res) => {
  const requested = req.headers.origin;
  if (!ALLOWED.includes(requested)) throw new Error("origin not allowed");
  res.setHeader("Access-Control-Allow-Credentials", "true");
  // ruleid: js-cors-reflected-origin-credentials
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.end();
});

app.get("/reversed", (req, res) => {
  if (EXACT_ORIGIN !== req.headers.origin) return res.status(403).end();
  res.setHeader("Access-Control-Allow-Credentials", "true");
  // ruleid: js-cors-reflected-origin-credentials
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.end();
});

app.get("/fixed-origin", (req, res) => {
  res.setHeader("Access-Control-Allow-Credentials", "true");
  // ok: js-cors-reflected-origin-credentials
  res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
  res.end();
});

app.get("/object-and-append", (req, res) => {
  // ruleid: js-cors-reflected-origin-credentials
  res.set({ "Access-Control-Allow-Origin": req.headers.origin, "Access-Control-Allow-Credentials": "true" });
  res.append("Access-Control-Allow-Credentials", "true");
  // ruleid: js-cors-reflected-origin-credentials
  res.append("Access-Control-Allow-Origin", req.headers.origin);
  res.end();
});

const trustedHeaders = { headers: { "Access-Control-Allow-Origin": "https://app.example.com" } };
export async function HEAD() {
  // ok: js-cors-wildcard-origin
  return new Response("ok", { headers: { "Access-Control-Allow-Origin": "*" }, ...trustedHeaders });
}

app.get("/replaced-header", (req, res) => {
  // ok: js-cors-wildcard-origin
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
  res.end("ok");
});

app.get("/removed-header", (req, res) => {
  // ok: js-cors-wildcard-origin
  res.set("Access-Control-Allow-Origin", "*");
  res.removeHeader("Access-Control-Allow-Origin");
  res.end("ok");
});

app.get("/other-header-later", (req, res) => {
  // ruleid: js-cors-wildcard-origin
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Cache-Control", "no-store");
  res.end("ok");
});

export async function PUT() {
  // ok: js-cors-wildcard-origin
  const response = new Response("ok", { headers: { "Access-Control-Allow-Origin": "*" } });
  response.headers.set("Access-Control-Allow-Origin", "https://app.example.com");
  return response;
}

export async function PATCH() {
  // ruleid: js-cors-wildcard-origin
  const inspected = new Response("ok", { headers: { "Access-Control-Allow-Origin": "*" } });
  inspected.headers.get("Access-Control-Allow-Origin");
  return inspected;
}

app.get("/read-header", (req, res) => {
  // ruleid: js-cors-wildcard-origin
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.getHeader("Access-Control-Allow-Origin");
  res.end("ok");
});
