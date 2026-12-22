# app.semgrep rules: what they decide and their known limits

assayly's own Semgrep rules live in `src/assayly/packs/app/rules/`. A rule with status `confirmed` only
reports what the file shows for certain; when the outcome depends on something the file does not show,
the rule stays silent or a `needs_review` rule reports it instead. This page lists the cases that are
deliberately left to review, and the gaps that pattern matching cannot close.

## Permissive CORS (confirmed)

**Flask-CORS** settings are resolved per resource with the library's precedence: resource options, then
`CORS()` / `init_app()` keyword arguments, then `app.config["CORS_*"]`, then the defaults (any origin, no
credentials). The app may be bound as `CORS(app)`, `CORS(app=app)`, `flask_cors.CORS(app)` or
`ext.init_app(app)` for an extension created as `CORS()`.

Settings inherited from `app.config` (or the defaults) are trusted only when:

- the app is created with `Flask(...)` in the same scope as the call: in the same function, or both at
  module level (a module-level app used inside a function, or a call inside a function or lambda nested
  in the factory, is not trusted, since configuration may follow its definition);
- each `CORS_*` key is written at most once before the call, with a literal value;
- nothing before the call changes the configuration in a way the rules cannot read: a loader
  (`from_object`, `from_pyfile`, `from_json`, ...), `setdefault`, a non-literal `update()` argument, a `**`
  expansion, `|=`, `+=`, `del`, replacing `app.config`, passing it to another call, an alias, a computed
  key, or any `if` / `try` / `with` / `for` block that touches `app.config` (including a block that also
  contains the call, or creates the app);
- no call before `CORS()`, directly or inside such a block, hands the app to a helper that may configure
  it, positionally or by keyword (`configure(app)`, `settings.apply(app=app)`, `FlaskDynaconf(app)`).
  Known extensions such as `SQLAlchemy(app)`, `Migrate(app)`, `LoginManager(app)` and any
  `ext.init_app(app)` do not count; an app passed inside a list or another object is not followed.

Otherwise a `needs_review` rule reports the call: `py-cors-config-rewritten` when an inherited key is
written more than once or with a computed value, `py-cors-config-unresolved` for everything else above,
and also for calls with `**kwargs`, `@cross_origin()` without explicit origins and credentials, and
extensions whose options are split between the constructor and `init_app()`. Both use the assayly id
`cors-config-rewritten`.

A resource entry with an explicit wildcard (`resources={"/x/*": {"origins": "*"}}`, or an entry without
origins under `origins="*"`) admits any origin whatever the credentials, so it is still reported as a
wildcard (`py-cors-wildcard-entry`, same assayly id) when the inherited credentials cannot be read; the review rule then covers
the credentials. With `send_wildcard=True` it is left to review (flask-cors refuses that option when the
inherited credentials are enabled).

Known limits:

- A local function that writes `app.config` through a closure, without receiving the app, and is
  called before `CORS(app)` is not followed.
- Duplicate keys in one dict literal, and an app variable rebound after its configuration, are not modelled.
- Spellings such as `re.compile(".*")`, `dict(origins="*")` for a resource entry, and a `**` expansion
  before an explicit key are not resolved.
- **Starlette / FastAPI**: `allow_origins` containing `"*"` (string, list or tuple) and
  `allow_origin_regex=".*"` are reported; other catch-all regexes (`".+"`, `"https?://.*"`) and positional
  arguments are not. Credentials that are not the literal `True` count as disabled.
- Very large Flask modules (around 150 KB and more in one file) and files with hundreds of app
  factories can exceed Semgrep's per-rule timeout (30 s per rule and file in assayly). A timeout (or any analysis failure other than a
  file Semgrep cannot parse) makes the `app.semgrep` check an error naming the file, so `--fail-on`
  fails the run instead of passing an incomplete scan.
- A credentialed scope is not confirmed after a visible `CORS_SEND_WILDCARD` write (flask-cors may
  refuse to start); a `CORS_SEND_WILDCARD` set outside the file is not seen.
- `CORS_SUPPORTS_CREDENTIALS` is read only as the literal `True`, `False` or `None`; other truthy
  literals (`"False"`, `[False]`, `1`) are not read, so no finding is confirmed for them.

**npm `cors` and manual headers**: an `origin` callback is reported only when it always allows or echoes
the origin; an allowlist callback is not. An `Origin` header echoed by hand next to
`Access-Control-Allow-Credentials: true` is always reported for review
(`js-cors-reflected-origin-credentials`), never confirmed: whether the origin was checked against an
allowlist first cannot be decided by pattern matching, since an allowlist and a blocklist look the same.
Header names match in any case. For the wildcard rule, headers set on a `new Headers()`, `Map` or `URLSearchParams` object are not reported
(they may be request headers), so a route handler that builds its response headers that way is missed.
For the confirmed rules, options passed in a variable are not followed. The review rule matches an
echoed value read from the header or held in a name ending in `origin` (which may also be an
allowlisted value from configuration).

## Credentials exposed to client code (confirmed)

- `next.config` `env` entries count only on the exported configuration object (`module.exports = {...}`,
  `export default`, one or two nested wrapper calls with the configuration as their first argument,
  a function returning the object, or a `const`, `let` or `var` exported later). Other wrapper
  arguments are the wrapper's own options, so a wrapper that takes the configuration later (such as
  `withPlugins([...], config)`) is not followed. Any spread in the configuration or in `env` makes the entries
  unresolved, because Semgrep object patterns do not see key order. `env` set by assignment,
  `publicRuntimeConfig` and indirect values are not followed.
- Dotenv templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`, and variants such as
  `.env.local.example`, `.env.example.local` or `example.env`) are not loaded by the frameworks, so
  public-prefixed credential names there are reported for review, not as exposures.

## Missing controls (needs_review)

These rules flag what a file does not show; the control may live elsewhere.

- `js-missing-authorization` reads the handler body token by token, so comments and string or template
  literals do not count. It does not tell regular-expression literals from division, and it cannot see
  named handlers defined elsewhere. Handler bodies are scanned up to about 60 KB of ordinary code; bodies
  with hundreds of `${...}` template substitutions are skipped beyond about 20 KB. For router routes,
  authentication middleware counts when registered with a bare `.use()` on the same app or router above
  the route, and only under a name that says it enforces authentication (`requireAuth`,
  `isAuthenticated`, `passport.authenticate(...)`, `expressjwt(...)`; not `optionalAuth`, an
  `anonymous` strategy, `credentialsRequired: false` or `authRouter`).
- Route forms not modelled: chained `app.route(path).post(...)`, Koa single-argument handlers,
  `fastify.route({...})`, Next.js server actions and `pages/api` default exports, and handlers wrapped in
  a non-auth helper.
- Rate limiting and CSRF protection are judged by middleware names and order in the file; path-mounted
  limiters, limiters held in variables, and per-route CSRF middleware are not followed.

## SQL built from strings (needs_review)

`py-sql-built-from-strings` (`sql-built-from-strings`, CWE-89) reports Python SQL text built by an
f-string, or by `%`, `.format` or `+` on a string (also a template held in a variable), or by `+=`
on a variable that started as a string, when that text reaches a database call or a
SQL-construction call: DB-API `execute`, `executemany` and `executescript`, SQLAlchemy
`exec_driver_sql` and `text` (which builds a statement that may never run), and pandas
`read_sql` / `read_sql_query` (positional or `sql=`). It follows the text through variables in
the same function (Semgrep taint mode), including queries extended piece by piece. A statement
built by `text(f"...")` is reported once, where the text is built.

- Not reported: constant SQL whose values are passed as parameters (apart from the text, through
  SQLAlchemy `bindparams`, `values` or column expressions), psycopg `sql` composition, constant
  strings and concatenations of literals (Semgrep folds variables it knows to be constant, so a
  query extended with fixed placeholders stays clean), f-strings that interpolate only bare names
  in capitals (module constants such as `{COLUMNS}`; an index, attribute or operation on one is
  still reported), and `.format()` without arguments. A function argument named in capitals
  (`{USER_ID}`) is taken for a constant and missed. A
  formatted value passed into any other call does not make its result SQL text (the rule assumes
  calls are safe), so those libraries' parameter binding and quoting are respected.
- Review, not confirmed: an interpolated value may be a module constant (`%`, `.format` and `+`
  of constants, and f-strings of constants in lower case or read through an attribute, are still
  reported), an identifier read from trusted configuration (DDL, `USE`,
  `TRUNCATE` cannot take parameters) or validated elsewhere. A query whose placeholders are chosen
  in branches Semgrep cannot fold is reported.
- In test code (`tests/`, `test_*.py`, fixtures and the like) the finding has severity low instead of
  high: the text usually comes from the test itself. It is still reported.
- Missed: values followed across functions or files; text passed through another call before the
  database call (`query.strip()`, a helper that wraps it); `+` of two variables that are not known
  strings, such as a base query passed in plus a clause (arithmetic and overloaded operators are
  not sources).
- Any method named `execute` counts as a database call, so another API with that name and
  formatted text can be reported.
- SQL files, dbt models and Jinja templates are not read by this rule.

## LLM call resilience (OpenAI and Anthropic SDKs)

Read from the SDK sources (Python openai 3.72 and anthropic 2.22, Node openai 7.77 and
@anthropic-ai/sdk 1.22, 2026-12-17): every client defaults to a 10-minute timeout and 2 retries with
backoff.

Clients are the SDK classes (`OpenAI`, `AsyncOpenAI`, `AzureOpenAI`, `Anthropic`, `AsyncAnthropic`,
the Bedrock and Vertex variants). In Python they count when imported from `openai` or `anthropic`
(aliases included); in Node by the class name after `new`. `with_options()` / `withOptions()` and
calls count only on a client created with one of these classes in the same file, since other APIs
(ORMs, queues, storage clients) also take `model`, `timeout` or `maxRetries`. Model calls are
`create`, `parse` and `stream` on `responses`, `chat.completions`, `completions`, `embeddings` and
`messages`, with a `model` argument; other resources (fine-tuning jobs, files, audio) are not.

- `llm-timeout-disabled` (confirmed, Python): `timeout=None` on a client, its `with_options()` or a
  model call removes the timeout, so a stalled request waits forever. In Node `timeout: null` falls
  back to the default, so there is no Node rule.
- `llm-retries-disabled` (needs_review): `max_retries=0` / `maxRetries: 0` on a client, its
  `with_options()` / `withOptions()`, or a Node model call's options. The code may retry by itself (a
  queue, a `tenacity` decorator), which a pattern cannot tell.
- `llm-call-default-timeout` (needs_review): a model call inside a request handler, on a client
  created in the same file without a timeout (on the client, a `with_options()` it was replaced with,
  or its `http_client`), with no timeout on the call. A Node `timeout: null` or `undefined` counts as
  none, since the SDK replaces it with the default. Handlers are routes of a FastAPI, APIRouter,
  Flask or Blueprint app created in the same file, Express app and router routes, and Next.js route
  handlers (`export async function POST`, `export const POST = async () => ...`). The 10-minute
  default may suit a batch job, so calls outside handlers are not reported, nor calls bounded by
  `asyncio.wait_for(..., timeout=...)` with a timeout other than `None`.

Known limits: a client created in another module (the common `llm.py` / `lib/openai.ts` pattern), a
client passed in or held on `self`, `timeout=None` passed through a variable, a Node client created as
`new openai.OpenAI(...)` or under a renamed import, a client rebound to a client without a timeout
after one with a timeout, a call chained on `with_options(...)` / `withOptions(...)` or made on a client
opened with `async with`, and other SDKs (LangChain, LiteLLM, Google GenAI, Vercel AI SDK) are not
followed.
