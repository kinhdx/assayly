# Proof tests

For some confirmed findings, `assayly run` also writes a **proof test**: a small test file that
fails while the finding is present and passes once it is fixed. Assayly runs each test once against
the audited target to confirm that it fails, and records the outcome in `findings.json`
(`proof_tests`, with the file's SHA-256) and in SARIF (`properties.proofTest` of the result).

```bash
uv run assayly run path/to/target --out ../audits    # writes proof-NNN-<template>.py next to findings.json
# ... fix the findings ...
uv run assayly verify ../audits/<tenant>/<run-id> --target path/to/target
```

## Verifying a fix

`assayly verify` re-runs a run's proof tests against the fixed project, prints a verdict per test,
and writes `proof-results.json` into the run directory.

| Verdict | Meaning |
|---|---|
| fixed | the test failed on the audited target and passes now |
| fixed: file removed | it passes because the file or folder it reads is gone: check that this is the fix and not the wrong target |
| still failing | the finding is still present |
| error | the test file is missing, was changed, or could not run: it cannot show a fix |
| not a proof | the test did not fail on the audited target, so it proves nothing (not counted) |

Exit code 0 when every counted test is fixed (including `fixed: file removed`, which the summary
asks you to check by hand), 1 otherwise, 2 when the run cannot be verified:

- `--target` is required and must be a directory. If none of the files the proof tests read
  exists there (for a migrations folder: none of its `.sql` files), verify stops: it is most
  likely the wrong directory, or the fix removed them all, which needs a look by hand.
- The run must have been made by the same assayly version: the tests embed that version's reading
  code, so another version cannot tell an edited test from a genuine one.
- The run directory must not be inside the target: a change to the project could then also
  change its proof tests. Write runs elsewhere (`--out`).
- Each test file must be exactly what the run wrote: its SHA-256 must match `findings.json` and
  it must equal a fresh rendering of its template and details. An edited file is an error.
- A run with no test that failed on the audited target has nothing to verify, and a listing that
  does not match the run's findings (a test listed twice, or for a finding the run does not have)
  is refused.
- These checks catch mistakes and edits made through the project; they are not a signature.
  Anyone who can write to the run directory can rewrite `findings.json` too, so keep runs where
  the audited party cannot write.

Each test may take `--timeout` seconds (at most 60, the default), and all of them ten times that.

## The test files

- Plain `unittest`, standard library only, no import of assayly: copy a file into the project and
  run it with `python proof-001-....py` or `python -m pytest proof-001-....py` (pytest does not
  collect `proof-*.py` files on its own). It reads the project from the
  current directory, or from `ASSAYLY_TARGET`. Python 3.11 or later (TOML is read with `tomllib`).
- Each test is a fixed template per rule. The finding's details (a table name, a server name, a
  file path) are stored as base64-encoded JSON and decoded at run time, so names read from the
  audited files can never become code. Details over 10 KB (a very long table name, say) are not
  embedded: that finding gets no proof test, and a run note says so.
- No secret value, canary or reply text is written into a test.
- A test embeds the check's own reading code, so it reads the files exactly as the check that
  reported the finding: `_sql_replay.py` for Supabase migrations, `_jsonc.py` and
  `_mcp_reading.py` for MCP configurations, `_walk.py` and `_deps_reading.py` for dependency
  manifests (standard library only). Our tests also run each check and its proof test side by side
  on the same fixtures, before and after a fix.
- Vulnerable versions are found by osv-scanner, an external tool, so their test cannot embed its
  reading code. It embeds `_lockfiles.py`, which reads each supported lockfile format by its
  structure (JSON and TOML locks parsed, `yarn.lock` and requirements files read entry by entry,
  never by searching the text); the audit uses the same reader to decide whether a finding gets a
  test.

## How assayly runs them

Each test file runs in its own subprocess of the same Python interpreter, started with `-I -B`
from a private temporary directory: nothing from the target (a `conftest.py`, `sitecustomize.py`,
`.pth` files, `PYTHON*` variables) is loaded, and a slow file times out alone (60 s at most).
During a run all tests together get `tool_timeout_seconds`; tests left when it is spent are errors.
Each test ends in one of three outcomes:

| Outcome | Meaning | Recorded as |
|---|---|---|
| failed | the proof assertion failed: the finding is still present | `fails_before_fix: true` |
| passed | the property holds | `fails_before_fix: false`, with a run note: on the audited target this means the test does not prove the finding |
| error | the file could not load, a test raised something other than an assertion, or it holds no test | `fails_before_fix: null`, with a run note; never counted as failing or as fixed |

At most 200 proof tests are written per run, for the most severe findings first; the other
findings get none, and a note says how many. If writing or running the tests fails (a full disk,
say), the run keeps its findings and notes that the proof tests could not be written or run.

## Rules with proof tests

| Rule | The test passes when |
|---|---|
| `supabase-table-without-rls` | replaying the migrations as the audit does leaves no table of that name, or leaves it with row level security enabled and no migration that may disable it through dynamic SQL |
| `mcp-literal-credential` | no setting of that name, where the audit reads settings (`env`, headers, OAuth settings, `NAME=value` before the program, the program's arguments), holds a literal value |
| `mcp-unpinned-package` | the package the server's runner fetches has an exact version, or the server fetches none (a different unpinned package keeps the test failing, as the audit reports the server) |
| `mcp-plain-http` | the server's URL (`httpUrl`, `url` or `serverUrl`, else the remote a local proxy names) is not plain `http://` to a remote host |
| `mcp-confirmations-skipped` | the Gemini CLI server no longer sets `trust: true` |
| `dependency-not-in-registry` | no manifest in the project declares the package any more, read as the audit reads them (also behind a private registry, which the audit still reports for review) |
| `model-retired`, `model-redirected`, `model-deprecated`, `model-floating-alias` | the file no longer names that model id, read as the audit reads it (or the file is gone) |
| `vulnerable-dependency` | the lockfile no longer pins that version of the package |

Dependency findings are confirmed only for the public registry: one that a private registry or an
npm scope could host is for review and gets no test. If a manifest the finding names can no longer
be parsed, or is now a link or a folder (which the audit does not read), or a folder of the
project cannot be listed, the test is an error; any other manifest that cannot be parsed is skipped, as the audit
reports it on its own (`manifest-not-readable`). The test does not ask the registry, so a package
that someone has since published still keeps it failing: remove or rename the dependency.

Vulnerable versions get a test only in `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
`poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `requirements*.txt` (`==` pins) and
`Cargo.lock`, and only when that reader finds the reported version in the file (otherwise the test
would pass at once). Names and versions are compared exactly, after the ecosystem's own
normalisation (PyPI: `Jinja2` is `jinja2`, and every PEP 440 spelling of a version is that
version: `2.10`, `2.10.0`, `0!2.10`; npm and Cargo: `v1.2.3`, `=1.2.3` and `1.2.3+build` are
`1.2.3`); an npm or yarn alias counts as the package it installs,
and an exact pin counts wherever it sits among a requirement's specifiers. A lockfile that cannot
be read is an error: a JSON or TOML parse error, a `yarn.lock` entry without a well-formed version
(merge conflict markers, say), a folder in place of the lockfile, a requirements pin without a
version, or a requirements file that
includes another with `-r` (a pin moved there is still installed; such a file gets no test). A removed one passes
(`fixed: file removed`).

For MCP rules, a removed server or configuration file passes; a file the audit could not read
(over 1 MB, not UTF-8, not parseable, unexpected shape) is an error, not a fix. Servers in YAML configurations
(Continue) and list entries without a unique name get no proof test, since the standard library
cannot read YAML and such an entry cannot be found again. Credentials found in URLs or header
arguments get none either.

`app.ci-workflows` findings get none either: the workflows are YAML.

Findings that are for review get no proof test: there is nothing confirmed to prove. Secrets found
by gitleaks and Semgrep matches get none yet: the finding keeps only a location (never the
secret), and re-detecting them needs the scanner itself.

## Limits

- A test checks the finding it was written for: a fix that moves the defect elsewhere (another
  table, another server or file) passes the test; the next audit finds it again.
- A fix made through dynamic SQL is not seen by the static replay: the test keeps failing, as the
  audit keeps the finding for review.
- A vulnerable-version test checks that the reported version is gone, not that the new one is
  safe: an upgrade to another affected version passes it, and the next audit reports it.
- The tests read files; they do not exercise the running application.
