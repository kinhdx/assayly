# `app.project-hygiene`: lockfiles, supported runtimes and tests

Reads manifests, runtime pins and file names as text. Nothing is installed, run or sent anywhere.
The rules and the runtime release data are in
[`src/assayly/packs/app/data/project-hygiene.yaml`](../src/assayly/packs/app/data/project-hygiene.yaml).

| Rule | Status | Severity | Reports |
|---|---|---|---|
| `runtime-end-of-life` | confirmed | medium | a Node.js or Python pin that allows only versions past their end of life |
| `manifest-without-lockfile` | review | low | a manifest that declares dependencies with no lockfile |
| `no-test-suite` | review | low | three or more source files with no test files and no test script |
| `project-files-unreadable` | coverage gap | info | manifests or pins that could not be read or parsed |

## End-of-life runtimes

Release lines and their end-of-life dates come from each project's own release data:

- Node.js: [nodejs/Release `schedule.json`](https://github.com/nodejs/Release/blob/main/schedule.json)
- Python: [peps.python.org release cycle](https://peps.python.org/api/release-cycle.json)

A line counts as ended when its date is on or before the `read` date in the data file, not the
day of the run, so the same files give the same findings until the table is updated. Planned
dates given only as a month (`2031-10`) never count as ended.

Pins that are read:

| Where | Example | Notes |
|---|---|---|
| `.nvmrc`, `.node-version` | `18`, `v16.20.2`, `lts/hydrogen` | first non-comment line; `lts/*` and `node` float and are not reported |
| `.python-version` | `3.9.18` | first non-comment line; a bare `3` or `system` is not reported |
| `.tool-versions` | `nodejs 18.19.0` | `nodejs`, `node` and `python` entries; the first version is the one used |
| Dockerfiles | `FROM node:18-alpine` | only the official `node` and `python` images, each stage; `Dockerfile`, `Dockerfile.*`, `Dockerfile-*`, `*.dockerfile` and `Containerfile` in any case |
| `package.json` | `"engines": {"node": "18.x"}` | npm ranges: `^`, `~`, `x`, comparators, hyphen ranges, `\|\|` |
| `pyproject.toml` | `requires-python = "<3.10"` | PEP 440 specifiers: `>=`, `<`, `==3.9.*`, `~=`, `!=` |

A range is reported only when every line it allows has ended: `18.x` and `>=14 <19` are,
`>=18` is not, since it also allows supported lines. Lines newer than the table count as
supported.

Known limits:

- Image tags set through `ARG` (`node:${NODE_VERSION}`), images pinned by digest alone
  (`node@sha256:...`), `latest`/`lts` tags and images from other registries or repositories are
  not read. A tag with a digest (`node:18@sha256:...`) is read by its tag.
- An unknown range syntax (`latest`, a git URL) and PEP 440 pre-release specifiers
  (`<3.10.0rc1`) are not read, so not reported.
- `.tool-versions` versions such as `ref:` or `path:` are not read.

## Lockfiles

| Manifest | Lockfiles that count |
|---|---|
| `package.json` | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `bun.lockb` |
| `pyproject.toml` | `uv.lock`, `poetry.lock`, `pdm.lock`, `pylock.toml`, `Pipfile.lock`, or a `requirements*.txt` next to it whose every requirement, including `-r` files inside the target, is pinned to one version with `==` (no wildcards, no `-e` checkouts) |
| `Pipfile` | `Pipfile.lock` |

A lockfile in the manifest's folder or any folder above it inside the target counts, so workspace
packages locked at the root are not reported. A manifest with no dependencies is not reported.
The finding needs review: a published library often leaves its lockfile out on purpose.

## Tests

A file counts as a test when it sits under a `tests`, `test`, `__tests__`, `spec` or `e2e` folder,
or is named `tests.py`, `test_*.py`, `*_test.py`, `*.test.*`, `*.spec.*`, `*.cy.*`,
`*_test.go`, `*Test.java` or `*_spec.rb` and is not a data file (so `docker-compose.test.yml` is not a test). A
non-empty `package.json` `test` script other than npm's placeholder also counts. The finding
needs review: tests kept in another repository are not seen. It points at the project's
manifests, or at a few source files when there are none.

## Skipped folders

Dependency and build folders (`node_modules`, `.venv`, `dist`, ...) are skipped as in every app
check. Manifests, pins and source files under `vendor`, `third_party`, `examples`, `example`,
`samples`, `fixtures`, `testdata`, `docs` and the test folders above (in any case) are also
skipped: they are copies, samples or test inputs, not the audited project.
