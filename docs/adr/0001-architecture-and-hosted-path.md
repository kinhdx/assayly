# ADR 0001: Architecture boundaries and the path to a hosted service

- Status: accepted
- Date: 2026-11-28

## Context

Assayly starts as a tool its author runs locally for audit engagements. Later it should serve teams (CLI in CI,
GitHub code scanning) and possibly a multi-tenant hosted service. Rewriting the core for each stage would be
expensive, but building hosted infrastructure before there are users would be waste.

## Decision

Build a library-first core with four narrow interfaces, and keep every delivery channel a thin layer on top.

| Interface | Local implementation now | Hosted implementation later |
|---|---|---|
| `Check` (plugin) | Python entry points, packs for apps and AI systems | Same plugins; premium packs can live in a separate package |
| `Runner` | Subprocess on the local machine | Container sandbox per run, executed by a queue worker |
| `Storage` | Run directory on disk | Relational database for metadata + object store for artefacts |
| `Reporter` | Markdown, HTML, JSON, SARIF files | Same renderers behind an API |

Rules that keep the hosted path open:

1. Domain objects (Project, Target, AuditRun, Finding, Evidence, ProofTest, Report) are serialisable models with a
   versioned JSON Schema, and carry `tenant_id` and `run_id` from the start.
2. No module outside the CLI reads global state, environment or the current directory implicitly; everything
   comes through a run configuration object.
3. External analysers are invoked as separate processes, which keeps their licences separate from this codebase
   and lets the hosted runner sandbox them.
4. Nothing is sent to third-party services unless the run configuration explicitly enables it.

## Consequences

- Local use stays simple: one `uv sync`, one command.
- A hosted service adds an API process, a worker and two storage adapters, without touching checks or reporters.
- Small upfront cost: interfaces and schema versioning from day one.
- Open-core split is possible: the Apache-2.0 core and base checks stay public; premium checks or hosted
  features can live in separate packages.
