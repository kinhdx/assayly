# ADR 0003: Parser libraries with native code

- Status: accepted
- Date: 2026-12-26

## Context

`app.test-isolation` has to read JavaScript and TypeScript as code: which file an import means, what a
call is made on, whether a statement is expected to fail. Patterns over text had already misread
JavaScript in other checks. A Semgrep rule cannot join a test with the module that connects, and would
make the check depend on Semgrep. Running a parser written in JavaScript would need Node.js.

## Decision

Use tree-sitter with its JavaScript and TypeScript grammars, as ordinary dependencies.

- They are libraries, not external analysers, so rule 3 of [ADR 0001](0001-architecture-and-hosted-path.md)
  (separate processes) does not apply. They parse text and run none of it.
- Files over 1 MB are not parsed. The fuzz target of the check covers both languages.

## Consequences

- The core has native code for the first time. In a crash, `CheckWorker` ([ADR 0002](0002-checks-in-a-worker-process.md))
  loses one check. A library caller without a worker would lose its own process.
- Ready-made packages exist for Windows, macOS and Linux. On Alpine Linux on ARM, installing needs a C compiler.
  The published images use Debian and are not affected.
- The TypeScript grammar is older than some syntax. A file with syntax it does not know is still read, in
  parts; if a word such as `DROP` is in a part it could not read, the file is listed as unreadable.
