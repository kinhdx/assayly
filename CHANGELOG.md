# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- Project skeleton: package, CLI (`--version`, `doctor`), tests, lint, type checks, CI, Docker image.
- ADR 0001: architecture boundaries and the path to a hosted service.
- Domain models (Project, Target, AuditRun, Finding, Evidence, ProofTest, Report), all carrying `tenant_id`
  and the run-scoped ones also `run_id`; versioned JSON Schema of `findings.json` in `schemas/` and `assayly schema` to regenerate it.
- Findings are `confirmed` only with evidence, otherwise `needs_review`; they record the producing tool and
  version, and CWE/OWASP classifications with the list version.
- Check plugins discovered from the `assayly.checks` entry-point group; checks needing a missing tool or
  network access (without opt-in) are skipped with a message; a crashing check does not abort the run.
- `Runner` (local subprocess, explicit environment; tools resolved only from absolute `PATH` entries, never
  the current directory; the whole process tree is killed on timeout; batch-file tools never receive cmd.exe metacharacters) and `Storage` (tenant-scoped run
  directory on disk) interfaces.
- YAML run configuration and `assayly run <target>`, writing `findings.json` and SARIF 2.1.0 `findings.sarif`.
