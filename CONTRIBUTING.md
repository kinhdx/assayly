# Contributing

## Setup

```bash
uv sync
uv run pre-commit install
```

## Checks before a pull request

```bash
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
```

Tests marked `tools` run the real analysers (gitleaks, osv-scanner) and are skipped when they are not on
`PATH`; CI installs pinned versions and runs them. Wrap tools so that a failed, timed-out or unparseable
scan raises (the check then reports an error) instead of returning no findings, and never copy secret
values into findings: fixture secrets are generated at test time, never committed.

## Writing a check

A check subclasses `assayly.checks.Check` and is registered as an entry point; the core needs no change.

```python
from assayly.checks import Check, CheckContext
from assayly.models import Finding, Location, Severity, ToolInfo


class DebugFlagCheck(Check):
    id = "example.debug-flag"
    title = "Debug mode enabled"
    required_tools = ()  # external tools; missing ones make the check "skipped"
    needs_network = False  # True means it runs only with allow_network

    def run(self, ctx: CheckContext) -> list[Finding]:
        ...  # read files under ctx.target, run tools with ctx.run([...])
        loc = Location(path="settings.py", start_line=3)  # POSIX path relative to the target
        return [
            ctx.finding(
                rule_id="debug-flag",
                title=self.title,
                message="DEBUG = True",
                severity=Severity.MEDIUM,
                tool=ToolInfo(name="assayly", version="0.1"),
                locations=[loc],
                evidence=[ctx.evidence("setting line", location=loc)],
            )
        ]
```

```toml
[project.entry-points."assayly.checks"]
debug-flag = "my_package.checks:DebugFlagCheck"
```

A finding without evidence is reported as `needs_review`, never as confirmed. Raise `CheckSkipped("reason")`
when the check cannot apply. Checks must not read the environment or the current directory.

After changing domain models, regenerate the schema with `uv run assayly schema --out schemas` and bump
`SCHEMA_VERSION` in `src/assayly/models.py` when the change is not backward compatible.

## Conventions

- Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`).
- New checks are plugins: they implement the check interface and register through an entry point. A check
  must state its evidence and must not send data off the machine unless an explicit opt-in flag is set.
- Tests ship with every check: one fixture that triggers it and one that must not.
- Never commit real client code, credentials, audit outputs or personal data. Fixtures are synthetic.
