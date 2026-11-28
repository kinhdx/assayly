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

## Conventions

- Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`).
- New checks are plugins: they implement the check interface and register through an entry point. A check
  must state its evidence and must not send data off the machine unless an explicit opt-in flag is set.
- Tests ship with every check: one fixture that triggers it and one that must not.
- Never commit real client code, credentials, audit outputs or personal data. Fixtures are synthetic.
