# `app.test-isolation`: tests that can destroy shared data

A test that runs `DROP` or `TRUNCATE` through the application's own connection settings is safe
only while those settings name a throwaway database. Run in a shell where `DATABASE_URL` points to
a shared server, it empties that server. This check finds such tests by reading them; nothing is
imported, run or connected to.

## What is reported

`destructive-test-on-shared-settings` (medium, needs review), once per test file, when all three
hold for a Python test file read together with the `conftest.py` files above it:

1. **It destroys data or changes accounts.** `DROP` (table, database, schema, view, materialized
   view, user, role), `TRUNCATE`, `DELETE` without `WHERE` or `CREATE USER` passed to `execute()`,
   `executemany()`, `executescript()` or `exec_driver_sql()`; or `metadata.drop_all()` or
   `db.drop_all()`.
2. **The connection follows the environment.** The file connects and reads a host, URL or similar
   variable, or it imports a module of the project that connects and takes its settings from the
   environment, itself or through a module it imports.
3. **Nothing isolates it.** None of the cases below applies.

`test-files-unreadable` (info) lists test files that could not be read or parsed, and folders that
could not be listed.

## What counts as isolated

For the whole file:

- a variable of its own for tests, such as `TEST_DATABASE_URL`, with no fallback to an ordinary one;
- a host or URL written in the test, as a named argument (`host=`, `url=`, `dsn=`, ...) or as a URL or
  connection string in the first one;
- an import, in the test or in the connecting module it imports directly, of `testcontainers`,
  `pytest_postgresql`, `pytest_mysql` or `pytest_docker`;
- a comparison with a local host, or with `test` or a `_test` ending;
- the test sets the variable (`monkeypatch.setenv`, `os.environ[...] = ...`) or patches the
  connection.

Connections made with `sqlite3`, `aiosqlite` or `duckdb` are to files or memory and do not count.

For one statement: every object in it is named as a test or temporary one, or lives in a database
the same file creates (without `IF NOT EXISTS`, which keeps one that was already there).

## Limits

- Python only. JavaScript, SQL files run by a test and shell scripts are not read.
- SQL is read where it is passed to `execute()`; a statement held in a variable or read from a file
  is not followed.
- Any one of the signs for the whole file clears the whole file, even when it concerns another connection.
- The order of statements is not judged: a test that drops a shared schema and creates it again under
  the same name is taken to reset a schema of its own.
- Protection outside the code is not seen: a CI job with its own database, or credentials without
  rights to drop. That is why the finding is for review.

Keeping development, test and production environments apart is control 8.31 in Annex A of
ISO/IEC 27001:2022. The finding is not mapped to a CWE entry.
