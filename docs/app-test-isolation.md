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
   `db.drop_all()`. A call to a function of the project that does so counts too, except for views
   and accounts; see below.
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
  connection. Setting it only when it is missing does not count, because a value that was there
  stays: `os.environ["DATABASE_URL"] = os.getenv("DATABASE_URL", "...")`, `setdefault()`, or an
  assignment under `if "DATABASE_URL" not in os.environ`.

Connections made with `sqlite3`, `aiosqlite` or `duckdb` are to files or memory and do not count.

The statements of the test itself are isolated too when every engine it creates can only be SQLite:
its URL starts with `sqlite`, or it is given `connect_args={"check_same_thread": ...}`, an option
only SQLite has. When the test also uses a connection of the application, such as an imported
`engine`, that connection is judged as usual. So is a function of the application it calls, unless
the test passes it a connection.

For one statement: every object in it is named as a test or temporary one, or lives in a database
the same file creates (without `IF NOT EXISTS`, which keeps one that was already there).

## Calls into the application

A test often empties the database through the application: a reset script, or a function that loads
sample data and deletes the old rows first. A function or method outside the test folders that the
test calls by its imported name is read, together with the functions of the same file it calls. The
finding points to the call and names the function and its file. Calls are not followed when

- the function may not get a connection to a server: the test or its `conftest.py` uses
  `unittest.mock`, `mock` or `pytest-mock`, an argument is named as a fake or is an instance of a
  class of the test file, or either file uses `sqlite3`, `aiosqlite` or `duckdb`;
- the change does not stay or stays in a place for tests: the test or its `conftest.py` rolls back,
  creates a schema or database, or passes on a name that ends in `_test`, or an argument is named as
  a test or temporary one;
- the call is under `pytest.raises()`, or the test replaces the function;
- the function's own file has one of the signs of isolation above.

A `DROP` of an object whose name is built at run time is left out here: it is mostly one the function
made itself.

## Limits

- Python only. JavaScript, SQL files run by a test and shell scripts are not read.
- SQL is read where it is passed to `execute()`; a statement held in a variable or read from a file
  is not followed.
- Any one of the signs for the whole file clears the whole file, even when it concerns another connection.
- Calls are followed one file deep, and only by name: not through an instance held in a variable, a
  command-line runner, a fixture defined elsewhere or a name a package re-exports.
- A value kept in a variable first (`url = os.getenv("DATABASE_URL", "..."); os.environ["DATABASE_URL"]
  = url`) is taken for one the test sets.
- The order of statements is not judged: a test that drops a shared schema and creates it again under
  the same name is taken to reset a schema of its own.
- Protection outside the code is not seen: a CI job with its own database, or credentials without
  rights to drop. That is why the finding is for review.

Keeping development, test and production environments apart is control 8.31 in Annex A of
ISO/IEC 27001:2022. The finding is not mapped to a CWE entry.
