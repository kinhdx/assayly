# `app.test-isolation`: tests that can destroy shared data

A test that runs `DROP` or `TRUNCATE` through the application's own connection settings is safe
only while those settings name a throwaway database. Run in a shell where `DATABASE_URL` points to
a shared server, it empties that server. This check finds such tests by reading them; nothing is
imported, run or connected to.

## What is reported

`destructive-test-on-shared-settings` (medium, needs review), once per test file, when all three
hold for a test file. A Python file is read together with the `conftest.py` files above it. What is
different for JavaScript and TypeScript has [a section of its own](#javascript-and-typescript):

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

## JavaScript and TypeScript

Files ending in `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts` and `.tsx` are parsed with
[tree-sitter](https://tree-sitter.github.io/); Node.js is not needed. A test is read together with the
setup files that Jest, Vitest or Playwright is configured with, and the test helpers they import: files
in a folder of tests, or with a name such as `test-utils`. A helper that destroys data is reported itself, not the tests that call it.
Imports are followed through relative paths, `paths` in `tsconfig.json` and the packages of a monorepo.

**Destroys data:** the SQL above, passed to `query()`, `execute()`, `unsafe()`, `raw()` or a tagged
template (`sql`, `$executeRaw`); and calls that empty or drop whole tables:

| Library | Calls |
|---|---|
| Prisma | `deleteMany()` without a condition; `prisma migrate reset` or `db push --force-reset` started by the test |
| Drizzle, Kysely, Knex | `delete(table)`, `deleteFrom()`, `del()` without a condition, `truncate()`, `dropTable()` |
| TypeORM | `clear()` of a repository, `dropDatabase()`, `synchronize(true)`, `dropSchema: true` |
| Sequelize | `sync({ force: true })`, `drop()`, `truncate()`, `destroy({ truncate: true })`, `dropAllTables()` |

**Follows the environment:** `process.env`, `Bun.env`, `import.meta.env`, Nest's `ConfigService`, and
`env()` in the Prisma schema.

**Isolated**, besides the cases above, when the test, its helpers or its setup files

- use Testcontainers, PGlite, `pg-mem`, an embedded Postgres, a mocked driver, or in-memory SQLite;
- create a database or schema (with `IF NOT EXISTS`, only under a name made at run time);
- undo every change: `BEGIN` and `ROLLBACK` in one file, with no `COMMIT` there. This clears the
  statements on the connection that is rolled back, not those on another one the test imports or opens;
- **speak of a test database**, in code or in a comment: a name ending in `_test`, `DB_NAME_TEST`,
  "a throwaway database", `.env.test`, `docker compose`. Projects keep tests off other databases in more
  ways than a check can tell apart, and those that do nearly always say so somewhere. This keeps
  false alarms rare, and it misses projects that only write down that a test database is needed. The
  words do not count when the test or its setup gives the variable a value only if it is missing
  (`process.env.DATABASE_URL ??= ".../shop_test"`), because a value from the shell stays;

or when

- a test script in `package.json` (`test`, `test:db`, `pretest`, or one that they run) sets a variable
  of the database, loads `.env.test`, or first starts containers or a script that makes a database.
  Containers count when the command also starts a test runner or speaks of a database;
- the application picks its settings by environment (`knexfile[process.env.NODE_ENV]`,
  `.env.${process.env.NODE_ENV}`), so tests have some of their own. A comparison of `NODE_ENV` with `test` alone does not count: test runners set it
  whatever the server is.

A statement inside `expect(...)` or `assert.rejects()` is taken for one that must be refused, so a
delete whose result is checked in `expect(...)` is missed. Calls into the application are not followed
when the test uses `vi.fn()`, `jest.mock()` or another stand-in, whatever it stands in for. A
`query("DROP TABLE a")` counts whatever object it is called on, a parser of SQL included, unless that is
an object or class of the test file.

### Measured

The rules were written and corrected on about 1,100 small public projects (up to 20 stars). The check was
then run once on 1,286 others, drawn from GitHub by library name; 696 of them had JavaScript or TypeScript
tests. It reported 17 files in 11 projects. Read by hand, 10 projects were reported rightly: nothing in the
code kept their tests off a shared database. One was not: its test made a schema of its own in a way the
check did not know, and now does. Eleven projects are few, so the true share of right reports may well be
lower than 10 in 11.

The rules have changed since, after a review of the code. On the same projects they report the same 10.

How many unprotected projects the check misses was not measured on these. Passing over scripts that speak
of a test database hid two of them, and both did keep their tests apart. The 6 unprotected projects found
by hand in an earlier survey of 30 are all reported, but the rules were corrected on that survey.

## Limits

- Python, JavaScript and TypeScript only. What SQL files and shell scripts destroy is not read (a shell
  script that a test command starts is only searched for the database it makes), nor are Vue and Svelte
  files or MongoDB calls.
- Test and setup files over 1 MB are listed as unreadable; other files of that size are passed over
  without a word. In a chain of more than 200 calls the last 200 are read, and
  at most 500 different functions that one test calls are followed.
- SQL is read where it is passed to `execute()`; a statement held in a variable or read from a file
  is not followed.
- Any one of the signs for the whole file clears the whole file, even when it concerns another connection.
- Nor is a call followed when the test rolls back and the function takes its connection from another
  module: whether that is the connection rolled back is not known, so a wipe on another one is missed.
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
