"""app.test-isolation on JavaScript and TypeScript tests. All code here is invented."""

import json
import time
from collections.abc import Iterator
from datetime import datetime

import pytest

from assayly.config import RunConfig
from test_pack_app_destructive_tests import _reported, _run

DB = """import { Pool } from "pg";
export const pool = new Pool({ connectionString: process.env.DATABASE_URL });
"""
DRIZZLE = """import { drizzle } from "drizzle-orm/node-postgres";
export const db = drizzle(process.env.DATABASE_URL!);
"""
PRISMA = 'datasource db {\n  provider = "postgresql"\n  url = env("DATABASE_URL")\n}\n'
WIPE = 'import { pool } from "../src/db";\nbeforeEach(() => pool.query("TRUNCATE orders"));\n'
IN_TEST = 'import { pool } from "../src/db";\nimport * as schema from "../src/schema";\n'
DELETE = "export async function wipe() { await db.delete(users); }"


def _found(config: RunConfig, clock: Iterator[datetime], files: dict[str, str]) -> list[str]:
    return _reported(_run(config, clock, files))


@pytest.mark.parametrize(
    "statement",
    [
        'await pool.query("DROP TABLE orders");',
        'await pool.query({ text: "TRUNCATE orders" });',
        "await pool.query(`TRUNCATE TABLE ${tables.join(', ')} CASCADE`);",
        "await pool.query('DELETE ' + 'FROM orders');",
        "await pool.query('DROP ' + 'TABLE orders');",
        "await pool.query('DROP\\nTABLE orders');",
        "await db.execute(sql`TRUNCATE orders`);",
        "await db.execute(sql.raw(`DROP SCHEMA ${name} CASCADE`));",
        "await sql`DELETE FROM orders`;",
        "await prisma.$executeRaw`TRUNCATE orders`;",
        "await prisma.$executeRawUnsafe('TRUNCATE orders');",
        "await prisma.order.deleteMany();",
        "await this.prisma.order.deleteMany({});",
        "await prisma.order.deleteMany({ where: {} });",
        "await prisma[model].deleteMany();",
        "await db.delete(schema.orders);",
        "for (const table of tables) await db.delete(table);",
        "await db.deleteFrom('orders').execute();",
        "await knex('orders').del();",
        "await knex('orders').truncate();",
        "await knex.schema.dropTableIfExists('orders');",
        "await sequelize.sync({ force: true });",
        "await sequelize.drop();",
        "await Order.destroy({ truncate: true, cascade: true });",
        "await Order.destroy({ where: {} });",
        "await dataSource.dropDatabase();",
        "await dataSource.synchronize(true);",
        "await orderRepository.clear();",
        "await dataSource.getRepository(Order).clear();",
        "execSync('npx prisma migrate reset --force');",
        "execSync(`npx prisma db push --force-reset --skip-generate`);",
        "spawnSync('npx', ['prisma', 'migrate', 'reset', '--force']);",
    ],
)
def test_ways_to_destroy(config: RunConfig, clock: Iterator[datetime], statement: str) -> None:
    files = {"src/db.ts": DB, "tests/a.test.ts": f"{IN_TEST}{statement}\n"}

    assert _found(config, clock, files) == ["tests/a.test.ts"]


@pytest.mark.parametrize(
    "statement",
    [
        'await pool.query("SELECT 1");',
        'await pool.query("DELETE FROM orders WHERE id = $1", [id]);',
        'await pool.query("DROP TABLE tmp_orders");',
        "const T = '_orders_spec';\nawait pool.query(`DROP TABLE \"${T}\"`);",
        "const name = `test_${id}`;\nawait pool.query(`DROP SCHEMA ${name} CASCADE`);",
        'await pool.query("CREATE SCHEMA scratch"); await pool.query("DROP SCHEMA scratch");',
        "await prisma.order.deleteMany({ where: { id } });",
        "await prisma.order.deleteMany(filter);",
        "await Order.deleteMany({});",  # Mongoose
        "await db.collection('orders').deleteMany({});",
        "await db.delete(schema.orders).where(eq(schema.orders.id, id));",
        "cache.delete(schema.orders);",
        "db.delete(key);",
        "await request.delete('/orders');",
        "await db.deleteFrom('orders').where('id', '=', id).execute();",
        "await knex('orders').where({ id }).del();",
        "await knex('orders').whereIn('id', ids).delete();",
        "await sequelize.sync();",
        "await Order.destroy({ where: { id } });",
        "map.clear();",
        "truncate(text);",
        "execSync('npx prisma migrate deploy');",
        "console.log('DROP TABLE orders');",
        "/DROP TABLE/.exec('DROP TABLE orders');",
        "await assert.rejects(pool.query('TRUNCATE orders'), { code: '42501' });",
        "expect(await codeOf(pool.query('TRUNCATE orders'))).toBe('42501');",
        "const denied = [sql`DROP TABLE orders`, sql`TRUNCATE orders`];",
        "// pool.query('DROP TABLE orders')",
        "const file = await open('/a');\nawait file.truncate();",
        "const db = { query(text) { calls.push(text); } };\ndb.query('DROP TABLE orders');",
        "pool.query('CREATE TEMP TABLE part (id int)');\npool.query('DROP TABLE part');",
        "await expect(pool.query('DROP TABLE orders')).rejects.toThrow();",
        "await expect(() => pool.query('DROP TABLE orders')).rejects.toThrow(/denied/);",
    ],
)
def test_what_leaves_shared_data_alone(
    config: RunConfig, clock: Iterator[datetime], statement: str
) -> None:
    files = {"src/db.ts": DB, "tests/a.test.ts": f"{IN_TEST}{statement}\n"}

    assert _run(config, clock, files).findings == []


@pytest.mark.parametrize(
    "module",
    [
        DB,
        'const { Pool } = require("pg");\nconst { DATABASE_URL } = process.env;\n'
        "exports.pool = new Pool({ connectionString: DATABASE_URL });\n",
        'import pg from "pg";\n'
        'export const pool = new pg.Pool({ host: process.env["DB_HOST"] });\n',
        'import mysql from "mysql2/promise";\n'
        "export const pool = mysql.createPool({ uri: process.env.DATABASE_URL });\n",
        'import postgres from "postgres";\n'
        'export const pool = postgres(process.env.DATABASE_URL ?? "postgres://localhost/shop");\n',
        'import { Sequelize } from "sequelize";\n'
        "export const pool = new Sequelize(process.env.DATABASE_URL);\n",
        'import knex from "knex";\n'
        'export const pool = knex({ client: "pg", connection: process.env.DATABASE_URL });\n',
        'import { Pool } from "pg";\nimport { env } from "./env";\n'
        "export const pool = new Pool({ connectionString: env.DATABASE_URL });\n",
        # Another file passes it on.
        'export * from "./client";\n',
        'export { pool } from "./client.js";\n',
        # Test runners set NODE_ENV by themselves: it protects nothing.
        DB + 'if (process.env.NODE_ENV !== "test") pool.on("error", report);\n',
    ],
)
def test_connections_that_follow_the_environment(
    config: RunConfig, clock: Iterator[datetime], module: str
) -> None:
    files = {
        "src/db.ts": module,
        "src/client.ts": DB,
        "src/env.ts": "export const env = parse(process.env);\n",
        "tests/a.test.ts": WIPE,
    }

    assert _found(config, clock, files) == ["tests/a.test.ts"]


@pytest.mark.parametrize(
    "module",
    [
        'import { Pool } from "pg";\nexport const pool = new Pool({ host: "localhost" });\n',
        'import { Pool } from "pg";\nexport const pool = new Pool({ ...options, max: 10 });\n',
        'import { Pool } from "pg";\nconst url = "postgres://localhost/shop";\n'
        "export const pool = new Pool({ connectionString: url });\nlog(process.env.LEVEL);\n",
        'import { Pool } from "pg";\n'
        "export const pool = new Pool({ connectionString: process.env.TEST_DATABASE_URL });\n",
        'import { Sequelize } from "sequelize";\nexport const pool = new Sequelize({ dialect: '
        '"sqlite", storage: process.env.DATABASE });\n',
        'import Database from "better-sqlite3";\n'
        "export const pool = new Database(process.env.DATABASE);\n",
        # Tests get a variable of their own.
        'import { Pool } from "pg";\nconst url = process.env.NODE_ENV === "test"\n'
        "  ? process.env.TEST_DATABASE_URL : process.env.DATABASE_URL;\n"
        "export const pool = new Pool({ connectionString: url });\n",
    ],
)
def test_connections_that_do_not(config: RunConfig, clock: Iterator[datetime], module: str) -> None:
    files = {"src/db.ts": module, "tests/a.test.ts": WIPE}

    assert _run(config, clock, files).findings == []


@pytest.mark.parametrize(
    ("line", "reported"),
    [
        ("", True),
        ('process.env.DATABASE_URL = "postgres://localhost/shop_test";', False),
        ('process.env["DATABASE_URL"] = container.getConnectionUri();', False),
        ("process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;", False),
        ('vi.stubEnv("DATABASE_URL", "postgres://localhost/a");', False),
        ("Object.assign(process.env, { DATABASE_URL: url });", False),
        # A value from the shell stays.
        ('process.env.DATABASE_URL ??= "postgres://localhost/a";', True),
        ('process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://localhost/a";', True),
        ('if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://x/a";', True),
        ('if (!process.env.DATABASE_URL) { process.env.DATABASE_URL = "postgres://x/a"; }', True),
        ('import { PostgreSqlContainer } from "@testcontainers/postgresql";', False),
        ('import { PGlite } from "@electric-sql/pglite";', False),
        ('import { newDb } from "pg-mem";', False),
        ('vi.mock("../src/db");', False),
        ('jest.mock("../src/db", () => ({ pool: fake }));', False),
        ('jest.mock("pg");', False),
        ('vi.mock("../src/mailer");', True),
        ('dotenv.config({ path: ".env.test" });', False),
        ('if (!process.env.DATABASE_URL.includes("localhost")) throw new Error();', False),
        ("if (!/_test$/.test(databaseName)) throw new Error();", False),
        ('if (dbName !== "test") throw new Error();', False),
        ("if (/^127[.]0/.test(process.env.DB_HOST) === false) stop();", False),
        # The default is for tests, but a value from the shell stays.
        ('process.env.DATABASE_URL ??= "postgres://localhost/shop_test";', True),
        ('process.env.DB_HOST = process.env.DB_HOST || "x"; // or the test database', True),
        ("const OK = ['shop_test', 'ci'];\nif (!OK.includes(process.env.DB_NAME)) stop();", False),
        ("const OK = ['shop', 'ci'];\nif (!OK.includes(process.env.DB_NAME)) stop();", True),
        ("await admin.query(`CREATE DATABASE ${name}`);", False),
        ('await runAs(owner, `CREATE SCHEMA "${schema}"`);', False),
        ('await runAs(owner, `CREATE SCHEMA IF NOT EXISTS "${schema}"`);', False),
        ('await runAs(owner, "CREATE SCHEMA IF NOT EXISTS shop");', True),
        ("const db = createDb(TEST_DATABASE_URLS.owner);", False),
        ('process.env.API_URL = "http://localhost";', True),
        ("const TEST_DB = process.env.TEST_DB_NAME ?? `${name()}_test`;", False),
        ("const db = new PrismaClient({ datasourceUrl: process.env.TEST_DATABASE_URL });", False),
        ("const testDb = new PrismaClient();\nawait fill(testDb);", True),
        ("const dialect = process.env.DB_DIALECT ?? 'sqlite';", False),
        ("process.env.DB_STORAGE = ':memory:';", False),
        ('if (process.env.NODE_ENV !== "test") throw new Error();', True),
        ('expect(title.includes("test"));', True),
    ],
)
def test_signs_of_isolation(
    config: RunConfig, clock: Iterator[datetime], line: str, reported: bool
) -> None:
    in_test = {"src/db.ts": DB, "tests/a.test.ts": f"{line}\n{WIPE}"}
    in_setup = {
        "src/db.ts": DB,
        "vitest.config.ts": 'export default { test: { setupFiles: ["./setup.ts"] } };\n',
        "setup.ts": line + "\n",
        "tests/a.test.ts": WIPE,
    }
    in_helper = {
        "src/db.ts": DB,
        "tests/helpers.ts": line + "\n",
        "tests/a.test.ts": 'import "./helpers";\n' + WIPE,
    }

    assert bool(_found(config, clock, in_test)) is reported
    if "../src" not in line:
        assert bool(_found(config, clock, in_setup)) is reported
        assert bool(_found(config, clock, in_helper)) is reported


@pytest.mark.parametrize(
    ("package", "reported"),
    [
        ('{"scripts": {"test": "vitest run"}}', True),
        ('{"scripts": {"test": "DATABASE_URL=postgres://localhost/t vitest run"}}', False),
        ('{"scripts": {"test:db": "dotenv -e .env.test -- vitest run"}}', False),
        ('{"scripts": {"start": "DATABASE_URL=postgres://localhost/t node ."}}', True),
        ('{"jest": {"setupFiles": ["<rootDir>/jest/env.js"]}}', False),
        ('{"scripts": [1], "jest": 2, "name": 3}', True),
        ("{", True),
    ],
)
def test_what_package_json_says(
    config: RunConfig, clock: Iterator[datetime], package: str, reported: bool
) -> None:
    files = {
        "package.json": package,
        "src/db.ts": DB,
        "jest/env.js": 'process.env.DATABASE_URL = "postgres://localhost/a";\n',
        "tests/a.test.ts": WIPE,
    }

    assert bool(_found(config, clock, files)) is reported


@pytest.mark.parametrize(
    ("schema", "options", "reported"),
    [
        (PRISMA, "", True),
        (PRISMA.replace("DATABASE_URL", "TEST_DATABASE_URL"), "", False),
        ('datasource db {\n  provider = "sqlite"\n  url = env("DATABASE_URL")\n}\n', "", False),
        ('datasource db {\n  provider = "mysql"\n  url = "mysql://localhost/a"\n}\n', "", False),
        (PRISMA, '{ datasources: { db: { url: "postgres://localhost/a" } } }', False),
        (PRISMA, '{ datasourceUrl: "postgres://localhost/a" }', False),
        (PRISMA, "{ log: ['query'] }", True),
    ],
)
def test_prisma(
    config: RunConfig, clock: Iterator[datetime], schema: str, options: str, reported: bool
) -> None:
    client = (
        'import { PrismaClient } from "@prisma/client";\n'
        f"export const prisma = new PrismaClient({options});\n"
    )
    files = {
        "prisma/schema.prisma": schema,
        "src/db.ts": client,
        "tests/a.test.ts": 'import { prisma } from "../src/db";\nawait prisma.user.deleteMany();\n',
        "tests/b.test.ts": client + "await prisma.user.deleteMany();\n",
    }

    found = _found(config, clock, files)
    assert found == (["tests/a.test.ts", "tests/b.test.ts"] if reported else [])


def test_a_prisma_service_of_nest(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "prisma/schema.prisma": PRISMA,
        "src/prisma.service.ts": 'import { PrismaClient } from "@prisma/client";\n'
        "@Injectable()\nexport class PrismaService extends PrismaClient {}\n",
        "test/app.e2e-spec.ts": 'import { PrismaService } from "src/prisma.service";\n'
        "const prisma = app.get(PrismaService);\nawait prisma.user.deleteMany();\n",
    }

    assert _found(config, clock, files) == ["test/app.e2e-spec.ts"]


@pytest.mark.parametrize(
    ("source", "call", "reported"),
    [
        (DELETE, "wipe()", True),
        ("export const wipe = async () => { await db.delete(users); };", "wipe()", True),
        ("const wipe = async () => { await db.delete(users); };\nexport { wipe };", "wipe()", True),
        (
            "async function all() { await db.delete(users); }\nexport { all as wipe };",
            "wipe()",
            True,
        ),
        (
            "module.exports = { wipe };\nfunction wipe() { return db.delete(users); }",
            "wipe()",
            True,
        ),
        ("exports.wipe = async () => { await db.delete(users); };", "wipe()", True),
        (
            "export function wipe() { return db.transaction((tx) => clear(tx)); }\n"
            "async function clear(tx) { await tx.delete(users); }",
            "wipe()",
            True,
        ),
        (
            "export class wipe { async run() { await this.all(); }\n"
            "  private async all() { await db.delete(users); } }",
            "new wipe().run()",
            True,
        ),
        (
            "export class wipe {\n  async run() { await db.delete(users); }\n  other() {}\n}",
            "new wipe().other()",
            False,
        ),
        ("export const wipe = { async all() { await db.delete(users); } };", "wipe.all()", True),
        # Not called, or it empties nothing that lasts.
        (DELETE, "it.skip", False),
        ("export async function wipe() { await db.select(); }", "wipe()", False),
        (
            "export function wipe() {\n  function never() {\n    return db.delete(users);\n  }\n}",
            "wipe()",
            False,
        ),
        # Expected to fail, a stand-in, a rollback.
        (DELETE, "await expect(wipe()).rejects.toThrow()", False),
        (DELETE, "wipe(fakeDb)", False),
        (DELETE, "wipe(vi.fn())", False),
        (DELETE, "wipe(tx); tx.rollback()", False),
    ],
)
def test_calls_into_the_application(
    config: RunConfig, clock: Iterator[datetime], source: str, call: str, reported: bool
) -> None:
    files = {
        "src/db.ts": DRIZZLE,
        "src/reset.ts": 'import { db } from "./db";\nimport { users } from "./schema";\n' + source,
        "src/index.ts": 'export { wipe } from "./reset";\n',
        "tests/a.test.ts": f'import {{ wipe }} from "../src/reset";\n{call};\n',
        "tests/b.test.ts": f'import {{ wipe }} from "../src";\n{call};\n',
    }

    found = _found(config, clock, files)
    assert found == (["tests/a.test.ts", "tests/b.test.ts"] if reported else [])


def test_a_rollback_does_not_reach_another_connection(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "src/seed.ts": f"{DB}export async function seed() {{ await pool.query('TRUNCATE a'); }}\n",
        "tests/a.test.ts": 'import { seed } from "../src/seed";\nawait seed();\n'
        'await other.query("ROLLBACK");\n',
    }

    assert _found(config, clock, files) == ["tests/a.test.ts"]


def test_the_default_export(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/db.ts": DRIZZLE,
        "src/seed.ts": 'import { db } from "./db";\nimport { users } from "./schema";\n'
        "export default async () => { await db.delete(users); };\n",
        "tests/a.test.ts": 'import seed from "../src/seed";\n\nawait seed();\n',
    }

    [finding] = _run(config, clock, files).findings
    assert "calls the default export of src/seed.ts, which runs delete of all" in finding.message
    assert "its setup files" in finding.message
    assert [place.start_line for place in finding.locations] == [3]


@pytest.mark.parametrize(
    ("specifier", "extra"),
    [
        ("../src/db", {}),
        ("../src/db.js", {}),
        ("@/db", {}),
        (
            "#server/db",
            {
                "tsconfig.json": '{ // aliases\n "compilerOptions": { "paths": '
                '{ "#server/*": ["./src/*"], }, }, }'
            },
        ),
        ("@shop/db", {"package.json": '{"name": "@shop/db", "main": "./dist/db.js"}'}),
    ],
)
def test_imports(
    config: RunConfig, clock: Iterator[datetime], specifier: str, extra: dict[str, str]
) -> None:
    files = {"src/db.ts": DB, "tests/a.test.ts": WIPE.replace("../src/db", specifier), **extra}

    assert _found(config, clock, files) == ["tests/a.test.ts"]


@pytest.mark.parametrize("ending", ["js", "mjs", "cjs", "jsx", "ts", "mts", "cts", "tsx"])
def test_every_kind_of_file(config: RunConfig, clock: Iterator[datetime], ending: str) -> None:
    files = {f"src/db.{ending}": DB, f"src/a.test.{ending}": WIPE.replace("../src", ".")}

    assert _found(config, clock, files) == [f"src/a.test.{ending}"]


def test_a_test_that_connects_by_itself(config: RunConfig, clock: Iterator[datetime]) -> None:
    wipe = 'await pool.query("TRUNCATE orders");\n'
    files = {
        "src/config.ts": "export const config = { url: process.env.DATABASE_URL };\n",
        "tests/a.test.ts": 'import { config } from "../src/config";\nimport { Pool } from "pg";\n'
        "const pool = new Pool({ connectionString: config.url });\n" + wipe,
        "tests/b.test.ts": DB.replace("export ", "") + wipe,
        "tests/c.test.ts": 'import { Pool } from "pg";\nconst pool = new Pool();\n' + wipe,
        "tests/d.test.ts": 'import { Pool } from "pg";\n'
        "const testUrl = process.env.TEST_DATABASE_URL ?? process.env.DATABASE_URL;\n"
        "const pool = new Pool({ connectionString: testUrl });\n" + wipe,
        "tests/f.test.ts": 'import { Pool } from "pg";\nimport "../src/config";\n'
        "const url = process.env.ARCHIVE_TEST_DATABASE_URL;\n"
        "log(process.env.DATABASE_URL);\nconst pool = new Pool({ connectionString: url });\n"
        + wipe,
        # On the same server, but in a database of its own.
        "tests/e.test.ts": 'import { Pool } from "pg";\nconst pool = new Pool({ connectionString: '
        "withDatabase(process.env.DATABASE_URL, TEST_DB) });\n" + wipe,
    }

    assert _found(config, clock, files) == [f"tests/{name}.test.ts" for name in "abcd"]


def test_a_helper_that_makes_a_database(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/db.ts": DB,
        "packages/kit/testing.ts": "export const make = (n) => run(`CREATE DATABASE ${n}`);\n",
        "tests/helpers.ts": 'export { make } from "../packages/kit/testing";\n',
        "tests/a.test.ts": 'import { make } from "./helpers";\n' + WIPE,
        "tests/b.test.ts": WIPE,
    }

    assert _found(config, clock, files) == ["tests/b.test.ts"]


@pytest.mark.parametrize(
    ("command", "script", "reported"),
    [
        ("bash scripts/run.sh", 'export DATABASE_URL="postgres://127.0.0.1/a"\nvitest', False),
        ("./scripts/run.sh", "docker compose -f ci.yml up -d\nvitest", False),
        ("./scripts/run.sh", "npm run lint\nvitest", True),
        ("tsx scripts/run.ts vitest", "await admin.query(`create database ${name}`);", False),
        ("tsx scripts/run.ts vitest", "await lint();", True),
        ("docker compose up -d && vitest", "", False),
        ("vitest && bash scripts/run.sh", "docker compose down", True),
        ("../outside/run.sh", "docker compose up", True),
    ],
)
def test_a_test_command_that_prepares_a_database(
    command: str, script: str, reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "package.json": json.dumps({"scripts": {"test:db": command}}),
        "scripts/run.ts": script,
        "scripts/run.sh": script,
        "src/db.ts": DB,
        "tests/a.test.ts": WIPE,
    }

    assert _found(config, clock, files) == (["tests/a.test.ts"] if reported else [])


def test_a_command_for_end_to_end_tests(config: RunConfig, clock: Iterator[datetime]) -> None:
    scripts = {"test:e2e": "docker compose up -d && playwright test"}
    files = {"src/db.ts": DB, "tests/a.test.ts": WIPE, "tests/b.e2e-spec.ts": WIPE}
    only = {"package.json": json.dumps({"scripts": scripts})}
    both = {"package.json": json.dumps({"scripts": {**scripts, "test": "vitest"}})}

    assert _found(config, clock, files | only) == []
    assert _found(config, clock, files | both) == ["tests/a.test.ts"]


def test_a_json_configuration_of_jest(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/db.ts": DB,
        "test/jest-e2e.json": '{"rootDir": "..", "setupFiles": ["<rootDir>/test/env.ts"]}',
        "test/env.ts": "process.env.DATABASE_URL = pick();\n",
        "test/a.e2e-spec.ts": WIPE,
    }

    assert _found(config, clock, files) == []
    assert _found(config, clock, files | {"test/env.ts": "start();\n"}) == ["test/a.e2e-spec.ts"]


@pytest.mark.parametrize(
    ("words", "reported"),
    [
        ("// Runs on the shop_test database.", False),
        ("if (env.DB_NAME !== env.DB_NAME_TEST) stop();", False),
        ("// Every run starts with a disposable schema.", False),
        ("// Start it with docker compose up.", False),
        ("// Reads .env.test when it is there.", False),
        ("// Starts from an empty database.", True),
        ("// The latest database, and tests of it.", True),
    ],
)
def test_words_about_a_test_database(
    words: str, reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    helper = {
        "src/db.ts": DB,
        "tests/help.ts": f"{words}\nexport const a = 1;\n",
        "tests/a.test.ts": f'import {{ a }} from "./help";\n{WIPE}',
    }
    expected = ["tests/a.test.ts"] if reported else []

    assert (
        _found(config, clock, {"src/db.ts": DB, "tests/a.test.ts": f"{words}\n{WIPE}"}) == expected
    )
    assert _found(config, clock, helper) == expected


@pytest.mark.parametrize(
    ("chosen", "reported"),
    [
        ("knexfile[process.env.NODE_ENV || 'development']", False),
        ("knexfile[env]", False),
        ("env === 'test' ? testConfig : knexfile.main", False),
        ("env === 'test' ? { ...knexfile.main, debug } : knexfile.main", True),
        ("knexfile.main", True),
    ],
)
def test_settings_chosen_by_environment(
    chosen: str, reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "knexfile.js": "module.exports = { main: { connection: process.env.DATABASE_URL } };\n",
        "src/db.ts": 'import knex from "knex";\nimport knexfile from "../knexfile";\n'
        f"const env = process.env.NODE_ENV;\nexport default knex({chosen});\n",
        "tests/a.test.ts": 'import db from "../src/db";\nawait db("orders").del();\n',
    }

    assert _found(config, clock, files) == (["tests/a.test.ts"] if reported else [])


@pytest.mark.parametrize(
    ("body", "reported"),
    [
        ('pool.query("BEGIN");\npool.query("TRUNCATE a");\npool.query("ROLLBACK");', False),
        ('pool.query("TRUNCATE a");\npool.query("ROLLBACK");', True),
        (
            'pool.query("BEGIN");\npool.query("TRUNCATE a");\npool.query("ROLLBACK");\n'
            'pool.query("COMMIT");',
            True,
        ),
        (
            "const one = await pool.connect();\nawait one.query('BEGIN');\n"
            "await one.query('DELETE FROM a');\nawait one.query('ROLLBACK');",
            False,
        ),
        # Another connection than the one whose changes are undone.
        (
            "pool.query('TRUNCATE a');\nconst one = await pool.connect();\n"
            "await one.query('BEGIN');\nawait one.query('ROLLBACK');",
            True,
        ),
        (
            "await db.delete(a);\nawait db.transaction(async (tx) => { tx.rollback(); });",
            True,
        ),
        (
            "await db.transaction(async (tx) => { await tx.delete(a); tx.rollback(); });",
            False,
        ),
        (
            "const t = await orm.transaction();\n"
            "await Order.destroy({ truncate: true, transaction: t });\nawait t.rollback();",
            False,
        ),
        ("one.query('BEGIN');\nexecSync('prisma migrate reset');\none.query('ROLLBACK');", True),
    ],
)
def test_transactions_that_are_undone(
    body: str, reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "src/db.ts": DB + "export const db = drizzle(pool);\n",
        "tests/a.test.ts": 'import { pool, db, orm, a, Order } from "../src/db";\n' + body,
    }

    assert bool(_found(config, clock, files)) is reported


def test_helpers_and_setup_files_that_undo(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/db.ts": DB,
        "tests/undo.ts": 'import { pool } from "../src/db";\n'
        "export async function undo(work) {\n  const one = await pool.connect();\n"
        "  await one.query('BEGIN');\n  try { await work(one); }\n"
        "  finally { await one.query('ROLLBACK'); }\n}\n",
        "tests/a.test.ts": 'import { undo } from "./undo";\n'
        "await undo(async (client) => { await client.query('DELETE FROM a'); });\n",
        "tests/b.test.ts": 'import { undo } from "./undo";\n' + WIPE,
        "web/db.ts": DB,
        "web/vitest.config.ts": 'export default { test: { setupFiles: "./setup.ts" } };\n',
        "web/setup.ts": 'import { pool } from "./db";\nbeforeEach(() => pool.query("BEGIN"));\n'
        'afterEach(() => pool.query("ROLLBACK"));\n',
        "web/c.test.ts": WIPE.replace("../src/db", "./db"),
    }

    assert _found(config, clock, files) == ["tests/b.test.ts"]


@pytest.mark.parametrize(
    ("scripts", "reported"),
    [
        ({"test": "vitest", "test:image": "docker run --rm shop npm run lint"}, True),
        ({"test": "vitest", "test:web": "docker compose up -d redis"}, True),
        ({"test": "HOST=127.0.0.1 vitest"}, True),
        ({"test": "vitest", "test:smoke": "BASE_URL=http://localhost:3000 node smoke.js"}, True),
        ({"test": "vitest", "test:db:up": "docker compose up -d"}, False),
        ({"test": "vitest", "test:up": "docker compose -f compose.test.yml up"}, False),
        ({"test": "docker compose up -d && vitest"}, False),
        ({"test": "DB_NAME=other vitest"}, False),
        ({"pretest": "docker compose up -d", "test": "vitest"}, False),
        ({"test": "npm run db:up && vitest", "db:up": "docker compose up -d"}, False),
        ({"test": "vitest --config config/vitest.config.ts"}, False),
        ({"test": "vitest --config config/other.ts"}, True),
    ],
)
def test_test_commands(
    scripts: dict[str, str], reported: bool, config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "package.json": json.dumps({"scripts": scripts}),
        "config/vitest.config.ts": "export default { test: { setupFiles: "
        '[path.resolve(__dirname, "./setup.ts")] } };\n',
        "config/setup.ts": 'process.env.DATABASE_URL = "postgres://localhost/shop";\n',
        "src/db.ts": DB,
        "tests/a.test.ts": WIPE,
    }

    assert bool(_found(config, clock, files)) is reported


@pytest.mark.parametrize(
    "configuration",
    [
        {"vitest.config.ts": 'const own = "./own/env.ts";\nexport default { setupFiles: [own] };'},
        {"vitest.config.ts": 'export default { setupFiles: [join(dir, "own", "env.ts")] }'},
        {
            "package.json": '{"jest": {"projects": ["<rootDir>/a", '
            '{"setupFiles": ["<rootDir>/own/env.ts"]}]}}'
        },
        {
            "jest.config.js": 'module.exports = { rootDir: "own", '
            'setupFiles: ["<rootDir>/env.ts"] };\n'
        },
        {
            "vitest.config.ts": 'export default { setupFiles: "./start.ts" };',
            "start.ts": 'import { start } from "./tests/start";\nstart();\n',
            "tests/start.ts": "export const start = () => Object.assign(process.env, "
            '{ DB_HOST: "localhost" });\n',
        },
        {"vitest.config.ts": 'export default { env: loadEnv(mode, "") };', ".env.test": "A=1\n"},
    ],
)
def test_ways_to_name_a_setup_file(
    configuration: dict[str, str], config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "own/env.ts": 'process.env.DATABASE_URL = "postgres://localhost/shop";\n',
        "src/db.ts": DB,
        "tests/a.test.ts": WIPE,
    }

    assert _found(config, clock, files) == ["tests/a.test.ts"]
    assert _found(config, clock, files | configuration) == []


@pytest.mark.parametrize(
    "module",
    [
        'import pg from "pg";\nconst { Pool } = pg;\n'
        "export const pool = new Pool({ connectionString: process.env.DATABASE_URL });\n",
        'import { Pool } from "pg";\nexport const pool = new Pool({ max: 10 });\n',
        'export const pool = require("knex")({ connection: process.env.DATABASE_URL });\n',
        'import { TypeOrmModule } from "@nestjs/typeorm";\n'
        "export const pool = TypeOrmModule.forRoot({ url: process.env.DATABASE_URL });\n",
        # The environment is chosen for something else than the connection.
        DB + "label(names[mode]);\n",
    ],
)
def test_more_ways_to_connect(config: RunConfig, clock: Iterator[datetime], module: str) -> None:
    files = {"src/db.ts": module, "tests/a.test.ts": WIPE}

    assert _found(config, clock, files) == ["tests/a.test.ts"]


@pytest.mark.parametrize(
    "module",
    [
        "dotenv.config({ path: `.env.${process.env.NODE_ENV}` });\n",
        "dotenv.config({ path: `.env.${process.env.NODE_ENV || 'development'}` });\n",
        "dotenv.config({ path: '.env.' + process.env.NODE_ENV });\n",
    ],
)
def test_a_file_for_each_environment(
    config: RunConfig, clock: Iterator[datetime], module: str
) -> None:
    files = {"src/db.ts": module + DB, "tests/a.test.ts": WIPE}

    assert _found(config, clock, files) == []


@pytest.mark.parametrize(
    "line",
    [
        "expect(labels[mode]).toBe(1);",
        'if (process.env.NODE_ENV !== "test") stop();\nconst site = "https://shop.example/a";',
        'const testUrl = "/api/orders";',
        "await fetch(tempUrl);",
        "// Not isolated: this uses the shared database.",
    ],
)
def test_what_is_no_sign_of_isolation(
    config: RunConfig, clock: Iterator[datetime], line: str
) -> None:
    files = {"src/db.ts": DB, "tests/a.test.ts": f"{line}\n{WIPE}"}

    assert _found(config, clock, files) == ["tests/a.test.ts"]


def test_a_helper_that_calls_the_application(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/reset.ts": DB + "export async function wipe() { await pool.query('TRUNCATE a'); }\n",
        "tests/help.ts": 'import { wipe } from "../src/reset";\n'
        "export const clean = async () => { await wipe(); };\n",
        "tests/a.test.ts": 'import { clean } from "./help";\nbeforeEach(clean);\n',
    }

    assert _found(config, clock, files) == ["tests/help.ts"]  # where the call is


@pytest.mark.parametrize(
    "helper",
    [
        WIPE,
        'import { wipe } from "../src/reset";\nbeforeEach(() => wipe());\n',
        'import { pool } from "../src/db";\n'
        'export const clean = () => pool.query("TRUNCATE orders");\n',
    ],
)
def test_a_helper_outside_the_folders_of_tests(
    config: RunConfig, clock: Iterator[datetime], helper: str
) -> None:
    files = {
        "src/db.ts": DB,
        "src/reset.ts": DB + "export async function wipe() { await pool.query('TRUNCATE a'); }\n",
        "test-utils/db.ts": helper,
        "tests/a.test.ts": 'import { clean } from "../test-utils/db";\nclean();\n',
    }

    assert _found(config, clock, files) == ["test-utils/db.ts"]
    alone = files | {"tests/a.test.ts": "run();\n"}  # no test uses it
    assert _found(config, clock, alone) == []


def test_a_file_of_the_application_that_a_test_imports(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "src/db.ts": DB,
        "src/sandbox-list.ts": 'import { pool } from "./db";\n'
        'export const remove = () => pool.query("DROP TABLE orders");\n',
        "tests/a.test.ts": 'import { list } from "../src/sandbox-list";\nlist();\n',
    }

    assert _found(config, clock, files) == []


@pytest.mark.parametrize(
    ("configuration", "reported"),
    [
        # Each project has its own root, before or after the files it names.
        (
            '{ projects: [{ setupFiles: ["<rootDir>/env.ts"], rootDir: "../one" }, '
            '{ rootDir: "../two", setupFiles: ["<rootDir>/env.ts"] }] }',
            ["two/a.test.ts"],
        ),
        (
            '{ "projects": [{ "rootDir": "../one", "setupFiles": ["<rootDir>/env.ts"] }, '
            '{ "rootDir": "../two", "setupFiles": ["<rootDir>/env.ts"] }] }',
            ["two/a.test.ts"],
        ),
        # The file next to the configuration is not the one that is named.
        (
            '{ rootDir: "../two", setupFiles: ["<rootDir>/env.ts"] }',
            ["one/a.test.ts", "two/a.test.ts"],
        ),
        ('{ rootDir: "..", setupFiles: ["<rootDir>/one/env.ts"] }', []),
    ],
)
def test_the_root_of_setup_files(
    config: RunConfig, clock: Iterator[datetime], configuration: str, reported: list[str]
) -> None:
    sets = 'process.env.DATABASE_URL = "postgres://localhost/shop";\n'
    in_json = configuration.startswith('{ "')
    files = {
        f"config/jest.config.{'json' if in_json else 'js'}": configuration
        if in_json
        else f"module.exports = {configuration};\n",
        "config/env.ts": sets,
        "one/env.ts": sets,
        "two/env.ts": "start();\n",
        "src/db.ts": DB,
        "one/a.test.ts": WIPE,
        "two/a.test.ts": WIPE,
    }

    assert _found(config, clock, files) == reported


def test_a_configuration_of_playwright(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/db.ts": DB,
        "playwright.config.ts": "// The server uses a throwaway database.\nexport default {};\n",
        "tests/a.test.ts": WIPE,
        "tests/b.spec.ts": WIPE,
    }

    assert _found(config, clock, files) == ["tests/a.test.ts"]


def test_syntax_newer_than_the_grammar(config: RunConfig, clock: Iterator[datetime]) -> None:
    newer = (
        'vi.mock("node:fs", async (get) => ({ ...(await get<typeof import("node:fs")>()) }));\n'
        "async function a() {\n  await using file = await open();\n  cache.delete(file);\n}\n"
    )
    files = {"src/db.ts": DB, "tests/a.test.ts": newer, "tests/b.test.ts": newer + WIPE}

    report = _run(config, clock, files)
    assert _reported(report) == ["tests/b.test.ts"]
    assert len(report.findings) == 1


def test_a_migration_run_backwards(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/one.ts": DB
        + "export class One { async down() { await pool.query(`DROP TABLE a`); } }",
        "tests/a.test.ts": 'import { One } from "../src/one";\nawait new One().down();\n',
    }

    assert _found(config, clock, files) == []


def test_a_setup_file_that_empties_tables(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/db.ts": DB,
        "vitest.config.ts": 'export default { test: { globalSetup: "./vitest/global.ts" } };\n',
        "vitest/global.ts": WIPE,
    }

    assert _found(config, clock, files) == ["vitest/global.ts"]


def test_files_with_errors(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/db.ts": DB,
        "tests/a.test.ts": WIPE + "\nconst = ;\n",
        "tests/b.test.ts": 'pool.query("TRUNCATE orders" ((( {{{\n',
        "tests/c.test.ts": "const = ;\n",
        "tests/large.test.ts": "//" + "x" * 1_000_001,
    }

    report = _run(config, clock, files)
    assert _reported(report) == ["tests/a.test.ts"]
    [unread] = [f for f in report.findings if f.rule_id == "test-files-unreadable"]
    assert [place.path for place in unread.locations] == ["tests/b.test.ts", "tests/large.test.ts"]


@pytest.mark.parametrize(
    "source",
    [
        # Names that are exported under names that start with their own.
        "export function a() {}\nexport { "
        + ", ".join(f'a as "a.b{i}"' for i in range(60))
        + " };\n",
        # Constants that hold each other.
        'import { Pool } from "pg";\n'
        + "".join(
            f"const a{n} = {{ {', '.join(f'k{i}: a{n + 1}' for i in range(40))} }};\n"
            for n in range(8)
        )
        + "new Pool(a0);\n",
        "import" + " " * 200_000 + "x;\ndb" + " " * 200_000 + "x;\n",
    ],
)
def test_small_files_that_grow(source: str, config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/db.ts": DB,
        "tests/a.test.ts": source + WIPE,
        "package.json": '\\"' * 100_000,
        "prisma/schema.prisma": "datasource a{" * 50_000,
        f"jest{'-' * 80}.test.txt.ts/a.ts": "",
        f"jest{'-' * 80}!.ts": "",
    }

    started = time.perf_counter()
    assert _found(config, clock, files) == ["tests/a.test.ts"]
    assert time.perf_counter() - started < 15


def test_generated_code_is_passed_over(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "src/db.ts": DB,
        "dist/tests/a.test.js": WIPE,
        "tests/a.d.ts": WIPE,
        "tests/a.min.js": WIPE,
    }

    assert _run(config, clock, files).findings == []
