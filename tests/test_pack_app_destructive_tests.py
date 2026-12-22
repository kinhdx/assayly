"""app.test-isolation: tests that destroy data through settings the environment shares."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest

from assayly.config import RunConfig
from assayly.models import FindingStatus, Report, Severity
from assayly.packs.app.destructive_tests import TestIsolationCheck
from conftest import FakeRunner, run_checks

RULE = "destructive-test-on-shared-settings"
# The application's own connection, with its settings from the environment.
APP_DB = """
import os
import psycopg

def connect():
    return psycopg.connect(os.environ["DATABASE_URL"])
"""
CONNECT = "import os, psycopg\nconn = psycopg.connect(os.environ['DATABASE_URL'])\n"
DROP = "conn.execute('DROP TABLE orders')\n"


def _run(config: RunConfig, clock: Iterator[datetime], files: dict[str, str]) -> Report:
    for rel, text in files.items():
        path = Path(config.target) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return run_checks(config, clock, FakeRunner(), TestIsolationCheck())


def _reported(report: Report) -> list[str]:
    return [f.locations[0].path for f in report.findings if f.rule_id == RULE]


def test_a_test_that_drops_tables_through_the_apps_connection(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    test = "from shop import db\n\ndef test_x():\n    db.connect().execute('TRUNCATE orders')\n"
    report = _run(config, clock, {"src/shop/db.py": APP_DB, "tests/test_orders.py": test})

    [finding] = report.findings
    assert (finding.rule_id, finding.severity) == (RULE, Severity.MEDIUM)
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert (finding.locations[0].path, finding.locations[0].start_line) == (
        "tests/test_orders.py",
        4,
    )
    assert "TRUNCATE" in finding.message
    assert "src/shop/db.py" in finding.message


@pytest.mark.parametrize(
    "statement",
    [
        "conn.execute('DROP TABLE orders')",
        "conn.execute('select 1; drop schema sales cascade')",
        "conn.execute(f'DROP TABLE IF EXISTS sales.{table}')",
        "conn.execute('TRUNCATE TABLE ' + table)",
        "conn.execute('TRUNCATE TABLE %s' % table)",
        "conn.execute('DROP VIEW {}'.format(view))",
        "conn.execute(text('DELETE FROM orders'))",
        "conn.execute(\"CREATE USER 'reader'\")",
        "Base.metadata.drop_all(conn)",
        "db.drop_all()",
        "conn.execute(statement=text('DROP TABLE orders'))",
        "conn.execute('-- start clean\\nDROP TABLE orders')",
        "conn.execute('/* a; b */ DROP TABLE orders')",
        # The schema may have been there before.
        "conn.execute('CREATE SCHEMA IF NOT EXISTS sales; DROP SCHEMA sales')",
        # The WHERE is not the statement's own.
        "conn.execute(\"DELETE FROM orders RETURNING 'where'\")",
        "conn.execute('DELETE FROM orders RETURNING $$where$$')",
        "conn.execute('DELETE FROM orders RETURNING (SELECT 1 FROM t WHERE a = 1)')",
        # Accounts belong to the server.
        "conn.execute('CREATE SCHEMA scratch; DROP ROLE \"scratch.admin\"')",
        # A schema is not the table of the same name.
        "conn.execute('CREATE SCHEMA orders'); conn.execute('DROP TABLE orders')",
        # One of the tables is not a temporary one.
        "conn.execute('TRUNCATE TABLE tmp_orders, orders')",
        # A name built at run time says nothing about another one.
        "conn.execute(f'CREATE DATABASE {a}'); conn.execute(f'DROP TABLE {b}')",
    ],
)
def test_destructive_statements(
    config: RunConfig, clock: Iterator[datetime], statement: str
) -> None:
    report = _run(config, clock, {"tests/test_a.py": CONNECT + statement + "\n"})

    assert _reported(report) == ["tests/test_a.py"]


@pytest.mark.parametrize(
    "statement",
    [
        "conn.execute('SELECT 1')",
        "conn.execute('DELETE FROM orders WHERE id = 1')",
        "conn.execute('DELETE FROM orders USING (SELECT 1) x WHERE id = 1')",
        "conn.execute('DROP TABLE tmp_orders')",
        "conn.execute('DROP DATABASE test_shop')",
        "conn.execute('TRUNCATE TABLE tmp_orders, tmp_items')",
        "cache.drop_all()",
        "conn.execute(\"SELECT '; DROP TABLE orders'\")",
        "conn.execute('SELECT 1 -- ; DROP TABLE orders')",
        "conn.execute('SELECT $q$; DROP TABLE orders$q$')",
        "conn.execute('CREATE DATABASE scratch'); conn.execute('DROP DATABASE scratch')",
        "conn.execute('CREATE DATABASE scratch'); conn.execute('TRUNCATE `scratch`.`orders`')",
        "conn.execute(f'CREATE SCHEMA {name}'); conn.execute(f'DROP SCHEMA {name}')",
        "print('DROP TABLE orders')",
        "# conn.execute('DROP TABLE orders')",
    ],
)
def test_statements_that_leave_shared_data_alone(
    config: RunConfig, clock: Iterator[datetime], statement: str
) -> None:
    assert _run(config, clock, {"tests/test_a.py": CONNECT + statement + "\n"}).findings == []


@pytest.mark.parametrize(
    "setup",
    [
        # A setting of its own.
        "import os, psycopg\nconn = psycopg.connect(os.environ['TEST_DATABASE_URL'])\n",
        # A target written in the test.
        "import psycopg\nconn = psycopg.connect('postgresql://localhost/shop')\n",
        "import os, psycopg\n"
        "conn = psycopg.connect(host='localhost', password=os.environ['DB_PASSWORD'])\n",
        "import sqlite3\nconn = sqlite3.connect(':memory:')\n",
        "import os\nimport sqlite3 as db\nconn = db.connect(os.environ['DATABASE'])\n",
        "import os\nfrom sqlite3 import connect as lite\nconn = lite(os.environ['DATABASE'])\n",
        "import os\nfrom sqlite3 import connect\nconn = connect(os.environ['DATABASE'])\n",
        # A throwaway server.
        "from testcontainers.postgres import PostgresContainer\n" + CONNECT,
        # A guard.
        CONNECT + "assert os.environ['DB_HOST'] in ('localhost', '127.0.0.1')\n",
        CONNECT + "LOCAL = {'localhost', '::1'}\nassert os.environ['DB_HOST'] in LOCAL\n",
        CONNECT + "if os.environ['APP_ENV'] != 'test':\n    raise SystemExit\n",
        CONNECT + "assert conn.info.dbname.endswith('_test')\n",
        # The test sets the variable.
        "import os\nos.environ['DATABASE_URL'] = 'postgresql://db/x'\n" + CONNECT,
        "def f(monkeypatch):\n    monkeypatch.setenv('DATABASE_URL', 'x')\n" + CONNECT,
        # The driver is replaced.
        "def f(monkeypatch):\n    monkeypatch.setattr(psycopg, 'connect', fake)\n" + CONNECT,
        "import psycopg\nconn = psycopg.connect('host=localhost dbname=shop')\n",
        "import os, psycopg\n"
        "conn = psycopg.connect(host='db.internal', dbname=os.environ['DATABASE'])\n",
        # Not a database.
        "import os\nconn = client(os.environ['API_URL'])\n",
    ],
)
def test_isolated_targets(config: RunConfig, clock: Iterator[datetime], setup: str) -> None:
    assert _run(config, clock, {"tests/test_a.py": setup + DROP}).findings == []


@pytest.mark.parametrize(
    ("patch", "reported"),
    [
        ("mock.patch('shop.db.connect')", False),
        ("monkeypatch.setattr(db, 'connect', fake)", False),
        ("mock.patch.object(db, 'connect')", False),
        ("mock.patch('shop.db.psycopg.connect')", False),
        ("mock.patch('shop.mail.send')", True),
        ("mock.patch('shop.db.timeout', 1)", True),
    ],
)
def test_a_patched_connection(
    config: RunConfig, clock: Iterator[datetime], patch: str, reported: bool
) -> None:
    test = f"from shop import db\n{patch}\nconn = db.connect()\n{DROP}"
    report = _run(config, clock, {"shop/db.py": APP_DB, "tests/test_a.py": test})

    assert bool(_reported(report)) is reported


def test_settings_read_by_a_module_the_connection_imports(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "app/settings.py": "class Settings(BaseSettings):\n    database_url: str\n",
        "app/db.py": "from .settings import Settings\nengine = create_engine(Settings().url)\n",
        "tests/test_a.py": "from app.db import engine\nBase.metadata.drop_all(engine)\n",
    }

    assert _reported(_run(config, clock, files)) == ["tests/test_a.py"]


@pytest.mark.parametrize(
    ("url", "reported"),
    [
        ("os.environ['TEST_DATABASE_URL']", False),
        # Falls back to the shared one.
        ("os.environ.get('TEST_DATABASE_URL') or os.environ['DATABASE_URL']", True),
    ],
)
def test_a_variable_for_tests_in_an_imported_module(
    config: RunConfig, clock: Iterator[datetime], url: str, reported: bool
) -> None:
    module = f"import os, psycopg\ndef connect():\n    return psycopg.connect({url})\n"
    test = "from shop import db\nconn = db.connect()\n" + DROP
    report = _run(config, clock, {"shop/db.py": module, "tests/test_a.py": test})

    assert bool(_reported(report)) is reported


def test_a_url_fixture_in_conftest(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {
        "tests/conftest.py": "import os\ndef url():\n    return os.environ['DATABASE_URL']\n",
        "tests/test_a.py": "import psycopg\ndef test_x(url):\n"
        "    psycopg.connect(url).execute('TRUNCATE orders')\n",
    }

    assert _reported(_run(config, clock, files)) == ["tests/test_a.py"]


def test_an_imported_module_on_sqlite(config: RunConfig, clock: Iterator[datetime]) -> None:
    module = "import os, sqlite3\ndef connect():\n    return sqlite3.connect(os.environ['DB'])\n"
    test = "from shop import db\nconn = db.connect()\n" + DROP

    assert _run(config, clock, {"shop/db.py": module, "tests/test_a.py": test}).findings == []


@pytest.mark.parametrize(
    "setup",
    [
        "import os, psycopg\nconn = psycopg.connect(host=os.environ['PGHOST'])\n",
        "import os\nfrom psycopg import connect as pg\nconn = pg(os.environ['DATABASE_URL'])\n",
        # SQLite is used too, for something else.
        "import sqlite3\ncache = sqlite3.connect(':memory:')\n" + CONNECT,
    ],
)
def test_other_shared_connections(config: RunConfig, clock: Iterator[datetime], setup: str) -> None:
    assert _reported(_run(config, clock, {"tests/test_a.py": setup + DROP})) == ["tests/test_a.py"]


def test_only_the_target_of_a_connection_makes_it_local(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    test = (
        "import os, psycopg\n"
        "conn = psycopg.connect(host=os.environ['DB_HOST'], password='localhost')\n" + DROP
    )

    assert _reported(_run(config, clock, {"shop/tests.py": test})) == ["shop/tests.py"]


def test_the_conftest_above_a_test_can_isolate_it(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "shop/db.py": APP_DB,
        "tests/conftest.py": "import os\nos.environ['DATABASE_URL'] = 'sqlite://'\n",
        "tests/unit/test_a.py": "from shop import db\nconn = db.connect()\n" + DROP,
        "checks/test_b.py": "from shop import db\nconn = db.connect()\n" + DROP,
    }

    assert _reported(_run(config, clock, files)) == ["checks/test_b.py"]


def test_only_test_code_is_read(config: RunConfig, clock: Iterator[datetime]) -> None:
    files = {"scripts/reset.py": CONNECT + DROP, "node_modules/x/tests/test_a.py": CONNECT + DROP}

    assert _run(config, clock, files).findings == []


def test_a_file_that_cannot_be_parsed_is_said(config: RunConfig, clock: Iterator[datetime]) -> None:
    [finding] = _run(config, clock, {"tests/test_a.py": "def broken(:\n"}).findings

    assert (finding.rule_id, finding.severity) == ("test-files-unreadable", Severity.INFO)
