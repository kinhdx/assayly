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


SQLITE = "create_engine(url, connect_args={'check_same_thread': False})"


@pytest.mark.parametrize(
    ("engine", "reported"),
    [
        (f"engine = {SQLITE}", False),
        (f"engine = {SQLITE}\nwith engine.connect() as conn:\n    pass", False),
        ("engine = create_engine(f'sqlite:///{path}')", False),
        ("engine = create_engine(url=f'sqlite:///{path}')", False),
        (f"def engine():\n    yield {SQLITE}\ndef test_b(engine):\n    engine.connect()", False),
        (
            f"engine = {SQLITE}\nfrom shop.db import connect\n"
            "app.dependency_overrides[connect] = local\napp.dependency_overrides.pop(connect)",
            False,
        ),
        (f"engine: Engine = {SQLITE}\nengine.connect()", False),
        (f"conn = {SQLITE}.connect()", False),
        (
            f"engine = {SQLITE}\nfrom shop.db import connect\n"
            "app.dependency_overrides = {connect: local}",
            False,
        ),
        # One that can be a server, next to it.
        (f"local = {SQLITE}\nfrom shop import db\nengine = db.engine", True),
        (f"local = {SQLITE}\nfrom shop.db import engine", True),
        (f"local = {SQLITE}\nfrom shop import db\nengine = db.engine\nwipe(db.engine)", True),
        (f"local = {SQLITE}\nserver = pick(url)\nserver.connect()", True),
        (f"engine = {SQLITE} if lite else create_engine(url)", True),
        (f"engine = {SQLITE}\nimport psycopg\nconn = psycopg.connect(url)", True),
        (f"engine = {SQLITE}\nfrom shop.db import connect\nconn = connect()", True),
        # The option is chosen at run time.
        ("engine = create_engine(url, connect_args=lite if x else {})", True),
        ("engine = create_engine(url, connect_args={'connect_timeout': 5})", True),
    ],
)
def test_engines_that_can_only_be_sqlite(
    config: RunConfig, clock: Iterator[datetime], engine: str, reported: bool
) -> None:
    head = "import os\nfrom sqlalchemy import create_engine\nurl = os.environ['DATABASE_URL']\n"
    drop = "Base.metadata.drop_all(engine)\n"
    in_test = {"shop/db.py": APP_DB, "tests/test_a.py": f"{head}{engine}\n{drop}"}
    assert bool(_reported(_run(config, clock, in_test))) is reported


@pytest.mark.parametrize(
    ("call", "reported"),
    [
        ("wipe()", True),
        ("wipe(engine)", False),
        ("wipe(session)", False),
        ("wipe(session_id)", True),
    ],
)
def test_a_called_function_next_to_a_sqlite_engine(
    config: RunConfig, clock: Iterator[datetime], call: str, reported: bool
) -> None:
    files = {
        "shop/db.py": APP_DB,
        "shop/reset.py": "from shop.db import connect\ndef wipe(conn=None):\n"
        "    (conn or connect()).execute('TRUNCATE orders')\n",
        "tests/test_a.py": "from sqlalchemy import create_engine\n"
        f"from shop.reset import wipe\nengine = {SQLITE}\n{call}\n",
    }
    assert bool(_reported(_run(config, clock, files))) is reported


def test_a_server_connection_given_to_a_file_with_a_sqlite_engine(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "shop/reset.py": f"from sqlalchemy import create_engine\nlocal = {SQLITE}\n"
        "def wipe(conn):\n    conn.execute('TRUNCATE orders')\n",
        "tests/test_a.py": "import os, psycopg\nfrom shop.reset import wipe\n"
        "conn = psycopg.connect(os.environ['DATABASE_URL'])\nwipe(conn)\n",
    }

    assert _reported(_run(config, clock, files))


def test_an_application_whose_engine_can_only_be_sqlite(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "shop/db.py": "import os\nfrom sqlalchemy import create_engine\n"
        f"url = os.environ['DATABASE_URL']\nengine = {SQLITE}\n",
        "tests/test_a.py": "from shop.db import engine\nBase.metadata.drop_all(engine)\n",
    }

    assert _run(config, clock, files).findings == []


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


@pytest.mark.parametrize(
    ("setup", "reported"),
    [
        ("os.environ['DATABASE_URL'] = os.environ.get('DATABASE_URL', 'postgres://x/t')", True),
        ("os.environ['DATABASE_URL'] = os.getenv('DATABASE_URL') or 'postgres://x/t'", True),
        ("os.environ.setdefault('DATABASE_URL', 'postgres://x/t')", True),
        ("if 'DATABASE_URL' not in os.environ:\n    os.environ['DATABASE_URL'] = 'x'", True),
        ("if not os.getenv('DATABASE_URL'):\n    os.environ['DATABASE_URL'] = 'x'", True),
        ("if os.getenv('DATABASE_URL') is None:\n    os.environ['DATABASE_URL'] = 'x'", True),
        ("monkeypatch.setenv('DATABASE_URL', os.getenv('DATABASE_URL', 'x'))", True),
        # Falls back to the ordinary one.
        ("os.environ['DATABASE_URL'] = os.getenv('TEST_DB_URL', os.getenv('DATABASE_URL'))", True),
        ("os.environ['DATABASE_URL'] = os.getenv('TEST_DB_URL') or 'postgres://x/t'", False),
        # The value that was there is replaced.
        ("os.environ['DATABASE_URL'] = os.getenv('DATABASE_URL') and 'postgres://x/t'", False),
        ("os.environ['DATABASE_URL'] = os.getenv('CI') and os.environ['DATABASE_URL']", True),
        # Another database on the same server.
        ("os.environ['DATABASE_URL'] = os.environ['DATABASE_URL'] + '_test'", False),
        ("if 'CI' not in os.environ:\n    os.environ['DATABASE_URL'] = 'x'", False),
    ],
)
def test_a_variable_set_only_when_it_is_missing(
    config: RunConfig, clock: Iterator[datetime], setup: str, reported: bool
) -> None:
    test = f"import os\n{setup}\nfrom shop import db\nconn = db.connect()\n{DROP}"
    report = _run(config, clock, {"shop/db.py": APP_DB, "tests/test_a.py": test})

    assert bool(_reported(report)) is reported


RESET = """
from shop.db import connect

def wipe():
    connect().execute("TRUNCATE orders")

def seed():
    wipe()

def seed_in_transaction():
    in_transaction(wipe)

def count():
    return connect().execute("SELECT count(*) FROM orders")

class Orders:
    def _clear(self, conn):
        conn.execute("DELETE FROM orders")

    def reload(self, conn):
        self._clear(conn)
"""


def test_a_call_to_a_function_that_empties_tables(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    test = "from shop.reset import wipe\n\ndef test_x():\n    wipe()\n"
    files = {"shop/db.py": APP_DB, "shop/reset.py": RESET, "tests/test_a.py": test}

    [finding] = _run(config, clock, files).findings
    assert finding.status is FindingStatus.NEEDS_REVIEW
    assert [(x.path, x.start_line) for x in finding.locations] == [("tests/test_a.py", 4)]
    assert "calls wipe() in shop/reset.py, which runs TRUNCATE" in finding.message
    assert "shop/db.py" in finding.message


@pytest.mark.parametrize(
    ("call", "reported"),
    [
        ("from shop import reset\nreset.wipe()", True),
        ("import shop.reset\nshop.reset.wipe()", True),
        ("from shop.reset import wipe as w\nw()", True),
        # Through another function or method of the same file.
        ("from shop.reset import seed\nseed()", True),
        (
            "from shop.db import connect\nfrom shop.reset import Orders\n"
            "Orders().reload(connect())",
            True,
        ),
        ("from shop.reset import seed_in_transaction\nseed_in_transaction()", True),
        ("from shop.reset import count\ncount()", False),
        ("from shop.reset import wipe", False),
        # The function is replaced, or gets a stand-in.
        ("from shop import reset\nmonkeypatch.setattr(reset, 'wipe', x)\nreset.wipe()", False),
        ("from shop.reset import Orders\nOrders().reload(FakeConnection())", False),
        (
            "from unittest.mock import MagicMock\nfrom shop.reset import Orders\nc = MagicMock()\n"
            "Orders().reload(c)",
            False,
        ),
        (
            "from shop.reset import Orders\nclass Connection:\n    pass\n"
            "Orders().reload(Connection())",
            False,
        ),
        (
            "from shop.reset import Orders\nclass Connection:\n    pass\nc = Connection()\n"
            "Orders().reload(conn=c)",
            False,
        ),
        # A test database, or changes that do not stay.
        ("from shop.reset import Orders\nOrders().reload(test_db)", False),
        ("from shop.reset import wipe\nurl = database('shop_test')\nwipe()", False),
        ("from shop.reset import wipe\nwipe()\nconn.rollback()", False),
        (
            "from shop.reset import wipe\nconn.execute(f'CREATE SCHEMA {name}')\nwipe()",
            False,
        ),
        (
            "from shop.reset import Orders\nwith c.transaction(force_rollback=True):\n"
            "    Orders().reload(c)",
            False,
        ),
        (
            "from shop.reset import Orders\nwith c.transaction(force_rollback=False):\n"
            "    Orders().reload(c)",
            True,
        ),
        # Expected to stop before it connects.
        ("from shop.reset import wipe\nwith pytest.raises(ValueError):\n    wipe()", False),
        ("from shop.reset import Orders\ndef test_x(mocker):\n    Orders().reload(c)", False),
        (
            "import sqlite3\nfrom shop.reset import Orders\nc = sqlite3.connect(':memory:')\n"
            "Orders().reload(c)",
            False,
        ),
        ("import os\nos.environ['DATABASE_URL'] = 'x'\nfrom shop.reset import wipe\nwipe()", False),
    ],
)
def test_calls_that_are_followed(
    config: RunConfig, clock: Iterator[datetime], call: str, reported: bool
) -> None:
    files = {"shop/db.py": APP_DB, "shop/reset.py": RESET, "tests/test_a.py": call + "\n"}

    assert bool(_reported(_run(config, clock, files))) is reported


@pytest.mark.parametrize(
    ("url", "statement", "reported"),
    [
        ("os.environ['DATABASE_URL']", "'TRUNCATE a'", True),
        ("os.environ['DATABASE_URL']", "f'TRUNCATE {table}'", True),
        ("os.environ['DATABASE_URL']", "'DROP TABLE a'", True),
        ("os.environ['DATABASE_URL']", r"'\nDELETE\nFROM a'", True),
        ("os.environ['DATABASE_URL']", "f'DROP TABLE {partition}'", False),
        ("os.environ['DATABASE_URL']", "'DROP TABLE %s' % partition", False),
        ("os.environ['DATABASE_URL']", "'DROP VIEW a'", False),
        ("os.environ['DATABASE_URL']", "'TRUNCATE tmp_a'", False),
        ("os.environ['TEST_DATABASE_URL']", "'TRUNCATE a'", False),
        ("'postgres://localhost/a'", "'TRUNCATE a'", False),
    ],
)
def test_what_a_followed_function_does(
    config: RunConfig, clock: Iterator[datetime], url: str, statement: str, reported: bool
) -> None:
    body = f"psycopg.connect({url}).execute({statement})"
    files = {
        "shop/db.py": APP_DB,
        "shop/reset.py": f"import os, psycopg\ndef wipe():\n    {body}\n",
        "tests/test_a.py": "from shop import db\nfrom shop.reset import wipe\nwipe()\n",
    }

    assert bool(_reported(_run(config, clock, files))) is reported


def test_a_function_with_a_test_setting_next_to_an_ordinary_connection(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "shop/reset.py": "import os, psycopg\ndef wipe():\n"
        "    psycopg.connect(os.environ['TEST_DATABASE_URL']).execute('TRUNCATE orders')\n",
        "tests/test_a.py": CONNECT + "from shop.reset import wipe\nwipe()\n",
    }

    assert _run(config, clock, files).findings == []


@pytest.mark.parametrize(
    ("use", "reported"),
    [
        ("return clear", False),
        ("pass", False),
        ("clear()", True),
        ("in_transaction(clear)", True),
    ],
)
def test_a_function_defined_inside_the_called_one(
    config: RunConfig, clock: Iterator[datetime], use: str, reported: bool
) -> None:
    files = {
        "shop/db.py": APP_DB,
        "shop/reset.py": "from shop.db import connect\ndef wipe():\n    def clear():\n"
        f"        connect().execute('TRUNCATE orders')\n    {use}\n",
        "tests/test_a.py": "from shop.reset import wipe\nwipe()\n",
    }

    assert bool(_reported(_run(config, clock, files))) is reported


def test_a_function_that_hides_one_of_the_same_name(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "shop/db.py": APP_DB,
        "shop/reset.py": "from shop.db import connect\n"
        "def clear():\n    connect().execute('TRUNCATE orders')\n"
        "def count():\n    def clear():\n        connect().execute('SELECT 1')\n    clear()\n",
        "tests/test_a.py": "from shop.reset import count\ncount()\n",
    }

    assert _run(config, clock, files).findings == []


def test_a_call_next_to_a_statement_whose_connection_is_not_seen(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "shop/db.py": APP_DB.replace("def connect", "def get_db"),
        "shop/reset.py": "from shop.db import get_db\ndef wipe():\n"
        "    get_db().execute('TRUNCATE orders')\n",
        "tests/test_a.py": "from shop.reset import wipe\n"
        "cursor.execute('DROP VIEW summary')\nwipe()\n",
    }

    [finding] = _run(config, clock, files).findings
    assert [x.start_line for x in finding.locations] == [3]
    assert "calls wipe()" in finding.message


def test_a_helper_among_the_tests_is_reported_itself(
    config: RunConfig, clock: Iterator[datetime]
) -> None:
    files = {
        "tests/tools.py": CONNECT + "def wipe():\n    " + DROP,
        "tests/test_a.py": "from tests.tools import wipe\nwipe()\n",
    }

    assert _reported(_run(config, clock, files)) == ["tests/tools.py"]


@pytest.mark.parametrize(
    ("conftest", "test"),
    [
        # A pool of the test, given to the application's loader of sample data.
        ("", CONNECT + "from shop.seed import seed\nseed(conn)\n"),
        # The loader connects by itself.
        ("", "from shop.seed import reseed\nreseed(reset=True)\n"),
        # A test database only when the variable is missing, wiped in the setup itself.
        (
            "import os\nos.environ['DATABASE_URL'] = os.getenv('DATABASE_URL') or 'pg://x/shop_test'\n",
            "from shop import db\nconn = db.connect()\n" + DROP,
        ),
        # Both: the default and a function of the application.
        (
            "import os\nos.environ['DB_HOST'] = os.environ.get('DB_HOST', '10.0.0.1')\n"
            "os.environ.setdefault('DB_NAME', 'shop_test')\n",
            "from shop.seed import reseed\nreseed()\n",
        ),
        (
            "import os\nos.environ['DB_NAME'] = os.environ.get('DB_NAME', 'shop_test')\n",
            "from shop.seed import reseed\nreseed()\n",
        ),
    ],
)
def test_shapes_seen_in_real_projects(
    config: RunConfig, clock: Iterator[datetime], conftest: str, test: str
) -> None:
    seed = (
        "from shop.db import connect\n"
        "def seed(conn):\n    conn.execute('DELETE FROM orders')\n"
        "def reseed(reset=False):\n    connect().execute('TRUNCATE orders')\n"
    )
    files = {
        "shop/db.py": APP_DB,
        "shop/seed.py": seed,
        "tests/conftest.py": conftest,
        "tests/test_a.py": test,
    }

    assert _reported(_run(config, clock, files)) == ["tests/test_a.py"]
