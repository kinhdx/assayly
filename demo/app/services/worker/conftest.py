"""Shared fixtures for the worker's tests: a database of its own, and only a local one."""

import os
from urllib.parse import urlsplit

import psycopg
import pytest


@pytest.fixture
def worker_db():
    url = os.environ["TEST_DATABASE_URL"]
    if urlsplit(url).hostname not in ("localhost", "127.0.0.1", "::1"):
        pytest.exit("TEST_DATABASE_URL must name a local server")
    with psycopg.connect(url) as conn:
        conn.execute("TRUNCATE TABLE jobs")
        yield conn
