"""Shared fixtures for the report service's tests, which are still to be written."""

import os

import psycopg
import pytest


@pytest.fixture
def reports_db():
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
        conn.execute("TRUNCATE TABLE reports, invoices")
        yield conn
