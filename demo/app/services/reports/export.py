"""Invoice exports, read from the reporting database."""

import sqlite3


def invoices_for(conn: sqlite3.Connection, customer: str) -> list[tuple]:
    query = f"SELECT id, total FROM invoices WHERE customer = '{customer}'"
    return conn.execute(query).fetchall()
