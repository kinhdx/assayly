"""Report history: the customer is passed as a query parameter, never written into the SQL."""

import sqlite3

COLUMNS = "id, title, created_at"


def history_for(conn: sqlite3.Connection, customer: str) -> list[tuple]:
    query = f"SELECT {COLUMNS} FROM reports WHERE customer = ? ORDER BY created_at DESC"
    return conn.execute(query, (customer,)).fetchall()
