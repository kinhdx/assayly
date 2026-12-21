# Fixtures for py-sql-built-from-strings. Every name here is invented.
import sqlite3

import pandas as pd
import sqlalchemy
from psycopg import sql
from psycopg.sql import SQL, Identifier
from sqlalchemy import select, text


def by_fstring(conn: sqlite3.Connection, user_id: str) -> None:
    cur = conn.cursor()
    # ruleid: py-sql-built-from-strings
    cur.execute(f"SELECT * FROM orders WHERE user_id = {user_id}")


COLUMNS = "id, total"


def constant_columns_and_a_parameter(cur, customer):
    # ok: py-sql-built-from-strings
    cur.execute(f"SELECT {COLUMNS} FROM invoices WHERE customer = ?", (customer,))


def constant_columns_and_a_value(cur, customer):
    # ruleid: py-sql-built-from-strings
    cur.execute(f"SELECT {COLUMNS} FROM invoices WHERE customer = '{customer}'")


def private_lower_case_name(cur, _customer):
    # ruleid: py-sql-built-from-strings
    cur.execute(f"SELECT * FROM invoices WHERE customer = '{_customer}'")


def constant_indexed_by_a_value(cur, choice):
    # ruleid: py-sql-built-from-strings
    cur.execute(f"SELECT {COLUMNS[choice]} FROM invoices")


def constant_and_an_operation(cur, suffix):
    # ruleid: py-sql-built-from-strings
    cur.execute(f"SELECT * FROM {COLUMNS + suffix}")


def class_attribute(cur):
    # ruleid: py-sql-built-from-strings
    cur.execute(f"SELECT * FROM {Settings.table}")


def table_from_an_attribute(cur, settings):
    # ruleid: py-sql-built-from-strings
    cur.execute(f"SELECT * FROM {settings.TABLE}")


def by_percent(cur, name):
    # ruleid: py-sql-built-from-strings
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)


def by_format(cur, table):
    # ruleid: py-sql-built-from-strings
    cur.executemany("INSERT INTO {} VALUES (?)".format(table), [(1,), (2,)])


def by_concatenation(cur, status):
    # ruleid: py-sql-built-from-strings
    cur.execute("SELECT * FROM jobs WHERE status = '" + status + "'")


def through_a_variable(cur, region):
    query = f"DELETE FROM stock WHERE region = '{region}'"
    # ruleid: py-sql-built-from-strings
    cur.execute(query)


def value_added_piece_by_piece(cur, city):
    query = "SELECT * FROM shops WHERE 1 = 1"
    if city:
        query += " AND city = '" + city + "'"
    # ruleid: py-sql-built-from-strings
    cur.execute(query)


def variable_concatenated(cur, clause):
    query = "SELECT * FROM shops WHERE "
    query += clause
    # ruleid: py-sql-built-from-strings
    cur.execute(query)


def template_in_a_variable(cur, user, name):
    template = "SELECT * FROM users WHERE id = {}"
    # ruleid: py-sql-built-from-strings
    cur.execute(template.format(user))
    old_style = "SELECT * FROM users WHERE name = '%s'"
    # ruleid: py-sql-built-from-strings
    cur.execute(old_style % name)


def pandas_keywords(engine, name):
    # ruleid: py-sql-built-from-strings
    pd.read_sql(sql=f"SELECT * FROM users WHERE name = '{name}'", con=engine)
    # ruleid: py-sql-built-from-strings
    pd.read_sql_query(con=engine, sql="SELECT * FROM users WHERE name = '" + name + "'")


def sqlalchemy_text(engine, day):
    with engine.connect() as conn:
        # ruleid: py-sql-built-from-strings
        conn.execute(text(f"SELECT * FROM visits WHERE day = '{day}'"))
        # ruleid: py-sql-built-from-strings
        conn.exec_driver_sql("SELECT count(*) FROM visits WHERE day = '%s'" % day)


def pandas_read(engine, team):
    # ruleid: py-sql-built-from-strings
    return pd.read_sql(f"SELECT * FROM scores WHERE team = '{team}'", engine)


def module_text(engine, kind):
    # ruleid: py-sql-built-from-strings
    return sqlalchemy.text("SELECT * FROM items WHERE kind = '" + kind + "'")


def parameterised(cur, user_id, name):
    # ok: py-sql-built-from-strings
    cur.execute("SELECT * FROM orders WHERE user_id = ?", (user_id,))
    # ok: py-sql-built-from-strings
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    # ok: py-sql-built-from-strings
    cur.execute("SELECT * FROM users WHERE name = %(name)s", {"name": name})


def constant_text(cur, engine):
    # ok: py-sql-built-from-strings
    cur.execute("SELECT 1")
    query = "SELECT * FROM orders " + "WHERE paid"
    # ok: py-sql-built-from-strings
    cur.execute(query)
    # ok: py-sql-built-from-strings
    cur.execute("SELECT * FROM orders " + "WHERE paid " + "AND shipped")
    # ok: py-sql-built-from-strings
    cur.execute("SELECT * FROM orders".format())
    with engine.connect() as conn:
        # ok: py-sql-built-from-strings
        conn.execute(text("SELECT * FROM visits WHERE day = :day"), {"day": "2026-01-01"})


def placeholders_added_piece_by_piece(cur, city, active):
    query = "SELECT * FROM shops WHERE 1 = 1"
    params = []
    if city:
        query += " AND city = ?"
        params.append(city)
    if active:
        query = query + " AND active = ?"
        params.append(active)
    # ok: py-sql-built-from-strings
    cur.execute(query, params)


def composed_with_psycopg(cur, table, column):
    # ok: py-sql-built-from-strings
    cur.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))
    # ok: py-sql-built-from-strings
    cur.execute(SQL("SELECT * FROM {}").format(Identifier(table)))
    # ok: py-sql-built-from-strings
    cur.execute(sql.SQL("SELECT * FROM ") + sql.Identifier(table))
    query = sql.SQL("SELECT * FROM orders ORDER BY ")
    query += sql.Identifier(column)
    # ok: py-sql-built-from-strings
    cur.execute(query)


def psycopg_template_in_a_variable(cur, table):
    template = sql.SQL("SELECT * FROM {}")
    # ok: py-sql-built-from-strings
    cur.execute(template.format(sql.Identifier(table)))


def sqlalchemy_core_values(engine, users, first, last):
    with engine.connect() as conn:
        # ok: py-sql-built-from-strings
        conn.execute(users.insert().values(name=f"{first} {last}"))
        # ok: py-sql-built-from-strings
        conn.execute(select(users.c.name + " suffix"))


def bound_parameters(engine, first, last):
    stmt = text("SELECT * FROM people WHERE full_name = :name").bindparams(name=f"{first} {last}")
    with engine.connect() as conn:
        # ok: py-sql-built-from-strings
        conn.execute(stmt)


def bound_parameters_on_built_text(engine, table, day):
    # ruleid: py-sql-built-from-strings
    stmt = text(f"SELECT * FROM {table} WHERE day = :day").bindparams(day=day)
    with engine.connect() as conn:
        conn.execute(stmt)  # reported once, where the text is built


def sqlalchemy_expressions(engine, users, offset, step):
    with engine.connect() as conn:
        # ok: py-sql-built-from-strings
        conn.execute(select(users.c.age + offset))
        # ok: py-sql-built-from-strings
        conn.execute(select(users.c.id % step))
        page = 0
        page += offset
        # ok: py-sql-built-from-strings
        conn.execute(select(users).offset(page))


def formatting_not_sent_to_a_database(log, user_id):
    message = f"user {user_id} logged in"
    # ok: py-sql-built-from-strings
    log.info(message)
