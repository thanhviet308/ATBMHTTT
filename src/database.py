"""SQL Server connections and session-local tables for independent experiments."""
import os
from pathlib import Path
import re

import pyodbc

ROOT = Path(__file__).resolve().parents[1]


def connect():
    connection_string = os.environ.get("DT010_SQL_CONNECTION")
    if not connection_string:
        config = ROOT / ".local/sql.env"
        if not config.exists():
            raise RuntimeError("Run python scripts/setup_sqlserver.py or set DT010_SQL_CONNECTION.")
        password = dict(line.split("=", 1) for line in config.read_text().splitlines())["DT010_PASSWORD"]
        connection_string = (
            "DRIVER={ODBC Driver 18 for SQL Server};SERVER=127.0.0.1,14330;"
            f"DATABASE=DT010;UID=dt010_app;PWD={password};Encrypt=yes;TrustServerCertificate=yes;"
        )
    return pyodbc.connect(connection_string, timeout=8)


def create_temp_tables(conn):
    # SQL Server scopes #tables to this connection and does not enforce FKs on them.
    schema = (ROOT / "sql/schema.sql").read_text(encoding="utf-8")
    schema = re.sub(r"^IF OBJECT_ID.*$", "", schema, flags=re.M)
    schema = schema.replace(" REFERENCES dbo.users(user_id)", "")
    conn.execute(schema.replace("dbo.", "#"))
    conn.commit()
