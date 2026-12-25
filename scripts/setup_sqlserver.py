"""Provision the isolated DT010 SQL Server Developer container and lab login."""
import os
from pathlib import Path
import secrets
import subprocess
import time

import pyodbc

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / ".local"
ENV = LOCAL / "sql.env"
DRIVER = "ODBC Driver 18 for SQL Server"


def connection(database, user, password):
    return (f"DRIVER={{{DRIVER}}};SERVER=127.0.0.1,14330;DATABASE={database};"
            f"UID={user};PWD={password};Encrypt=yes;TrustServerCertificate=yes;")


def main():
    if DRIVER not in pyodbc.drivers():
        raise SystemExit(f"Install {DRIVER} first.")
    LOCAL.mkdir(mode=0o700, exist_ok=True)
    if not ENV.exists():
        with open(ENV, "x", encoding="ascii", opener=lambda p, f: os.open(p, f, 0o600)) as f:
            for key in ("MSSQL_SA_PASSWORD", "DT010_PASSWORD"):
                f.write(f"{key}=Aa9!{secrets.token_hex(24)}\n")
    config = dict(line.split("=", 1) for line in ENV.read_text().splitlines())
    env = dict(os.environ, MSSQL_SA_PASSWORD=config["MSSQL_SA_PASSWORD"])
    subprocess.run(["docker", "compose", "--env-file", str(ENV), "up", "-d", "sqlserver"],
                   check=True, cwd=ROOT, env=env)
    for _ in range(40):
        try:
            admin = pyodbc.connect(connection("master", "sa", config["MSSQL_SA_PASSWORD"]),
                                   autocommit=True, timeout=3)
            break
        except pyodbc.Error:
            time.sleep(2)
    else:
        raise SystemExit("SQL Server did not start. Check Docker and .local/sql.env.")
    try:
        admin.execute("IF DB_ID(N'DT010') IS NULL CREATE DATABASE DT010")
        admin.execute("""
            IF SUSER_ID(N'dt010_app') IS NULL
            BEGIN
                DECLARE @pwd sysname = ?;
                DECLARE @sql nvarchar(500) = N'CREATE LOGIN dt010_app WITH PASSWORD='
                    + QUOTENAME(@pwd, '''') + N', DEFAULT_DATABASE=DT010';
                EXEC (@sql);
            END
        """, config["DT010_PASSWORD"])
        admin.execute("USE DT010")
        admin.execute((ROOT / "sql/schema.sql").read_text(encoding="utf-8"))
        admin.execute("""
            IF USER_ID(N'dt010_app') IS NULL CREATE USER dt010_app FOR LOGIN dt010_app;
            GRANT SELECT, INSERT, UPDATE ON dbo.users TO dt010_app;
            GRANT SELECT, INSERT, UPDATE ON dbo.backup_codes TO dt010_app;
            GRANT SELECT, INSERT ON dbo.used_totp_tokens TO dt010_app;
            GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.ip_rate_limits TO dt010_app;
            GRANT SELECT, INSERT ON dbo.audit_logs TO dt010_app;
        """)
    finally:
        admin.close()
    app = pyodbc.connect(connection("DT010", "dt010_app", config["DT010_PASSWORD"]), timeout=5)
    print("DT010 ready:", app.execute("SELECT @@VERSION").fetchval().splitlines()[0])
    app.close()


if __name__ == "__main__":
    main()
