"""Reproduce the report's Linux benchmark on the lab Docker network."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from setup_sqlserver import ENV, ROOT

IMAGE = "mcr.microsoft.com/mssql/server:2022-latest"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check ODBC and the dataset without a full run")
    args = parser.parse_args()
    if not ENV.is_file():
        parser.error("Run scripts/setup_sqlserver.py first")
    config = dict(line.split("=", 1) for line in ENV.read_text().splitlines())
    connection = (
        "DRIVER={ODBC Driver 18 for SQL Server};SERVER=sqlserver,1433;"
        f"DATABASE=DT010;UID=dt010_app;PWD={config['DT010_PASSWORD']};"
        "Encrypt=yes;TrustServerCertificate=yes"
    )
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        # The SQL Server 2022 image also provides Ubuntu's Python 3.10 and Driver 18.
        subprocess.run([
            sys.executable, "-m", "pip", "install", "--no-compile", "--only-binary=:all:",
            "--python-version", "310", "--platform", "manylinux2014_x86_64",
            "--target", str(work / "deps"), "numpy==2.2.6", "pyodbc==5.3.0",
        ], check=True)
        data = work / "data"
        data.mkdir()
        for item in (ROOT / "data").glob("*.json"):
            shutil.copyfile(item, data / item.name)
        output = ROOT / "results" / "sqlserver"
        output.mkdir(parents=True, exist_ok=True)
        command = [
            "docker", "run", "--rm", "--network", "dt010-lab_default",
            "-e", "DT010_SQL_CONNECTION", "-e", "OPENBLAS_NUM_THREADS=1",
            "-e", "PYTHONPATH=/deps:/lab", "-w", "/lab",
            "-v", f"{work / 'deps'}:/deps:ro", "-v", f"{data}:/lab/data:ro",
            "-v", f"{output}:/lab/results/sqlserver",
        ]
        for folder in ("scripts", "sql", "src"):
            command.extend(["-v", f"{ROOT / folder}:/lab/{folder}:ro"])
        command.extend(["--entrypoint", "/usr/bin/python3", IMAGE, "-B"])
        if args.check:
            command.extend(["-c", (
                "from scripts.run_experiments import AuthService, verify_manifest_integrity; "
                "print(verify_manifest_integrity()); "
                "s=AuthService(temporary=True); "
                "print(s.execute('SELECT @@VERSION').fetchval()); s.close()"
            )])
        else:
            command.append("scripts/run_experiments.py")
        subprocess.run(command, env=dict(os.environ, DT010_SQL_CONNECTION=connection), check=True)


if __name__ == "__main__":
    main()
