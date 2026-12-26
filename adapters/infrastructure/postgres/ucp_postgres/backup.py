"""Logical backups of the production profile's PostgreSQL schemas with pg_dump (custom format, one consistent
snapshot for all schemas) and restores with pg_restore into an empty database."""
from __future__ import annotations

import re
import shutil
import subprocess

_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _tool(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise FileNotFoundError(f"{name} is not installed (PostgreSQL client tools)")
    return path


def dump(dsn: str, schemas: list[str], path: str) -> None:
    for s in schemas:
        if not _IDENT.match(s):
            raise ValueError(f"bad schema name {s}")
    cmd = [_tool("pg_dump"), "--format=custom", "--no-owner", "--no-privileges", f"--file={path}"]
    cmd += [f"--schema={s}" for s in schemas] + [dsn]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"pg_dump failed: {r.stderr.strip()[:500]}")


def create_database(admin_dsn: str, name: str) -> str:
    """Creates an empty database next to the one in admin_dsn and returns its DSN (restore drills)."""
    import psycopg
    if not _IDENT.match(name):
        raise ValueError("bad database name")
    with psycopg.connect(admin_dsn, autocommit=True) as c:
        c.execute(f"CREATE DATABASE {name}")
    return re.sub(r"dbname=\S+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else re.sub(r"/[^/?]*(\?|$)", f"/{name}\\1", admin_dsn, 1)


def drop_database(admin_dsn: str, name: str) -> None:
    import psycopg
    if not _IDENT.match(name):
        raise ValueError("bad database name")
    with psycopg.connect(admin_dsn, autocommit=True) as c:
        c.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")


def restore(dsn: str, path: str) -> None:
    r = subprocess.run([_tool("pg_restore"), "--no-owner", "--no-privileges", "--exit-on-error", f"--dbname={dsn}", path],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"pg_restore failed: {r.stderr.strip()[:500]}")
