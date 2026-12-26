"""Consistent copies of the SQLite profile's databases, taken with SQLite's online backup API (safe while the
server runs: each database is copied as of one transaction)."""
from __future__ import annotations

import glob
import os
import shutil
import sqlite3


def snapshot(data_dir: str, out_dir: str) -> list[tuple[str, str]]:
    files = sorted(glob.glob(os.path.join(data_dir, "*.db")))
    if not files:
        raise FileNotFoundError(f"no SQLite databases in {data_dir}")
    os.makedirs(out_dir, exist_ok=True)
    out = []
    for f in files:
        name = os.path.basename(f)
        dst = os.path.join(out_dir, name)
        src_c, dst_c = sqlite3.connect(f), sqlite3.connect(dst)
        try:
            src_c.backup(dst_c)
        finally:
            dst_c.close()
            src_c.close()
        out.append((name, dst))
    return out


def restore(files: list[tuple[str, str]], data_dir: str, force: bool = False) -> None:
    os.makedirs(data_dir, exist_ok=True)
    if glob.glob(os.path.join(data_dir, "*.db")) and not force:
        raise FileExistsError(f"{data_dir} already holds databases; restore into an empty directory")
    for name, path in files:
        if os.path.basename(name) != name or not name.endswith(".db"):
            raise ValueError(f"unexpected file in backup: {name}")
        shutil.copyfile(path, os.path.join(data_dir, name))
        c = sqlite3.connect(os.path.join(data_dir, name))
        try:
            if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError(f"{name} failed SQLite's integrity check")
        finally:
            c.close()
