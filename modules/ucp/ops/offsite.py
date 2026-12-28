"""Off-site copies of the encrypted backup archives, and what the operator is told about backups.

A copy is one folder per backup. Its manifest is uploaded last, so a folder without one is an interrupted upload and is never
used for a restore. Archives are encrypted and signed before they leave (archive.py): the storage provider cannot read or
change them unnoticed."""
from __future__ import annotations

import os

from ..core.store import system_call
from . import archive
from .platform_settings import PLATFORM

MANIFEST = "manifest.json"


def upload(storage, folder: str) -> str:
    name = os.path.basename(os.path.normpath(folder))
    files = sorted(os.listdir(folder), key=lambda f: (f == MANIFEST, f))
    if MANIFEST not in files:
        raise archive.BackupError(f"{folder} is not a finished backup")
    for f in files:
        storage.put(f"{name}/{f}", os.path.join(folder, f))
    return name


def available(storage) -> list[str]:
    return sorted(n[: -len(MANIFEST) - 1] for n in storage.names() if n.endswith("/" + MANIFEST) and n.count("/") == 1)


def download(storage, name: str | None, out: str) -> str:
    """The named backup, or the latest one, into an empty directory."""
    there = available(storage)
    if not there or (name and name not in there):
        raise archive.BackupError("there is no such off-site backup" if name else "there is no off-site backup")
    name = name or there[-1]
    if os.path.isdir(out) and os.listdir(out):
        raise archive.BackupError(f"{out} is not empty")
    os.makedirs(out, exist_ok=True)
    for n in storage.names(name + "/"):
        f = n[len(name) + 1:]
        if not f or "/" in f or f.startswith("."):
            raise archive.BackupError(f"unexpected file {n}")
        storage.get(n, os.path.join(out, f))
    return name


def record(c, what: str, ok: bool, **more) -> None:
    """what: backup | drill. Shown in the operator console and in the metrics, which can raise an alert."""
    now = c.clock.now()
    c.settings.put(system_call(PLATFORM, "backup"), f"{what}-status", {**((c.settings.get(f"{what}-status") or {}) if not ok else {}), "last": now, "ok": ok, **({"last_good": now} if ok else {}), **more})


def status(c) -> dict:
    return {w: c.settings.get(f"{w}-status") for w in ("backup", "drill")}
