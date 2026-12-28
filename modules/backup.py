"""Backup, verification, restore and restore drills for UCP-TRUST deployments.

  UCP_BACKUP_KEY=<64 hex> python3 modules/backup.py create  --profile sqlite --data ./data --out ./backups/2026-10-05
  UCP_BACKUP_KEY=<64 hex> python3 modules/backup.py create  --profile production --out ./backups/2026-10-05 [--include-softhsm]
  UCP_BACKUP_KEY=<64 hex> python3 modules/backup.py verify  --in ./backups/2026-10-05
  UCP_BACKUP_KEY=<64 hex> python3 modules/backup.py restore --in ./backups/2026-10-05 --data ./restored      (sqlite)
  UCP_BACKUP_KEY=<64 hex> python3 modules/backup.py restore --in ./backups/2026-10-05 --pg-dsn <empty database DSN>
  UCP_BACKUP_KEY=<64 hex> python3 modules/backup.py drill   --in ./backups/2026-10-05

  ... create --keep 14 --report    keep the last 14 backups next to this one; copy to the off-site storage set up in the operator console,
                                   and show the result there
  ... drill --offsite              the same check, on the latest off-site copy
  ... fetch --out DIR [--name N]   the latest (or named) off-site copy. Where there is no database left to read the settings from, set
                                   UCP_OFFSITE_ENDPOINT, _REGION, _BUCKET, _FOLDER, _ACCESS_KEY and _SECRET_KEY

`drill` restores into a scratch location (a temporary directory, or a new temporary database), starts the platform
on it and checks every tenant: the evidence chain and its seals verify, and the principals can be read. Run it on a
schedule; an untested backup is not a backup.

What is not in a backup, and why:
- Event streams (Redis): a transport. Events are re-derived from the restored aggregates' outbox and evidence.
- Keys in a hardware HSM: they never leave it. Use the HSM vendor's key backup (wrapped-key export or cluster
  replication). For the development SoftHSM token, --include-softhsm adds the token directory (it is encrypted under
  the token's PINs and again under the backup key).
- The SQLite profile's keys.db is included but sealed under UCP_MASTER_KEY, which must be escrowed separately.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import shutil
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ucp  # noqa: E402,F401
from ucp.app import paths  # noqa: E402,F401
from ucp_contracts import ContractError  # noqa: E402
from ucp.app.container import VERSION  # noqa: E402
from ucp.ops import archive, offsite  # noqa: E402


def _key_from_env() -> bytes:
    try:
        key = bytes.fromhex(os.environ.get("UCP_BACKUP_KEY", ""))
    except ValueError:
        key = b""
    if len(key) != 32:
        sys.exit("set UCP_BACKUP_KEY to 64 hex characters (32 random bytes), kept apart from UCP_MASTER_KEY and the backups")
    return key


def create(profile: str, out_dir: str, key: bytes, data_dir: str | None = None, dsn: str | None = None, schema: str | None = None,
           softhsm_dir: str | None = None) -> dict:
    if os.path.exists(out_dir) and os.listdir(out_dir):
        raise archive.BackupError(f"{out_dir} is not empty")
    os.makedirs(out_dir, exist_ok=True)
    work = tempfile.mkdtemp(prefix="ucp-backup-")
    try:
        if profile == "sqlite":
            from ucp_sqlite.backup import snapshot
            plain = snapshot(data_dir, work)
            source = {"data_dir": os.path.abspath(data_dir)}
        elif profile == "production":
            from ucp_postgres.backup import dump
            schema = schema or os.environ.get("UCP_PG_SCHEMA", "ucp")
            path = os.path.join(work, "postgres.dump")
            dump(dsn, [schema, schema + "_kms"], path)
            plain = [("postgres.dump", path)]
            source = {"schemas": [schema, schema + "_kms"]}
        else:
            raise archive.BackupError("profile must be sqlite or production (memory holds nothing to back up)")
        if softhsm_dir:
            tpath = os.path.join(work, "softhsm-tokens.tar")
            with tarfile.open(tpath, "w") as t:
                t.add(softhsm_dir, arcname="tokens")
            plain.append(("softhsm-tokens.tar", tpath))
        files = [archive.encrypt_file(key, p, os.path.join(out_dir, n + ".enc"), n) for n, p in plain]
        return archive.write_manifest(key, out_dir, {"profile": profile, "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                                                     "ucp_version": VERSION, "source": source, "files": files})
    finally:
        shutil.rmtree(work, ignore_errors=True)


def verify(in_dir: str, key: bytes) -> dict:
    scratch = tempfile.mkdtemp(prefix="ucp-verify-")
    try:
        return archive.verify(key, in_dir, scratch)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def restore(in_dir: str, key: bytes, data_dir: str | None = None, dsn: str | None = None) -> dict:
    scratch = tempfile.mkdtemp(prefix="ucp-restore-")
    try:
        m = archive.verify(key, in_dir, scratch)                      # everything is authenticated before anything is written
        names = [(e["name"], os.path.join(scratch, e["name"])) for e in m["files"]]
        if m["profile"] == "sqlite":
            from ucp_sqlite.backup import restore as sqlite_restore
            sqlite_restore([n for n in names if n[0].endswith(".db")], data_dir)
        else:
            from ucp_postgres.backup import restore as pg_restore
            pg_restore(dsn, dict(names)["postgres.dump"])
        return m
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def check(profile: str, data_dir: str | None = None, dsn: str | None = None, master_key: bytes | None = None) -> dict:
    """Starts the platform on restored state and verifies every tenant."""
    from ucp.app.container import Container
    from ucp.core.store import system_call
    env = dict(os.environ)
    try:
        if dsn:
            os.environ["UCP_PG_DSN"] = dsn
            url = os.environ.get("UCP_REDIS_URL", "")                  # keep drill traffic off the live event streams
            if url:
                os.environ["UCP_REDIS_URL"] = url.rsplit("/", 1)[0] + "/15" if url.rsplit("/", 1)[-1].isdigit() else url + "/15"
        c = Container(profile=profile, data_dir=data_dir, master_key=master_key)
        report = {"tenants": [], "ok": True}
        for sov in ("eu", "us", "in"):
            for t in c.tenancy.list_tenants(sov):
                ctx = c.ctx_for(t["tenant"])
                ev = c.evidence.verify(ctx)
                n = len(c.aggregates.query(ctx, "principal", "state", "ACTIVE"))
                c.identity.search(system_call(ctx, "drill"), "", 5)
                report["tenants"].append({"tenant": t["tenant"], "name": t["name"], "evidence_records": ev["records"], "evidence_ok": ev["ok"],
                                          "seals": ev["seals"], "active_principals": n})
                report["ok"] = report["ok"] and ev["ok"]
        report["ready"] = c.readiness()["ready"]
        report["ok"] = report["ok"] and report["ready"] and bool(report["tenants"])
        return report
    finally:
        os.environ.clear()
        os.environ.update(env)


def drill(in_dir: str, key: bytes, master_key: bytes | None = None) -> dict:
    m = archive.read_manifest(key, in_dir)
    if m["profile"] == "sqlite":
        d = tempfile.mkdtemp(prefix="ucp-drill-")
        try:
            restore(in_dir, key, data_dir=d)
            return {"manifest": m, **check("sqlite", data_dir=d, master_key=master_key)}
        finally:
            shutil.rmtree(d, ignore_errors=True)
    from ucp_postgres.backup import create_database, drop_database
    name = f"ucp_drill_{os.urandom(4).hex()}"
    admin = os.environ["UCP_PG_DSN"]
    dsn = create_database(admin, name)
    try:
        restore(in_dir, key, dsn=dsn)
        return {"manifest": m, **check("production", dsn=dsn)}
    finally:
        drop_database(admin, name)


def prune(out_dir: str, keep: int) -> list[str]:
    """Deletes the oldest backups next to out_dir. Only directories that this program named by their time and finished count."""
    parent = os.path.dirname(os.path.abspath(out_dir))
    mine = sorted(n for n in os.listdir(parent) if re.fullmatch(r"\d{8}T\d{6}Z", n) and os.path.isfile(os.path.join(parent, n, "manifest.json")))
    old = mine[:-keep] if keep > 0 else []
    for n in old:
        shutil.rmtree(os.path.join(parent, n))
    return old


def _platform(profile: str, data_dir: str | None):
    from ucp.app.container import Container
    return Container(profile=profile, data_dir=data_dir)


def _storage(c=None):
    from ucp.app import channel
    values = channel.storage_from_env(os.environ)
    if values and c is None:
        return channel.storage(values, os.environ.get("UCP_DEV_LOOPBACK_TARGETS") == "1")
    s = (c or _platform(os.environ.get("UCP_PROFILE", "production"), os.environ.get("UCP_DATA_DIR"))).backup_storage()
    if s is None:
        raise archive.BackupError("no off-site storage is set up")
    return s


def report(a, key, hsm) -> dict:
    """create, then the off-site copy, and the outcome where the operator sees it."""
    c = _platform(a.profile, a.data)
    try:
        m = create(a.profile, a.out, key, a.data, os.environ.get("UCP_PG_DSN"), None, hsm)
        s = c.backup_storage()
        if s:
            offsite.upload(s, a.out)
        offsite.record(c, "backup", True, offsite=bool(s), bytes=sum(f["size"] for f in m["files"]))
        return m
    except Exception as e:
        offsite.record(c, "backup", False, problem=str(e)[:300] if isinstance(e, (archive.BackupError, ContractError)) else type(e).__name__)
        raise


def main():
    ap = argparse.ArgumentParser(description="UCP-TRUST backup and restore")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--profile", choices=["sqlite", "production"], required=True)
    c.add_argument("--data", help="sqlite data directory")
    c.add_argument("--out", required=True)
    c.add_argument("--keep", type=int, default=0, help="afterwards delete all but this many backups in the same directory")
    c.add_argument("--report", action="store_true", help="copy off-site and record the outcome in the platform")
    c.add_argument("--include-softhsm", action="store_true", help="add the development SoftHSM token directory")
    for name in ("verify", "drill"):
        p = sub.add_parser(name)
        p.add_argument("--in", dest="in_dir", required=name == "verify")
    p.add_argument("--offsite", action="store_true", help="test the latest off-site copy instead of --in")
    p.add_argument("--report", action="store_true", help="record the outcome in the platform")
    f = sub.add_parser("fetch")
    f.add_argument("--out", required=True)
    f.add_argument("--name")
    r = sub.add_parser("restore")
    r.add_argument("--in", dest="in_dir", required=True)
    r.add_argument("--data", help="empty directory for a sqlite restore")
    r.add_argument("--pg-dsn", help="empty database for a production restore")
    a = ap.parse_args()
    key = _key_from_env()
    mk = bytes.fromhex(os.environ["UCP_MASTER_KEY"]) if os.environ.get("UCP_MASTER_KEY") else None
    try:
        if a.cmd == "create":
            hsm = None
            if a.include_softhsm:
                conf = os.environ.get("SOFTHSM2_CONF", "")
                hsm = next((ln.split("=", 1)[1].strip() for ln in open(conf) if ln.startswith("directories.tokendir")), None) if conf else None
                if not hsm:
                    sys.exit("--include-softhsm needs SOFTHSM2_CONF with directories.tokendir")
            m = report(a, key, hsm) if a.report else create(a.profile, a.out, key, a.data, os.environ.get("UCP_PG_DSN"), None, hsm)
            for n in prune(a.out, a.keep):
                print(f"deleted the old backup {n}")
            print(f"backup written: {len(m['files'])} file(s), {sum(f['size'] for f in m['files'])} bytes")
        elif a.cmd == "verify":
            m = verify(a.in_dir, key)
            print(f"backup verified: {m['profile']} from {m['created_at']}, {len(m['files'])} file(s)")
        elif a.cmd == "restore":
            restore(a.in_dir, key, a.data, a.pg_dsn)
            print("restored")
        elif a.cmd == "fetch":
            print(f"downloaded {offsite.download(_storage(), a.name, a.out)}; now verify or restore it")
        else:
            if bool(a.in_dir) == a.offsite:
                sys.exit("drill needs either --in or --offsite")
            c = _platform(os.environ.get("UCP_PROFILE", "production"), os.environ.get("UCP_DATA_DIR")) if a.report else None
            scratch = tempfile.mkdtemp(prefix="ucp-offsite-") if a.offsite else None
            try:
                if a.offsite:
                    offsite.download(_storage(c), None, scratch)
                rep = drill(scratch or a.in_dir, key, mk)
                if c:
                    offsite.record(c, "drill", rep["ok"], **({} if rep["ok"] else {"problem": "the restored data did not pass its checks"}))
            except Exception as e:
                if c:
                    offsite.record(c, "drill", False, problem=str(e)[:300] if isinstance(e, (archive.BackupError, ContractError)) else type(e).__name__)
                raise
            finally:
                if scratch:
                    shutil.rmtree(scratch, ignore_errors=True)
            for t in rep["tenants"]:
                print(f"  {t['name']}: evidence {t['evidence_records']} records ({'ok' if t['evidence_ok'] else 'BROKEN'}), "
                      f"{t['active_principals']} active principals")
            print("drill passed" if rep["ok"] else "DRILL FAILED")
            sys.exit(0 if rep["ok"] else 1)
    except (archive.BackupError, ContractError) as e:
        sys.exit(f"backup error: {e}")


if __name__ == "__main__":
    main()
