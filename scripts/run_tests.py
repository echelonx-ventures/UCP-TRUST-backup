"""Runs the test files of modules/tests, each in a process of its own, several at a time.

  python3 scripts/run_tests.py                          # everything except the browser tests
  python3 scripts/run_tests.py test_accounts test_sso   # only these
  UCP_PROFILE=production python3 scripts/run_tests.py   # against the configured PostgreSQL, Redis and key module

--jobs N        files at the same time (default: processors)
--no-skips      a skipped test counts as a failure: for places where everything needed is installed
--except NAME   leave a file out (repeatable)

Tests that measure time, or cut every database connection on purpose, run alone at the end. Exit status 0 only if every file ran at least one test and all passed.
"""
import argparse
import concurrent.futures
import glob
import os
import re
import subprocess
import sys
import time

MODULES = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "modules"))
ALONE = ("test_chaos", "test_load", "test_scale")
BROWSER = "test_console_browser"
LIMIT_S = 600


def run(name: str) -> dict:
    env, t0 = dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), time.time()
    if env.get("UCP_PROFILE") in ("production", "alt"):          # stores of its own, so files cannot disturb each other
        env["UCP_PG_SCHEMA"] = env["UCP_MYSQL_SCHEMA"] = f"t_{os.getpid()}_{name[5:]}"[:50]
    try:
        r = subprocess.run([sys.executable, "-W", "ignore::ResourceWarning", "-m", "unittest", "-v", f"tests.{name}"], cwd=MODULES, env=env, capture_output=True, text=True, timeout=LIMIT_S)
        out, code = r.stdout + r.stderr, r.returncode
    except subprocess.TimeoutExpired as e:
        out, code = "".join(x.decode(errors="replace") if isinstance(x, bytes) else x or "" for x in (e.stdout, e.stderr)) + f"\nstopped after {LIMIT_S} s", 1
    ran = re.search(r"^Ran (\d+) test", out, re.M)
    return {"name": name, "ok": code == 0 and bool(ran) and int(ran.group(1)) > 0, "ran": int(ran.group(1)) if ran else 0, "s": time.time() - t0, "out": out,
            "skips": re.findall(r"^(.*) \.\.\. skipped (.*)$", out, re.M)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    ap.add_argument("--no-skips", action="store_true")
    ap.add_argument("--except", dest="leave_out", action="append", default=[])
    a = ap.parse_args()
    names = a.files or [os.path.basename(p)[:-3] for p in sorted(glob.glob(os.path.join(MODULES, "tests", "test_*.py")))
                        if os.path.basename(p)[:-3] != BROWSER]
    names = [n for n in names if n not in a.leave_out]
    bad = []

    def report(r: dict) -> None:
        ok = r["ok"] and not (a.no_skips and r["skips"])
        print(f"{'ok  ' if ok else 'FAIL'}  {r['name']:26} {r['ran']:3} tests {r['s']:6.1f} s", flush=True)
        for what, why in r["skips"]:
            print(f"      skipped: {what} ({why})")
        if not ok:
            bad.append(r)
    with concurrent.futures.ThreadPoolExecutor(max(1, a.jobs)) as pool:
        for f in concurrent.futures.as_completed([pool.submit(run, n) for n in names if n not in ALONE]):
            report(f.result())
    for n in names:
        if n in ALONE:
            report(run(n))
    for r in bad:
        print(f"\n===== {r['name']} =====\n{r['out'][-12000:]}")
    print(f"\n{len(names) - len(bad)} of {len(names)} files passed" + (f"; failed: {', '.join(r['name'] for r in bad)}" if bad else ""))
    return 1 if bad or not names else 0


if __name__ == "__main__":
    sys.exit(main())
