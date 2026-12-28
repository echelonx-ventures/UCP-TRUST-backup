"""People from a spreadsheet (CSV). Reading the file changes nothing: it returns the rows in an order in which every manager
comes before their team, with a plain reason for each row that cannot be used. The caller then adds them in small batches, so
a large file does not keep one request waiting, and a repeated batch skips whoever is already there."""
from __future__ import annotations

import csv
import io

from ..core.errors import InvalidRequest, NotFound
from ..tenancy.signup import clean_email, clean_name

MAX_ROWS, BATCH = 2000, 10
COLUMNS = {"name": ("name", "full name", "display name", "employee name"), "email": ("email", "e-mail", "work email", "email address"),
           "department": ("department", "team", "dept"), "manager": ("manager", "manager email", "manager's email"), "title": ("title", "job title", "position"),
           "employee_no": ("employee number", "employee no", "employee id", "employee_no"), "employment_type": ("employment type", "type", "employment_type")}
FIRST, LAST = ("first name", "given name", "firstname"), ("last name", "surname", "family name", "lastname")
TYPES = ("EMPLOYEE", "CONTRACTOR", "INTERN")


def clean_row(r: dict) -> dict:
    """One person; raises InvalidRequest with the reason."""
    get = lambda k: " ".join(str(r.get(k) or "").split())                  # noqa: E731
    out = {"name": clean_name(get("name"), "the name"), "email": clean_email(get("email"), "the email"), "department": get("department"), "title": get("title"),
           "manager": clean_email(get("manager"), "the manager's email") if get("manager") else "", "employee_no": get("employee_no"),
           "employment_type": (get("employment_type") or "EMPLOYEE").upper()}
    if not 1 <= len(out["department"]) <= 80:
        raise InvalidRequest("the department is missing or longer than 80 characters")
    if len(out["title"]) > 120 or len(out["employee_no"]) > 64:
        raise InvalidRequest("the title or employee number is too long")
    if out["employment_type"] not in TYPES:
        raise InvalidRequest(f"the employment type must be {', '.join(TYPES).lower()} or empty")
    if out["manager"] == out["email"]:
        raise InvalidRequest("nobody can be their own manager")
    return out


def read(text: str, exists) -> dict:
    """exists(email) -> bool"""
    text = text.lstrip("\ufeff")
    head = text.split("\n", 1)[0]
    delimiter = max((",", ";", "\t"), key=head.count)
    try:
        rows = list(csv.reader(io.StringIO(text), delimiter=delimiter, strict=True))
    except csv.Error as e:
        raise InvalidRequest(f"this is not a readable CSV file: {e}") from None
    if len(rows) < 2:
        raise InvalidRequest("the file needs a first line with column names and at least one person")
    names = [" ".join(c.replace("_", " ").split()).casefold() for c in rows[0]]
    where = {k: next((i for i, n in enumerate(names) if n in (a.replace("_", " ") for a in v)), None) for k, v in COLUMNS.items()}
    first, last = (next((i for i, n in enumerate(names) if n in x), None) for x in (FIRST, LAST))
    missing = [k for k in ("name", "email", "department") if where[k] is None and not (k == "name" and first is not None and last is not None)]
    if missing:
        raise InvalidRequest(f"the first line has no column called {' or '.join(missing)}")
    used = {i for i in (*where.values(), first, last) if i is not None}
    people, problems, there, seen, numbers = {}, [], [], {}, {}
    n = 0
    for line, cells in enumerate(rows[1:], 2):
        if not any(c.strip() for c in cells):
            continue
        n += 1
        if n > MAX_ROWS:
            raise InvalidRequest(f"a file can have up to {MAX_ROWS} people; split it")
        at = lambda i: cells[i] if i is not None and i < len(cells) else ""          # noqa: E731, B023
        r = {k: at(i) for k, i in where.items()}
        r["name"] = r["name"] or f"{at(first)} {at(last)}"
        try:
            r = clean_row(r)
            if r["email"] in seen:
                raise InvalidRequest(f"the same email as in line {seen[r['email']]}")
            if r["employee_no"] and r["employee_no"] in numbers:
                raise InvalidRequest(f"the same employee number as in line {numbers[r['employee_no']]}")
        except InvalidRequest as e:
            problems.append({"line": line, "email": " ".join(at(where["email"]).split())[:254], "problem": e.message})
            continue
        seen[r["email"]] = line
        if r["employee_no"]:
            numbers[r["employee_no"]] = line
        if exists(r["email"]):
            there.append(r["email"])
        else:
            people[r["email"]] = {**r, "line": line}
    order, waiting = [], dict(people)
    done = set()
    while waiting:
        ready = [e for e, r in waiting.items() if not r["manager"] or r["manager"] in done or (r["manager"] not in people and exists(r["manager"]))]
        if not ready:
            for e, r in waiting.items():
                why = "their manager is neither in the file nor here yet" if r["manager"] not in people else "their manager cannot be added, or the managers form a circle"
                problems.append({"line": r["line"], "email": e, "problem": why})
            break
        for e in ready:
            order.append(waiting.pop(e))
            done.add(e)
    return {"people": order, "already_here": there, "problems": sorted(problems, key=lambda p: p["line"]), "batch": BATCH,
            "ignored_columns": [c for i, c in enumerate(rows[0]) if i not in used and c.strip()]}


def resolver(identity, call):
    def find(email: str) -> str | None:
        try:
            return identity.resolve(call, "EMAIL", email)
        except NotFound:
            return None
    return find
