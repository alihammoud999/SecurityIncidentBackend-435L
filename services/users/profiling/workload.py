"""A fixed, repeatable workload on the Users service, used by every profiling script.

It builds a Users-only app on a temporary database (never ``security_system.db``),
adds ``USER_COUNT`` accounts, then sends the same requests every time through the
real routes (Flask test client, so no network noise):

=====================  =======  ===========================================
Group                  Calls    Request
=====================  =======  ===========================================
list_users             20       GET /users                       (admin)
get_user               400      GET /users/<username>            (auditor)
update_user            150      PUT /users/<id>                  (admin)
register               5        POST /users/register             (scrypt hash)
login                  5        POST /users/login                (scrypt check)
=====================  =======  ===========================================

Run it alone to see the time of each group::

    python profiling/workload.py
"""

import os
import platform
import random
import sys
import tempfile
import time
from contextlib import contextmanager

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app                                     # noqa: E402
from common.auth import create_token, hash_password            # noqa: E402
from config import TestConfig                                   # noqa: E402
from database import get_db, utc_now                            # noqa: E402
from seed import SEED_PASSWORD, seed_users                      # noqa: E402

USER_COUNT = 2000
CALLS = {"list_users": 20, "get_user": 400, "update_user": 150, "register": 5, "login": 5}
PASSWORD = "Str0ng!Pass"
DEPARTMENTS = ("Finance", "HR", "IT Security", "Operations", "Sales", "Legal")
ROLES = ("employee", "employee", "employee", "analyst", "auditor")


@contextmanager
def users_app():
    """Yield ``(app, client, headers)`` for a Users-only app on a fresh, filled temporary database."""
    with tempfile.TemporaryDirectory() as folder:
        app = create_app(TestConfig, services=["users"], DATABASE=os.path.join(folder, "profile.db"),
                         LOGIN_RATE_LIMIT_ENABLED=0)   # the workload logs in many times from one address
        with app.app_context():
            seed_users()
            _add_users(USER_COUNT)
            accounts = {row["username"]: dict(row) for row in get_db().execute(
                "SELECT * FROM users WHERE username IN ('admin', 'auditor')")}
            headers = {name: {"Authorization": f"Bearer {create_token(user)}"} for name, user in accounts.items()}
        yield app, app.test_client(), headers
        # Release the database file before the folder is deleted (Windows keeps open files locked).
        with app.app_context():
            get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")


def _add_users(count):
    """Insert ``count`` accounts directly (setup, not measured; one password hash shared by all)."""
    password_hash = hash_password(PASSWORD)
    rows = [(f"Profile User {n}", f"puser{n:05d}", f"puser{n:05d}@example.com", password_hash,
             DEPARTMENTS[n % len(DEPARTMENTS)], ROLES[n % len(ROLES)], "Active", utc_now())
            for n in range(count)]
    db = get_db()
    db.executemany("INSERT INTO users (full_name, username, email, password_hash, department, role,"
                   " account_status, created_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
    db.commit()


def run(client, headers, check=True):
    """Send the whole workload once. Returns ``{group: seconds}``."""
    rng = random.Random(435)            # same "random" choices on every run
    timings = {}

    def timed(group, requests):
        start = time.perf_counter()
        for method, path, kwargs, expected in requests:
            response = client.open(path, method=method, **kwargs)
            if check and response.status_code != expected:
                raise AssertionError(f"{method} {path} -> {response.status_code}: {response.get_json()}")
        timings[group] = time.perf_counter() - start

    admin, auditor = headers["admin"], headers["auditor"]
    timed("list_users", [("GET", "/users", {"headers": admin}, 200)] * CALLS["list_users"])
    timed("get_user", [("GET", f"/users/puser{rng.randrange(USER_COUNT):05d}", {"headers": auditor}, 200)
                       for _ in range(CALLS["get_user"])])
    timed("update_user", [("PUT", f"/users/{rng.randrange(5, USER_COUNT)}",
                           {"headers": admin, "json": {"department": rng.choice(DEPARTMENTS)}}, 200)
                          for _ in range(CALLS["update_user"])])
    suffix = rng.randrange(10 ** 9)
    timed("register", [("POST", "/users/register", {"json": {
        "full_name": "New Person", "username": f"new{suffix}x{n}", "email": f"new{suffix}x{n}@example.com",
        "password": PASSWORD, "department": "Finance", "role": "employee"}}, 201)
        for n in range(CALLS["register"])])
    timed("login", [("POST", "/users/login", {"json": {"username": "admin", "password": SEED_PASSWORD}}, 200)]
          * CALLS["login"])
    return timings


def format_timings(timings, title="Wall time per group"):
    lines = [title, f"{platform.system()} {platform.release()}, Python {platform.python_version()}", "-" * len(title)]
    for group, seconds in timings.items():
        lines.append(f"{group:<12} {CALLS[group]:>4} calls  {seconds * 1000:9.1f} ms total"
                     f"  {seconds * 1000 / CALLS[group]:8.3f} ms per call")
    lines.append(f"{'TOTAL':<12} {sum(CALLS.values()):>4} calls  {sum(timings.values()) * 1000:9.1f} ms total")
    return "\n".join(lines)


def best_of(repeats=3):
    """Run the workload ``repeats`` times on fresh databases; keep the fastest time of each group."""
    best = {}
    for _ in range(repeats):
        with users_app() as (_, client, headers):
            for group, seconds in run(client, headers).items():
                best[group] = min(seconds, best.get(group, seconds))
    return best


def output_folder(argv):
    """``before`` or ``after`` from the command line -> the folder the results are saved in."""
    stage = argv[1] if len(argv) > 1 else "before"
    if stage not in ("before", "after"):
        sys.exit("Usage: python profiling/<script>.py [before|after]")
    folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), stage)
    os.makedirs(folder, exist_ok=True)
    return stage, folder


if __name__ == "__main__":
    print(format_timings(best_of(), "Users workload, best of 3 runs"))
