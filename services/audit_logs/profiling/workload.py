"""A fixed, repeatable workload on the Security Audit Logging service, used by every profiling script.

It builds an Audit-Logs-only app on a temporary database (never ``security_system.db``),
adds ``LOG_COUNT`` audit records (logs grow faster than any other table: every login,
change and denied request adds one), then sends the same requests every time through
the real routes (Flask test client, so no network noise):

=================  =====  ===================================================
Group              Calls  Request
=================  =====  ===================================================
list_logs          5      GET /logs                                   (auditor)
get_log            300    GET /logs/<id>                              (analyst)
logs_by_user       200    GET /logs/user/<user_id>                    (auditor)
search_user        150    GET /logs/search?user_id=...                (auditor)
search_date        150    GET /logs/search?date=... / date_from&date_to (auditor)
search_action      100    GET /logs/search?action=LOGIN&username=...  (analyst)
create_log         150    POST /logs                                  (admin)
=================  =====  ===================================================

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
from datetime import datetime, timedelta, timezone

PROFILING_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(PROFILING_DIR, "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app                      # noqa: E402
from common.auth import create_token, hash_password   # noqa: E402
from config import TestConfig                   # noqa: E402
from database import get_db, utc_now            # noqa: E402
from seed import seed_users                     # noqa: E402

SERVICE = "audit_logs"
USER_COUNT = 200
LOG_COUNT = 20000
CALLS = {"list_logs": 5, "get_log": 300, "logs_by_user": 200, "search_user": 150, "search_date": 150,
         "search_action": 100, "create_log": 150}
ACTIONS = ("LOGIN_SUCCESS", "LOGIN_FAILED", "THREAT_ADDED", "PERMISSION_DENIED", "ASSET_UPDATED",
           "INCIDENT_CREATED", "DATA_MODIFICATION:assets.update_asset", "USER_UPDATED")
SEVERITIES = ("Information", "Information", "Warning", "Error", "Critical")
SERVICES = ("users", "assets", "incidents", "threats", "audit_logs", "reports", "vulnerabilities",
            "notifications", "playbooks")
START = datetime(2026, 9, 1, tzinfo=timezone.utc)
DAYS = 90


@contextmanager
def service_app():
    """Yield ``(app, client, headers)`` for an Audit-Logs-only app on a fresh, filled temporary database."""
    with tempfile.TemporaryDirectory() as folder:
        app = create_app(TestConfig, services=[SERVICE], DATABASE=os.path.join(folder, "profile.db"))
        with app.app_context():
            seed_users()
            db = get_db()
            password_hash = hash_password("Str0ng!Pass")
            db.executemany("INSERT INTO users (full_name, username, email, password_hash, department, role,"
                           " account_status, created_date) VALUES (?, ?, ?, ?, 'Finance', 'employee', 'Active', ?)",
                           [(f"User {n}", f"puser{n:04d}", f"puser{n:04d}@example.com", password_hash, utc_now())
                            for n in range(USER_COUNT)])
            users = [dict(row) for row in db.execute("SELECT user_id, username FROM users")]
            rng = random.Random(5)
            step = DAYS * 86400 / LOG_COUNT
            rows = []
            for n in range(LOG_COUNT):
                user = users[rng.randrange(len(users))]
                stamp = (START + timedelta(seconds=n * step)).strftime("%Y-%m-%dT%H:%M:%SZ")
                rows.append((user["user_id"], user["username"], ACTIONS[n % len(ACTIONS)], f"Profiling event {n}",
                             stamp, SEVERITIES[n % len(SEVERITIES)], SERVICES[n % len(SERVICES)]))
            db.executemany("INSERT INTO logs (user_id, username, action, description, timestamp, severity_level,"
                           " related_service) VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
            db.commit()
            accounts = {row["username"]: dict(row) for row in db.execute(
                "SELECT * FROM users WHERE username IN ('admin', 'analyst', 'auditor')")}
            headers = {name: {"Authorization": f"Bearer {create_token(user)}"} for name, user in accounts.items()}
            headers["user_ids"] = [user["user_id"] for user in users]
        yield app, app.test_client(), headers
        with app.app_context():
            get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")    # release the file (Windows)


def run(client, headers, check=True):
    """Send the whole workload once. Returns ``{group: seconds}``."""
    rng = random.Random(435)
    timings = {}
    user_ids = headers["user_ids"]

    def timed(group, requests):
        start = time.perf_counter()
        for method, path, kwargs, expected in requests:
            response = client.open(path, method=method, **kwargs)
            if check and response.status_code != expected:
                raise AssertionError(f"{method} {path} -> {response.status_code}: {response.get_json()}")
        timings[group] = time.perf_counter() - start

    admin, analyst, auditor = headers["admin"], headers["analyst"], headers["auditor"]

    def day(offset=0):
        return (START + timedelta(days=rng.randrange(DAYS - 7) + offset)).strftime("%Y-%m-%d")

    def week():
        first = rng.randrange(DAYS - 7)
        return [(START + timedelta(days=first + n)).strftime("%Y-%m-%d") for n in (0, 6)]

    timed("list_logs", [("GET", "/logs", {"headers": auditor}, 200)] * CALLS["list_logs"])
    timed("get_log", [("GET", f"/logs/{rng.randrange(1, LOG_COUNT + 1)}", {"headers": analyst}, 200)
                      for _ in range(CALLS["get_log"])])
    timed("logs_by_user", [("GET", f"/logs/user/{rng.choice(user_ids)}", {"headers": auditor}, 200)
                           for _ in range(CALLS["logs_by_user"])])
    timed("search_user", [("GET", f"/logs/search?user_id={rng.choice(user_ids)}&severity_level=Warning",
                           {"headers": auditor}, 200) for _ in range(CALLS["search_user"])])
    timed("search_date", [("GET", f"/logs/search?date={day()}" if n % 2 else
                           "/logs/search?date_from={}T08:00:00Z&date_to={}".format(*week()), {"headers": auditor}, 200)
                          for n in range(CALLS["search_date"])])
    timed("search_action", [("GET", f"/logs/search?action=LOGIN&username=puser{rng.randrange(USER_COUNT):04d}",
                             {"headers": analyst}, 200) for _ in range(CALLS["search_action"])])
    timed("create_log", [("POST", "/logs", {"headers": admin, "json": {
        "user_id": rng.choice(user_ids), "action": "MANUAL_REVIEW", "description": "Profiling review",
        "severity_level": "Information", "related_service": "users"}}, 201) for _ in range(CALLS["create_log"])])
    return timings


def format_timings(timings, title="Wall time per group"):
    lines = [title, f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
             "-" * len(title)]
    for group, seconds in timings.items():
        lines.append(f"{group:<15} {CALLS[group]:>4} calls  {seconds * 1000:9.1f} ms total"
                     f"  {seconds * 1000 / CALLS[group]:8.3f} ms per call")
    lines.append(f"{'TOTAL':<15} {sum(CALLS.values()):>4} calls  {sum(timings.values()) * 1000:9.1f} ms total")
    return "\n".join(lines)


def best_of(repeats=3):
    best = {}
    for _ in range(repeats):
        with service_app() as (_, client, headers):
            for group, seconds in run(client, headers).items():
                best[group] = min(seconds, best.get(group, seconds))
    return best


def output_folder(argv):
    stage = argv[1] if len(argv) > 1 else "before"
    if stage not in ("before", "after"):
        sys.exit("Usage: python profiling/<script>.py [before|after]")
    folder = os.path.join(PROFILING_DIR, stage)
    os.makedirs(folder, exist_ok=True)
    return stage, folder


def original(view):
    return getattr(view, "__wrapped__", view)


def line_profile_targets():
    from common import auth
    from database import Repository
    from services.audit_logs import routes
    from services.audit_logs.models import LogRepository
    return [original(routes.search_logs), original(routes.get_logs_by_user), original(routes.create_log),
            original(routes.get_all_logs), LogRepository.find_by_user, Repository.search, Repository.find_all,
            auth.authenticate]


def memory_target(client, headers):
    from database import Repository
    from services.audit_logs import routes
    return ([routes.get_all_logs.__wrapped__, Repository.find_all],
            lambda: client.get("/logs", headers=headers["auditor"]),
            f"GET /logs with {LOG_COUNT} records")


if __name__ == "__main__":
    print(format_timings(best_of(), "Audit Logs workload, best of 3 runs"))
