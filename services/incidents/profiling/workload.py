"""A fixed, repeatable workload on the Incident Management service, used by every profiling script.

It builds an Incidents-only app on a temporary database (never ``security_system.db``),
fills it with ``INCIDENT_COUNT`` incidents and ``NOTE_COUNT`` investigation notes, then
sends the same requests every time through the real routes (Flask test client).
Assignments notify the analyst through a REAL HTTP call to a stand-in Notification
service (``tests/notification_stub.py``), as in Docker Compose.

==============  =====  ==============================================
Group           Calls  Request
==============  =====  ==============================================
list_incidents  10     GET /incidents                      (admin)
get_incident    300    GET /incidents/<id>                 (admin)
create          50     POST /incidents                     (employee)
assign          50     PUT /incidents/<id>/assign          (admin)
update_status   100    PUT /incidents/<id>/status          (admin)
add_note        100    POST /incidents/<id>/notes          (admin)
==============  =====  ==============================================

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

from app import create_app                                                   # noqa: E402
from common.auth import create_token                                         # noqa: E402
from common.constants import AssetType, IncidentCategory, Severity           # noqa: E402
from config import TestConfig                                                 # noqa: E402
from database import get_db, utc_now                                          # noqa: E402
from services.incidents.tests.notification_stub import notification_stub      # noqa: E402

ASSET_COUNT = 1000
INCIDENT_COUNT = 5000
NOTE_COUNT = 20000
ANALYST_COUNT = 20
EMPLOYEE_COUNT = 100
CALLS = {"list_incidents": 10, "get_incident": 300, "create": 50, "assign": 50, "update_status": 100,
         "add_note": 100}


@contextmanager
def incidents_app(notifications="ok", **settings):
    """Yield ``(app, client, headers)`` for an Incidents-only app on a fresh, filled temporary database.

    :param notifications: Mode of the stand-in Notification service (see ``notification_stub``)
    :param settings: Extra app settings, e.g. ``CIRCUIT_FAILURE_THRESHOLD=3``
    """
    with tempfile.TemporaryDirectory() as folder, notification_stub(notifications, hang_seconds=10) as stub:
        app = create_app(TestConfig, services=["incidents"], DATABASE=os.path.join(folder, "profile.db"),
                         SERVICE_URLS={"notifications": stub.url}, **settings)
        with app.app_context():
            fill(get_db())
            accounts = {row["username"]: dict(row) for row in get_db().execute(
                "SELECT * FROM users WHERE username IN ('admin', 'employee')")}
            headers = {name: {"Authorization": f"Bearer {create_token(user)}"} for name, user in accounts.items()}
        yield app, app.test_client(), headers
        with app.app_context():
            get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")


def analyst_ids():
    """User ids of the generated analysts (admin is 1, employee is 2)."""
    return range(3, 3 + ANALYST_COUNT)


def employee_ids():
    """User ids of the generated employees (they report incidents)."""
    return list(range(3 + ANALYST_COUNT, 3 + ANALYST_COUNT + EMPLOYEE_COUNT))


def fill(db, incidents=INCIDENT_COUNT, notes=NOTE_COUNT, seed=435):
    """Insert test data directly (setup, not measured). The same data on every run."""
    rng = random.Random(seed)
    now = utc_now()
    users = [("System Administrator", "admin", "admin"), ("Regular Employee", "employee", "employee")]
    users += [(f"Analyst {n}", f"analyst{n:02d}", "analyst") for n in range(ANALYST_COUNT)]
    users += [(f"Employee {n}", f"employee{n:03d}", "employee") for n in range(EMPLOYEE_COUNT)]
    db.executemany("INSERT INTO users (full_name, username, email, password_hash, department, role,"
                   " account_status, created_date) VALUES (?, ?, ?, 'not-a-real-hash', 'IT', ?, 'Active', ?)",
                   [(name, username, f"{username}@example.com", role, now) for name, username, role in users])
    db.executemany("INSERT INTO assets (asset_name, asset_type, ip_address, owner_id, department,"
                   " criticality_level, status, created_date) VALUES (?, ?, ?, 1, 'IT', ?, 'Active', ?)",
                   [(f"asset {n}", rng.choice(AssetType.ALL), f"10.0.{n // 250}.{n % 250 + 1}",
                     rng.choice(Severity.ALL), now) for n in range(ASSET_COUNT)])
    reporters = [2] + employee_ids()
    db.executemany("INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id,"
                   " assigned_analyst_id, status, creation_date) VALUES (?, 'Generated for profiling', ?, ?, ?, ?,"
                   " ?, 'Open', ?)",
                   [(f"incident {n}", rng.choice(IncidentCategory.ALL), rng.choice(Severity.ALL),
                     rng.choice(reporters), rng.randint(1, ASSET_COUNT),
                     rng.choice(analyst_ids()) if rng.random() < 0.7 else None, now) for n in range(incidents)])
    db.executemany("INSERT INTO investigation_notes (incident_id, analyst_id, note_content, creation_timestamp)"
                   " VALUES (?, ?, ?, ?)",
                   [(rng.randint(1, incidents), rng.choice(analyst_ids()), f"note {n}: checked the logs", now)
                    for n in range(notes)])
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
            if check and group == "assign" and response.get_json()["data"]["notification"] != "sent":
                raise AssertionError(f"notification not sent: {response.get_json()['data']['notification']}")
        timings[group] = time.perf_counter() - start

    admin, employee = headers["admin"], headers["employee"]
    timed("list_incidents", [("GET", "/incidents", {"headers": admin}, 200)] * CALLS["list_incidents"])
    timed("get_incident", [("GET", f"/incidents/{rng.randint(1, INCIDENT_COUNT)}", {"headers": admin}, 200)
                           for _ in range(CALLS["get_incident"])])
    timed("create", [("POST", "/incidents", {"headers": employee, "json": {
        "title": f"new incident {n}", "description": "Reported during profiling",
        "category": rng.choice(IncidentCategory.ALL), "severity": rng.choice(Severity.ALL),
        "asset_id": rng.randint(1, ASSET_COUNT)}}, 201) for n in range(CALLS["create"])])
    timed("assign", [("PUT", f"/incidents/{rng.randint(1, INCIDENT_COUNT)}/assign", {"headers": admin, "json": {
        "analyst_id": rng.choice(analyst_ids())}}, 200) for _ in range(CALLS["assign"])])
    moved = rng.sample(range(1, INCIDENT_COUNT + 1), CALLS["update_status"])     # each Open one moves once
    timed("update_status", [("PUT", f"/incidents/{incident_id}/status", {"headers": admin, "json": {
        "status": "Under Investigation"}}, 200) for incident_id in moved])
    timed("add_note", [("POST", f"/incidents/{rng.randint(1, INCIDENT_COUNT)}/notes", {"headers": admin, "json": {
        "note_content": f"Profiling note {n}: blocked the source IP"}}, 201) for n in range(CALLS["add_note"])])
    return timings


def format_timings(timings, title="Wall time per group"):
    lines = [title, f"{platform.system()} {platform.release()}, Python {platform.python_version()}", "-" * len(title)]
    for group, seconds in timings.items():
        lines.append(f"{group:<15} {CALLS[group]:>4} calls  {seconds * 1000:9.1f} ms total"
                     f"  {seconds * 1000 / CALLS[group]:8.3f} ms per call")
    lines.append(f"{'TOTAL':<15} {sum(CALLS.values()):>4} calls  {sum(timings.values()) * 1000:9.1f} ms total")
    return "\n".join(lines)


def best_of(repeats=3):
    """Run the workload ``repeats`` times on fresh databases; keep the fastest time of each group."""
    best = {}
    for _ in range(repeats):
        with incidents_app() as (_, client, headers):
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
    print(format_timings(best_of(), "Incidents workload, best of 3 runs"))
