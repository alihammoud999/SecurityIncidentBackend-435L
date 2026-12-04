"""Repeatable profiling workload for Service 9: Security Playbook and Response Automation (Taha Ramadan).

Seeds a fixed amount of data in a temporary database, then calls the real routes of the
service through the Flask test client a fixed number of times. The same workload is used
for the "before" and "after" measurements so the numbers can be compared. The call to the
Notification service is replaced by an in-process stub so no network time is measured.

    python profiling/workload.py      # runs it once and prints the timing
"""

import os
import random
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from werkzeug.security import generate_password_hash  # noqa: E402

from common.auth import create_token  # noqa: E402
from common.constants import AccountStatus, IncidentCategory, Severity  # noqa: E402
from config import TestConfig  # noqa: E402
from database import get_db, utc_now  # noqa: E402
from seed import SEED_USERS  # noqa: E402

SERVICE = "playbooks"
SEED_PLAYBOOKS = 500
STEPS_PER_PLAYBOOK = 4
SEED_RECORDS = SEED_PLAYBOOKS * STEPS_PER_PLAYBOOK   # 2000 response actions already in the database
NEW_PLAYBOOKS = 100          # POST /playbooks (3 steps each)
READS = 300                  # GET /playbooks/<id>
STATUS_UPDATES = 200         # PUT /actions/<id>/status
RECOMMENDATIONS = 200        # GET /playbooks/recommendations
LISTS = 20                   # GET /playbooks
SCANS = 10                   # POST /playbooks/workflow-alerts

#: Functions measured line by line by run_line_profiler.py ("module:function").
LINE_TARGETS = ("services.playbooks.routes:create_playbook",
                "services.playbooks.routes:update_action_status",
                "services.playbooks.workflow_alerts:find_stalled_actions")


def build_app():
    """The Playbook service alone, on a new temporary database, with the notification call stubbed."""
    from services.playbooks import workflow_alerts
    from services.playbooks.run import create_service_app
    workflow_alerts.send_notification = lambda payload: {"notification_id": 1}
    folder = tempfile.mkdtemp(prefix="profile-play-")
    return create_service_app(TestConfig, DATABASE=os.path.join(folder, "profile.db"))


def seed(app):
    """Insert the users, SEED_PLAYBOOKS playbooks and their steps (same data every run)."""
    rng = random.Random(435)
    with app.app_context():
        db = get_db()
        password = generate_password_hash("Passw0rd!")
        for user in SEED_USERS:
            db.execute("INSERT INTO users (full_name, username, email, department, role, password_hash,"
                       " account_status, created_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       (user["full_name"], user["username"], user["email"], user["department"], user["role"],
                        password, AccountStatus.ACTIVE, utc_now()))
        db.executemany("INSERT INTO playbooks (playbook_name, description, incident_category, severity_level,"
                       " created_by, creation_date) VALUES (?, ?, ?, ?, 1, ?)",
                       [(f"Seeded playbook {n}", "Seeded for profiling", rng.choice(IncidentCategory.ALL),
                         rng.choice(Severity.ALL), utc_now()) for n in range(SEED_PLAYBOOKS)])
        db.executemany("INSERT INTO response_actions (playbook_id, action_description, step_number, status)"
                       " VALUES (?, ?, ?, 'Pending')",
                       [(p, f"Seeded step {s}", s) for p in range(1, SEED_PLAYBOOKS + 1)
                        for s in range(1, STEPS_PER_PLAYBOOK + 1)])
        db.commit()
        admin = db.execute("SELECT * FROM users WHERE username = 'admin'").fetchone()
        return {"Authorization": f"Bearer {create_token(dict(admin))}"}


def check(response, expected):
    """Fail loudly if a call did not succeed, so a broken optimisation cannot look fast."""
    assert response.status_code == expected, (response.status_code, response.get_json())


def run(app, headers):
    """Call the real routes a fixed number of times."""
    rng = random.Random(7)
    client = app.test_client()
    for n in range(NEW_PLAYBOOKS):
        check(client.post("/playbooks", headers=headers, json={
            "playbook_name": f"Workload playbook {n}", "description": "Created by the workload",
            "incident_category": rng.choice(IncidentCategory.ALL), "severity_level": rng.choice(Severity.ALL),
            "actions": ["Contain", "Eradicate", "Recover"]}), 201)
    for n in range(READS):
        check(client.get(f"/playbooks/{rng.randint(1, SEED_PLAYBOOKS)}", headers=headers), 200)
    # Step 1 of playbooks 1..100 goes Pending -> In Progress -> Completed (200 updates).
    for playbook_id in range(1, STATUS_UPDATES // 2 + 1):
        action_id = (playbook_id - 1) * STEPS_PER_PLAYBOOK + 1
        for status in ("In Progress", "Completed"):
            check(client.put(f"/actions/{action_id}/status", headers=headers, json={"status": status}), 200)
    for n in range(RECOMMENDATIONS):
        check(client.get(f"/playbooks/recommendations?incident_category={rng.choice(IncidentCategory.ALL)}"
                         f"&severity_level={rng.choice(Severity.ALL)}", headers=headers), 200)
    for n in range(LISTS):
        check(client.get("/playbooks", headers=headers), 200)
    for n in range(SCANS):
        check(client.post("/playbooks/workflow-alerts", headers=headers, json={"stale_after_minutes": 0}), 200)
    return NEW_PLAYBOOKS + READS + STATUS_UPDATES + RECOMMENDATIONS + LISTS + SCANS


def main():
    app = build_app()
    headers = seed(app)
    start = time.perf_counter()
    calls = run(app, headers)
    elapsed = time.perf_counter() - start
    print(f"{SERVICE}: {calls} requests on {SEED_RECORDS} seeded records in {elapsed:.2f} s "
          f"({elapsed / calls * 1000:.2f} ms per request)")


if __name__ == "__main__":
    main()
