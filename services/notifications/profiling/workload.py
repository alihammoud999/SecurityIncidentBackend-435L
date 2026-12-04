"""Repeatable profiling workload for Service 8: Notification and Alert Management (Taha Ramadan).

Seeds a fixed amount of data in a temporary database, then calls the real routes of the
service through the Flask test client a fixed number of times. The same workload is used
for the "before" and "after" measurements so the numbers can be compared.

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
from common.constants import AccountStatus, NotificationType, Severity  # noqa: E402
from config import TestConfig  # noqa: E402
from database import get_db, utc_now  # noqa: E402
from seed import SEED_USERS  # noqa: E402

SERVICE = "notifications"
EXTRA_USERS = 96             # employees added to the 4 seeded accounts (100 users)
SEED_RECORDS = 2000          # notifications already in the database
NEW_RECORDS = 300            # POST /notifications (each also delivered by mock email)
USER_LISTS = 300             # GET /notifications/user/<id>
READS = 200                  # GET /notifications/<id>
MARK_READ = 100              # PUT /notifications/<id>/read
SEARCHES = 100               # GET /notifications/search

#: Functions measured line by line by run_line_profiler.py ("module:function").
LINE_TARGETS = ("services.notifications.routes:create_notification",
                "services.notifications.routes:get_user_notifications",
                "services.notifications.providers:dispatch")


def build_app():
    """The Notification service alone, on a new temporary database (outbox next to it)."""
    from services.notifications.run import create_service_app
    folder = tempfile.mkdtemp(prefix="profile-notif-")
    os.environ["OUTBOX_DIR"] = os.path.join(folder, "outbox")
    os.environ["MOCK_PROVIDER_MODE"] = "ok"
    return create_service_app(TestConfig, DATABASE=os.path.join(folder, "profile.db"))


def seed(app):
    """Insert 100 users and SEED_RECORDS notifications (same data every run)."""
    rng = random.Random(435)
    with app.app_context():
        db = get_db()
        password = generate_password_hash("Passw0rd!")
        users = [(u["full_name"], u["username"], u["email"], u["department"], u["role"]) for u in SEED_USERS]
        users += [(f"Employee {n}", f"employee{n:03d}", f"employee{n:03d}@example.com", "Finance", "employee")
                  for n in range(EXTRA_USERS)]
        db.executemany("INSERT INTO users (full_name, username, email, department, role, password_hash,"
                       " account_status, created_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       [(*user, password, AccountStatus.ACTIVE, utc_now()) for user in users])
        db.executemany(
            "INSERT INTO notifications (user_id, title, message, notification_type, severity_level, status,"
            " creation_date) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [(rng.randint(1, len(users)), f"Seeded alert {n}", "Generated for profiling",
              rng.choice(NotificationType.ALL), rng.choice(Severity.ALL), rng.choice(("Unread", "Read")), utc_now())
             for n in range(SEED_RECORDS)])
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
    users = EXTRA_USERS + len(SEED_USERS)
    for n in range(NEW_RECORDS):
        check(client.post("/notifications", headers=headers, json={
            "user_id": rng.randint(1, users), "title": f"Workload alert {n}", "message": "Created by the workload",
            "notification_type": "System Notification", "severity_level": "Low"}), 201)
    for n in range(USER_LISTS):
        check(client.get(f"/notifications/user/{rng.randint(1, users)}", headers=headers), 200)
    for n in range(READS):
        check(client.get(f"/notifications/{rng.randint(1, SEED_RECORDS)}", headers=headers), 200)
    for n in range(MARK_READ):
        check(client.put(f"/notifications/{rng.randint(1, SEED_RECORDS)}/read", headers=headers), 200)
    for n in range(SEARCHES):
        check(client.get(f"/notifications/search?user_id={rng.randint(1, users)}&status=Unread",
                         headers=headers), 200)
    return NEW_RECORDS + USER_LISTS + READS + MARK_READ + SEARCHES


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
