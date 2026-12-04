"""Repeatable profiling workload for Service 7: Vulnerability Management (Taha Ramadan).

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
from common.constants import AccountStatus, Severity  # noqa: E402
from config import TestConfig  # noqa: E402
from database import get_db, utc_now  # noqa: E402
from seed import SEED_USERS  # noqa: E402

SERVICE = "vulnerabilities"
SEED_ASSETS = 200
SEED_RECORDS = 2000          # vulnerabilities already in the database
NEW_RECORDS = 300            # POST /vulnerabilities
SEARCHES = 300               # GET /vulnerabilities/search
READS = 300                  # GET /vulnerabilities/<id>
UPDATES = 100                # PUT /vulnerabilities/<id>
LISTS = 20                   # GET /vulnerabilities

#: Functions measured line by line by run_line_profiler.py ("module:function").
LINE_TARGETS = ("services.vulnerabilities.routes:add_vulnerability",
                "services.vulnerabilities.routes:search_vulnerabilities")

SCORES = {Severity.LOW: 2.5, Severity.MEDIUM: 5.5, Severity.HIGH: 7.5, Severity.CRITICAL: 9.5}


def build_app():
    """The Vulnerability service alone, on a new temporary database."""
    from services.vulnerabilities.run import create_service_app
    folder = tempfile.mkdtemp(prefix="profile-vuln-")
    return create_service_app(TestConfig, DATABASE=os.path.join(folder, "profile.db"))


def seed(app):
    """Insert the users, assets and SEED_RECORDS vulnerabilities (same data every run)."""
    rng = random.Random(435)
    with app.app_context():
        db = get_db()
        password = generate_password_hash("Passw0rd!")
        for user in SEED_USERS:
            db.execute("INSERT INTO users (full_name, username, email, department, role, password_hash,"
                       " account_status, created_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       (user["full_name"], user["username"], user["email"], user["department"], user["role"],
                        password, AccountStatus.ACTIVE, utc_now()))
        db.executemany(
            "INSERT INTO assets (asset_name, asset_type, ip_address, department, owner_id, criticality_level,"
            " status, created_date) VALUES (?, 'Server', ?, 'IT', 3, 'High', 'Active', ?)",
            [(f"server-{n:03d}", f"10.0.{n // 250}.{n % 250 + 1}", utc_now()) for n in range(SEED_ASSETS)])
        rows = []
        for n in range(SEED_RECORDS):
            severity = rng.choice(Severity.ALL)
            rows.append((f"Seeded finding {n}", "Found by the nightly scan", f"CVE-2020-{10000 + n}",
                         SCORES[severity], severity, rng.randint(1, SEED_ASSETS), "Nightly scan",
                         rng.choice(("Open", "Under Investigation", "In Progress")), utc_now()))
        db.executemany("INSERT INTO vulnerabilities (title, description, cve_identifier, cvss_score, severity_level,"
                       " affected_asset_id, discovery_source, status, creation_date)"
                       " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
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
    for n in range(NEW_RECORDS):
        check(client.post("/vulnerabilities", headers=headers, json={
            "title": f"Workload finding {n}", "description": "Created by the profiling workload",
            "cve_identifier": f"CVE-2026-{20000 + n}", "cvss_score": 5.0, "severity_level": "Medium",
            "affected_asset_id": rng.randint(1, SEED_ASSETS), "discovery_source": "Profiling"}), 201)
    for n in range(SEARCHES):
        query = rng.choice((f"cve_identifier=CVE-2020-{10000 + rng.randint(0, SEED_RECORDS - 1)}",
                            f"affected_asset_id={rng.randint(1, SEED_ASSETS)}",
                            f"affected_asset_id={rng.randint(1, SEED_ASSETS)}&status=Open",
                            "severity_level=Critical&status=Open"))
        check(client.get(f"/vulnerabilities/search?{query}", headers=headers), 200)
    for n in range(READS):
        check(client.get(f"/vulnerabilities/{rng.randint(1, SEED_RECORDS)}", headers=headers), 200)
    for n in range(UPDATES):
        check(client.put(f"/vulnerabilities/{rng.randint(1, SEED_RECORDS)}", headers=headers,
                         json={"description": f"Updated by workload {n}"}), 200)
    for n in range(LISTS):
        check(client.get("/vulnerabilities", headers=headers), 200)
    return NEW_RECORDS + SEARCHES + READS + UPDATES + LISTS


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
