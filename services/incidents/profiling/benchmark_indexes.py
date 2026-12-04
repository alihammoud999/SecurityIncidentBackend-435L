"""Enhancement: Database Indexing. Measures the Incidents work with and without indexes.sql.

    python profiling/benchmark_indexes.py

The database holds 10,000 incidents and 50,000 investigation notes. Each case is
timed first without the indexes, then with them, and the query plan SQLite chooses
is shown for both. Results are saved in ``profiling/indexes.txt``.

Deleting a user is done by the Users service, but it is this service's tables that
make it slow: SQLite sets ``reporter_id``, ``assigned_analyst_id`` and ``analyst_id``
to NULL on that user's incidents and notes (``ON DELETE SET NULL``), so it has to
find them. It is timed here with the same SQL statement the Users service runs.
"""

import os
import platform
import random
import re
import sys
import tempfile
import time

import workload
from app import create_app
from common.auth import create_token
from config import TestConfig
from database import create_indexes, get_db
from services.incidents.models import INDEXES_FILE

INCIDENTS, NOTES = 10000, 50000
REPEATS = 200
USER_DELETES = 20

#: name -> (what to time, query that case runs, so its plan can be shown)
CASES = {
    "GET /incidents/<id>": (
        lambda rng: ("GET", f"/incidents/{rng.randint(1, INCIDENTS)}", None, 200),
        "SELECT * FROM investigation_notes WHERE incident_id = 1 ORDER BY note_id"),
    "POST /incidents/<id>/notes": (
        lambda rng: ("POST", f"/incidents/{rng.randint(1, INCIDENTS)}/notes",
                     {"note_content": "Checked the firewall logs"}, 201),
        None),
    "delete a user (Users service)": (
        "delete_user", "UPDATE incidents SET reporter_id = NULL WHERE reporter_id = 30"),
    "  (their notes)": (
        None, "UPDATE investigation_notes SET analyst_id = NULL WHERE analyst_id = 30"),
    "incidents of an analyst": (
        None, "SELECT incident_id FROM incidents WHERE assigned_analyst_id = 5"),
}


def index_names():
    with open(INDEXES_FILE, encoding="utf-8") as sql:
        return re.findall(r"CREATE INDEX IF NOT EXISTS (\w+)", sql.read())


def measure(app, client, headers, deleted_users):
    rng = random.Random(1)
    results = {}
    with app.app_context():
        plans = {name: " / ".join(row["detail"] for row in get_db().execute("EXPLAIN QUERY PLAN " + query))
                 for name, (_, query) in CASES.items() if query}
    for name, (case, _) in CASES.items():
        if case is None:
            results[name] = None
        elif case == "delete_user":
            with app.app_context():
                db = get_db()
                start = time.perf_counter()
                for user_id in deleted_users:
                    db.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
                    db.commit()
                results[name] = (time.perf_counter() - start) * 1000 / len(deleted_users)
        else:
            requests = [case(rng) for _ in range(REPEATS if name.startswith("GET") else REPEATS // 4)]
            start = time.perf_counter()
            for method, path, body, expected in requests:
                response = client.open(path, method=method, headers=headers["admin"], json=body)
                assert response.status_code == expected, (path, response.get_json())
            results[name] = (time.perf_counter() - start) * 1000 / len(requests)
    return results, plans


def main():
    with tempfile.TemporaryDirectory() as folder:
        app = create_app(TestConfig, services=["incidents"], DATABASE=os.path.join(folder, "bench.db"))
        with app.app_context():
            workload.fill(get_db(), INCIDENTS, NOTES)
            for name in index_names():
                get_db().execute(f"DROP INDEX IF EXISTS {name}")
            admin = dict(get_db().execute("SELECT * FROM users WHERE username = 'admin'").fetchone())
            headers = {"admin": {"Authorization": f"Bearer {create_token(admin)}"}}
        client = app.test_client()

        employees = workload.employee_ids()       # each reported about 100 incidents, wrote no notes
        without, plans_without = measure(app, client, headers, employees[:USER_DELETES // 2])
        create_indexes(app, INDEXES_FILE)
        with_indexes, plans_with = measure(app, client, headers, employees[USER_DELETES // 2:USER_DELETES])
        with app.app_context():
            get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")

    lines = ["Enhancement: Database Indexing (Incident Management service)",
             f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
             f"Data: {INCIDENTS} incidents, {NOTES} investigation notes; {REPEATS} GET requests, "
             f"{REPEATS // 4} notes added and {USER_DELETES // 2} employees deleted per run",
             f"Indexes: {', '.join(index_names())}", "",
             f"{'Case':<32}{'without':>11}{'with':>11}{'speed-up':>10}"]
    for name in CASES:
        if without[name] is None:
            continue
        lines.append(f"{name:<32}{without[name]:>8.3f} ms{with_indexes[name]:>8.3f} ms"
                     f"{without[name] / with_indexes[name]:>9.1f}x")
    lines += ["", "Query plans (what SQLite does)"]
    for name in CASES:
        if name in plans_without:
            lines += [f"  {name.strip()}", f"    without: {plans_without[name]}",
                      f"    with:    {plans_with[name]}"]
    report = "\n".join(lines)
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "indexes.txt")
    with open(path, "w", encoding="utf-8") as out:
        out.write(report + "\n")
    print(report)
    print(f"\nSaved to {path}")


if __name__ == "__main__":
    sys.exit(main())
