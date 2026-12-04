"""Enhancement: Database Indexing. Measures the Assets requests with and without indexes.sql.

    python profiling/benchmark_indexes.py

The database holds 5,000 assets, 20,000 incidents and 20,000 vulnerabilities. Each
request type is timed through the real routes, first without the indexes, then
with them, and the query plan SQLite chooses is shown for both. Results are saved
in ``profiling/indexes.txt``.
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
from common.constants import AssetType, Severity
from config import TestConfig
from database import create_indexes, get_db
from services.assets.models import INDEXES_FILE

ASSETS, INCIDENTS, VULNERABILITIES = 5000, 20000, 20000
REPEATS = 200

#: name -> (request to time, query that request runs, so its plan can be shown)
CASES = {
    "GET /assets/<id>": (
        lambda rng: f"/assets/{rng.randint(1, ASSETS - 100)}",      # the last 100 are deleted below
        "SELECT incident_id FROM incidents WHERE asset_id = 1"),
    "  (its vulnerabilities)": (
        None, "SELECT vulnerability_id FROM vulnerabilities WHERE affected_asset_id = 1"),
    "search type + criticality": (
        lambda rng: f"/assets/search?asset_type={rng.choice(AssetType.ALL)}"
                    f"&criticality_level={rng.choice(Severity.ALL)}",
        "SELECT * FROM assets WHERE asset_type = 'Server' AND criticality_level = 'High' ORDER BY asset_id"),
    "search type only": (
        lambda rng: f"/assets/search?asset_type={rng.choice(AssetType.ALL)}",
        "SELECT * FROM assets WHERE asset_type = 'Server' ORDER BY asset_id"),
    "search criticality only": (
        lambda rng: f"/assets/search?criticality_level={rng.choice(Severity.ALL)}",
        "SELECT * FROM assets WHERE criticality_level = 'High' ORDER BY asset_id"),
    "DELETE /assets/<id>": (
        "delete", "SELECT 1 FROM incidents WHERE asset_id = 1"),
    "assets of an owner": (
        None, "SELECT asset_id FROM assets WHERE owner_id = 5"),
}


def index_names():
    with open(INDEXES_FILE, encoding="utf-8") as sql:
        return re.findall(r"CREATE INDEX IF NOT EXISTS (\w+)", sql.read())


def measure(app, client, headers, deleted_ids):
    rng = random.Random(1)
    results = {}
    with app.app_context():
        plans = {name: " / ".join(row["detail"] for row in get_db().execute("EXPLAIN QUERY PLAN " + query))
                 for name, (_, query) in CASES.items()}
    for name, (request, _) in CASES.items():
        if request is None:
            results[name] = None
            continue
        if request == "delete":
            paths = [(f"/assets/{asset_id}", "DELETE") for asset_id in deleted_ids]
        else:
            paths = [(request(rng), "GET") for _ in range(REPEATS)]
        start = time.perf_counter()
        for path, method in paths:
            response = client.open(path, method=method, headers=headers["admin"])
            assert response.status_code == 200, (path, response.get_json())
        results[name] = (time.perf_counter() - start) * 1000 / len(paths)
    return results, plans


def main():
    with tempfile.TemporaryDirectory() as folder:
        app = create_app(TestConfig, services=["assets"], DATABASE=os.path.join(folder, "bench.db"))
        with app.app_context():
            workload.fill(get_db(), ASSETS, INCIDENTS, VULNERABILITIES)
            for name in index_names():
                get_db().execute(f"DROP INDEX IF EXISTS {name}")
            admin = dict(get_db().execute("SELECT * FROM users WHERE username = 'admin'").fetchone())
            headers = {"admin": {"Authorization": f"Bearer {create_token(admin)}"}}
        client = app.test_client()

        without, plans_without = measure(app, client, headers, deleted_ids=range(ASSETS - 99, ASSETS - 49))
        create_indexes(app, INDEXES_FILE)
        with_indexes, plans_with = measure(app, client, headers, deleted_ids=range(ASSETS - 49, ASSETS + 1))
        with app.app_context():
            get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")

    lines = ["Enhancement: Database Indexing (Asset Management service)",
             f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
             f"Data: {ASSETS} assets, {INCIDENTS} incidents, {VULNERABILITIES} vulnerabilities; "
             f"{REPEATS} requests per GET case, 50 deletes",
             f"Indexes: {', '.join(index_names())}", "",
             f"{'Request':<28}{'without':>11}{'with':>11}{'speed-up':>10}"]
    for name in CASES:
        if without[name] is None:
            continue
        lines.append(f"{name:<28}{without[name]:>8.3f} ms{with_indexes[name]:>8.3f} ms"
                     f"{without[name] / with_indexes[name]:>9.1f}x")
    lines += ["", "Query plans (what SQLite does)"]
    for name in CASES:
        lines += [f"  {name.strip()}", f"    without: {plans_without[name]}", f"    with:    {plans_with[name]}"]
    report = "\n".join(lines)
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "indexes.txt")
    with open(path, "w", encoding="utf-8") as out:
        out.write(report + "\n")
    print(report)
    print(f"\nSaved to {path}")


if __name__ == "__main__":
    sys.exit(main())
