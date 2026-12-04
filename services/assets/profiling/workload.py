"""A fixed, repeatable workload on the Asset Management service, used by every profiling script.

It builds an Assets-only app on a temporary database (never ``security_system.db``),
fills it with ``ASSET_COUNT`` assets and related incidents and vulnerabilities, then
sends the same requests every time through the real routes (Flask test client):

=============  =====  ==============================================
Group          Calls  Request
=============  =====  ==============================================
list_assets    20     GET /assets                        (admin)
get_asset      300    GET /assets/<id>                   (analyst)
search         150    GET /assets/search?...             (analyst)
add_asset      50     POST /assets                       (admin)
update_asset   100    PUT /assets/<id>                   (admin)
delete_asset   30     DELETE /assets/<id>                (admin)
=============  =====  ==============================================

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
from common.auth import create_token                           # noqa: E402
from common.constants import AssetStatus, AssetType, Severity  # noqa: E402
from config import TestConfig                                   # noqa: E402
from database import get_db, utc_now                            # noqa: E402

ASSET_COUNT = 2000
INCIDENT_COUNT = 4000
VULNERABILITY_COUNT = 4000
OWNER_COUNT = 100
CALLS = {"list_assets": 20, "get_asset": 300, "search": 150, "add_asset": 50, "update_asset": 100,
         "delete_asset": 30}
DEPARTMENTS = ("IT", "HR", "Finance", "Operations", "Sales", "Legal")
SEARCHES = ("asset_type={type}", "asset_type={type}&criticality_level={level}",
            "asset_type={type}&criticality_level={level}&status={status}", "department={department}",
            "asset_name=asset 1", "ip_address=10.0.1.")


@contextmanager
def assets_app():
    """Yield ``(app, client, headers)`` for an Assets-only app on a fresh, filled temporary database."""
    with tempfile.TemporaryDirectory() as folder:
        app = create_app(TestConfig, services=["assets"], DATABASE=os.path.join(folder, "profile.db"))
        with app.app_context():
            fill(get_db())
            accounts = {row["username"]: dict(row) for row in get_db().execute(
                "SELECT * FROM users WHERE username IN ('admin', 'analyst')")}
            headers = {name: {"Authorization": f"Bearer {create_token(user)}"} for name, user in accounts.items()}
        yield app, app.test_client(), headers
        with app.app_context():
            get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")


def fill(db, assets=ASSET_COUNT, incidents=INCIDENT_COUNT, vulnerabilities=VULNERABILITY_COUNT, seed=435):
    """Insert test data directly (setup, not measured). The same data on every run."""
    rng = random.Random(seed)
    now = utc_now()
    users = [("System Administrator", "admin", "admin"), ("Security Analyst", "analyst", "analyst")]
    users += [(f"Owner {n}", f"owner{n:03d}", "employee") for n in range(OWNER_COUNT)]
    db.executemany("INSERT INTO users (full_name, username, email, password_hash, department, role,"
                   " account_status, created_date) VALUES (?, ?, ?, 'not-a-real-hash', 'IT', ?, 'Active', ?)",
                   [(name, username, f"{username}@example.com", role, now) for name, username, role in users])
    db.executemany("INSERT INTO assets (asset_name, asset_type, ip_address, operating_system, owner_id, department,"
                   " location, criticality_level, status, created_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   [(f"asset {n}", rng.choice(AssetType.ALL), f"10.0.{n // 250}.{n % 250 + 1}", "Ubuntu 24.04",
                     rng.randint(1, len(users)), rng.choice(DEPARTMENTS), "Data Center A",
                     rng.choice(Severity.ALL), rng.choice(AssetStatus.ALL), now) for n in range(assets)])
    db.executemany("INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, status,"
                   " creation_date) VALUES (?, 'Generated for profiling', 'Malware', ?, 2, ?, 'Open', ?)",
                   [(f"incident {n}", rng.choice(Severity.ALL), rng.randint(1, assets), now)
                    for n in range(incidents)])
    db.executemany("INSERT INTO vulnerabilities (title, description, cve_identifier, cvss_score, severity_level,"
                   " affected_asset_id, discovery_source, status, creation_date)"
                   " VALUES (?, 'Generated for profiling', 'CVE-2024-12345', ?, ?, ?, 'Scanner', 'Open', ?)",
                   [(f"vulnerability {n}", round(rng.uniform(0, 10), 1), rng.choice(Severity.ALL),
                     rng.randint(1, assets), now) for n in range(vulnerabilities)])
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

    admin, analyst = headers["admin"], headers["analyst"]
    timed("list_assets", [("GET", "/assets", {"headers": admin}, 200)] * CALLS["list_assets"])
    timed("get_asset", [("GET", f"/assets/{rng.randint(1, ASSET_COUNT)}", {"headers": analyst}, 200)
                        for _ in range(CALLS["get_asset"])])
    timed("search", [("GET", "/assets/search?" + rng.choice(SEARCHES).format(
        type=rng.choice(AssetType.ALL), level=rng.choice(Severity.ALL), status=rng.choice(AssetStatus.ALL),
        department=rng.choice(DEPARTMENTS)), {"headers": analyst}, 200) for _ in range(CALLS["search"])])
    timed("add_asset", [("POST", "/assets", {"headers": admin, "json": {
        "asset_name": f"new asset {n}", "asset_type": rng.choice(AssetType.ALL), "ip_address": f"10.9.0.{n + 1}",
        "department": rng.choice(DEPARTMENTS), "owner_id": rng.randint(3, OWNER_COUNT),
        "criticality_level": rng.choice(Severity.ALL)}}, 201) for n in range(CALLS["add_asset"])])
    timed("update_asset", [("PUT", f"/assets/{rng.randint(1, ASSET_COUNT)}", {"headers": admin, "json": {
        "criticality_level": rng.choice(Severity.ALL), "status": rng.choice(AssetStatus.ALL)}}, 200)
        for _ in range(CALLS["update_asset"])])
    deleted = rng.sample(range(1, ASSET_COUNT + 1), CALLS["delete_asset"])
    timed("delete_asset", [("DELETE", f"/assets/{asset_id}", {"headers": admin}, 200) for asset_id in deleted])
    return timings


def format_timings(timings, title="Wall time per group"):
    lines = [title, f"{platform.system()} {platform.release()}, Python {platform.python_version()}", "-" * len(title)]
    for group, seconds in timings.items():
        lines.append(f"{group:<13} {CALLS[group]:>4} calls  {seconds * 1000:9.1f} ms total"
                     f"  {seconds * 1000 / CALLS[group]:8.3f} ms per call")
    lines.append(f"{'TOTAL':<13} {sum(CALLS.values()):>4} calls  {sum(timings.values()) * 1000:9.1f} ms total")
    return "\n".join(lines)


def best_of(repeats=3):
    """Run the workload ``repeats`` times on fresh databases; keep the fastest time of each group."""
    best = {}
    for _ in range(repeats):
        with assets_app() as (_, client, headers):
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
    print(format_timings(best_of(), "Assets workload, best of 3 runs"))
