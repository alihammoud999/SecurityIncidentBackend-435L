"""A fixed, repeatable workload on the Security Reports service, used by every profiling script.

Reports have no table: each one calls other services over HTTP and downloads their full
record lists. Here the "network" is replaced by an in-process backend app running the
other services on the SAME temporary database (``requests.request`` is redirected to its
test client), so the profile contains the real work of BOTH sides of every call:
the source service serializing its list to JSON, and the Reports service parsing it.

The database (never ``security_system.db``) holds 2,000 threats, 1,000 assets,
1,000 incidents, 1,000 vulnerabilities and 5,000 audit logs. The cache enhancement is
switched OFF (``REPORT_CACHE_ENABLED=0``) so every report really fetches its data:

==================  =====  ==========================================
Group               Calls  Request (admin)
==================  =====  ==========================================
summary             10     GET /reports/summary   (5 source services)
incidents           10     GET /reports/incidents
assets              10     GET /reports/assets
threats             10     GET /reports/threats
vulnerabilities     10     GET /reports/vulnerabilities
activity            10     GET /reports/activity
analytics           10     GET /reports/analytics (5 source services)
==================  =====  ==========================================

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

PROFILING_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(PROFILING_DIR, "..", "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app                      # noqa: E402
from common import service_client               # noqa: E402
from common.auth import create_token            # noqa: E402
from config import TestConfig                   # noqa: E402
from database import get_db                     # noqa: E402
from seed import seed_users                     # noqa: E402

SERVICE = "reports"
COUNTS = {"threats": 2000, "assets": 1000, "incidents": 1000, "vulnerabilities": 1000, "logs": 5000}
REPORTS = ("summary", "incidents", "assets", "threats", "vulnerabilities", "activity", "analytics")
CALLS = {name: 10 for name in REPORTS}
SOURCES = ["users", "assets", "incidents", "threats", "audit_logs", "vulnerabilities"]
SEVERITIES = ("Low", "Medium", "High", "Critical")


class _Response:
    def __init__(self, response):
        self.status_code = response.status_code
        self._data = response.get_data()

    def json(self):
        import json
        return json.loads(self._data)


def _seed(db):
    rng = random.Random(6)
    stamp = "2026-11-{:02d}T{:02d}:00:00Z"
    db.executemany("INSERT INTO assets (asset_name, asset_type, ip_address, department, criticality_level, status,"
                   " created_date) VALUES (?, ?, ?, 'IT', ?, 'Active', ?)",
                   [(f"asset-{n}", ("Server", "Workstation", "Database", "Application")[n % 4], f"10.1.{n // 256}.{n % 256}",
                     SEVERITIES[n % 4], stamp.format(1 + n % 28, n % 24)) for n in range(COUNTS["assets"])])
    db.executemany("INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, status,"
                   " creation_date, resolution_date) VALUES (?, 'd', 'Other', ?, 1, ?, ?, ?, ?)",
                   [(f"incident {n}", SEVERITIES[n % 4], 1 + n % COUNTS["assets"],
                     ("Open", "Under Investigation", "Mitigated", "Resolved", "Closed")[n % 5],
                     stamp.format(1 + n % 28, n % 20), stamp.format(1 + n % 28, 20 + n % 4) if n % 5 >= 3 else None)
                    for n in range(COUNTS["incidents"])])
    db.executemany("INSERT INTO threats (threat_type, threat_value, description, severity_level, source, date_added)"
                   " VALUES ('Domain', ?, 'd', ?, 'feed', ?)",
                   [(f"bad-{n}.com", SEVERITIES[n % 4], stamp.format(1 + n % 28, n % 24)) for n in range(COUNTS["threats"])])
    db.executemany("INSERT INTO vulnerabilities (title, description, cve_identifier, cvss_score, severity_level,"
                   " affected_asset_id, discovery_source, status, creation_date) VALUES (?, 'd', ?, ?, ?, ?, 'scan', ?, ?)",
                   [(f"vuln {n}", f"CVE-2026-{10000 + n}", round(rng.uniform(0, 10), 1), SEVERITIES[n % 4],
                     1 + n % COUNTS["assets"], ("Open", "In Progress", "Resolved")[n % 3], stamp.format(1 + n % 28, 8))
                    for n in range(COUNTS["vulnerabilities"])])
    db.executemany("INSERT INTO logs (user_id, username, action, description, timestamp, severity_level, related_service)"
                   " VALUES (?, ?, ?, 'd', ?, 'Information', 'users')",
                   [(1 + n % 4, ("admin", "analyst", "employee", "auditor")[n % 4],
                     ("LOGIN_SUCCESS", "LOGIN_FAILED", "THREAT_ADDED", "PERMISSION_DENIED", "ASSET_UPDATED")[n % 5],
                     stamp.format(1 + n % 28, n % 24)) for n in range(COUNTS["logs"])])
    db.commit()


@contextmanager
def service_app():
    """Yield ``(app, client, headers)``: a Reports-only app whose HTTP calls reach an in-process backend."""
    with tempfile.TemporaryDirectory() as folder:
        database = os.path.join(folder, "profile.db")
        app = create_app(TestConfig, services=[SERVICE], DATABASE=database, REPORT_CACHE_ENABLED="0")
        backend = create_app(TestConfig, services=SOURCES, DATABASE=database).test_client()
        with app.app_context():
            seed_users()
            _seed(get_db())
            admin = dict(get_db().execute("SELECT * FROM users WHERE username = 'admin'").fetchone())
            headers = {"admin": {"Authorization": f"Bearer {create_token(admin)}"}}

        def network(method, url, json=None, params=None, headers=None, timeout=None):
            path = "/" + url.split("://", 1)[1].split("/", 1)[1]
            return _Response(backend.open(path, method=method, json=json, query_string=params, headers=headers))

        real_request = service_client.requests.request
        service_client.requests.request = network
        try:
            yield app, app.test_client(), headers
        finally:
            service_client.requests.request = real_request
            with app.app_context():
                get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")


def run(client, headers, check=True):
    timings = {}
    for name in REPORTS:
        start = time.perf_counter()
        for _ in range(CALLS[name]):
            response = client.get(f"/reports/{name}", headers=headers["admin"])
            if check and response.status_code != 200:
                raise AssertionError(f"/reports/{name} -> {response.status_code}: {response.get_json()}")
        timings[name] = time.perf_counter() - start
    return timings


def format_timings(timings, title="Wall time per group"):
    lines = [title, f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
             "-" * len(title)]
    for group, seconds in timings.items():
        lines.append(f"{group:<16} {CALLS[group]:>4} calls  {seconds * 1000:9.1f} ms total"
                     f"  {seconds * 1000 / CALLS[group]:8.3f} ms per call")
    lines.append(f"{'TOTAL':<16} {sum(CALLS.values()):>4} calls  {sum(timings.values()) * 1000:9.1f} ms total")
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
    from common.service_client import ServiceClient
    from services.reports import analytics, report_builder, routes
    from services.threats import signature
    return [original(routes.summary_report), original(routes.analytics_report),
            report_builder.ReportDataSource.fetch, report_builder.ReportBuilder.summary,
            report_builder.ReportBuilder.activity, ServiceClient.call, analytics.analyse, analytics.asset_risk,
            analytics.incident_trend, signature.sign_responses]


def memory_target(client, headers):
    from services.reports import report_builder, routes
    return ([routes.summary_report.__wrapped__, report_builder.ReportBuilder.summary],
            lambda: client.get("/reports/summary", headers=headers["admin"]),
            "GET /reports/summary (5 source services, 9,000+ records)")


if __name__ == "__main__":
    print(format_timings(best_of(), "Reports workload, best of 3 runs"))
