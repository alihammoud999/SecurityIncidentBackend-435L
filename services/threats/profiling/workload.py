"""A fixed, repeatable workload on the Threat Intelligence service, used by every profiling script.

It builds a Threats-only app on a temporary database (never ``security_system.db``),
adds ``THREAT_COUNT`` indicators, then sends the same requests every time through the
real routes (Flask test client, so no network noise):

=================  =====  ==============================================
Group              Calls  Request
=================  =====  ==============================================
list_threats       30     GET /threats                         (analyst)
get_threat         400    GET /threats/<id>                    (auditor)
search_threats     200    GET /threats/search?...              (analyst)
add_threat         150    POST /threats                        (admin)
update_threat      150    PUT /threats/<id>                    (admin)
feed_dry_run       10     POST /threats/feed/import dry run    (admin)
=================  =====  ==============================================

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
from common.auth import create_token            # noqa: E402
from config import TestConfig                   # noqa: E402
from database import get_db, utc_now            # noqa: E402
from seed import seed_users                     # noqa: E402

SERVICE = "threats"
THREAT_COUNT = 2000
CALLS = {"list_threats": 30, "get_threat": 400, "search_threats": 200, "add_threat": 150,
         "update_threat": 150, "feed_dry_run": 10}
TYPES = ("IP Address", "Domain", "File Hash", "Malware Signature", "Other")
SEVERITIES = ("Low", "Medium", "High", "Critical")
SOURCES = ("AbuseIPDB", "PhishTank", "VirusTotal", "Internal SOC", "CERT", "MockIntel")


def _value(kind, n):
    if kind == "IP Address":
        return f"10.{n // 65536 % 256}.{n // 256 % 256}.{n % 256}"
    if kind == "Domain":
        return f"malicious-site-{n}.com"
    if kind == "File Hash":
        return f"{n:032x}"
    return f"Indicator.Sample.{n}"


@contextmanager
def service_app():
    """Yield ``(app, client, headers)`` for a Threats-only app on a fresh, filled temporary database."""
    with tempfile.TemporaryDirectory() as folder:
        app = create_app(TestConfig, services=[SERVICE], DATABASE=os.path.join(folder, "profile.db"))
        with app.app_context():
            seed_users()
            rows = [(TYPES[n % 5], _value(TYPES[n % 5], n), f"Profiling indicator {n}", SEVERITIES[n % 4],
                     SOURCES[n % 6], utc_now()) for n in range(THREAT_COUNT)]
            db = get_db()
            db.executemany("INSERT INTO threats (threat_type, threat_value, description, severity_level, source,"
                           " date_added) VALUES (?, ?, ?, ?, ?, ?)", rows)
            db.commit()
            users = {row["username"]: dict(row) for row in db.execute("SELECT * FROM users")}
            headers = {name: {"Authorization": f"Bearer {create_token(user)}"} for name, user in users.items()}
        yield app, app.test_client(), headers
        with app.app_context():
            get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")    # release the file (Windows)


def run(client, headers, check=True):
    """Send the whole workload once. Returns ``{group: seconds}``."""
    rng = random.Random(435)
    timings = {}

    def timed(group, requests):
        start = time.perf_counter()
        for method, path, kwargs, expected in requests:
            response = client.open(path, method=method, **kwargs)
            if check and response.status_code != expected:
                raise AssertionError(f"{method} {path} -> {response.status_code}: {response.get_json()}")
        timings[group] = time.perf_counter() - start

    admin, analyst, auditor = headers["admin"], headers["analyst"], headers["auditor"]
    timed("list_threats", [("GET", "/threats", {"headers": analyst}, 200)] * CALLS["list_threats"])
    timed("get_threat", [("GET", f"/threats/{rng.randrange(1, THREAT_COUNT + 1)}", {"headers": auditor}, 200)
                         for _ in range(CALLS["get_threat"])])
    searches = ["threat_type=Domain", "severity_level=Critical", "source=soc", "threat_value=site-1",
                "threat_type=IP%20Address&severity_level=High"]
    timed("search_threats", [("GET", f"/threats/search?{searches[n % 5]}", {"headers": analyst}, 200)
                             for n in range(CALLS["search_threats"])])
    suffix = rng.randrange(10 ** 6)
    timed("add_threat", [("POST", "/threats", {"headers": admin, "json": {
        "threat_type": "Domain", "threat_value": f"new-{suffix}-{n}.net", "description": "Profiling",
        "severity_level": SEVERITIES[n % 4], "source": "Profiling"}}, 201) for n in range(CALLS["add_threat"])])
    timed("update_threat", [("PUT", f"/threats/{rng.randrange(1, THREAT_COUNT + 1)}", {"headers": admin, "json": {
        "severity_level": rng.choice(SEVERITIES)}}, 200) for _ in range(CALLS["update_threat"])])
    timed("feed_dry_run", [("POST", "/threats/feed/import", {"headers": admin, "json": {"dry_run": True}}, 200)]
          * CALLS["feed_dry_run"])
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
    """Run the workload ``repeats`` times on fresh databases; keep the fastest time of each group."""
    best = {}
    for _ in range(repeats):
        with service_app() as (_, client, headers):
            for group, seconds in run(client, headers).items():
                best[group] = min(seconds, best.get(group, seconds))
    return best


def output_folder(argv):
    """``before`` or ``after`` from the command line -> the folder the results are saved in."""
    stage = argv[1] if len(argv) > 1 else "before"
    if stage not in ("before", "after"):
        sys.exit("Usage: python profiling/<script>.py [before|after]")
    folder = os.path.join(PROFILING_DIR, stage)
    os.makedirs(folder, exist_ok=True)
    return stage, folder


def original(view):
    """The route function itself, under the @require_roles wrapper."""
    return getattr(view, "__wrapped__", view)


def line_profile_targets():
    """Functions whose lines line_profiler times."""
    from common import auth
    from database import Repository
    from services.threats import routes, signature
    return [original(routes.get_all_threats), original(routes.search_threats), original(routes.get_threat),
            original(routes.add_threat), original(routes.update_threat), Repository.search, Repository.find_all,
            auth.authenticate, signature.sign_responses]


def memory_target(client, headers):
    """The request memory_profiler follows line by line (the one handling the most data)."""
    from database import Repository
    from services.threats import routes
    return ([routes.get_all_threats.__wrapped__, Repository.find_all],
            lambda: client.get("/threats", headers=headers["analyst"]),
            f"GET /threats with {THREAT_COUNT} indicators")


if __name__ == "__main__":
    print(format_timings(best_of(), "Threats workload, best of 3 runs"))
