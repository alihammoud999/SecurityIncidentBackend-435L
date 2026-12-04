"""Fixtures for the Security Reports service test suite (Karim Zarzour).

The Reports service has no table of its own: it calls the other services' REST
APIs over HTTP (``common.service_client.ServiceClient``). The Flask test client
cannot receive real HTTP calls, so the :class:`Network` fixture replaces
``requests.request`` with a function that hands each call to an in-process
"backend" app running the other services on the SAME temporary database. The
real ``ServiceClient`` code (URL routing, token forwarding, error mapping) and
the other services' real routes and permission checks still run.

Every test gets its own copy of a seeded temporary database (never
``security_system.db``); the 4 accounts are created once in a template database.
"""

import shutil
from datetime import datetime, timedelta, timezone

import jwt
import pytest
import requests

from app import create_app
from common import service_client
from common.auth import TOKEN_ALGORITHM, create_token
from config import TestConfig
from database import get_db
from seed import seed_users
from services.users.models import UserRepository

#: The services a report reads from (they run in the "backend" app).
SOURCE_SERVICES = ["users", "assets", "incidents", "threats", "audit_logs", "vulnerabilities"]


def build_app(database, **overrides):
    """An app serving only the Reports service, on the given database file."""
    return create_app(TestConfig, services=["reports"], DATABASE=str(database), **overrides)


@pytest.fixture(scope="session")
def template_db(tmp_path_factory):
    path = tmp_path_factory.mktemp("reports-template") / "template.db"
    app = build_app(path)
    with app.app_context():
        seed_users()
        get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return path


@pytest.fixture
def db_path(template_db, tmp_path):
    path = tmp_path / "reports.db"
    shutil.copyfile(template_db, path)
    return path


@pytest.fixture
def app(db_path):
    return build_app(db_path)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def backend(db_path):
    """The other services (users, assets, incidents, threats, logs, vulnerabilities) in one app."""
    return create_app(TestConfig, services=SOURCE_SERVICES, DATABASE=str(db_path))


class FakeResponse:
    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("not JSON")
        return self._body


class Network:
    """Stands in for the HTTP network between the containers.

    * ``calls``           every ``(method, path)`` the Reports service sent
    * ``down``            paths whose service is unreachable (connection refused)
    * ``responses``       path -> ``(status, body)`` to answer instead of the real service
    * ``timeouts``        the ``timeout`` argument of every call
    """

    def __init__(self, backend):
        self.backend = backend.test_client()
        self.calls, self.down, self.responses, self.timeouts, self.headers = [], set(), {}, [], []

    def request(self, method, url, json=None, params=None, headers=None, timeout=None):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        self.calls.append((method, path))
        self.timeouts.append(timeout)
        self.headers.append(dict(headers or {}))
        if path in self.down:
            raise requests.ConnectionError(f"Connection refused: {url}")
        if path in self.responses:
            return FakeResponse(*self.responses[path])
        response = self.backend.open(path, method=method, json=json, query_string=params, headers=headers)
        return FakeResponse(response.status_code, response.get_json(silent=True))


@pytest.fixture
def network(backend, monkeypatch):
    net = Network(backend)
    monkeypatch.setattr(service_client.requests, "request", net.request)
    return net


@pytest.fixture
def seeded(app):
    with app.app_context():
        return {user["username"]: user for user in UserRepository().find_all()}


@pytest.fixture
def headers_for(app, seeded):
    def _headers(username):
        with app.app_context():
            return {"Authorization": f"Bearer {create_token(seeded[username])}"}

    return _headers


@pytest.fixture
def admin(headers_for):
    return headers_for("admin")


@pytest.fixture
def expired_headers(app, seeded):
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    payload = {"sub": str(seeded["admin"]["user_id"]), "username": "admin", "role": "admin",
               "iat": past, "exp": past + timedelta(hours=1)}
    return {"Authorization": f"Bearer {jwt.encode(payload, app.config['SECRET_KEY'], algorithm=TOKEN_ALGORITHM)}"}


@pytest.fixture
def insert(app):
    """``insert("assets", asset_name=..., ...)`` -> the new row id (writes straight to the shared database)."""

    def _insert(table, **row):
        with app.app_context():
            db = get_db()
            cursor = db.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' for _ in row)})",
                                list(row.values()))
            db.commit()
            return cursor.lastrowid

    return _insert


@pytest.fixture
def security_data(insert, seeded):
    """A small but complete data set: 4 assets, 5 incidents, 6 threats, 4 vulnerabilities, 8 logs."""
    admin_id, analyst_id = seeded["admin"]["user_id"], seeded["analyst"]["user_id"]
    assets = [insert("assets", asset_name=name, asset_type=kind, ip_address=ip, department="IT",
                     criticality_level=level, status="Active", created_date="2026-11-01T08:00:00Z")
              for name, kind, ip, level in [("web-01", "Server", "10.0.0.1", "Critical"),
                                            ("db-01", "Database", "10.0.0.2", "Critical"),
                                            ("pc-17", "Workstation", "10.0.1.17", "Low"),
                                            ("crm", "Application", "10.0.2.5", "Medium")]]
    for title, severity, status, asset, created, resolved in [
        ("Ransomware on web-01", "Critical", "Open", assets[0], "2026-11-28T09:00:00Z", None),
        ("Phishing wave", "High", "Under Investigation", None, "2026-11-29T10:00:00Z", None),
        ("SQL injection attempt", "High", "Resolved", assets[1], "2026-11-20T08:00:00Z", "2026-11-21T08:00:00Z"),
        ("USB malware", "Low", "Closed", assets[2], "2026-11-10T12:00:00Z", "2026-11-10T18:00:00Z"),
        ("Brute force on VPN", "Medium", "Open", None, "2026-12-01T07:00:00Z", None),
    ]:
        insert("incidents", title=title, description="d", category="Other", severity=severity,
               reporter_id=admin_id, asset_id=asset, assigned_analyst_id=analyst_id, status=status,
               creation_date=created, resolution_date=resolved)
    for n, (kind, value, level, added) in enumerate([
        ("IP Address", "185.220.101.45", "High", "2026-11-01T10:00:00Z"),
        ("Domain", "malicious-login-portal.com", "Critical", "2026-11-02T10:00:00Z"),
        ("Domain", "evil-updates.net", "Critical", "2026-11-03T10:00:00Z"),
        ("File Hash", "44d88612fea8a8f36de82e1278abb02f", "Medium", "2026-11-04T10:00:00Z"),
        ("Malware Signature", "Trojan.Emotet.Gen", "Low", "2026-11-05T10:00:00Z"),
        ("IP Address", "45.155.205.233", "High", "2026-11-05T10:00:00Z"),
    ]):
        insert("threats", threat_type=kind, threat_value=value, description="d", severity_level=level,
               source="test", date_added=added)
    for title, cve, cvss, level, asset, status in [
        ("Log4Shell", "CVE-2021-44228", 10.0, "Critical", assets[0], "Open"),
        ("OpenSSL overflow", "CVE-2022-3602", 7.5, "High", assets[1], "In Progress"),
        ("POODLE", "CVE-2014-3566", 3.4, "Low", assets[2], "Resolved"),
        ("Spring4Shell", "CVE-2022-22965", 9.8, "Critical", assets[0], "Under Investigation"),
    ]:
        insert("vulnerabilities", title=title, description="d", cve_identifier=cve, cvss_score=cvss,
               severity_level=level, affected_asset_id=asset, discovery_source="scan", status=status,
               creation_date="2026-11-15T08:00:00Z")
    for action, user, stamp in [("LOGIN_SUCCESS", "admin", "2026-12-01T08:00:00Z"),
                                ("LOGIN_FAILED", "analyst", "2026-12-01T08:01:00Z"),
                                ("LOGIN_FAILED", "analyst", "2026-12-01T08:02:00Z"),
                                ("LOGIN_FAILED", "analyst", "2026-12-01T08:03:00Z"),
                                ("LOGIN_SUCCESS", "analyst", "2026-12-01T08:04:00Z"),
                                ("PERMISSION_DENIED", "employee", "2026-12-01T09:00:00Z"),
                                ("THREAT_ADDED", "admin", "2026-12-01T10:00:00Z"),
                                ("PERMISSION_DENIED", "employee", "2026-12-01T11:00:00Z")]:
        insert("logs", user_id=seeded[user]["user_id"], username=user, action=action, description="d",
               timestamp=stamp, severity_level="Information", related_service="users")
    return {"assets": assets}
