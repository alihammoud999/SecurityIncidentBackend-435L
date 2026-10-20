"""Tests for Service 6: Security Reports (Karim Zarzour).

The Flask test client cannot receive the real HTTP calls the reports make, so
``ServiceClient`` is replaced by :class:`FakeServiceClient`: the threats and logs
lists come from the real database (Services 4 and 5), the other services return
fixed sample data.
"""

import pytest

from common.errors import APIError, ServiceUnavailable
from database import get_db
from services.audit_logs.models import LogRepository
from services.reports import report_builder
from services.threats.models import ThreatRepository

SAMPLE = {
    "/users": [{"user_id": i, "username": f"user{i}"} for i in range(1, 7)],
    "/assets": [
        {"asset_id": 1, "asset_type": "Server", "criticality_level": "Critical"},
        {"asset_id": 2, "asset_type": "Server", "criticality_level": "High"},
        {"asset_id": 3, "asset_type": "Workstation", "criticality_level": "Low"},
        {"asset_id": 4, "asset_type": "Database", "criticality_level": "Critical"},
    ],
    "/incidents": [
        {"incident_id": 1, "severity": "Critical", "status": "Open"},
        {"incident_id": 2, "severity": "High", "status": "Open"},
        {"incident_id": 3, "severity": "High", "status": "Under Investigation"},
        {"incident_id": 4, "severity": "Low", "status": "Closed"},
    ],
    "/vulnerabilities": [
        {"vulnerability_id": 1, "title": "Log4Shell", "cve_identifier": "CVE-2021-44228", "cvss_score": 10.0,
         "severity_level": "Critical", "affected_asset_id": 1, "status": "Open"},
        {"vulnerability_id": 2, "title": "OpenSSL", "cve_identifier": "CVE-2022-3602", "cvss_score": 7.5,
         "severity_level": "High", "affected_asset_id": 2, "status": "In Progress"},
        {"vulnerability_id": 3, "title": "Old TLS", "cve_identifier": "CVE-2014-3566", "cvss_score": 3.4,
         "severity_level": "Low", "affected_asset_id": 3, "status": "Resolved"},
    ],
}

THREATS = [
    {"threat_type": "IP Address", "threat_value": "185.220.101.45", "severity_level": "High"},
    {"threat_type": "Domain", "threat_value": "malicious-login-portal.com", "severity_level": "Critical"},
    {"threat_type": "Domain", "threat_value": "evil-updates.net", "severity_level": "Critical"},
    {"threat_type": "Malware Signature", "threat_value": "Trojan.Emotet.Gen", "severity_level": "Medium"},
]

REPORTS = ("summary", "incidents", "assets", "threats", "vulnerabilities", "activity")


class FakeServiceClient:
    """Stands in for ``ServiceClient``: records the paths called and returns test data."""

    calls = []
    failures = {}  # path -> exception to raise

    def get(self, path, params=None):
        FakeServiceClient.calls.append(path)
        if path in self.failures:
            raise self.failures[path]
        if path == "/threats":
            return ThreatRepository().find_all()
        if path == "/logs":
            return LogRepository().find_all()
        return SAMPLE[path]


@pytest.fixture(autouse=True)
def fake_client(monkeypatch):
    FakeServiceClient.calls = []
    FakeServiceClient.failures = {}
    monkeypatch.setattr(report_builder, "ServiceClient", FakeServiceClient)
    return FakeServiceClient


@pytest.fixture
def admin(login):
    return login("admin")


@pytest.fixture
def threats(client, admin):
    for threat in THREATS:
        client.post("/threats", json={**threat, "description": "test", "source": "test"}, headers=admin)


def _report(client, headers, name):
    response = client.get(f"/reports/{name}", headers=headers)
    assert response.status_code == 200, response.get_json()
    body = response.get_json()
    assert body["developed_by"] == "Karim Zarzour" and response.headers["X-Developed-By"] == "Karim Zarzour"
    return body["data"]


# --- Access control -------------------------------------------------------------

@pytest.mark.parametrize("name", REPORTS)
def test_admin_and_auditor_can_generate_reports(client, login, name):
    for role in ("admin", "auditor"):
        assert _report(client, login(role), name)["generated_at"]


@pytest.mark.parametrize("name", REPORTS)
@pytest.mark.parametrize("role", ["analyst", "employee"])
def test_analyst_and_employee_cannot_generate_reports(client, login, fake_client, name, role):
    response = client.get(f"/reports/{name}", headers=login(role))
    assert response.status_code == 403
    assert response.get_json() == {"status": "error", "developed_by": "Karim Zarzour",
                                   "message": "User does not have permission to perform this operation"}
    assert fake_client.calls == []  # rejected before any data is collected


def test_reports_require_login(client):
    assert client.get("/reports/summary").status_code == 401


# --- Report contents ----------------------------------------------------------

def test_summary_report(client, admin, threats, fake_client):
    data = _report(client, admin, "summary")
    assert data["users"] == 6 and data["assets"] == 4
    assert data["open_incidents"] == 2  # status exactly "Open"
    assert data["critical_threats"] == 2 and data["total_threats"] == 4
    assert data["total_incidents"] == 4
    assert data["incidents_by_severity"] == {"Low": 1, "Medium": 0, "High": 2, "Critical": 1}
    recent = [log["log_id"] for log in data["recent_activities"]]
    assert len(recent) == 5 and recent == sorted(recent, reverse=True)
    assert fake_client.calls == ["/users", "/assets", "/incidents", "/threats", "/logs"]


def test_incident_report(client, admin):
    data = _report(client, admin, "incidents")
    assert data["total_incidents"] == 4
    assert data["incidents_by_severity"] == {"Low": 1, "Medium": 0, "High": 2, "Critical": 1}
    assert data["incidents_by_status"] == {"Open": 2, "Under Investigation": 1, "Mitigated": 0,
                                           "Resolved": 0, "Closed": 1}


def test_asset_report(client, admin):
    data = _report(client, admin, "assets")
    assert data["total_assets"] == 4 and data["critical_assets"] == 2
    assert data["assets_by_type"] == {"Server": 2, "Workstation": 1, "Database": 1, "Application": 0,
                                      "Network Device": 0, "Cloud Resource": 0}


def test_threat_report_matches_database(client, login, threats, app):
    data = _report(client, login("auditor"), "threats")
    assert data["total_threats"] == 4
    assert data["threats_by_severity"] == {"Low": 0, "Medium": 1, "High": 1, "Critical": 2}
    assert data["threats_by_type"] == {"IP Address": 1, "Domain": 2, "File Hash": 0,
                                       "Malware Signature": 1, "Other": 0}
    with app.app_context():
        expected = [row[0] for row in get_db().execute(
            "SELECT threat_id FROM threats ORDER BY date_added DESC, threat_id DESC LIMIT 5")]
    assert [t["threat_id"] for t in data["recent_threats"]] == expected


def test_threat_report_with_no_threats(client, admin):
    data = _report(client, admin, "threats")
    assert data["total_threats"] == 0 and data["recent_threats"] == []
    assert set(data["threats_by_severity"].values()) == {0}


def test_vulnerability_report(client, admin):
    data = _report(client, admin, "vulnerabilities")
    assert data["total_vulnerabilities"] == 3
    assert data["vulnerabilities_by_severity"] == {"Low": 1, "Medium": 0, "High": 1, "Critical": 1}
    assert data["vulnerabilities_by_status"] == {"Open": 1, "Under Investigation": 0, "In Progress": 1,
                                                 "Resolved": 1, "Closed": 0}
    assert data["critical_vulnerabilities"] == 1
    assert data["critical_vulnerability_list"][0]["cve_identifier"] == "CVE-2021-44228"


def test_activity_report_matches_database(client, login, app):
    client.post("/users/login", json={"username": "admin", "password": "wrong"})
    client.post("/users/login", json={"username": "analyst", "password": "wrong"})
    login("analyst")
    client.get("/logs", headers=login("employee"))  # PERMISSION_DENIED
    data = _report(client, login("auditor"), "activity")
    with app.app_context():
        db = get_db()
        total = db.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        top = [tuple(row) for row in db.execute(
            "SELECT action, COUNT(*) FROM logs GROUP BY action ORDER BY COUNT(*) DESC, action LIMIT 5")]
    assert data["total_activities"] == total == 6
    assert data["login_attempts"] == 5 and data["successful_logins"] == 3 and data["failed_login_attempts"] == 2
    assert [(item["action"], item["count"]) for item in data["most_performed_actions"]] == top
    assert top[0] == ("LOGIN_SUCCESS", 3)


def test_count_by_keeps_unexpected_values():
    records = [{"severity": "High"}, {"severity": "Unknown"}]
    assert report_builder.ReportBuilder.count_by(records, "severity", ("Low", "High")) == \
        {"Low": 0, "High": 1, "Unknown": 1}


# --- Failing source services ------------------------------------------------------

@pytest.mark.parametrize("name, path, service", [
    ("summary", "/users", "Users and Identity Management Service"),
    ("summary", "/incidents", "Incident Management Service"),
    ("assets", "/assets", "Asset Management Service"),
    ("incidents", "/incidents", "Incident Management Service"),
    ("vulnerabilities", "/vulnerabilities", "Vulnerability Management Service"),
    ("threats", "/threats", "Threat Intelligence Service"),
    ("activity", "/logs", "Security Audit Logging Service"),
])
def test_failing_service_is_named(client, admin, fake_client, name, path, service):
    fake_client.failures[path] = APIError("Retrieve All is not implemented yet", 501)
    response = client.get(f"/reports/{name}", headers=admin)
    body = response.get_json()
    assert response.status_code == 503 and body["status"] == "error"
    assert service in body["message"] and "501" in body["message"] and body["developed_by"] == "Karim Zarzour"


def test_unreachable_service_is_named(client, admin, fake_client):
    fake_client.failures["/assets"] = ServiceUnavailable("Could not reach the service at /assets")
    body = client.get("/reports/assets", headers=admin).get_json()
    assert "Asset Management Service" in body["message"] and "Could not reach" in body["message"]


def test_unexpected_response_is_rejected(client, admin, monkeypatch):
    monkeypatch.setitem(SAMPLE, "/assets", {"not": "a list"})
    response = client.get("/reports/assets", headers=admin)
    assert response.status_code == 503 and "unexpected response" in response.get_json()["message"]
