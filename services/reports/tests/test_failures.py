"""What a report does when a service it depends on fails: always 503, naming the failing service."""

import pytest

from services.reports.tests.conftest import build_app


@pytest.mark.parametrize("name, path, service", [
    ("summary", "/users", "Users and Identity Management Service"),
    ("summary", "/logs", "Security Audit Logging Service"),
    ("assets", "/assets", "Asset Management Service"),
    ("incidents", "/incidents", "Incident Management Service"),
    ("threats", "/threats", "Threat Intelligence Service"),
    ("vulnerabilities", "/vulnerabilities", "Vulnerability Management Service"),
    ("activity", "/logs", "Security Audit Logging Service"),
])
def test_stopped_service_gives_503_naming_it(client, network, admin, name, path, service):
    network.down.add(path)
    response = client.get(f"/reports/{name}", headers=admin)
    body = response.get_json()
    assert response.status_code == 503
    assert service in body["message"] and "Could not reach" in body["message"]
    assert body["developed_by"] == "Karim Zarzour"


@pytest.mark.parametrize("status", [500, 503, 404, 403])
def test_service_error_status_is_reported(client, network, admin, status):
    network.responses["/threats"] = (status, {"status": "error", "message": "boom"})
    response = client.get("/reports/threats", headers=admin)
    assert response.status_code == 503
    assert f"returned {status}: boom" in response.get_json()["message"]


@pytest.mark.parametrize("body", [{"status": "success", "data": {"not": "a list"}}, None, {"data": 5}])
def test_unexpected_answer_gives_503(client, network, admin, body):
    network.responses["/assets"] = (200, body)
    response = client.get("/reports/assets", headers=admin)
    assert response.status_code == 503 and "unexpected response" in response.get_json()["message"]


def test_first_failing_source_stops_the_summary(client, network, admin):
    network.down.add("/incidents")
    client.get("/reports/summary", headers=admin)
    assert [path for _, path in network.calls] == ["/users", "/assets", "/incidents"]


def test_bug_in_report_code_gives_500_without_details(client, network, admin, monkeypatch):
    from services.reports.report_builder import ReportBuilder

    def broken(self):
        raise ZeroDivisionError("secret internal detail")

    monkeypatch.setattr(ReportBuilder, "assets", broken)
    response = client.get("/reports/assets", headers=admin)
    assert response.status_code == 500 and "secret" not in response.get_data(as_text=True)


def test_fault_demo_gives_500(db_path):
    response = build_app(db_path, ENABLE_FAULT_DEMO=True).test_client().get("/debug/fault")
    assert response.status_code == 500 and set(response.get_json()) == {"status", "message", "error_id"}


def test_service_urls_come_from_the_environment(db_path, network, headers_for):
    """In Docker Compose each source service has its own URL, e.g. THREATS_URL=http://threats:5004."""
    app = build_app(db_path, SERVICE_URLS={"threats": "http://threats:5004", "audit_logs": "http://audit-logs:5005"})
    calls = []
    real = network.request
    network.request = lambda method, url, **kw: (calls.append(url), real(method, url, **kw))[1]
    from common import service_client
    service_client.requests.request = network.request
    with app.app_context():
        headers = headers_for("admin")
    app.test_client().get("/reports/summary", headers=headers)
    assert "http://threats:5004/threats" in calls and "http://audit-logs:5005/logs" in calls
    assert "http://127.0.0.1:5000/users" in calls          # no USERS_URL: the single-app fallback
