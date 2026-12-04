"""The six report endpoints, end to end: Reports -> HTTP -> the other services -> shared database."""

import pytest

REPORTS = ("summary", "incidents", "assets", "threats", "vulnerabilities", "activity")
SOURCES = {"summary": ["/users", "/assets", "/incidents", "/threats", "/logs"], "incidents": ["/incidents"],
           "assets": ["/assets"], "threats": ["/threats"], "vulnerabilities": ["/vulnerabilities"],
           "activity": ["/logs"]}


def report(client, headers, name):
    response = client.get(f"/reports/{name}", headers=headers)
    assert response.status_code == 200, response.get_json()
    body = response.get_json()
    assert body["developed_by"] == "Karim Zarzour" and response.headers["X-Developed-By"] == "Karim Zarzour"
    return body["data"]


@pytest.mark.parametrize("name", REPORTS)
@pytest.mark.parametrize("user", ["admin", "auditor"])
def test_admin_and_auditor_generate_every_report(client, network, headers_for, security_data, name, user):
    assert report(client, headers_for(user), name)["generated_at"].endswith("Z")
    assert [path for _, path in network.calls] == SOURCES[name]


@pytest.mark.parametrize("name", REPORTS)
@pytest.mark.parametrize("user", ["analyst", "employee"])
def test_other_roles_get_403_before_any_call(client, network, headers_for, name, user):
    response = client.get(f"/reports/{name}", headers=headers_for(user))
    assert response.status_code == 403 and network.calls == []


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer forged.token.value"}])
def test_no_or_fake_token_gives_401(client, network, headers):
    assert client.get("/reports/summary", headers=headers).status_code == 401
    assert network.calls == []


def test_expired_token_gives_401(client, network, expired_headers):
    response = client.get("/reports/threats", headers=expired_headers)
    assert response.status_code == 401 and "expired" in response.get_json()["message"]


def test_the_callers_token_is_forwarded(client, network, admin, security_data):
    report(client, admin, "assets")
    assert network.headers[0]["Authorization"] == admin["Authorization"]
    assert network.timeouts == [5]


def test_summary(client, network, admin, security_data):
    data = report(client, admin, "summary")
    assert (data["users"], data["assets"], data["open_incidents"], data["critical_threats"]) == (4, 4, 2, 2)
    assert data["total_incidents"] == 5 and data["total_threats"] == 6
    assert data["incidents_by_severity"] == {"Low": 1, "Medium": 1, "High": 2, "Critical": 1}
    recent = [log["log_id"] for log in data["recent_activities"]]
    assert len(recent) == 5 and recent == sorted(recent, reverse=True)


def test_incident_report(client, network, admin, security_data):
    data = report(client, admin, "incidents")
    assert data["incidents_by_status"] == {"Open": 2, "Under Investigation": 1, "Mitigated": 0,
                                           "Resolved": 1, "Closed": 1}


def test_asset_report(client, network, admin, security_data):
    data = report(client, admin, "assets")
    assert data["total_assets"] == 4 and data["critical_assets"] == 2
    assert data["assets_by_type"] == {"Server": 1, "Workstation": 1, "Database": 1, "Application": 1,
                                      "Network Device": 0, "Cloud Resource": 0}


def test_threat_report_lists_the_five_most_recent(client, network, admin, security_data):
    data = report(client, admin, "threats")
    assert data["threats_by_type"] == {"IP Address": 2, "Domain": 2, "File Hash": 1,
                                       "Malware Signature": 1, "Other": 0}
    # two threats share the newest date: the higher id comes first; the oldest one is left out
    assert [t["threat_value"] for t in data["recent_threats"]] == [
        "45.155.205.233", "Trojan.Emotet.Gen", "44d88612fea8a8f36de82e1278abb02f", "evil-updates.net",
        "malicious-login-portal.com"]


def test_vulnerability_report(client, network, admin, security_data):
    data = report(client, admin, "vulnerabilities")
    assert data["critical_vulnerabilities"] == 2
    assert [v["cve_identifier"] for v in data["critical_vulnerability_list"]] == ["CVE-2021-44228", "CVE-2022-22965"]
    assert data["vulnerabilities_by_status"]["Under Investigation"] == 1


def test_activity_report(client, network, admin, security_data):
    data = report(client, admin, "activity")
    assert data["total_activities"] == 8
    assert (data["login_attempts"], data["successful_logins"], data["failed_login_attempts"]) == (5, 2, 3)
    assert data["most_performed_actions"][0] == {"action": "LOGIN_FAILED", "count": 3}


@pytest.mark.parametrize("name", REPORTS)
def test_reports_on_an_empty_system(client, network, admin, name):
    data = report(client, admin, name)
    numbers = [value for key, value in data.items() if isinstance(value, int) and key != "users"]
    assert set(numbers) <= {0}


def test_unknown_report_gives_404(client, network, admin):
    assert client.get("/reports/payroll", headers=admin).status_code == 404


def test_post_to_a_report_gives_405(client, network, admin):
    assert client.post("/reports/summary", json={}, headers=admin).status_code == 405
