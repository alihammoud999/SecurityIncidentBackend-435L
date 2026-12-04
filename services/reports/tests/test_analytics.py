"""Enhancement: Security Data Analytics (GET /reports/analytics and services/reports/analytics.py)."""

from datetime import datetime, timezone

import pytest

from services.reports import analytics

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


def get(client, headers, query=""):
    response = client.get(f"/reports/analytics{query}", headers=headers)
    assert response.status_code == 200, response.get_json()
    return response


def test_analytics_end_to_end(client, network, admin, security_data):
    response = get(client, admin)
    data = response.get_json()["data"]
    assert response.headers["X-Cache"] == "MISS" and response.get_json()["developed_by"] == "Karim Zarzour"
    assert sorted(path for _, path in network.calls) == ["/assets", "/incidents", "/logs", "/threats",
                                                         "/vulnerabilities"]
    # web-01: (10.0 + 9.8 CVSS + 10 for the open Critical incident) x 2.0 = 59.6
    # db-01:  7.5 CVSS (its incident is resolved) x 2.0 = 15.0; the other assets have nothing open
    assert [(a["asset_name"], a["risk_score"], a["risk_level"]) for a in data["asset_risk_ranking"]] == \
        [("web-01", 59.6, "Critical"), ("db-01", 15.0, "Medium")]
    assert data["asset_risk_ranking"][0]["highest_cvss"] == 10.0 and data["assets_at_risk"] == 2
    assert data["overall_risk_level"] == "Critical"
    assert data["mean_time_to_resolve_hours"]["overall"] == 15.0                  # 24 h and 6 h
    assert data["mean_time_to_resolve_hours"]["by_severity"] == {"Low": 6.0, "Medium": None, "High": 24.0,
                                                                  "Critical": None}
    assert data["brute_force_suspects"] == []                                    # 3 failures < 5
    assert data["permission_violations"] == [{"username": "employee", "denied_requests": 2}]
    assert data["threat_landscape"] == {"total_indicators": 6, "critical_or_high_percent": 66.7,
                                        "most_common_type": "Domain"}
    assert any("web-01" in finding for finding in data["key_findings"])


def test_threshold_reveals_brute_force(client, network, headers_for, security_data):
    data = get(client, headers_for("auditor"), "?failed_login_threshold=3").get_json()["data"]
    assert data["brute_force_suspects"] == [{"account": "analyst", "failed_logins": 3,
                                             "last_attempt": "2026-12-01T08:03:00Z"}]
    assert any("brute-force" in finding for finding in data["key_findings"])


def test_days_sets_the_trend_window(client, network, admin, security_data):
    trend = get(client, admin, "?days=7").get_json()["data"]["incident_trend"]
    assert trend["days"] == 7 and len(trend["per_day"]) == 7


def test_second_call_uses_the_cache(client, network, admin, security_data):
    get(client, admin)
    assert get(client, admin, "?days=30").headers["X-Cache"] == "HIT" and len(network.calls) == 5


@pytest.mark.parametrize("query", ["?days=0", "?days=91", "?days=abc", "?days=-3", "?days=7.5",
                                   "?failed_login_threshold=1", "?failed_login_threshold=101", "?top=3"])
def test_bad_parameters_give_400(client, network, admin, query):
    assert client.get(f"/reports/analytics{query}", headers=admin).status_code == 400
    assert network.calls == []


@pytest.mark.parametrize("query", ["?days=1", "?days=90", "?failed_login_threshold=2&days=45"])
def test_boundary_parameters_are_accepted(client, network, admin, query):
    get(client, admin, query)


@pytest.mark.parametrize("user", ["analyst", "employee"])
def test_only_admin_and_auditor(client, network, headers_for, user):
    assert client.get("/reports/analytics", headers=headers_for(user)).status_code == 403


def test_failing_source_gives_503(client, network, admin, security_data):
    network.down.add("/vulnerabilities")
    response = client.get("/reports/analytics", headers=admin)
    assert response.status_code == 503 and "Vulnerability Management Service" in response.get_json()["message"]


def test_empty_system(client, network, admin):
    data = get(client, admin).get_json()["data"]
    assert data["overall_risk_level"] == "Low" and data["asset_risk_ranking"] == []
    assert data["key_findings"] == ["No significant risk found in the analysed data"]
    assert data["mean_time_to_resolve_hours"]["overall"] is None


# --- Pure functions -----------------------------------------------------------------

def incident(created, severity="High", status="Open", asset_id=None, resolved=None):
    return {"creation_date": created, "severity": severity, "status": status, "asset_id": asset_id,
            "resolution_date": resolved}


def test_trend_counts_per_day_and_direction():
    incidents = [incident("2026-11-29T10:00:00Z"), incident("2026-12-03T09:00:00Z"),
                 incident("2026-12-04T01:00:00Z"), incident("2026-12-04T11:00:00Z"),
                 incident("2026-11-20T10:00:00Z"),        # outside the 6-day window
                 incident("not a date"), incident(None)]
    trend = analytics.incident_trend(incidents, 6, NOW)
    assert [day["incidents"] for day in trend["per_day"]] == [1, 0, 0, 0, 1, 2]
    assert trend["per_day"][0]["date"] == "2026-11-29" and trend["per_day"][-1]["date"] == "2026-12-04"
    assert (trend["first_half"], trend["second_half"], trend["direction"]) == (1, 3, "rising")


@pytest.mark.parametrize("dates, direction", [
    (["2026-12-01T00:00:00Z", "2026-12-01T05:00:00Z"], "falling"),
    (["2026-12-01T00:00:00Z", "2026-12-04T05:00:00Z"], "stable"),
    ([], "stable"),
])
def test_trend_direction(dates, direction):
    assert analytics.incident_trend([incident(d) for d in dates], 4, NOW)["direction"] == direction


def test_one_day_window():
    trend = analytics.incident_trend([incident("2026-12-04T00:00:00Z")], 1, NOW)
    assert trend["total"] == 1 and trend["direction"] == "stable"


def test_time_to_resolve_ignores_bad_data():
    incidents = [incident("2026-12-01T00:00:00Z", resolved="2026-12-01T12:00:00Z"),
                 incident("2026-12-02T00:00:00Z", resolved="2026-12-01T00:00:00Z"),   # resolved before created
                 incident("2026-12-01T00:00:00+02:00", resolved="2026-12-01T00:00:00Z")]   # timezone aware: 2 h
    result = analytics.mean_time_to_resolve(incidents)
    assert result["overall"] == 7.0 and result["resolved_incidents"] == 2


@pytest.mark.parametrize("score, level", [(0, "Low"), (7.9, "Low"), (8, "Medium"), (19.9, "Medium"),
                                          (20, "High"), (39.9, "High"), (40, "Critical"), (500, "Critical")])
def test_risk_level_boundaries(score, level):
    assert analytics.risk_level(score) == level


def test_asset_risk_weights_and_ordering():
    assets = [{"asset_id": 1, "asset_name": "a", "criticality_level": "Low"},
              {"asset_id": 2, "asset_name": "b", "criticality_level": "High"},
              {"asset_id": 3, "asset_name": "c", "criticality_level": "Medium"}]
    vulns = [{"affected_asset_id": 1, "cvss_score": 8.0, "status": "Open"},
             {"affected_asset_id": 2, "cvss_score": 5.0, "status": "Closed"},
             {"affected_asset_id": 3, "cvss_score": None, "status": "Open"}]
    incidents = [incident("2026-12-01T00:00:00Z", "Medium", "Mitigated", asset_id=2),
                 incident("2026-12-01T00:00:00Z", "Unknown", "Open", asset_id=3)]
    ranking = analytics.asset_risk(assets, vulns, incidents)
    assert [(r["asset_id"], r["risk_score"]) for r in ranking] == [(2, 6.0), (1, 4.0), (3, 0.0)]


def test_failed_logins_of_unknown_accounts_are_counted_by_name():
    logs = [{"action": "LOGIN_FAILED", "username": None, "description": "Failed login attempt for 'root'",
             "timestamp": f"2026-12-04T0{n}:00:00Z"} for n in range(4)]
    logs.append({"action": "LOGIN_FAILED", "username": None, "description": "no quotes", "timestamp": "x"})
    assert analytics.brute_force_suspects(logs, 4) == [{"account": "root", "failed_logins": 4,
                                                        "last_attempt": "2026-12-04T03:00:00Z"}]


def test_brute_force_alone_raises_the_overall_risk_to_high():
    logs = [{"action": "LOGIN_FAILED", "username": "bob", "timestamp": "t"}] * 6
    result = analytics.analyse([], [], [], logs, [], now=NOW)
    assert result["overall_risk_level"] == "High" and len(result["key_findings"]) == 1


def test_parse_time():
    assert analytics.parse_time("2026-12-04T10:00:00") == datetime(2026, 12, 4, 10, tzinfo=timezone.utc)
    for bad in ("", None, 5, "yesterday"):
        assert analytics.parse_time(bad) is None
