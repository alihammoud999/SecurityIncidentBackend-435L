"""Enhancement tests: Security Response Recommendation."""

import pytest

from common.errors import APIError
from services.playbooks import recommendations


def _make(client, auth, name, category, severity, steps=2):
    body = {"playbook_name": name, "description": f"{name} procedure", "incident_category": category,
            "severity_level": severity}
    if steps:
        body["actions"] = [f"{name} step {n}" for n in range(1, steps + 1)]
    response = client.post("/playbooks", headers=auth("admin"), json=body)
    assert response.status_code == 201
    return response.get_json()["data"]


def _recommend(client, headers, query):
    return client.get(f"/playbooks/recommendations?{query}", headers=headers)


# --- Scoring (unit) ----------------------------------------------------------

@pytest.mark.parametrize("first, second, distance", [("Low", "Low", 0), ("Low", "Critical", 3),
                                                     ("High", "Medium", 1)])
def test_severity_distance(first, second, distance):
    assert recommendations.severity_distance(first, second) == distance


def test_unknown_severity_raises():
    with pytest.raises(ValueError):
        recommendations.severity_distance("Low", "Apocalyptic")


@pytest.mark.parametrize("playbook_severity, total, completed, expected", [
    ("High", 4, 4, 100),    # 50 category + 30 severity + 10 ready + 10 track record
    ("High", 4, 0, 90),
    ("Critical", 4, 2, 80),  # one level away: 15 + 5 track record
    ("Low", 0, 0, 50),       # two levels away and no steps
])
def test_score(playbook_severity, total, completed, expected):
    playbook = {"incident_category": "Malware Infection", "severity_level": playbook_severity,
                "total_actions": total, "completed_actions": completed}
    score, reasons = recommendations.score_playbook(playbook, "malware infection", "High")
    assert score == expected and reasons


def test_other_category_scores_zero():
    playbook = {"incident_category": "Phishing Attack", "severity_level": "High", "total_actions": 3,
                "completed_actions": 3}
    assert recommendations.score_playbook(playbook, "Malware Infection", "High") == (0, [])


# --- API -----------------------------------------------------------------------

def test_best_match_first(client, auth):
    _make(client, auth, "Malware - low", "Malware Infection", "Low")
    _make(client, auth, "Malware - critical", "Malware Infection", "Critical")
    _make(client, auth, "Phishing - critical", "Phishing Attack", "Critical")
    response = _recommend(client, auth("analyst"), "incident_category=Malware Infection&severity_level=Critical")
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert [r["playbook_name"] for r in data["recommendations"]] == ["Malware - critical", "Malware - low"]
    assert data["recommendations"][0]["score"] == 90 and "baseline_plan" not in data


def test_limit(client, auth):
    for n in range(4):
        _make(client, auth, f"DoS {n}", "Denial of Service", "High")
    data = _recommend(client, auth("admin"), "incident_category=Denial of Service&severity_level=High&limit=2")
    assert len(data.get_json()["data"]["recommendations"]) == 2


@pytest.mark.parametrize("category, first_step", [
    ("Data Leakage", "Stop the leak"),
    ("Insider Threat", "Contain the incident"),      # unknown category -> generic plan
])
def test_baseline_plan_when_nothing_matches(client, auth, category, first_step):
    data = _recommend(client, auth("admin"), f"incident_category={category}&severity_level=Low").get_json()["data"]
    assert data["recommendations"] == []
    assert data["baseline_plan"]["steps"][0]["action_description"].startswith(first_step)


@pytest.mark.parametrize("query", ["severity_level=High", "incident_category=Malware Infection",
                                   "incident_category=Malware Infection&severity_level=Huge",
                                   "incident_category=Malware Infection&severity_level=High&limit=0",
                                   "incident_category=Malware Infection&severity_level=High&limit=11",
                                   "incident_category=Malware Infection&severity_level=High&sort=asc"])
def test_bad_query_returns_400(client, auth, query):
    assert _recommend(client, auth("admin"), query).status_code == 400


@pytest.mark.parametrize("role", ["employee", "auditor"])
def test_roles(client, auth, role):
    assert _recommend(client, auth(role), "incident_category=Other&severity_level=Low").status_code == 403


def test_recommend_for_stored_incident(client, auth, monkeypatch):
    _make(client, auth, "Phishing - high", "Phishing Attack", "High")
    monkeypatch.setattr(recommendations, "fetch_incident",
                        lambda incident_id: {"incident_id": incident_id, "title": "CEO spoofed email",
                                             "category": "Phishing Attack", "severity": "High"})
    data = client.get("/playbooks/recommendations/incident/7", headers=auth("analyst")).get_json()["data"]
    assert data["incident_id"] == 7 and data["incident_title"] == "CEO spoofed email"
    assert data["recommendations"][0]["playbook_name"] == "Phishing - high"


def test_incident_not_found_is_passed_through(client, auth, monkeypatch):
    def missing(incident_id):
        raise APIError("Incident not found", 404)

    monkeypatch.setattr(recommendations, "fetch_incident", missing)
    assert client.get("/playbooks/recommendations/incident/404", headers=auth("admin")).status_code == 404


def test_incident_service_down_returns_503(client, auth, monkeypatch):
    monkeypatch.setenv("INCIDENTS_URL", "http://127.0.0.1:9")
    response = client.get("/playbooks/recommendations/incident/1", headers=auth("admin"))
    assert response.status_code == 503
