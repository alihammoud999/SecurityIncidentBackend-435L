"""GET /threats, GET /threats/<id> and GET /threats/search."""

import pytest


def test_list_is_empty_at_first(client, admin):
    response = client.get("/threats", headers=admin)
    assert response.status_code == 200
    assert response.get_json()["data"] == []
    assert response.get_json()["message"] == "0 threat indicator(s) found"


def test_list_returns_every_threat_in_id_order(client, admin, sample_threats):
    data = client.get("/threats", headers=admin).get_json()["data"]
    assert [t["threat_id"] for t in data] == [t["threat_id"] for t in sample_threats]
    assert set(data[0]) == {"threat_id", "threat_type", "threat_value", "description", "severity_level",
                            "source", "date_added"}


@pytest.mark.parametrize("user, allowed", [("admin", True), ("analyst", True), ("auditor", True),
                                           ("employee", False)])
def test_who_can_read_threats(client, headers_for, sample_threats, user, allowed):
    threat_id = sample_threats[0]["threat_id"]
    for path in ("/threats", f"/threats/{threat_id}", "/threats/search?severity_level=High"):
        assert client.get(path, headers=headers_for(user)).status_code == (200 if allowed else 403)


def test_get_one_threat(client, admin, sample_threats):
    threat = sample_threats[1]
    response = client.get(f"/threats/{threat['threat_id']}", headers=admin)
    assert response.status_code == 200 and response.get_json()["data"] == threat


@pytest.mark.parametrize("threat_id", ["999", "0", "9223372036854775807", "99999999999999999999999"])
def test_unknown_or_huge_id_gives_404(client, admin, sample_threats, threat_id):
    response = client.get(f"/threats/{threat_id}", headers=admin)
    assert response.status_code == 404 and response.get_json()["status"] == "error"


@pytest.mark.parametrize("path", ["/threats/abc", "/threats/-1", "/threats/1.5"])
def test_non_integer_id_gives_404(client, admin, path):
    assert client.get(path, headers=admin).status_code == 404


def test_no_token_gives_401(client):
    assert client.get("/threats").status_code == 401


@pytest.mark.parametrize("query, expected", [
    ("threat_type=Domain", ["malicious-login-portal.com", "evil-updates.net"]),
    ("severity_level=Critical", ["malicious-login-portal.com", "evil-updates.net"]),
    ("threat_type=Domain&source=soc", ["evil-updates.net"]),
    ("threat_value=EVIL", ["evil-updates.net"]),                     # partial, case-insensitive
    ("source=virustotal", ["44d88612fea8a8f36de82e1278abb02f", "Trojan.Emotet.Gen"]),
    ("threat_type=File%20Hash&severity_level=Medium", ["44d88612fea8a8f36de82e1278abb02f"]),
    ("", ["185.220.101.45", "malicious-login-portal.com", "evil-updates.net",
          "44d88612fea8a8f36de82e1278abb02f", "Trojan.Emotet.Gen"]),  # no filter: everything
])
def test_search(client, admin, sample_threats, query, expected):
    response = client.get(f"/threats/search?{query}", headers=admin)
    assert response.status_code == 200
    assert [t["threat_value"] for t in response.get_json()["data"]] == expected


def test_search_without_matches_is_an_empty_list(client, admin, sample_threats):
    body = client.get("/threats/search?threat_value=nothing-like-this", headers=admin).get_json()
    assert body["data"] == [] and body["message"] == "No threat indicators matched the search"


def test_search_treats_sql_wildcards_and_quotes_as_text(client, admin, sample_threats):
    for value in ("%", "' OR '1'='1", "_"):
        response = client.get("/threats/search", query_string={"threat_value": value}, headers=admin)
        assert response.status_code == 200
    assert client.get("/threats/search", query_string={"threat_value": "' OR '1'='1"},
                      headers=admin).get_json()["data"] == []


@pytest.mark.parametrize("query", [
    "color=red",                    # unknown parameter
    "threat_type=Virus",            # not an allowed type
    "severity_level=critical",      # wrong case
    "source=",                      # empty
    "threat_value=" + "x" * 256,    # too long
])
def test_bad_search_gives_400(client, admin, query):
    assert client.get(f"/threats/search?{query}", headers=admin).status_code == 400
