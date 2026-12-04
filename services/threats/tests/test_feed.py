"""Enhancement: External Threat-Intelligence Feed (POST /threats/feed/import, GET /threats/feed)."""

import json

import pytest
import requests

from common.errors import ValidationError
from services.threats import feed
from services.threats.tests.conftest import build_app

IMPORT = "/threats/feed/import"


def stored_values(client, headers):
    return sorted(t["threat_value"] for t in client.get("/threats", headers=headers).get_json()["data"])


# --- Normal case ------------------------------------------------------------------

def test_import_the_sample_feed(client, admin, audit_actions):
    response = client.post(IMPORT, headers=admin)          # no body: the default feed
    body = response.get_json()
    data = body["data"]
    assert response.status_code == 201
    assert (data["feed"], data["provider"]) == ("sample", "MockIntel Community Feed")
    assert (data["received"], data["imported"], data["duplicates"], data["rejected"]) == (13, 9, 1, 3)
    assert {e["reason"].split(" ")[0] for e in data["rejected_entries"]} >= {"Invalid", "unsupported", "'confidence'"}
    assert audit_actions()[-1] == "THREAT_FEED_IMPORTED"
    assert len(stored_values(client, admin)) == 9


def test_imported_values_are_normalized_and_mapped(client, admin):
    client.post(IMPORT, json={"feed": "sample"}, headers=admin)
    threats = {t["threat_value"]: t for t in client.get("/threats", headers=admin).get_json()["data"]}
    assert threats["secure-login-portal.net"]["threat_type"] == "Domain"
    assert threats["secure-login-portal.net"]["severity_level"] == "Critical"         # confidence 97
    assert threats["2001:db8::bad"]["threat_type"] == "IP Address"                    # IPv6 compressed
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in threats   # lower case
    assert threats["44d88612fea8a8f36de82e1278abb02f"]["severity_level"] == "Medium"  # provider's own severity
    assert threats["185.220.101.45"]["source"] == "MockIntel Community Feed feed (confidence 92)"
    assert "[tags: tor, bruteforce]" in threats["185.220.101.45"]["description"]


def test_importing_again_finds_only_duplicates(client, admin):
    client.post(IMPORT, headers=admin)
    response = client.post(IMPORT, headers=admin)
    data = response.get_json()["data"]
    assert response.status_code == 200 and data["imported"] == 0 and data["duplicates"] == 10


def test_second_feed_skips_indicators_already_stored(client, admin):
    client.post(IMPORT, json={"feed": "sample"}, headers=admin)
    data = client.post(IMPORT, json={"feed": "ransomware_campaign"}, headers=admin).get_json()["data"]
    assert data["imported"] == 4 and sorted(data["duplicate_values"]) == ["185.220.101.45", "Trojan.Emotet.Gen"]


def test_manual_indicator_counts_as_duplicate(client, admin, threat_body):
    client.post("/threats", json=threat_body, headers=admin)      # 185.220.101.45 added by hand
    data = client.post(IMPORT, headers=admin).get_json()["data"]
    assert "185.220.101.45" in data["duplicate_values"] and data["imported"] == 8


def test_dry_run_saves_nothing(client, admin, audit_actions):
    response = client.post(IMPORT, json={"dry_run": True}, headers=admin)
    data = response.get_json()["data"]
    assert response.status_code == 200 and data["would_import"] == 9 and data["imported"] == 0
    assert len(data["imported_threats"]) == 9 and "threat_id" not in data["imported_threats"][0]
    assert stored_values(client, admin) == [] and "THREAT_FEED_IMPORTED" not in audit_actions()


@pytest.mark.parametrize("min_confidence, imported, below", [(0, 9, 0), (70, 6, 3), (90, 4, 5), (100, 0, 10)])
def test_min_confidence(client, admin, min_confidence, imported, below):
    data = client.post(IMPORT, json={"min_confidence": min_confidence}, headers=admin).get_json()["data"]
    assert (data["imported"], data["below_min_confidence"]) == (imported, below)


def test_feed_settings(client, headers_for):
    data = client.get("/threats/feed", headers=headers_for("analyst")).get_json()["data"]
    assert data["available_feeds"] == ["broken", "ransomware_campaign", "sample"]
    assert data["default_feed"] == "sample" and data["remote_feed_configured"] is False


# --- Validation and permissions -----------------------------------------------------

@pytest.mark.parametrize("body", [
    {"feed": "../../config"}, {"feed": "Sample"}, {"feed": ""}, {"feed": 5}, {"feed": "a" * 41},
    {"min_confidence": -1}, {"min_confidence": 101}, {"min_confidence": "50"}, {"min_confidence": True},
    {"dry_run": "yes"}, {"source": "x"},
])
def test_invalid_body_gives_400(client, admin, body):
    assert client.post(IMPORT, json=body, headers=admin).status_code == 400


def test_malformed_json_body_gives_400(client, admin):
    response = client.post(IMPORT, data='{"feed": ', content_type="application/json", headers=admin)
    assert response.status_code == 400


def test_non_object_body_gives_400(client, admin):
    assert client.post(IMPORT, json=["sample"], headers=admin).status_code == 400


def test_unknown_feed_gives_404(client, admin):
    response = client.post(IMPORT, json={"feed": "nonexistent"}, headers=admin)
    assert response.status_code == 404 and "Available feeds: broken, ransomware_campaign, sample" in \
        response.get_json()["message"]


@pytest.mark.parametrize("user", ["analyst", "auditor", "employee"])
def test_only_admins_import(client, headers_for, user):
    assert client.post(IMPORT, headers=headers_for(user)).status_code == 403


def test_employees_cannot_see_feed_settings(client, headers_for):
    assert client.get("/threats/feed", headers=headers_for("employee")).status_code == 403


def test_import_needs_a_token(client):
    assert client.post(IMPORT).status_code == 401


# --- Failure cases ----------------------------------------------------------------

def test_malformed_feed_gives_502_and_is_logged(client, admin, audit_actions):
    response = client.post(IMPORT, json={"feed": "broken"}, headers=admin)
    assert response.status_code == 502 and "malformed JSON" in response.get_json()["message"]
    assert audit_actions()[-1] == "THREAT_FEED_FAILED"
    assert stored_values(client, admin) == []


class FakeResponse:
    def __init__(self, status_code=200, text=""):
        self.status_code, self.text = status_code, text


@pytest.fixture
def remote(db_path, monkeypatch):
    """An app whose ``remote`` feed is THREAT_FEED_URL; ``remote.answer`` sets what the provider does."""

    class Remote:
        answer = FakeResponse(200, json.dumps({"provider": "RemoteIntel", "indicators": [
            {"type": "ipv4", "value": "198.51.100.23", "confidence": 75}]}))
        calls = []

    def fake_get(url, timeout=None, headers=None):
        Remote.calls.append((url, timeout))
        if isinstance(Remote.answer, Exception):
            raise Remote.answer
        return Remote.answer

    monkeypatch.setattr(feed.requests, "get", fake_get)
    Remote.client = build_app(db_path, THREAT_FEED_URL="https://intel.example.com/api/v1/feed.json",
                              THREAT_FEED_TIMEOUT_SECONDS=2).test_client()
    return Remote


def test_remote_feed_is_the_default_when_configured(remote, admin):
    response = remote.client.post(IMPORT, headers=admin)
    assert response.status_code == 201 and response.get_json()["data"]["provider"] == "RemoteIntel"
    assert remote.calls == [("https://intel.example.com/api/v1/feed.json", 2.0)]
    settings = remote.client.get("/threats/feed", headers=admin).get_json()["data"]
    assert settings["remote_feed_host"] == "intel.example.com" and "remote" in settings["available_feeds"]
    assert "api/v1" not in json.dumps(settings)            # the full URL is not shown


@pytest.mark.parametrize("answer, text", [
    (requests.ConnectionError("refused"), "unreachable"),
    (requests.Timeout("slow"), "did not answer within 2 seconds"),
    (FakeResponse(500, "oops"), "HTTP 500"),
    (FakeResponse(429, ""), "HTTP 429"),
])
def test_unavailable_provider_gives_503(remote, admin, answer, text):
    remote.answer = answer
    response = remote.client.post(IMPORT, headers=admin)
    assert response.status_code == 503 and text in response.get_json()["message"]


@pytest.mark.parametrize("payload, text", [
    ("<html>maintenance</html>", "malformed JSON"),
    (json.dumps({"provider": "X"}), "no 'indicators' list"),
    (json.dumps([1, 2]), "no 'indicators' list"),
    (json.dumps({"indicators": "none"}), "no 'indicators' list"),
])
def test_bad_provider_data_gives_502(remote, admin, payload, text):
    remote.answer = FakeResponse(200, payload)
    response = remote.client.post(IMPORT, headers=admin)
    assert response.status_code == 502 and text in response.get_json()["message"]


def test_too_many_entries_gives_502(db_path, admin, monkeypatch):
    client = build_app(db_path, THREAT_FEED_MAX_ENTRIES=5).test_client()
    response = client.post(IMPORT, headers=admin)
    assert response.status_code == 502 and "at most 5" in response.get_json()["message"]


def test_failed_insert_saves_nothing(client, admin, monkeypatch):
    """All indicators are saved in one transaction: an error half-way leaves the table unchanged."""
    from services.threats.models import ThreatRepository
    real_insert, calls = ThreatRepository.insert, []

    def failing_insert(self, data, commit=True):
        calls.append(data)
        if len(calls) == 5:
            raise RuntimeError("disk failure")
        return real_insert(self, data, commit=commit)

    monkeypatch.setattr(ThreatRepository, "insert", failing_insert)
    assert client.post(IMPORT, headers=admin).status_code == 500
    monkeypatch.undo()
    assert stored_values(client, admin) == []


# --- Pure functions ---------------------------------------------------------------

@pytest.mark.parametrize("confidence, severity", [(0, "Low"), (39, "Low"), (39.9, "Low"), (40, "Medium"),
                                                  (69, "Medium"), (70, "High"), (89, "High"), (90, "Critical"),
                                                  (100, "Critical")])
def test_confidence_to_severity_boundaries(confidence, severity):
    assert feed.severity_for_confidence(confidence) == severity


@pytest.mark.parametrize("entry, reason", [
    ("just a string", "not an object"),
    ({"type": "url", "value": "x", "confidence": 50}, "unsupported indicator type"),
    ({"value": "1.2.3.4", "confidence": 50}, "unsupported indicator type"),
    ({"type": "ipv4", "value": "1.2.3", "confidence": 50}, "Invalid IP"),
    ({"type": "ipv4", "value": "1.2.3.4"}, "'confidence'"),
    ({"type": "ipv4", "value": "1.2.3.4", "confidence": -1}, "'confidence'"),
    ({"type": "ipv4", "value": "1.2.3.4", "confidence": True}, "'confidence'"),
    ({"type": "ipv4", "value": "1.2.3.4", "confidence": 50, "severity": "Severe"}, "Invalid severity"),
    ({"type": "domain", "value": "x" * 300 + ".com", "confidence": 50}, "at most 253"),
])
def test_parse_indicator_rejects(app, entry, reason):
    with pytest.raises(ValidationError, match=reason):
        feed.parse_indicator(entry, "Provider")


def test_parse_indicator_accepts_upper_case_types_and_default_description(app):
    record, confidence = feed.parse_indicator({"type": " IPv4 ", "value": "8.8.8.8", "confidence": 45}, "P")
    assert record["threat_type"] == "IP Address" and record["severity_level"] == "Medium" and confidence == 45
    assert record["description"] == "Indicator imported from the P feed"


@pytest.mark.parametrize("document, provider", [({"provider": "  Acme  "}, "Acme"), ({}, "Unknown provider"),
                                                ({"provider": 7}, "Unknown provider"),
                                                ({"provider": "p" * 80}, "p" * 60)])
def test_provider_name(document, provider):
    assert feed.provider_of(document) == provider
