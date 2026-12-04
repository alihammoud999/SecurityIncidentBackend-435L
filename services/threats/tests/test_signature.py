"""The developer signature added to every response body (and its Sprint 2 optimization)."""

import json

import pytest

from services.threats import signature


def keys_in_order(response):
    return list(json.loads(response.get_data(as_text=True)))


def test_success_body_is_signed_in_the_expected_order(client, admin, sample_threats):
    response = client.get("/threats", headers=admin)
    assert keys_in_order(response) == ["status", "message", "developed_by", "data"]
    assert response.get_json()["developed_by"] == "Karim Zarzour"
    assert response.get_json()["data"][0] == sample_threats[0]


def test_error_body_is_signed_too(client):
    response = client.get("/threats")
    assert keys_in_order(response) == ["status", "message", "developed_by"]


def test_large_bodies_are_not_decoded_again(client, admin, make_threat, monkeypatch):
    """Only the short head of a success body is parsed, never the full list."""
    for n in range(300):
        make_threat(threat_value=f"192.0.2.{n % 256}" if n < 256 else f"198.51.100.{n % 256}")
    parsed = []
    real_loads = json.loads
    monkeypatch.setattr(signature.json, "loads", lambda raw, *a, **k: (parsed.append(len(raw)), real_loads(raw))[1])
    response = client.get("/threats", headers=admin)
    during_request = list(parsed)
    monkeypatch.undo()
    assert len(response.get_json()["data"]) == 300
    assert during_request and max(during_request) < 200       # the head only, not the ~60 kB body


@pytest.mark.parametrize("raw", [
    b'{"status":"success","message":"m","data":[1]}',
    b'{"status":"success","data":{"a":1}}',
])
def test_insert_before_data(raw):
    signed = json.loads(signature._insert_before_data(raw, "K Z"))
    assert list(signed)[-2:] == ["developed_by", "data"] and signed["developed_by"] == "K Z"


@pytest.mark.parametrize("raw", [
    b'{"status":"error","message":"no data here"}',                       # no data member
    b'[{"status":"success","data":1}]',                                    # not an object
    b'{"status":"success","message":"m","extra":1,"data":2}',             # unexpected member before data
    b'{"status":"success","message":"broken \\",\\"data\\":"}',          # marker only inside a string
    b'{"status": "success", "message": "m", "data": 1}',                  # not compact (debug mode)
])
def test_other_bodies_use_the_full_parse(raw):
    assert signature._insert_before_data(raw, "K Z") is None


def test_message_with_quotes_and_data_word_is_kept_intact(client, admin, threat_body):
    threat_body.update(threat_type="Other", threat_value='x","data":"evil')
    client.post("/threats", json=threat_body, headers=admin)
    response = client.post("/threats", json=threat_body, headers=admin)           # 409 message quotes the value
    body = response.get_json()
    assert response.status_code == 409 and 'x","data":"evil' in body["message"] and "data" not in body
