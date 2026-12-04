"""Validation rules and the data layer used by the Assets service (no HTTP)."""

import sqlite3

import pytest

from common.constants import AssetStatus, AssetType, Severity
from common.errors import ValidationError
from common.validators import MAX_ID, validate_choice, validate_ip, validate_positive_int
from database import utc_now
from services.assets.models import AssetRepository


# --- IP addresses --------------------------------------------------------------------

@pytest.mark.parametrize("raw, normalized", [
    ("10.0.0.15", "10.0.0.15"),
    ("0.0.0.0", "0.0.0.0"),
    ("255.255.255.255", "255.255.255.255"),
    (" 192.168.1.1 ", "192.168.1.1"),
    ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),     # IPv6 is stored in its short form
    ("::1", "::1"),
])
def test_valid_ip_addresses(raw, normalized):
    assert validate_ip(raw) == normalized


@pytest.mark.parametrize("value", ["256.0.0.1", "10.0.0", "10.0.0.0.1", "10.0.0.-1", "server01", "",
                                   "1.2.3.4/24", "1" * 46, 10001])
def test_invalid_ip_addresses(value):
    with pytest.raises(ValidationError):
        validate_ip(value)


# --- Owner ids -----------------------------------------------------------------------

@pytest.mark.parametrize("value", [1, 42, MAX_ID])
def test_valid_ids(value):
    assert validate_positive_int(value, "owner_id") == value


@pytest.mark.parametrize("value, message", [
    (0, "positive integer"), (-3, "positive integer"), (True, "positive integer"),
    ("1", "positive integer"), (1.0, "positive integer"), (None, "positive integer"),
    (MAX_ID + 1, "too large"),
])
def test_invalid_ids(value, message):
    with pytest.raises(ValidationError, match=message):
        validate_positive_int(value, "owner_id")


# --- Allowed values --------------------------------------------------------------------

@pytest.mark.parametrize("field, value, choices", [
    ("asset_type", "server", AssetType.ALL),            # values are case-sensitive
    ("asset_type", "Laptop", AssetType.ALL),
    ("criticality_level", "Extreme", Severity.ALL),
    ("status", "Retired", AssetStatus.ALL),
])
def test_values_outside_the_allowed_lists(field, value, choices):
    with pytest.raises(ValidationError, match=f"Invalid {field}"):
        validate_choice(value, field, choices)


# --- AssetRepository ----------------------------------------------------------------------

def test_find_with_relations_includes_owner_incidents_and_vulnerabilities(app, make_asset, make_incident,
                                                                        make_vulnerability):
    asset, other = make_asset(), make_asset()
    first = make_incident(asset["asset_id"], title="First")
    second = make_incident(asset["asset_id"], title="Second")
    make_incident(other["asset_id"])
    vulnerability = make_vulnerability(asset["asset_id"])
    with app.app_context():
        found = AssetRepository().find_with_relations(asset["asset_id"])
    assert found["owner_username"] == "admin" and found["owner_name"] == "System Administrator"
    assert [incident["incident_id"] for incident in found["related_incidents"]] == [first, second]
    assert [v["vulnerability_id"] for v in found["related_vulnerabilities"]] == [vulnerability]


def test_find_with_relations_of_a_missing_asset(app):
    with app.app_context():
        assert AssetRepository().find_with_relations(12345) is None


def test_an_asset_without_owner_keeps_its_place_in_the_list(app, make_asset):
    make_asset(owner_id=None)
    with app.app_context():
        listed = AssetRepository().find_all_with_owner()
    assert listed[0]["owner_username"] is None and listed[0]["owner_name"] is None


def test_search_rejects_unknown_columns(app):
    with app.app_context(), pytest.raises(ValueError, match="Unknown column"):
        AssetRepository().search(exact={"asset_type = 'Server' OR 1=1 --": "x"})


@pytest.mark.parametrize("column, value", [("asset_type", "Toaster"), ("criticality_level", "Extreme"),
                                           ("status", "Retired")])
def test_database_rejects_values_outside_the_lists(app, column, value):
    """The CHECK constraints in schema.sql are a second line of defence behind the validators."""
    asset = {"asset_name": "x", "asset_type": "Server", "ip_address": "10.0.0.1", "department": "IT",
             "criticality_level": "Low", "status": "Active", "created_date": utc_now(), column: value}
    with app.app_context(), pytest.raises(sqlite3.IntegrityError):
        AssetRepository().insert(asset)


def test_database_rejects_an_owner_that_does_not_exist(app):
    asset = {"asset_name": "x", "asset_type": "Server", "ip_address": "10.0.0.1", "department": "IT",
             "criticality_level": "Low", "owner_id": 999999, "created_date": utc_now()}
    with app.app_context(), pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
        AssetRepository().insert(asset)
