"""ThreatRepository and the validators it relies on, tested directly (pytest.raises)."""

import sqlite3

import pytest

from common.errors import ValidationError
from common.validators import validate_threat_value
from services.threats.models import ThreatRepository


@pytest.fixture
def repo(app):
    with app.app_context():
        yield ThreatRepository()


def _record(**fields):
    record = {"threat_type": "Domain", "threat_value": "evil.com", "description": "d",
              "severity_level": "High", "source": "s", "date_added": "2026-12-04T10:00:00Z"}
    record.update(fields)
    return record


def test_insert_and_find_duplicate(repo):
    stored = repo.insert(_record())
    assert repo.find_duplicate("Domain", "evil.com") == stored
    assert repo.find_duplicate("Other", "evil.com") is None


def test_database_rejects_a_duplicate_pair(repo):
    repo.insert(_record())
    with pytest.raises(sqlite3.IntegrityError):
        repo.insert(_record(description="same indicator again"))


@pytest.mark.parametrize("field, value", [("threat_type", "Ransomware"), ("severity_level", "Extreme")])
def test_database_check_constraints(repo, field, value):
    with pytest.raises(sqlite3.IntegrityError):
        repo.insert(_record(**{field: value}))


def test_unknown_column_is_refused_before_any_sql(repo):
    with pytest.raises(ValueError, match="Unknown column"):
        repo.search(exact={"threat_value; DROP TABLE threats": "x"})
    with pytest.raises(ValueError):
        repo.insert({**_record(), "is_admin": 1})


def test_huge_ids_simply_do_not_exist(repo):
    assert repo.find_by_id(2 ** 70) is None
    assert repo.delete(2 ** 70) is False
    assert repo.update(2 ** 70, {"source": "x"}) is None


@pytest.mark.parametrize("threat_type, value", [
    ("IP Address", "300.300.300.300"), ("IP Address", ""), ("Domain", "a" * 254 + ".com"),
    ("File Hash", "12345"), ("Malware Signature", "   "), ("Other", None), ("Domain", 12),
])
def test_validator_raises_for_bad_values(threat_type, value):
    with pytest.raises(ValidationError):
        validate_threat_value(threat_type, value)


def test_validator_error_message_names_the_field():
    with pytest.raises(ValidationError) as error:
        validate_threat_value("IP Address", "nope")
    assert "threat_value" in error.value.message and error.value.status_code == 400
