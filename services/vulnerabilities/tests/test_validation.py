"""Unit tests of the Vulnerability service's rules, without HTTP (pytest.raises on validators)."""

import pytest

from common.errors import ValidationError
from common.validators import validate_cve, validate_cvss, validate_transition
from common.constants import VulnerabilityStatus
from services.vulnerabilities.routes import check_severity_matches_cvss, severity_for_cvss


@pytest.mark.parametrize("score, expected", [
    (0.0, "Low"), (3.9, "Low"),            # lower band and its upper edge
    (4.0, "Medium"), (6.9, "Medium"),
    (7.0, "High"), (8.9, "High"),
    (9.0, "Critical"), (10.0, "Critical"),  # highest possible score
])
def test_severity_bands_follow_cvss_v31(score, expected):
    assert severity_for_cvss(score) == expected


@pytest.mark.parametrize("severity, score", [("Low", 4.0), ("Critical", 8.9), ("High", 6.9), ("Medium", 9.5)])
def test_severity_that_contradicts_score_is_rejected(severity, score):
    with pytest.raises(ValidationError, match="does not match cvss_score"):
        check_severity_matches_cvss(severity, score)


def test_matching_severity_is_accepted():
    assert check_severity_matches_cvss("High", 7.0) is None


@pytest.mark.parametrize("value", ["CVE-2024-1234", "cve-2021-44228", "  CVE-2023-123456  "])
def test_valid_cve_is_normalised(value):
    assert validate_cve(value) == value.strip().upper()


@pytest.mark.parametrize("value", ["CVE-24-1234", "CVE-2024-12", "2024-1234", "CVE_2024_1234", "", 2024, None])
def test_invalid_cve_raises(value):
    with pytest.raises(ValidationError):
        validate_cve(value)


def test_cve_longer_than_30_characters_raises():
    with pytest.raises(ValidationError, match="30"):
        validate_cve("CVE-2024-" + "1" * 30)


@pytest.mark.parametrize("value, expected", [(0, 0.0), (10, 10.0), (7.25, 7.2), (9.99, 10.0)])
def test_cvss_boundaries_are_accepted_and_rounded(value, expected):
    assert validate_cvss(value) == expected


@pytest.mark.parametrize("value", [-0.1, 10.1, 1e9, "7.5", True, None, [7.5]])
def test_cvss_out_of_range_or_wrong_type_raises(value):
    with pytest.raises(ValidationError):
        validate_cvss(value)


@pytest.mark.parametrize("current, new", [("Open", "Under Investigation"), ("In Progress", "Resolved"),
                                          ("Resolved", "Closed")])
def test_lifecycle_allows_only_the_next_status(current, new):
    assert validate_transition(current, new, VulnerabilityStatus.LIFECYCLE) == new


@pytest.mark.parametrize("current, new, message", [
    ("Open", "Closed", "can only move to 'Under Investigation'"),
    ("Resolved", "Open", "can only move to 'Closed'"),
    ("Closed", "Open", "is the final status"),
    ("Open", "Fixed", "Invalid status"),
])
def test_lifecycle_rejects_skips_and_going_back(current, new, message):
    with pytest.raises(ValidationError, match=message):
        validate_transition(current, new, VulnerabilityStatus.LIFECYCLE)
