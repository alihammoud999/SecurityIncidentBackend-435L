"""Input validation and sanitization helpers shared by all services.

Each function either returns the cleaned value or raises
:class:`~common.errors.ValidationError`, which the error handler turns into a
``400`` response with a clear message.
"""

import ipaddress
import re
from datetime import datetime

from common.constants import ThreatType
from common.errors import ValidationError

EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
# Must start with a letter so usernames never clash with numeric ids in URLs.
USERNAME_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{2,29}$")
DOMAIN_PATTERN = re.compile(r"^(?=.{1,253}$)(?!-)([A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$")
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
#: Hex lengths of MD5, SHA-1, SHA-256 and SHA-512 hashes.
HASH_LENGTHS = (32, 40, 64, 128)
CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MAX_PASSWORD_LENGTH = 128
#: Largest integer SQLite can store (ids above it cannot exist).
MAX_ID = 2 ** 63 - 1


def require_fields(data, fields):
    """Check that every field is present and not empty.

    :param data: The request body
    :type data: dict
    :param fields: Names of the required fields
    :type fields: list[str]
    """
    missing = [field for field in fields
               if data.get(field) is None or (isinstance(data.get(field), str) and not data[field].strip())]
    if missing:
        raise ValidationError(f"Missing required field(s): {', '.join(missing)}")


def reject_unknown_fields(data, allowed):
    """Reject fields the API does not accept (protects against unexpected values).

    :param data: The request body
    :type data: dict
    :param allowed: Names of the accepted fields
    :type allowed: list[str]
    """
    unknown = sorted(set(data) - set(allowed))
    if unknown:
        raise ValidationError(f"Unexpected field(s): {', '.join(unknown)}")


def clean_string(value, field, max_length=255):
    """Return ``value`` stripped of surrounding spaces, after type/length/character checks.

    :param value: The raw value
    :param field: Field name, used in the error message
    :type field: str
    :param max_length: Maximum allowed length
    :type max_length: int
    :rtype: str
    """
    if not isinstance(value, str):
        raise ValidationError(f"'{field}' must be a string")
    value = value.strip()
    if not value:
        raise ValidationError(f"'{field}' cannot be empty")
    if len(value) > max_length:
        raise ValidationError(f"'{field}' must be at most {max_length} characters")
    if CONTROL_CHARACTERS.search(value):
        raise ValidationError(f"'{field}' contains invalid characters")
    return value


def clean_optional_string(value, field, max_length=255):
    """Like :func:`clean_string`, but ``None`` (field not given) is allowed and returned as ``None``."""
    return None if value is None else clean_string(value, field, max_length)


def reject_unknown_search_params(params, allowed):
    """Reject query-string parameters a search endpoint does not support, and empty searches.

    :param params: ``request.args.to_dict()``
    :type params: dict
    :param allowed: Names of the supported parameters
    :type allowed: tuple[str]
    """
    unknown = sorted(set(params) - set(allowed))
    if unknown:
        raise ValidationError(
            f"Unsupported search parameter(s): {', '.join(unknown)}. Supported: {', '.join(allowed)}"
        )
    if not params:
        raise ValidationError(f"Provide at least one search parameter: {', '.join(allowed)}")


def validate_choice(value, field, choices):
    """Check that ``value`` is one of the allowed ``choices`` (e.g. ``Severity.ALL``)."""
    if value not in choices:
        raise ValidationError(f"Invalid {field} '{value}'. Allowed values: {', '.join(choices)}")
    return value


def validate_email(value):
    """Validate an email address and return it in lower case."""
    value = clean_string(value, "email", max_length=254)
    if not EMAIL_PATTERN.match(value):
        raise ValidationError("Invalid email format")
    return value.lower()


def validate_username(value):
    """Usernames: 3-30 characters, letters/digits/``._-``, starting with a letter."""
    value = clean_string(value, "username", max_length=30)
    if not USERNAME_PATTERN.match(value):
        raise ValidationError(
            "Username must be 3-30 characters, start with a letter, and contain only "
            "letters, digits, '.', '_' or '-'"
        )
    return value


def validate_password(value):
    """Passwords: at least 8 characters with an upper-case letter, a lower-case
    letter, a digit and a special character."""
    if not isinstance(value, str):
        raise ValidationError("'password' must be a string")
    if len(value) > MAX_PASSWORD_LENGTH:
        raise ValidationError(f"Password must be at most {MAX_PASSWORD_LENGTH} characters")
    problems = []
    if len(value) < 8:
        problems.append("at least 8 characters")
    if not re.search(r"[A-Z]", value):
        problems.append("an upper-case letter")
    if not re.search(r"[a-z]", value):
        problems.append("a lower-case letter")
    if not re.search(r"\d", value):
        problems.append("a digit")
    if not re.search(r"[^A-Za-z0-9]", value):
        problems.append("a special character")
    if problems:
        raise ValidationError("Password must contain " + ", ".join(problems))
    return value


def validate_ip(value, field="ip_address"):
    """Validate an IPv4 or IPv6 address and return its normalized form."""
    value = clean_string(value, field, max_length=45)
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValidationError(f"Invalid IP address format for '{field}'")


def validate_domain(value, field="threat_value"):
    """Validate a domain name such as ``malicious-site.com``."""
    value = clean_string(value, field, max_length=253)
    if not DOMAIN_PATTERN.match(value):
        raise ValidationError(f"Invalid domain format for '{field}'")
    return value.lower()


def validate_hash(value, field="threat_value"):
    """Validate an MD5 / SHA-1 / SHA-256 / SHA-512 hex digest."""
    value = clean_string(value, field, max_length=128)
    if len(value) not in HASH_LENGTHS or not re.fullmatch(r"[0-9A-Fa-f]+", value):
        raise ValidationError(f"Invalid hash format for '{field}' (expected MD5, SHA-1, SHA-256 or SHA-512 hex)")
    return value.lower()


def validate_threat_value(threat_type, value):
    """Validate a threat indicator's value according to its type."""
    if threat_type == ThreatType.IP_ADDRESS:
        return validate_ip(value, "threat_value")
    if threat_type == ThreatType.DOMAIN:
        return validate_domain(value)
    if threat_type == ThreatType.FILE_HASH:
        return validate_hash(value)
    return clean_string(value, "threat_value")


def validate_cve(value):
    """Validate a CVE identifier such as ``CVE-2024-12345``."""
    value = clean_string(value, "cve_identifier", max_length=30).upper()
    if not CVE_PATTERN.match(value):
        raise ValidationError("Invalid CVE identifier format (expected CVE-YYYY-NNNN)")
    return value


def validate_cvss(value):
    """Validate a CVSS score between 0.0 and 10.0."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError("'cvss_score' must be a number")
    if not 0 <= value <= 10:
        raise ValidationError("'cvss_score' must be between 0.0 and 10.0")
    return round(float(value), 1)


def validate_positive_int(value, field):
    """Validate a positive integer (ids, step numbers, ...)."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError(f"'{field}' must be a positive integer")
    if value > MAX_ID:
        raise ValidationError(f"'{field}' is too large")
    return value


def validate_date(value, field):
    """Validate an ISO-8601 date or date-time string (``2026-10-20`` or ``2026-10-20T18:30:00Z``)."""
    value = clean_string(value, field, max_length=30)
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError(f"'{field}' must be an ISO-8601 date, e.g. 2026-10-20")
    return value


def validate_transition(current, new, lifecycle, field="status"):
    """Enforce an ordered lifecycle: a status may only move to the next one.

    Example with ``IncidentStatus.LIFECYCLE``: ``Open -> Under Investigation`` is
    allowed, ``Open -> Closed`` is rejected.

    :param current: The current status
    :param new: The requested status
    :param lifecycle: Ordered tuple of statuses
    :type lifecycle: tuple
    """
    validate_choice(new, field, lifecycle)
    current_index = lifecycle.index(current)
    if lifecycle.index(new) != current_index + 1:
        allowed = lifecycle[current_index + 1] if current_index + 1 < len(lifecycle) else None
        hint = f"'{current}' can only move to '{allowed}'" if allowed else f"'{current}' is the final {field}"
        raise ValidationError(f"Invalid {field} transition from '{current}' to '{new}': {hint}")
    return new
