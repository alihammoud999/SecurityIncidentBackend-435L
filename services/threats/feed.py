"""Enhancement: External Threat-Intelligence Feed integration (Karim Zarzour).

Imports indicators from a threat-intelligence provider into the ``threats`` table.

Where the feed comes from
-------------------------
* **Mock feeds** (default): JSON files in ``services/threats/feeds/`` that look like a
  provider's export, e.g. ``feeds/sample.json`` is the feed named ``sample``. No extra
  server is needed, and the demo is the same on every machine.
* **A real provider**: set ``THREAT_FEED_URL`` (environment / ``.env``) to an ``http(s)``
  URL returning the same JSON. It is then the feed named ``remote``. The URL comes from
  the server's configuration only, never from the request, so a client cannot make the
  service call an address of its choice (no SSRF).

Feed format (a simplified version of what providers such as AlienVault OTX or MISP export)::

    {"provider": "MockIntel", "generated_at": "2026-12-04T08:00:00Z",
     "indicators": [{"type": "ipv4", "value": "185.220.101.45", "confidence": 92,
                     "description": "Tor exit node used for brute force", "tags": ["tor"]}, ...]}

What an import does
-------------------
1. Fetch and parse the feed. Unreachable provider -> ``503``; malformed feed -> ``502``.
2. Check every entry with the same validators as ``POST /threats`` (type mapped to our
   threat types, value normalized: IPs in standard form, domains and hashes in lower case).
   Invalid entries are skipped and reported with the reason; one bad entry never blocks the rest.
3. Map the provider's ``confidence`` (0-100) to our severity, unless the entry gives one.
4. Skip entries below ``min_confidence`` and indicators that are already stored (or repeated
   in the feed), using ONE query for all existing indicators instead of one per entry.
5. Insert the new indicators and the audit log record in ONE transaction (all or nothing).
   ``dry_run`` does steps 1-4 only, to preview an import.
"""

import json
import os
import re

import requests
from flask import current_app

from common.audit import log_event
from common.constants import LogSeverity, Severity, ThreatType
from common.errors import APIError, NotFound, ServiceUnavailable, ValidationError
from common.validators import clean_string, validate_choice, validate_threat_value
from database import get_db, utc_now
from services.threats.models import ThreatRepository

#: Folder holding the mock feeds (``<name>.json``).
FEED_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "feeds")
#: Name of the feed served from ``THREAT_FEED_URL``.
REMOTE_FEED = "remote"
#: Feed names are plain words: no paths, so ``../../config`` can never be read.
FEED_NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
#: How many skipped/rejected entries are listed in the response (the counts are always complete).
MAX_LISTED = 20

#: Provider indicator types -> our threat types.
TYPE_MAP = {
    "ip": ThreatType.IP_ADDRESS, "ipv4": ThreatType.IP_ADDRESS, "ipv6": ThreatType.IP_ADDRESS,
    "domain": ThreatType.DOMAIN, "hostname": ThreatType.DOMAIN, "fqdn": ThreatType.DOMAIN,
    "md5": ThreatType.FILE_HASH, "sha1": ThreatType.FILE_HASH, "sha256": ThreatType.FILE_HASH,
    "sha512": ThreatType.FILE_HASH, "file_hash": ThreatType.FILE_HASH, "hash": ThreatType.FILE_HASH,
    "malware": ThreatType.MALWARE_SIGNATURE, "signature": ThreatType.MALWARE_SIGNATURE,
    "yara": ThreatType.MALWARE_SIGNATURE, "other": ThreatType.OTHER,
}


class BadGateway(APIError):
    """The feed provider answered, but with data we cannot use (502)."""

    status_code = 502
    default_message = "The threat intelligence feed returned invalid data"


def setting(name, default):
    """A feed setting: the app config (tests) first, then the environment (``.env``, Docker)."""
    value = current_app.config.get(name)
    if value is None:
        value = os.environ.get(name, default)
    return value


def severity_for_confidence(confidence):
    """Map a provider confidence score (0-100) to a severity level.

    ======== ==========
    score    severity
    ======== ==========
    90-100   Critical
    70-89    High
    40-69    Medium
    0-39     Low
    ======== ==========
    """
    if confidence >= 90:
        return Severity.CRITICAL
    if confidence >= 70:
        return Severity.HIGH
    if confidence >= 40:
        return Severity.MEDIUM
    return Severity.LOW


def available_feeds():
    """Names of the feeds that can be imported (mock files, plus ``remote`` if configured)."""
    names = sorted(name[:-5] for name in os.listdir(FEED_FOLDER)
                   if name.endswith(".json") and FEED_NAME_PATTERN.match(name[:-5]))
    if setting("THREAT_FEED_URL", ""):
        names.append(REMOTE_FEED)
    return names


def default_feed():
    return REMOTE_FEED if setting("THREAT_FEED_URL", "") else "sample"


def validate_feed_name(name):
    if not isinstance(name, str) or not FEED_NAME_PATTERN.match(name):
        raise ValidationError("'feed' must be a feed name such as 'sample' (lower-case letters, digits, '-', '_')")
    if name not in available_feeds():
        raise NotFound(f"Threat feed '{name}' not found. Available feeds: {', '.join(available_feeds())}")
    return name


def fetch_feed(name):
    """Return the parsed JSON document of a feed.

    :raises ServiceUnavailable: The provider cannot be reached, times out or answers with an error (503)
    :raises BadGateway: The answer is not valid JSON (502)
    """
    if name == REMOTE_FEED:
        url = setting("THREAT_FEED_URL", "")
        timeout = float(setting("THREAT_FEED_TIMEOUT_SECONDS", 5))
        try:
            response = requests.get(url, timeout=timeout, headers={"Accept": "application/json"})
        except requests.Timeout:
            raise ServiceUnavailable(f"The threat intelligence feed did not answer within {timeout:g} seconds")
        except requests.RequestException:
            raise ServiceUnavailable("The threat intelligence feed is unreachable")
        if response.status_code >= 400:
            raise ServiceUnavailable(f"The threat intelligence feed answered with HTTP {response.status_code}")
        text = response.text
    else:
        try:
            with open(os.path.join(FEED_FOLDER, f"{name}.json"), encoding="utf-8") as feed_file:
                text = feed_file.read()
        except OSError:
            raise ServiceUnavailable(f"The threat feed '{name}' could not be read")
    try:
        return json.loads(text)
    except ValueError:
        raise BadGateway("The threat intelligence feed returned malformed JSON")


def indicators_of(document):
    """The list of indicators of a feed document (``502`` if the document has the wrong shape)."""
    if not isinstance(document, dict) or not isinstance(document.get("indicators"), list):
        raise BadGateway("The threat intelligence feed has no 'indicators' list")
    max_entries = int(setting("THREAT_FEED_MAX_ENTRIES", 5000))
    if len(document["indicators"]) > max_entries:
        raise BadGateway(f"The threat intelligence feed has {len(document['indicators'])} indicators; "
                         f"at most {max_entries} are accepted in one import")
    return document["indicators"]


def provider_of(document):
    provider = document.get("provider")
    if not isinstance(provider, str) or not provider.strip():
        return "Unknown provider"
    return provider.strip()[:60]


def parse_indicator(entry, provider):
    """Turn one feed entry into a threat record (without ``date_added``), or raise ValidationError.

    :return: ``(record, confidence)``
    """
    if not isinstance(entry, dict):
        raise ValidationError("entry is not an object")
    kind = entry.get("type")
    if not isinstance(kind, str) or kind.strip().lower() not in TYPE_MAP:
        raise ValidationError(f"unsupported indicator type '{kind}'")
    threat_type = TYPE_MAP[kind.strip().lower()]
    value = validate_threat_value(threat_type, entry.get("value"))

    confidence = entry.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 100:
        raise ValidationError("'confidence' must be a number from 0 to 100")
    severity = (validate_choice(entry["severity"], "severity", Severity.ALL) if entry.get("severity") is not None
                else severity_for_confidence(confidence))

    description = entry.get("description") or f"Indicator imported from the {provider} feed"
    tags = entry.get("tags")
    if isinstance(tags, list) and tags:
        description = f"{description} [tags: {', '.join(str(tag) for tag in tags[:10])}]"
    record = {
        "threat_type": threat_type,
        "threat_value": value,
        "description": clean_string(description, "description", max_length=1000),
        "severity_level": severity,
        "source": f"{provider} feed (confidence {confidence:g})"[:100],
    }
    return record, confidence


def _shown(entry):
    value = entry.get("value") if isinstance(entry, dict) else entry
    return str(value)[:100]


def import_feed(name, min_confidence=0, dry_run=False):
    """Import (or preview, with ``dry_run``) one feed. Returns the import summary (dict)."""
    document = fetch_feed(name)
    indicators = indicators_of(document)
    provider = provider_of(document)
    repository = ThreatRepository()
    db = get_db()

    # One query for every stored indicator, instead of one duplicate check per feed entry.
    known = {(row[0], row[1]) for row in db.execute("SELECT threat_type, threat_value FROM threats")}
    new, duplicates, low_confidence, rejected = [], [], [], []
    for index, entry in enumerate(indicators):
        try:
            record, confidence = parse_indicator(entry, provider)
        except ValidationError as error:
            rejected.append({"index": index, "value": _shown(entry), "reason": error.message})
            continue
        if confidence < min_confidence:
            low_confidence.append(record["threat_value"])
            continue
        key = (record["threat_type"], record["threat_value"])
        if key in known:
            duplicates.append(record["threat_value"])
            continue
        known.add(key)
        new.append(record)

    imported = []
    if not dry_run and new:
        now = utc_now()
        imported = [repository.insert({**record, "date_added": now}, commit=False) for record in new]
        log_event("THREAT_FEED_IMPORTED",
                  f"Imported {len(imported)} indicator(s) from the '{name}' feed ({provider}); "
                  f"{len(duplicates)} duplicate(s), {len(low_confidence)} below confidence {min_confidence}, "
                  f"{len(rejected)} rejected", commit=False)
        db.commit()
    elif not dry_run:
        log_event("THREAT_FEED_IMPORTED", f"Nothing new in the '{name}' feed ({provider}): "
                                          f"{len(duplicates)} duplicate(s), {len(rejected)} rejected")

    return {
        "feed": name,
        "provider": provider,
        "dry_run": dry_run,
        "min_confidence": min_confidence,
        "received": len(indicators),
        "imported": len(imported) if not dry_run else 0,
        "would_import": len(new) if dry_run else None,
        "duplicates": len(duplicates),
        "below_min_confidence": len(low_confidence),
        "rejected": len(rejected),
        "imported_threats": imported if not dry_run else new,
        "duplicate_values": duplicates[:MAX_LISTED],
        "rejected_entries": rejected[:MAX_LISTED],
    }


def feed_settings():
    """What ``GET /threats/feed`` shows: the feeds and the limits (never the full remote URL)."""
    url = setting("THREAT_FEED_URL", "")
    return {
        "available_feeds": available_feeds(),
        "default_feed": default_feed(),
        "remote_feed_configured": bool(url),
        "remote_feed_host": url.split("://", 1)[-1].split("/", 1)[0] if url else None,
        "timeout_seconds": float(setting("THREAT_FEED_TIMEOUT_SECONDS", 5)),
        "max_entries_per_import": int(setting("THREAT_FEED_MAX_ENTRIES", 5000)),
        "confidence_to_severity": {"Critical": "90-100", "High": "70-89", "Medium": "40-69", "Low": "0-39"},
    }


def record_failure(name, error):
    """Write a failed import to the audit log (it is committed before the error response)."""
    log_event("THREAT_FEED_FAILED", f"Import of the '{name}' feed failed: {error.message}",
              severity=LogSeverity.ERROR)
