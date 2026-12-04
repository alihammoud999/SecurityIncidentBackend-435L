"""Enhancement (Taha Ramadan): Security Response Recommendation.

Given an incident (its category and severity), recommend the response playbooks that
fit it best, with the reasons for each score, so an analyst does not have to search
the playbook list by hand during an incident.

Score of a playbook (0 to 100):

* **Category match (50):** the playbook's ``incident_category`` equals the incident's
  category (case-insensitive). Playbooks of another category are never recommended.
* **Severity fit (30):** 30 for the same severity, 15 for one level apart, 0 otherwise.
* **Readiness (10):** the playbook has at least one response action defined.
* **Track record (10):** share of its actions already completed in past use.

When no playbook matches, a **baseline** plan is returned instead: generic steps per
incident category, following the phases of the NIST SP 800-61 incident handling guide
(containment, eradication, recovery, lessons learned), so the response can still start.

The incident can be given directly (``incident_category`` and ``severity_level`` query
parameters) or by id, in which case it is read from the Incident service
(``INCIDENTS_URL``) through its API.
"""

import os

from flask import current_app

from common.constants import IncidentCategory, Severity
from common.service_client import ServiceClient
from database import get_db

CATEGORY_POINTS = 50
SEVERITY_POINTS = {0: 30, 1: 15}
READY_POINTS = 10
TRACK_RECORD_POINTS = 10
DEFAULT_LIMIT = 3
MAX_LIMIT = 10

#: Baseline steps used when no stored playbook matches the incident category.
BASELINE_STEPS = {
    IncidentCategory.MALWARE_INFECTION: [
        "Isolate the infected host from the network",
        "Collect a memory image and the malicious file hash for analysis",
        "Block the file hash and command-and-control addresses on all endpoints",
        "Remove the malware and patch the exploited weakness",
        "Restore from a clean backup and monitor the host for reinfection",
    ],
    IncidentCategory.UNAUTHORIZED_ACCESS: [
        "Disable the compromised access path (account, VPN session or key)",
        "Review authentication logs to find what was accessed",
        "Reset credentials and revoke active sessions and tokens",
        "Close the vulnerability or misconfiguration that allowed access",
        "Enable extra monitoring on the affected systems",
    ],
    IncidentCategory.PHISHING_ATTACK: [
        "Block the sender address, domain and links on the mail gateway",
        "Remove the phishing email from every mailbox",
        "Reset passwords of users who clicked or entered credentials",
        "Check sign-in logs of affected accounts for misuse",
        "Warn employees and report the phishing domain",
    ],
    IncidentCategory.DATA_LEAKAGE: [
        "Stop the leak: revoke the share, link or access that exposed the data",
        "Identify which records and how many people are affected",
        "Preserve evidence and logs of the data access",
        "Inform the data owner and legal/compliance team about notification duties",
        "Fix the control that failed (permissions, DLP rule, encryption)",
    ],
    IncidentCategory.ACCOUNT_COMPROMISE: [
        "Lock the account and revoke all its sessions and tokens",
        "Reset the password and re-enroll multi-factor authentication",
        "Review recent actions of the account (mail rules, data access, changes)",
        "Undo malicious changes made with the account",
        "Monitor the account for new suspicious sign-ins",
    ],
    IncidentCategory.DENIAL_OF_SERVICE: [
        "Confirm the attack and identify the targeted service and traffic sources",
        "Enable rate limiting or upstream filtering with the network provider",
        "Block or divert the attacking traffic",
        "Restore normal service and check for related intrusions",
        "Plan more capacity or DDoS protection for the service",
    ],
}
GENERIC_STEPS = [
    "Contain the incident to stop further damage",
    "Collect evidence and identify the root cause",
    "Eradicate the cause and recover the affected systems",
    "Document the incident and the lessons learned",
]


def severity_distance(first, second):
    """Number of levels between two severities (``Low`` -> ``Critical`` is 3)."""
    return abs(Severity.ALL.index(first) - Severity.ALL.index(second))


def score_playbook(playbook, category, severity):
    """Score one playbook (with ``total_actions`` / ``completed_actions``) for an incident.

    :return: ``(score, reasons)``, or ``(0, [])`` when the category does not match
    """
    if playbook["incident_category"].strip().lower() != category.strip().lower():
        return 0, []
    score, reasons = CATEGORY_POINTS, [f"handles '{playbook['incident_category']}' incidents (+{CATEGORY_POINTS})"]

    distance = severity_distance(playbook["severity_level"], severity)
    points = SEVERITY_POINTS.get(distance, 0)
    score += points
    if distance == 0:
        reasons.append(f"same severity '{severity}' (+{points})")
    else:
        reasons.append(f"severity '{playbook['severity_level']}' is {distance} level(s) from '{severity}' (+{points})")

    total, completed = playbook["total_actions"], playbook["completed_actions"]
    if total:
        score += READY_POINTS
        reasons.append(f"{total} response step(s) defined (+{READY_POINTS})")
        track = round(TRACK_RECORD_POINTS * completed / total)
        if track:
            score += track
            reasons.append(f"{completed}/{total} steps completed in past use (+{track})")
    else:
        reasons.append("no response steps defined yet (+0)")
    return score, reasons


def recommend(category, severity, limit=DEFAULT_LIMIT):
    """Return the best playbooks for an incident, or a baseline plan if none matches."""
    rows = get_db().execute(
        "SELECT p.*, COUNT(a.action_id) AS total_actions,"
        " COALESCE(SUM(a.status = 'Completed'), 0) AS completed_actions"
        " FROM playbooks p LEFT JOIN response_actions a ON a.playbook_id = p.playbook_id"
        " WHERE p.incident_category = ? COLLATE NOCASE"
        " GROUP BY p.playbook_id",
        (category,),
    ).fetchall()

    ranked = []
    for row in rows:
        playbook = dict(row)
        score, reasons = score_playbook(playbook, category, severity)
        if score:
            ranked.append({"playbook_id": playbook["playbook_id"], "playbook_name": playbook["playbook_name"],
                           "incident_category": playbook["incident_category"],
                           "severity_level": playbook["severity_level"], "score": score, "reasons": reasons})
    ranked.sort(key=lambda item: (-item["score"], item["playbook_id"]))

    result = {"incident_category": category, "severity_level": severity, "recommendations": ranked[:limit]}
    if not ranked:
        known = next((c for c in BASELINE_STEPS if c.lower() == category.strip().lower()), None)
        result["baseline_plan"] = {
            "source": "NIST SP 800-61 incident handling phases",
            "steps": [{"step_number": number, "action_description": text}
                      for number, text in enumerate(BASELINE_STEPS.get(known, GENERIC_STEPS), start=1)],
        }
    return result


def fetch_incident(incident_id):
    """Read an incident from the Incident service API (forwards the caller's token)."""
    base_url = os.environ.get("INCIDENTS_URL") or current_app.config["SERVICE_BASE_URL"]
    return ServiceClient(base_url=base_url).get(f"/incidents/{incident_id}")
