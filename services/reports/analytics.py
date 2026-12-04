"""Enhancement: Security Data Analytics for the Security Reports service (Karim Zarzour).

The six Sprint 1 reports COUNT records. ``GET /reports/analytics`` goes further and
COMBINES the data of five services to answer the questions a security team asks:

* **Is it getting worse?**  ``incident_trend``: incidents per day over the last
  ``days`` days, and whether the second half of the period has more or fewer than the first.
* **How fast do we react?**  ``mean_time_to_resolve_hours``: average time from creation
  to resolution of incidents, overall and per severity.
* **Where is the risk?**  ``asset_risk_ranking``: a risk score for every asset, from its open
  vulnerabilities (their CVSS scores) and unresolved incidents, weighted by how critical
  the asset is; the 5 riskiest assets are returned with a risk level.
* **Who is attacking accounts?**  ``brute_force_suspects``: accounts with at least
  ``failed_login_threshold`` failed logins in the audit logs.
* **Who is probing permissions?**  ``permission_violations``: users with the most denied requests.
* **What threats do we face?**  ``threat_landscape``: share of Critical/High threat indicators
  and the most common indicator type.
* **In one sentence:**  ``overall_risk_level`` and ``key_findings`` (plain-language findings).

Risk score of an asset::

    (sum of CVSS of its open vulnerabilities + sum of the weights of its unresolved incidents)
        x criticality factor of the asset

    incident weights:      Critical 10, High 7, Medium 4, Low 1
    criticality factors:   Critical 2.0, High 1.5, Medium 1.0, Low 0.5
    risk level:            >= 40 Critical, >= 20 High, >= 8 Medium, otherwise Low

The functions here are pure (lists in, dict out), so they are tested without HTTP.
"""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from common.constants import IncidentStatus, Severity, VulnerabilityStatus

INCIDENT_WEIGHTS = {Severity.CRITICAL: 10, Severity.HIGH: 7, Severity.MEDIUM: 4, Severity.LOW: 1}
CRITICALITY_FACTORS = {Severity.CRITICAL: 2.0, Severity.HIGH: 1.5, Severity.MEDIUM: 1.0, Severity.LOW: 0.5}
RISK_LEVELS = ((40, Severity.CRITICAL), (20, Severity.HIGH), (8, Severity.MEDIUM), (0, Severity.LOW))
RISK_ORDER = (Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
CLOSED_INCIDENT = (IncidentStatus.RESOLVED, IncidentStatus.CLOSED)
CLOSED_VULNERABILITY = (VulnerabilityStatus.RESOLVED, VulnerabilityStatus.CLOSED)
TOP_N = 5


def parse_time(value):
    """ISO-8601 text -> aware UTC datetime, or ``None`` if missing or malformed."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def risk_level(score):
    return next(level for threshold, level in RISK_LEVELS if score >= threshold)


def incident_trend(incidents, days, now):
    """Incidents created per day over the last ``days`` days (oldest first), and the direction."""
    today = now.date()
    first_day = today - timedelta(days=days - 1)
    per_day = Counter()
    for incident in incidents:
        created = parse_time(incident.get("creation_date"))
        if created and first_day <= created.date() <= today:
            per_day[created.date()] += 1
    series = [{"date": (first_day + timedelta(days=n)).isoformat(), "incidents": per_day[first_day + timedelta(days=n)]}
              for n in range(days)]
    half = days // 2
    earlier = sum(day["incidents"] for day in series[:half])
    later = sum(day["incidents"] for day in series[days - half:])
    direction = "rising" if later > earlier else "falling" if later < earlier else "stable"
    return {"days": days, "total": sum(per_day.values()), "per_day": series, "direction": direction,
            "first_half": earlier, "second_half": later}


def mean_time_to_resolve(incidents):
    """Average hours from creation to resolution, overall and per severity (``None`` without data)."""
    durations = defaultdict(list)
    for incident in incidents:
        created, resolved = parse_time(incident.get("creation_date")), parse_time(incident.get("resolution_date"))
        if created and resolved and resolved >= created:
            hours = (resolved - created).total_seconds() / 3600
            durations[incident.get("severity")].append(hours)
            durations["all"].append(hours)

    def average(values):
        return round(sum(values) / len(values), 1) if values else None

    return {"overall": average(durations["all"]), "resolved_incidents": len(durations["all"]),
            "by_severity": {severity: average(durations[severity]) for severity in Severity.ALL}}


def asset_risk(assets, vulnerabilities, incidents):
    """Risk score of every asset that has open vulnerabilities or unresolved incidents, riskiest first."""
    open_vulns, open_incidents = defaultdict(list), defaultdict(list)
    for vulnerability in vulnerabilities:
        if vulnerability.get("status") not in CLOSED_VULNERABILITY:
            open_vulns[vulnerability.get("affected_asset_id")].append(vulnerability)
    for incident in incidents:
        if incident.get("asset_id") is not None and incident.get("status") not in CLOSED_INCIDENT:
            open_incidents[incident["asset_id"]].append(incident)

    ranking = []
    for asset in assets:
        asset_id = asset.get("asset_id")
        vulns, related = open_vulns.get(asset_id, []), open_incidents.get(asset_id, [])
        if not vulns and not related:
            continue
        base = (sum(float(v.get("cvss_score") or 0) for v in vulns)
                + sum(INCIDENT_WEIGHTS.get(i.get("severity"), 0) for i in related))
        score = round(base * CRITICALITY_FACTORS.get(asset.get("criticality_level"), 1.0), 1)
        ranking.append({
            "asset_id": asset_id, "asset_name": asset.get("asset_name"),
            "criticality_level": asset.get("criticality_level"),
            "open_vulnerabilities": len(vulns), "highest_cvss": max((v.get("cvss_score") or 0 for v in vulns), default=None),
            "unresolved_incidents": len(related), "risk_score": score, "risk_level": risk_level(score),
        })
    ranking.sort(key=lambda item: (-item["risk_score"], item["asset_id"]))
    return ranking


def _attempted_account(log):
    """The account a LOGIN_FAILED log is about (the username, or the name typed for unknown accounts)."""
    if log.get("username"):
        return log["username"]
    description = log.get("description") or ""
    if "'" in description:
        return description.split("'")[1] or None
    return None


def brute_force_suspects(logs, threshold):
    """Accounts with at least ``threshold`` failed logins, most attacked first."""
    failures, last_attempt = Counter(), {}
    for log in logs:
        if log.get("action") == "LOGIN_FAILED":
            account = _attempted_account(log)
            if account:
                failures[account] += 1
                last_attempt[account] = max(last_attempt.get(account, ""), log.get("timestamp") or "")
    return [{"account": account, "failed_logins": count, "last_attempt": last_attempt[account]}
            for account, count in sorted(failures.items(), key=lambda item: (-item[1], item[0]))
            if count >= threshold]


def permission_violations(logs):
    counts = Counter(log.get("username") or "anonymous" for log in logs if log.get("action") == "PERMISSION_DENIED")
    return [{"username": user, "denied_requests": count}
            for user, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:TOP_N]]


def threat_landscape(threats):
    total = len(threats)
    severe = sum(1 for t in threats if t.get("severity_level") in (Severity.CRITICAL, Severity.HIGH))
    types = Counter(t.get("threat_type") for t in threats)
    return {"total_indicators": total,
            "critical_or_high_percent": round(100 * severe / total, 1) if total else 0.0,
            "most_common_type": min(types.items(), key=lambda item: (-item[1], item[0]))[0] if types else None}


def analyse(incidents, assets, vulnerabilities, logs, threats, days=14, failed_login_threshold=5, now=None):
    """The whole analytics report (dict)."""
    now = now or datetime.now(timezone.utc)
    ranking = asset_risk(assets, vulnerabilities, incidents)
    suspects = brute_force_suspects(logs, failed_login_threshold)
    trend = incident_trend(incidents, days, now)
    landscape = threat_landscape(threats)

    overall = max((item["risk_level"] for item in ranking), key=RISK_ORDER.index, default=Severity.LOW)
    if suspects and RISK_ORDER.index(overall) < RISK_ORDER.index(Severity.HIGH):
        overall = Severity.HIGH            # accounts under attack are at least a High risk
    findings = []
    for item in ranking[:3]:
        if item["risk_level"] in (Severity.CRITICAL, Severity.HIGH):
            findings.append(f"Asset '{item['asset_name']}' is at {item['risk_level']} risk (score {item['risk_score']}): "
                            f"{item['open_vulnerabilities']} open vulnerabilit{'y' if item['open_vulnerabilities'] == 1 else 'ies'}, "
                            f"{item['unresolved_incidents']} unresolved incident(s)")
    for suspect in suspects[:3]:
        findings.append(f"Possible brute-force attack on account '{suspect['account']}': "
                        f"{suspect['failed_logins']} failed logins")
    if trend["direction"] == "rising":
        findings.append(f"Incidents are rising: {trend['second_half']} in the last {days // 2} days "
                        f"vs {trend['first_half']} in the {days // 2} days before")
    if landscape["total_indicators"] and landscape["critical_or_high_percent"] >= 50:
        findings.append(f"{landscape['critical_or_high_percent']}% of known threat indicators are Critical or High")
    if not findings:
        findings.append("No significant risk found in the analysed data")

    return {
        "overall_risk_level": overall,
        "key_findings": findings,
        "incident_trend": trend,
        "mean_time_to_resolve_hours": mean_time_to_resolve(incidents),
        "asset_risk_ranking": ranking[:TOP_N],
        "assets_at_risk": len(ranking),
        "brute_force_suspects": suspects,
        "failed_login_threshold": failed_login_threshold,
        "permission_violations": permission_violations(logs),
        "threat_landscape": landscape,
    }
