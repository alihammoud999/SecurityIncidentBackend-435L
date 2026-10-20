"""Data collection and statistics for Service 6: Security Reports (developed by Karim Zarzour).

:class:`ReportDataSource` fetches records from the other services through their
REST APIs (``ServiceClient`` forwards the caller's token, so each service applies
its own permission checks). :class:`ReportBuilder` turns those records into the
statistics of each report. Keeping the two apart lets the tests replace the
HTTP calls with fake data.
"""

from collections import Counter

from common.constants import AssetType, IncidentStatus, Severity, ThreatType, VulnerabilityStatus
from common.errors import APIError, ServiceUnavailable
from common.service_client import ServiceClient
from database import utc_now

#: Number of entries in the "recent" and "most performed" lists.
TOP_N = 5


class ReportDataSource:
    """Fetches the full record lists of the services the reports are built from."""

    #: name -> (API path, service name used in error messages)
    SOURCES = {
        "users": ("/users", "Users and Identity Management Service"),
        "assets": ("/assets", "Asset Management Service"),
        "incidents": ("/incidents", "Incident Management Service"),
        "threats": ("/threats", "Threat Intelligence Service"),
        "logs": ("/logs", "Security Audit Logging Service"),
        "vulnerabilities": ("/vulnerabilities", "Vulnerability Management Service"),
    }

    def __init__(self, client=None):
        self.client = client or ServiceClient()

    def fetch(self, name):
        """Return the list of records of one service.

        :param name: A key of :attr:`SOURCES`, e.g. ``"threats"``
        :rtype: list[dict]
        :raises ServiceUnavailable: If the service fails or returns something other than a list;
            the message names the failing service
        """
        path, service = self.SOURCES[name]
        try:
            records = self.client.get(path)
        except APIError as error:
            raise ServiceUnavailable(f"Could not generate the report: the {service} (GET {path}) "
                                     f"returned {error.status_code}: {error.message}")
        if not isinstance(records, list):
            raise ServiceUnavailable(f"Could not generate the report: the {service} (GET {path}) "
                                     f"returned an unexpected response")
        return records


class ReportBuilder:
    """Builds the statistics of each report from a :class:`ReportDataSource`."""

    def __init__(self, source):
        self.source = source

    @staticmethod
    def count_by(records, field, categories=()):
        """Count records per value of ``field``.

        Every value in ``categories`` is listed (with 0 if no record has it), in that
        order; any other value found in the data is added after them.

        :rtype: dict
        """
        counts = Counter(record.get(field) for record in records)
        result = {category: counts.pop(category, 0) for category in categories}
        result.update(sorted(counts.items(), key=lambda item: str(item[0])))
        return result

    @staticmethod
    def _stamp(report):
        return {**report, "generated_at": utc_now()}

    def summary(self):
        """Security Summary Report: overview from the users, assets, incidents, threats and logs services."""
        users = self.source.fetch("users")
        assets = self.source.fetch("assets")
        incidents = self.source.fetch("incidents")
        threats = self.source.fetch("threats")
        logs = self.source.fetch("logs")
        return self._stamp({
            "users": len(users),
            "assets": len(assets),
            "open_incidents": sum(1 for i in incidents if i.get("status") == IncidentStatus.OPEN),
            "critical_threats": sum(1 for t in threats if t.get("severity_level") == Severity.CRITICAL),
            "total_incidents": len(incidents),
            "incidents_by_severity": self.count_by(incidents, "severity", Severity.ALL),
            "total_threats": len(threats),
            "recent_activities": sorted(logs, key=lambda log: log["log_id"], reverse=True)[:TOP_N],
        })

    def incidents(self):
        """Incident Report: total, by severity, by status."""
        incidents = self.source.fetch("incidents")
        return self._stamp({
            "total_incidents": len(incidents),
            "incidents_by_severity": self.count_by(incidents, "severity", Severity.ALL),
            "incidents_by_status": self.count_by(incidents, "status", IncidentStatus.LIFECYCLE),
        })

    def assets(self):
        """Asset Report: total, critical assets, by type."""
        assets = self.source.fetch("assets")
        return self._stamp({
            "total_assets": len(assets),
            "critical_assets": sum(1 for a in assets if a.get("criticality_level") == Severity.CRITICAL),
            "assets_by_type": self.count_by(assets, "asset_type", AssetType.ALL),
        })

    def threats(self):
        """Threat Report: total, by severity, by type, most recently added."""
        threats = self.source.fetch("threats")
        recent = sorted(threats, key=lambda t: (t["date_added"], t["threat_id"]), reverse=True)[:TOP_N]
        return self._stamp({
            "total_threats": len(threats),
            "threats_by_severity": self.count_by(threats, "severity_level", Severity.ALL),
            "threats_by_type": self.count_by(threats, "threat_type", ThreatType.ALL),
            "recent_threats": recent,
        })

    def vulnerabilities(self):
        """Vulnerability Report: total, by severity, by status, critical vulnerabilities."""
        vulnerabilities = self.source.fetch("vulnerabilities")
        critical = [v for v in vulnerabilities if v.get("severity_level") == Severity.CRITICAL]
        return self._stamp({
            "total_vulnerabilities": len(vulnerabilities),
            "vulnerabilities_by_severity": self.count_by(vulnerabilities, "severity_level", Severity.ALL),
            "vulnerabilities_by_status": self.count_by(vulnerabilities, "status", VulnerabilityStatus.LIFECYCLE),
            "critical_vulnerabilities": len(critical),
            "critical_vulnerability_list": [
                {key: v.get(key) for key in ("vulnerability_id", "title", "cve_identifier", "cvss_score",
                                             "affected_asset_id", "status")}
                for v in critical
            ],
        })

    def activity(self):
        """Activity Report: total activities, login attempts, failed logins, most performed actions."""
        logs = self.source.fetch("logs")
        actions = Counter(log["action"] for log in logs)
        most_performed = sorted(actions.items(), key=lambda item: (-item[1], item[0]))[:TOP_N]
        return self._stamp({
            "total_activities": len(logs),
            "login_attempts": actions["LOGIN_SUCCESS"] + actions["LOGIN_FAILED"],
            "successful_logins": actions["LOGIN_SUCCESS"],
            "failed_login_attempts": actions["LOGIN_FAILED"],
            "most_performed_actions": [{"action": action, "count": count} for action, count in most_performed],
        })
