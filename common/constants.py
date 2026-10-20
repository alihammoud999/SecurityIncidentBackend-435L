"""Allowed values (enums) shared by every service and by ``schema.sql``.

Always use these constants instead of typing the strings by hand, so the
validation in the API and the CHECK constraints in the database stay identical.
"""


class Role:
    """User roles used for role-based access control."""

    ADMIN = "admin"            # Security Administrator
    ANALYST = "analyst"        # Security Analyst
    EMPLOYEE = "employee"      # Regular Employee/User
    AUDITOR = "auditor"        # Auditor (read-only)

    ALL = (ADMIN, ANALYST, EMPLOYEE, AUDITOR)


class AccountStatus:
    ACTIVE = "Active"
    INACTIVE = "Inactive"
    SUSPENDED = "Suspended"

    ALL = (ACTIVE, INACTIVE, SUSPENDED)


class Severity:
    """Severity / criticality levels used by assets, incidents, threats,
    vulnerabilities, notifications and playbooks."""

    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    ALL = (LOW, MEDIUM, HIGH, CRITICAL)


class AssetType:
    SERVER = "Server"
    WORKSTATION = "Workstation"
    DATABASE = "Database"
    APPLICATION = "Application"
    NETWORK_DEVICE = "Network Device"
    CLOUD_RESOURCE = "Cloud Resource"

    ALL = (SERVER, WORKSTATION, DATABASE, APPLICATION, NETWORK_DEVICE, CLOUD_RESOURCE)


class AssetStatus:
    ACTIVE = "Active"
    INACTIVE = "Inactive"
    UNDER_MAINTENANCE = "Under Maintenance"

    ALL = (ACTIVE, INACTIVE, UNDER_MAINTENANCE)


class IncidentCategory:
    """Incident categories (also used as the ``incident_category`` of playbooks)."""

    MALWARE_INFECTION = "Malware Infection"
    UNAUTHORIZED_ACCESS = "Unauthorized Access"
    PHISHING_ATTACK = "Phishing Attack"
    DATA_LEAKAGE = "Data Leakage"
    ACCOUNT_COMPROMISE = "Account Compromise"
    DENIAL_OF_SERVICE = "Denial of Service"
    OTHER = "Other"

    ALL = (MALWARE_INFECTION, UNAUTHORIZED_ACCESS, PHISHING_ATTACK, DATA_LEAKAGE,
           ACCOUNT_COMPROMISE, DENIAL_OF_SERVICE, OTHER)


class IncidentStatus:
    """Incident lifecycle. ``LIFECYCLE`` is ordered: each status may only move
    to the next one (see ``validators.validate_transition``)."""

    OPEN = "Open"
    UNDER_INVESTIGATION = "Under Investigation"
    MITIGATED = "Mitigated"
    RESOLVED = "Resolved"
    CLOSED = "Closed"

    LIFECYCLE = (OPEN, UNDER_INVESTIGATION, MITIGATED, RESOLVED, CLOSED)


class ThreatType:
    IP_ADDRESS = "IP Address"
    DOMAIN = "Domain"
    FILE_HASH = "File Hash"
    MALWARE_SIGNATURE = "Malware Signature"
    OTHER = "Other"

    ALL = (IP_ADDRESS, DOMAIN, FILE_HASH, MALWARE_SIGNATURE, OTHER)


class LogSeverity:
    INFO = "Information"
    WARNING = "Warning"
    ERROR = "Error"
    CRITICAL = "Critical"

    ALL = (INFO, WARNING, ERROR, CRITICAL)


class VulnerabilityStatus:
    """Vulnerability lifecycle, ordered like ``IncidentStatus.LIFECYCLE``."""

    OPEN = "Open"
    UNDER_INVESTIGATION = "Under Investigation"
    IN_PROGRESS = "In Progress"
    RESOLVED = "Resolved"
    CLOSED = "Closed"

    LIFECYCLE = (OPEN, UNDER_INVESTIGATION, IN_PROGRESS, RESOLVED, CLOSED)


class NotificationType:
    INCIDENT_ASSIGNMENT = "Incident Assignment"
    SECURITY_ALERT = "Security Alert"
    SYSTEM_NOTIFICATION = "System Notification"
    THREAT_ALERT = "Threat Alert"
    VULNERABILITY_ALERT = "Vulnerability Alert"

    ALL = (INCIDENT_ASSIGNMENT, SECURITY_ALERT, SYSTEM_NOTIFICATION, THREAT_ALERT, VULNERABILITY_ALERT)


class NotificationStatus:
    UNREAD = "Unread"
    READ = "Read"

    ALL = (UNREAD, READ)


class ActionStatus:
    """Playbook response action lifecycle (ordered)."""

    PENDING = "Pending"
    IN_PROGRESS = "In Progress"
    COMPLETED = "Completed"

    LIFECYCLE = (PENDING, IN_PROGRESS, COMPLETED)
