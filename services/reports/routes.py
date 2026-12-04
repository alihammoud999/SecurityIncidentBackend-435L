"""Service 6: Security Reports (developed by Karim Zarzour).

Generates statistics from the other services. The data is collected *from the
other services' APIs* (see :mod:`services.reports.report_builder`), with the
caller's token forwarded, so this service has no table of its own.
If a service the report needs fails, the report fails with ``503`` and a
message naming that service.

Sprint 2 enhancements:

* **Caching** (:mod:`services.reports.cache`): the record lists the reports are built
  from are cached per user for a few seconds. Every report answers with an ``X-Cache``
  header (``HIT``, ``MISS``, ``PARTIAL`` or ``BYPASS``); ``?refresh=true`` skips the cache;
  ``GET /reports/cache`` shows its statistics and ``DELETE /reports/cache`` empties it.
* **Security Data Analytics** (:mod:`services.reports.analytics`): ``GET /reports/analytics``
  combines incidents, assets, vulnerabilities, logs and threats into trends, asset risk
  scores, brute-force suspects and plain-language findings.
"""

from flask import Blueprint, g, request

from common.audit import log_event
from common.auth import author, current_user, require_roles
from common.constants import Role
from common.errors import ValidationError
from common.responses import success
from common.validators import reject_unknown_fields
from database import utc_now
from services.reports import analytics
from services.reports.cache import CachedDataSource, cache_status, get_cache
from services.reports.report_builder import ReportBuilder, ReportDataSource
from services.threats.signature import DEVELOPER, sign_responses

bp = Blueprint("reports", __name__)
sign_responses(bp)

#: Query-string parameters accepted by every report.
REPORT_PARAMETERS = ("refresh",)


@bp.after_request
def add_cache_header(response):
    """Tell the client whether the report came from the cache."""
    if request.endpoint and request.endpoint.endswith("_report") and response.status_code == 200:
        response.headers["X-Cache"] = cache_status()
    return response


def _flag(name):
    value = request.args.get(name, "false").strip().lower()
    if value not in ("true", "false", "1", "0"):
        raise ValidationError(f"'{name}' must be true or false")
    return value in ("true", "1")


def _source(extra_parameters=()):
    """The data source of this request: cached per user unless caching is off or ``?refresh=true``."""
    reject_unknown_fields(request.args, REPORT_PARAMETERS + tuple(extra_parameters))
    refresh = _flag("refresh")
    cache = get_cache()
    if cache is None:
        return ReportDataSource()
    g.cache_refresh = refresh
    return CachedDataSource(cache, current_user()["user_id"], refresh=refresh)


def _builder():
    return ReportBuilder(_source())


def _int_parameter(name, default, low, high):
    raw = request.args.get(name)
    if raw is None:
        return default
    if not raw.strip().isdigit() or not low <= int(raw) <= high:
        raise ValidationError(f"'{name}' must be a whole number from {low} to {high}")
    return int(raw)


@bp.route("/reports/summary", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def summary_report():
    """Generate Security Summary Report.

    ``users``, ``assets``, ``open_incidents`` (status exactly ``Open``), ``critical_threats``,
    plus total incidents, incidents by severity, total threats and the 5 most recent activities.
    Sources: users, assets, incidents, threats and logs services.
    Responses: ``200`` report, ``400`` bad parameter, ``403`` not allowed, ``503`` a source service failed.
    """
    return success(_builder().summary(), "Security summary report generated successfully")


@bp.route("/reports/incidents", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def incident_report():
    """Generate Incident Report (total, by severity, by status). Source: incidents service."""
    return success(_builder().incidents(), "Incident report generated successfully")


@bp.route("/reports/assets", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def asset_report():
    """Generate Asset Report (total, critical assets, by type). Source: assets service."""
    return success(_builder().assets(), "Asset report generated successfully")


@bp.route("/reports/threats", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def threat_report():
    """Generate Threat Report (total, by severity, by type, 5 most recently added).
    Source: threat intelligence service."""
    return success(_builder().threats(), "Threat report generated successfully")


@bp.route("/reports/vulnerabilities", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def vulnerability_report():
    """Generate Vulnerability Report (total, by severity, by status, critical vulnerabilities).
    Source: vulnerability management service."""
    return success(_builder().vulnerabilities(), "Vulnerability report generated successfully")


@bp.route("/reports/activity", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def activity_report():
    """Generate Activity Report (total activities, login attempts, failed logins, 5 most performed actions).
    Source: security audit logging service."""
    return success(_builder().activity(), "Activity report generated successfully")


@bp.route("/reports/analytics", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def analytics_report():
    """Enhancement - Security Data Analytics.

    Query parameters (optional): ``days`` (1-90, default 14) for the incident trend,
    ``failed_login_threshold`` (2-100, default 5) for brute-force suspects, ``refresh``.
    Sources: incidents, assets, vulnerabilities, logs and threats services.
    Responses: ``200`` analytics, ``400`` bad parameter, ``403`` not allowed, ``503`` a source service failed.
    """
    source = _source(("days", "failed_login_threshold"))
    days = _int_parameter("days", 14, 1, 90)
    threshold = _int_parameter("failed_login_threshold", 5, 2, 100)
    data = analytics.analyse(
        incidents=source.fetch("incidents"), assets=source.fetch("assets"),
        vulnerabilities=source.fetch("vulnerabilities"), logs=source.fetch("logs"),
        threats=source.fetch("threats"), days=days, failed_login_threshold=threshold,
    )
    return success({**data, "generated_at": utc_now()},
                   "Security analytics generated successfully")


@bp.route("/reports/cache", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_cache_statistics():
    """Enhancement - Caching: hits, misses, hit rate, entries and settings of the report cache."""
    cache = get_cache()
    return success(cache.stats() if cache else {"enabled": False}, "Report cache statistics")


@bp.route("/reports/cache", methods=["DELETE"])
@author(DEVELOPER)
@require_roles(Role.ADMIN)
def clear_cache():
    """Enhancement - Caching: empty the report cache, so the next reports read fresh data (admin only)."""
    cache = get_cache()
    removed = cache.clear() if cache else 0
    log_event("REPORT_CACHE_CLEARED", f"Report cache cleared ({removed} entr{'y' if removed == 1 else 'ies'} removed)")
    return success({"removed_entries": removed}, "Report cache cleared")
