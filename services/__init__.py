"""The 9 services of the system. Each one is a Flask Blueprint in its own package."""

from services.assets.routes import bp as assets_bp
from services.audit_logs.routes import bp as audit_logs_bp
from services.incidents.routes import bp as incidents_bp
from services.notifications.routes import bp as notifications_bp
from services.playbooks.routes import bp as playbooks_bp
from services.reports.routes import bp as reports_bp
from services.threats.routes import bp as threats_bp
from services.users.routes import bp as users_bp
from services.vulnerabilities.routes import bp as vulnerabilities_bp

#: Every service blueprint, in the order of the project description.
SERVICE_BLUEPRINTS = (
    users_bp,            # Service 1: Users and Identity Management
    assets_bp,           # Service 2: Asset Management
    incidents_bp,        # Service 3: Incident Management
    threats_bp,          # Service 4: Threat Intelligence
    audit_logs_bp,       # Service 5: Security Audit Logging
    reports_bp,          # Service 6: Security Reports
    vulnerabilities_bp,  # Service 7: Vulnerability Management
    notifications_bp,    # Service 8: Notification and Alert Management
    playbooks_bp,        # Service 9: Security Playbook and Response Automation
)


def register_services(app):
    """Register every service blueprint on the app."""
    for blueprint in SERVICE_BLUEPRINTS:
        app.register_blueprint(blueprint)
