"""The 9 services of the system. Each one is a Flask Blueprint in its own package.

All 9 can run together in one app (``python app.py``, port 5000), or each one
alone in its own process/container (``python serve.py users``, port 5001, ...).
"""

from importlib import import_module

#: Every service, in the order of the project description: name -> default port when run alone.
SERVICE_PORTS = {
    "users": 5001,            # Service 1: Users and Identity Management
    "assets": 5002,           # Service 2: Asset Management
    "incidents": 5003,        # Service 3: Incident Management
    "threats": 5004,          # Service 4: Threat Intelligence
    "audit_logs": 5005,       # Service 5: Security Audit Logging
    "reports": 5006,          # Service 6: Security Reports
    "vulnerabilities": 5007,  # Service 7: Vulnerability Management
    "notifications": 5008,    # Service 8: Notification and Alert Management
    "playbooks": 5009,        # Service 9: Security Playbook and Response Automation
}

#: Every service name, in order.
SERVICE_NAMES = tuple(SERVICE_PORTS)

#: First part of each service's API paths -> service name (used to route service-to-service calls).
ROUTE_PREFIXES = {
    "users": "users",
    "assets": "assets",
    "incidents": "incidents",
    "threats": "threats",
    "logs": "audit_logs",
    "reports": "reports",
    "vulnerabilities": "vulnerabilities",
    "notifications": "notifications",
    "playbooks": "playbooks",
    "actions": "playbooks",
}


def load_blueprint(name):
    """Import one service and return its blueprint.

    :param name: A name from :data:`SERVICE_NAMES`, e.g. ``"users"``
    :raises ValueError: If the name is not one of the 9 services
    """
    if name not in SERVICE_PORTS:
        raise ValueError(f"Unknown service '{name}'. Choose one of: {', '.join(SERVICE_NAMES)}")
    return import_module(f"services.{name}.routes").bp


def register_services(app, names=None):
    """Register the given services (all 9 when ``names`` is ``None``) on the app.

    :return: The names of the registered services
    :rtype: list[str]
    """
    names = list(names) if names else list(SERVICE_NAMES)
    for name in names:
        app.register_blueprint(load_blueprint(name))
    return names
