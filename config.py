"""Application configuration.

Every value comes from an environment variable, so nothing secret is written in
the source code or baked into a Docker image. For local runs, put the values in
a ``.env`` file in the project root (copy ``.env.example``); it is never committed.
Real environment variables (e.g. from Docker Compose) win over ``.env``.
"""

import os
import secrets
import sys

from services import SERVICE_NAMES

#: Absolute path of the project root folder.
BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def load_env_file(path=os.path.join(BASE_DIR, ".env")):
    """Read ``KEY=VALUE`` lines from a ``.env`` file into ``os.environ``.

    Blank lines and lines starting with ``#`` are ignored; variables that are
    already set are not overwritten.

    :return: The names of the variables that were set
    :rtype: list[str]
    """
    loaded = []
    if not os.path.isfile(path):
        return loaded
    with open(path, encoding="utf-8") as env_file:
        for line in env_file:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
                loaded.append(key)
    return loaded


def _env_flag(name, default="0"):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


def _secret_key():
    """Signing key for login tokens: ``SECRET_KEY`` from the environment.

    If it is missing, a random key is generated so the server still starts, but
    tokens then stop working after a restart and are not accepted by the other
    services (each would have its own key). Set ``SECRET_KEY`` in ``.env``.
    """
    key = os.environ.get("SECRET_KEY")
    if key:
        return key
    print("WARNING: SECRET_KEY is not set; using a random key for this run only. "
          "Copy .env.example to .env and set SECRET_KEY.", file=sys.stderr)
    return secrets.token_urlsafe(48)


def service_urls():
    """Base URL of each service that runs separately, from ``<NAME>_URL`` variables.

    Example: ``NOTIFICATIONS_URL=http://notifications:5008``. A service without a
    URL is reached through ``SERVICE_BASE_URL`` (all services in one app).

    :rtype: dict[str, str]
    """
    urls = {}
    for name in SERVICE_NAMES:
        url = os.environ.get(f"{name.upper()}_URL")
        if url:
            urls[name] = url.rstrip("/")
    return urls


load_env_file()


class Config:
    """Default configuration used when running the server."""

    #: Key used to sign authentication tokens (must be at least 32 bytes for HS256).
    SECRET_KEY = _secret_key()
    #: Path of the SQLite database file.
    DATABASE = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "security_system.db"))
    #: Seconds to wait for another process holding a database lock before giving up (then 503).
    DATABASE_TIMEOUT = float(os.environ.get("DATABASE_TIMEOUT", "10"))
    #: Minutes before a login token expires.
    TOKEN_EXPIRY_MINUTES = int(os.environ.get("TOKEN_EXPIRY_MINUTES", "120"))
    #: Base URL used by services to call each other when they all run in one app.
    SERVICE_BASE_URL = os.environ.get("SERVICE_BASE_URL", "http://127.0.0.1:5000")
    #: Base URL of each service that runs on its own (see :func:`service_urls`).
    SERVICE_URLS = service_urls()
    #: Adds ``GET /debug/fault``, which raises an unexpected error to demonstrate the 500 handler.
    ENABLE_FAULT_DEMO = _env_flag("ENABLE_FAULT_DEMO")
    #: Services ``create_app()`` loads when it is not given a list: inside a service's container
    #: (``SERVICE_NAME`` is set) only that service, e.g. for ``flask --app app seed-db``; otherwise all 9.
    SERVICES = [os.environ["SERVICE_NAME"]] if os.environ.get("SERVICE_NAME") else None
    TESTING = False


class TestConfig(Config):
    """Configuration used by the automated tests (a throwaway database)."""

    TESTING = True
    SECRET_KEY = "test-only-secret-key-for-the-automated-tests-0123456789"
    SERVICE_URLS = {}
    SERVICES = None
    ENABLE_FAULT_DEMO = False
