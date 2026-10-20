"""Application configuration.

Every value can be overridden with an environment variable so that each team
member can run the system locally without editing this file.
"""

import os

#: Absolute path of the project root folder.
BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    """Default configuration used when running the server locally."""

    #: Key used to sign authentication tokens (must be at least 32 bytes for HS256).
    SECRET_KEY = os.environ.get(
        "SECRET_KEY", "dev-only-secret-key-change-me-before-deploying-0123456789"
    )
    #: Path of the SQLite database file.
    DATABASE = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "security_system.db"))
    #: Minutes before a login token expires.
    TOKEN_EXPIRY_MINUTES = int(os.environ.get("TOKEN_EXPIRY_MINUTES", "120"))
    #: Base URL used by services to call each other's APIs (see ``common/service_client.py``).
    SERVICE_BASE_URL = os.environ.get("SERVICE_BASE_URL", "http://127.0.0.1:5000")
    TESTING = False


class TestConfig(Config):
    """Configuration used by the automated tests (a throwaway database)."""

    TESTING = True
