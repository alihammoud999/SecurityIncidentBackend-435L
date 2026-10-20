"""Test accounts, one per role, so every team member can log in immediately.

Run with ``flask --app app seed-db``. Existing usernames are skipped.
These are local development accounts only.
"""

from common.auth import hash_password
from common.constants import AccountStatus, Role
from database import utc_now
from services.users.models import UserRepository

#: Password shared by all seeded test accounts.
SEED_PASSWORD = "Passw0rd!"

SEED_USERS = (
    {"full_name": "System Administrator", "username": "admin", "email": "admin@example.com",
     "department": "IT Security", "role": Role.ADMIN},
    {"full_name": "Security Analyst", "username": "analyst", "email": "analyst@example.com",
     "department": "Security Operations", "role": Role.ANALYST},
    {"full_name": "Regular Employee", "username": "employee", "email": "employee@example.com",
     "department": "Finance", "role": Role.EMPLOYEE},
    {"full_name": "Security Auditor", "username": "auditor", "email": "auditor@example.com",
     "department": "Compliance", "role": Role.AUDITOR},
)


def seed_users():
    """Insert the test accounts that do not exist yet.

    :return: One status line per account
    :rtype: list[str]
    """
    users = UserRepository()
    lines = []
    for seed in SEED_USERS:
        if users.find_by_username(seed["username"]):
            lines.append(f"skipped  {seed['username']} (already exists)")
            continue
        users.insert({
            **seed,
            "password_hash": hash_password(SEED_PASSWORD),
            "account_status": AccountStatus.ACTIVE,
            "created_date": utc_now(),
        })
        lines.append(f"created  {seed['username']:<9} role={seed['role']:<9} password={SEED_PASSWORD}")
    return lines
