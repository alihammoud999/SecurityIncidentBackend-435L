"""Enhancement (Taha Ramadan): Third-Party Notification Provider (mock email / SMS).

Every notification stored by Service 8 is also delivered to the user outside the
system, the way a real deployment would use an email provider (SendGrid, SES, ...)
and an SMS gateway (Twilio, ...). Here both providers are **mocks** that need no
account or extra server: each accepted message is appended as one JSON line to an
"outbox" file, which plays the role of the provider's sent-messages log.

Design:

* **Channels by severity:** every notification goes by email; ``High`` and
  ``Critical`` ones also go by SMS.
* **Retries with backoff:** a provider error is retried up to ``MAX_ATTEMPTS``
  times, waiting ``BACKOFF_SECONDS * attempt`` between tries.
* **Never blocks the notification:** if a provider stays down, the notification is
  still created (``201``) and the delivery is stored as ``Failed``, so it can be
  retried later with ``POST /notifications/<id>/deliveries/retry``.
* **Traceability:** every delivery (channel, recipient, attempts, provider message
  id or error) is stored in the ``notification_deliveries`` table (``tables.sql``).

Failure simulation (for the demo and the tests), environment variable
``MOCK_PROVIDER_MODE``:

* ``ok`` (default): every message is accepted
* ``down``: the provider rejects every message (outage)
* ``flaky``: the first attempt of each message fails, the retry succeeds
"""

import json
import os
import threading
import time
import uuid

from flask import current_app

from common.constants import Severity
from database import get_db, utc_now

CHANNEL_EMAIL = "email"
CHANNEL_SMS = "sms"
#: Severities that are also sent by SMS.
SMS_SEVERITIES = (Severity.HIGH, Severity.CRITICAL)
MAX_ATTEMPTS = 3
BACKOFF_SECONDS = 0.05

DELIVERY_SENT = "Sent"
DELIVERY_FAILED = "Failed"

_TABLES_SQL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tables.sql")
_ready_databases = set()
_outbox_lock = threading.Lock()


class ProviderError(Exception):
    """The external provider refused or could not accept the message."""


def ensure_delivery_table():
    """Create ``notification_deliveries`` if this database does not have it yet."""
    database = current_app.config["DATABASE"]
    if database in _ready_databases:
        return
    db = get_db()
    with open(_TABLES_SQL, encoding="utf-8") as sql_file:
        db.executescript(sql_file.read())
    db.commit()
    _ready_databases.add(database)


def outbox_dir():
    """Folder holding the mock providers' outbox files (next to the database by default)."""
    folder = os.environ.get("OUTBOX_DIR") or os.path.join(
        os.path.dirname(os.path.abspath(current_app.config["DATABASE"])), "outbox")
    os.makedirs(folder, exist_ok=True)
    return folder


class MockProvider:
    """Base class of the two mock providers: "sending" = appending to an outbox file."""

    channel = None
    outbox_file = None

    def __init__(self, mode=None):
        self.mode = (mode or os.environ.get("MOCK_PROVIDER_MODE", "ok")).lower()

    def send(self, recipient, subject, body, attempt):
        """Send one message.

        :param attempt: 1 for the first try, 2 for the first retry, ...
        :return: The provider's message id
        :raises ProviderError: If the (simulated) provider is down
        """
        if self.mode == "down":
            raise ProviderError(f"{self.channel} provider unavailable (HTTP 503 from mock provider)")
        if self.mode == "flaky" and attempt == 1:
            raise ProviderError(f"{self.channel} provider timed out")
        message_id = f"{self.channel}-{uuid.uuid4().hex[:12]}"
        record = {"message_id": message_id, "to": recipient, "subject": subject, "body": body,
                  "accepted_at": utc_now()}
        with _outbox_lock, open(os.path.join(outbox_dir(), self.outbox_file), "a", encoding="utf-8") as outbox:
            outbox.write(json.dumps(record) + "\n")
        return message_id


class MockEmailProvider(MockProvider):
    channel = CHANNEL_EMAIL
    outbox_file = "email_outbox.jsonl"


class MockSMSProvider(MockProvider):
    channel = CHANNEL_SMS
    outbox_file = "sms_outbox.jsonl"


PROVIDERS = {CHANNEL_EMAIL: MockEmailProvider, CHANNEL_SMS: MockSMSProvider}


def channels_for(notification):
    """Email always; SMS too for High/Critical notifications."""
    channels = [CHANNEL_EMAIL]
    if notification["severity_level"] in SMS_SEVERITIES:
        channels.append(CHANNEL_SMS)
    return channels


def recipient_for(channel, user):
    """Email address for email; for SMS the users table has no phone number, so the
    mock gateway addresses the account (``user:<username>``)."""
    return user["email"] if channel == CHANNEL_EMAIL else f"user:{user['username']}"


def send_with_retry(provider, recipient, subject, body):
    """Try to send a message up to ``MAX_ATTEMPTS`` times.

    :return: ``(status, attempts, message_id, error)``
    """
    error = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            return DELIVERY_SENT, attempt, provider.send(recipient, subject, body, attempt), None
        except ProviderError as exc:
            error = str(exc)
            if attempt < MAX_ATTEMPTS:
                time.sleep(BACKOFF_SECONDS * attempt)
    return DELIVERY_FAILED, MAX_ATTEMPTS, None, error


def _store_delivery(notification_id, channel, recipient, result):
    status, attempts, message_id, error = result
    db = get_db()
    cursor = db.execute(
        "INSERT INTO notification_deliveries (notification_id, channel, recipient, status, attempts,"
        " provider_message_id, last_error, last_attempt_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (notification_id, channel, recipient, status, attempts, message_id, error, utc_now()),
    )
    return cursor.lastrowid


def dispatch(notification, user, mode=None):
    """Deliver a new notification through every channel it needs.

    :param notification: The stored notification
    :param user: The recipient's user record (needs ``email`` and ``username``)
    :return: The stored delivery records
    :rtype: list[dict]
    """
    ensure_delivery_table()
    for channel in channels_for(notification):
        provider = PROVIDERS[channel](mode)
        recipient = recipient_for(channel, user)
        result = send_with_retry(provider, recipient, notification["title"], notification["message"])
        _store_delivery(notification["notification_id"], channel, recipient, result)
    get_db().commit()   # all channels of this notification in one commit
    return deliveries_for(notification["notification_id"])


def deliveries_for(notification_id):
    """Return the delivery records of one notification."""
    ensure_delivery_table()
    rows = get_db().execute(
        "SELECT * FROM notification_deliveries WHERE notification_id = ? ORDER BY delivery_id", (notification_id,)
    ).fetchall()
    return [dict(row) for row in rows]


def retry_failed(notification, mode=None):
    """Retry every ``Failed`` delivery of a notification.

    :return: ``(retried_count, deliveries)``
    """
    ensure_delivery_table()
    db = get_db()
    failed = [d for d in deliveries_for(notification["notification_id"]) if d["status"] == DELIVERY_FAILED]
    for delivery in failed:
        provider = PROVIDERS[delivery["channel"]](mode)
        status, attempts, message_id, error = send_with_retry(
            provider, delivery["recipient"], notification["title"], notification["message"])
        db.execute(
            "UPDATE notification_deliveries SET status = ?, attempts = attempts + ?, provider_message_id = ?,"
            " last_error = ?, last_attempt_date = ? WHERE delivery_id = ?",
            (status, attempts, message_id, error, utc_now(), delivery["delivery_id"]),
        )
    db.commit()
    return len(failed), deliveries_for(notification["notification_id"])


def summary(deliveries):
    """Short text such as ``email Sent, sms Failed``."""
    return ", ".join(f"{d['channel']} {d['status']}" for d in deliveries) or "no deliveries"
