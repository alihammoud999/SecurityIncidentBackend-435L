"""Enhancement: rate limiting on ``POST /users/login``.

Two rules protect the login endpoint:

1. **Failed logins per account and client** - at most ``LOGIN_MAX_FAILURES`` wrong
   passwords for the same username from the same IP address within
   ``LOGIN_FAILURE_WINDOW_SECONDS``. This stops password guessing against one
   account. The key includes the IP on purpose: an attacker on another machine
   cannot lock the real user out of their own account.
2. **Login attempts per client** - at most ``LOGIN_MAX_ATTEMPTS_PER_IP`` attempts
   (right or wrong) from one IP address within ``LOGIN_ATTEMPT_WINDOW_SECONDS``.
   This stops password spraying (one password tried on many usernames).

A blocked attempt is answered with ``429 Too Many Requests`` and a ``Retry-After``
header *before* the password is checked, so it costs the server almost nothing
(checking a password runs scrypt, which is deliberately slow). A successful login
clears the failure count for that account and IP.

Every setting can be changed in ``.env`` / the environment (see :func:`limiter_for`).
"""

import math
import os
import threading
import time
from collections import deque

from flask import current_app

from common.errors import APIError

#: Setting name -> default value.
DEFAULT_SETTINGS = {
    "LOGIN_RATE_LIMIT_ENABLED": 1,
    "LOGIN_MAX_FAILURES": 5,
    "LOGIN_FAILURE_WINDOW_SECONDS": 300,
    "LOGIN_MAX_ATTEMPTS_PER_IP": 20,
    "LOGIN_ATTEMPT_WINDOW_SECONDS": 60,
}

#: Above this many tracked keys, expired ones are dropped (keeps memory bounded).
MAX_TRACKED_KEYS = 10_000


class TooManyLoginAttempts(APIError):
    """The client made too many login attempts (429)."""

    status_code = 429
    default_message = "Too many login attempts"

    def __init__(self, retry_after):
        self.retry_after = max(1, math.ceil(retry_after))   # whole seconds, rounded up
        super().__init__(f"Too many login attempts. Try again in {self.retry_after} seconds")

    def to_response(self):
        response, status = super().to_response()
        response.headers["Retry-After"] = str(self.retry_after)
        return response, status


class SlidingWindow:
    """Remembers when events happened per key and counts those inside a time window."""

    def __init__(self, limit, window_seconds):
        self.limit = limit
        self.window = window_seconds
        self._events = {}

    def _recent(self, key, now):
        events = self._events.get(key)
        if events is None:
            return None
        while events and events[0] <= now - self.window:
            events.popleft()
        if not events:
            del self._events[key]
            return None
        return events

    def retry_after(self, key, now):
        """Seconds until ``key`` may try again, or ``0`` if it is under the limit."""
        events = self._recent(key, now)
        if events is None or len(events) < self.limit:
            return 0
        # The oldest event that keeps the key at the limit has to leave the window.
        return events[len(events) - self.limit] + self.window - now

    def add(self, key, now):
        if len(self._events) >= MAX_TRACKED_KEYS:
            for stale in list(self._events):
                self._recent(stale, now)
        self._events.setdefault(key, deque()).append(now)

    def clear(self, key):
        self._events.pop(key, None)

    def __len__(self):
        return len(self._events)


class LoginRateLimiter:
    """Thread-safe limiter for one service process (see the module description)."""

    def __init__(self, max_failures=5, failure_window=300, max_attempts_per_ip=20, attempt_window=60,
                 clock=time.monotonic):
        self.failures = SlidingWindow(max_failures, failure_window)
        self.attempts = SlidingWindow(max_attempts_per_ip, attempt_window)
        self.clock = clock
        self._lock = threading.Lock()

    @staticmethod
    def _account_key(ip, username):
        return ip, username.strip().lower()

    def check(self, ip, username):
        """Count a new login attempt, or raise :class:`TooManyLoginAttempts` if it is blocked.

        Blocked attempts are not counted, so a client that keeps retrying while
        blocked does not extend its own block.
        """
        with self._lock:
            now = self.clock()
            wait = max(self.failures.retry_after(self._account_key(ip, username), now),
                       self.attempts.retry_after(ip, now))
            if wait > 0:
                raise TooManyLoginAttempts(wait)
            self.attempts.add(ip, now)

    def record_failure(self, ip, username):
        with self._lock:
            self.failures.add(self._account_key(ip, username), self.clock())

    def record_success(self, ip, username):
        with self._lock:
            self.failures.clear(self._account_key(ip, username))


def _setting(name):
    """Read a setting from the app config, then the environment, then the default."""
    value = current_app.config.get(name, os.environ.get(name, DEFAULT_SETTINGS[name]))
    return int(value)


def limiter_for(app):
    """Return the app's limiter, or ``None`` when ``LOGIN_RATE_LIMIT_ENABLED=0``.

    Each app (each service process) has its own limiter, so tests never share counts.
    """
    if not _setting("LOGIN_RATE_LIMIT_ENABLED"):
        return None
    limiter = app.extensions.get("login_rate_limiter")
    if limiter is None:
        limiter = app.extensions.setdefault("login_rate_limiter", LoginRateLimiter(
            max_failures=_setting("LOGIN_MAX_FAILURES"),
            failure_window=_setting("LOGIN_FAILURE_WINDOW_SECONDS"),
            max_attempts_per_ip=_setting("LOGIN_MAX_ATTEMPTS_PER_IP"),
            attempt_window=_setting("LOGIN_ATTEMPT_WINDOW_SECONDS"),
        ))
    return limiter
