"""Enhancement: circuit breaker on the Incident service's calls to the Notification service.

Assigning an incident sends a notification through the Notification service's API.
If that service is down or hanging, every assignment would wait for the network
timeout. The circuit breaker stops calling a service that keeps failing:

* **closed** (normal): calls go through. ``CIRCUIT_FAILURE_THRESHOLD`` failures in a
  row open the circuit.
* **open**: calls fail at once, without touching the network, for
  ``CIRCUIT_RESET_SECONDS``.
* **half-open**: after that time ONE trial call is let through. If it succeeds the
  circuit closes; if it fails the circuit opens again for another period.

Only failures that mean "the service is not working" count: it cannot be reached,
it timed out, or it answered with a 5xx error. A 4xx answer (e.g. invalid data) is
the caller's mistake and does not open the circuit.

The assignment itself never fails because of a notification: the response says
whether the notification was sent, and every state change of the circuit is
recorded in the audit logs.
"""

import math
import os
import threading
import time

from flask import current_app

from common.errors import APIError, ServiceUnavailable

CLOSED, OPEN, HALF_OPEN = "closed", "open", "half-open"

#: Setting name -> default value (override in .env / the environment).
DEFAULT_SETTINGS = {
    "CIRCUIT_FAILURE_THRESHOLD": 3,
    "CIRCUIT_RESET_SECONDS": 30,
    "NOTIFICATION_TIMEOUT_SECONDS": 3,
}


class CircuitOpenError(ServiceUnavailable):
    """The circuit is open: the call was not even attempted (503)."""

    def __init__(self, service, retry_after):
        self.retry_after = max(1, math.ceil(retry_after))
        super().__init__(f"{service} service unavailable (circuit open, next try in {self.retry_after} s)")


def counts_as_failure(error):
    """``True`` if the error means the other service is not working (it should open the circuit)."""
    return isinstance(error, ServiceUnavailable) or (isinstance(error, APIError) and error.status_code >= 500)


class CircuitBreaker:
    """Thread-safe circuit breaker for calls to one service (see the module description)."""

    def __init__(self, service, failure_threshold=3, reset_seconds=30, clock=time.monotonic, on_change=None):
        self.service = service
        self.failure_threshold = failure_threshold
        self.reset_seconds = reset_seconds
        self.clock = clock
        #: Called as ``on_change(old_state, new_state, breaker)`` after every state change.
        self.on_change = on_change
        self.state = CLOSED
        self.failures = 0
        self.opened_at = None
        self._trial_running = False
        self._lock = threading.Lock()

    def _set_state(self, new_state):
        old_state, self.state = self.state, new_state
        return (old_state, new_state) if old_state != new_state else None

    def _notify(self, change):
        if change and self.on_change:
            self.on_change(*change, self)

    def retry_after(self):
        """Seconds until an open circuit lets a trial call through (0 if it is not open)."""
        if self.state != OPEN:
            return 0
        return max(0.0, self.opened_at + self.reset_seconds - self.clock())

    def _before_call(self):
        with self._lock:
            change = None
            if self.state == OPEN:
                if self.retry_after() > 0:
                    raise CircuitOpenError(self.service, self.retry_after())
                change = self._set_state(HALF_OPEN)
            if self.state == HALF_OPEN:
                if self._trial_running:          # one trial at a time; the others fail fast
                    raise CircuitOpenError(self.service, 1)
                self._trial_running = True
        self._notify(change)

    def _after_success(self):
        with self._lock:
            self._trial_running = False
            self.failures = 0
            change = self._set_state(CLOSED)
        self._notify(change)

    def _after_failure(self):
        with self._lock:
            self._trial_running = False
            self.failures += 1
            change = None
            if self.state == HALF_OPEN or self.failures >= self.failure_threshold:
                self.opened_at = self.clock()
                change = self._set_state(OPEN)
        self._notify(change)

    def call(self, function, *args, **kwargs):
        """Run ``function`` through the breaker and return its result.

        :raises CircuitOpenError: If the circuit is open (``function`` is not called)
        """
        self._before_call()
        try:
            result = function(*args, **kwargs)
        except Exception as error:
            if counts_as_failure(error):
                self._after_failure()
            else:
                self._after_success()        # the service answered: it is working
            raise
        self._after_success()
        return result

    def status(self):
        """The breaker's state, for monitoring."""
        with self._lock:
            return {"service": self.service, "state": self.state, "consecutive_failures": self.failures,
                    "failure_threshold": self.failure_threshold, "reset_seconds": self.reset_seconds,
                    "retry_after_seconds": round(self.retry_after(), 1)}


def setting(name, app=None):
    """Read a setting from the app config, then the environment, then the default.

    :param app: The Flask app (default: the app handling the current request)
    """
    config = (app or current_app).config
    return float(config.get(name, os.environ.get(name, DEFAULT_SETTINGS[name])))


def breaker_for(app, service, on_change=None):
    """Return the app's breaker for ``service`` (one per service process, created on first use)."""
    breakers = app.extensions.setdefault("circuit_breakers", {})
    if service not in breakers:
        breakers.setdefault(service, CircuitBreaker(
            service,
            failure_threshold=int(setting("CIRCUIT_FAILURE_THRESHOLD", app)),
            reset_seconds=setting("CIRCUIT_RESET_SECONDS", app),
            on_change=on_change,
        ))
    return breakers[service]
