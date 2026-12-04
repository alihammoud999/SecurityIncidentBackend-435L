"""Enhancement: Caching Mechanism for the Security Reports service (Karim Zarzour).

Every report calls one or more services over HTTP and downloads their FULL record
lists (the summary alone calls 5 services). Reports are read far more often than the
data changes, so the lists each report is built from are kept in a small local,
in-memory cache for a few seconds.

Design
------
* **What is cached:** the record list of one source service *for one user*: the key is
  ``(user_id, source)``. Each service filters what it returns by the caller's role, so
  one user's data is never served to another. The caller is still authenticated and
  permission-checked on every request, before the cache is used.
* **Expiry:** each entry lives ``REPORT_CACHE_TTL_SECONDS`` (default 30). A report is at
  most that many seconds behind the source services.
* **Size limit:** at most ``REPORT_CACHE_MAX_ENTRIES`` entries (default 256); when full,
  the least recently used entry is evicted (LRU), so memory use is bounded.
* **Sharing:** reports share entries; e.g. after the summary report, the threat report is
  built from the cached ``/threats`` list without calling the Threat service again.
* **Errors are never cached:** if a service fails, the next request tries it again.
* **Control:** ``?refresh=true`` on any report skips the cache (and refreshes it);
  ``GET /reports/cache`` shows the statistics; ``DELETE /reports/cache`` empties it.
  ``REPORT_CACHE_ENABLED=0`` turns the cache off.
* **Thread safety:** Flask serves requests in threads, so every access holds a lock.

Limitations: the cache lives in the memory of one container (it is lost on restart and
not shared between replicas), and a change made in another service only appears after
the entry expires or the cache is cleared.
"""

import os
import threading
import time
from collections import OrderedDict

from flask import current_app, g

from services.reports.report_builder import ReportDataSource

#: Key of the cache in ``app.extensions``.
EXTENSION = "report_cache"


class TTLCache:
    """A thread-safe cache whose entries expire after ``ttl_seconds``, with LRU eviction.

    :param ttl_seconds: How long an entry stays valid
    :param max_entries: Maximum number of entries (the least recently used one is evicted)
    :param clock: Function returning the current time in seconds (replaced by the tests)
    """

    def __init__(self, ttl_seconds=30.0, max_entries=256, clock=time.monotonic):
        if ttl_seconds <= 0 or max_entries <= 0:
            raise ValueError("ttl_seconds and max_entries must be positive")
        self.ttl_seconds = float(ttl_seconds)
        self.max_entries = int(max_entries)
        self.clock = clock
        self._entries = OrderedDict()      # key -> (expires_at, value), least recently used first
        self._lock = threading.Lock()
        self.hits = self.misses = self.evictions = self.expirations = 0

    def get(self, key):
        """Return ``(True, value)`` for a valid entry, otherwise ``(False, None)``."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[0] > self.clock():
                self._entries.move_to_end(key)
                self.hits += 1
                return True, entry[1]
            if entry is not None:
                del self._entries[key]
                self.expirations += 1
            self.misses += 1
            return False, None

    def set(self, key, value):
        with self._lock:
            self._entries[key] = (self.clock() + self.ttl_seconds, value)
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
                self.evictions += 1

    def clear(self):
        """Remove every entry. Returns how many were removed."""
        with self._lock:
            removed = len(self._entries)
            self._entries.clear()
            return removed

    def __len__(self):
        with self._lock:
            now = self.clock()
            return sum(1 for expires_at, _ in self._entries.values() if expires_at > now)

    def stats(self):
        lookups = self.hits + self.misses
        return {
            "enabled": True,
            "entries": len(self),
            "max_entries": self.max_entries,
            "ttl_seconds": self.ttl_seconds,
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / lookups, 3) if lookups else 0.0,
            "evictions": self.evictions,
            "expirations": self.expirations,
        }


def _setting(name, default):
    value = current_app.config.get(name)
    return os.environ.get(name, default) if value is None else value


def cache_enabled():
    return str(_setting("REPORT_CACHE_ENABLED", "1")).strip().lower() in ("1", "true", "yes", "on")


def get_cache():
    """The app's report cache (created on first use), or ``None`` if caching is turned off."""
    if not cache_enabled():
        return None
    cache = current_app.extensions.get(EXTENSION)
    if cache is None:
        cache = TTLCache(float(_setting("REPORT_CACHE_TTL_SECONDS", 30)),
                         int(_setting("REPORT_CACHE_MAX_ENTRIES", 256)))
        current_app.extensions[EXTENSION] = cache
    return cache


class CachedDataSource(ReportDataSource):
    """A :class:`ReportDataSource` that keeps each user's source lists in a :class:`TTLCache`.

    Counts, for the ``X-Cache`` response header, how many sources of this request came
    from the cache (``g.cache_hits``) and how many were fetched (``g.cache_misses``).
    """

    def __init__(self, cache, user_id, refresh=False, client=None):
        super().__init__(client)
        self.cache, self.user_id, self.refresh = cache, user_id, refresh
        g.cache_hits, g.cache_misses = 0, 0

    def fetch(self, name):
        key = (self.user_id, name)
        if not self.refresh:
            found, records = self.cache.get(key)
            if found:
                g.cache_hits += 1
                return records
        g.cache_misses += 1
        records = super().fetch(name)          # raises on failure: errors are never cached
        self.cache.set(key, records)
        return records


def cache_status():
    """``X-Cache`` header value for the current request: HIT, MISS, PARTIAL, BYPASS or OFF."""
    if "cache_hits" not in g:
        return "OFF"
    if g.get("cache_refresh"):
        return "BYPASS"
    if g.cache_hits and not g.cache_misses:
        return "HIT"
    if g.cache_hits:
        return "PARTIAL"
    return "MISS"
