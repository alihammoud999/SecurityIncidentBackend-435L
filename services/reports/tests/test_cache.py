"""Enhancement: Caching Mechanism (X-Cache header, ?refresh, GET/DELETE /reports/cache, TTLCache)."""

import threading

import pytest

from services.reports.cache import EXTENSION, TTLCache
from services.reports.tests.conftest import build_app


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def paths(network):
    return [path for _, path in network.calls]


def test_second_request_is_served_from_the_cache(client, network, admin, security_data):
    first = client.get("/reports/summary", headers=admin)
    second = client.get("/reports/summary", headers=admin)
    assert (first.headers["X-Cache"], second.headers["X-Cache"]) == ("MISS", "HIT")
    assert len(network.calls) == 5                          # the second report made no HTTP call
    first_data, second_data = first.get_json()["data"], second.get_json()["data"]
    first_data.pop("generated_at"), second_data.pop("generated_at")
    assert first_data == second_data


def test_reports_share_cached_sources(client, network, admin, security_data):
    client.get("/reports/summary", headers=admin)
    response = client.get("/reports/threats", headers=admin)
    assert response.headers["X-Cache"] == "HIT" and paths(network).count("/threats") == 1


def test_partially_cached_report(client, network, admin, security_data):
    client.get("/reports/threats", headers=admin)
    assert client.get("/reports/summary", headers=admin).headers["X-Cache"] == "PARTIAL"
    assert paths(network) == ["/threats", "/users", "/assets", "/incidents", "/logs"]


def test_users_never_share_entries(client, network, headers_for, security_data):
    client.get("/reports/assets", headers=headers_for("admin"))
    response = client.get("/reports/assets", headers=headers_for("auditor"))
    assert response.headers["X-Cache"] == "MISS" and paths(network) == ["/assets", "/assets"]
    assert network.headers[1]["Authorization"] == headers_for("auditor")["Authorization"]


def test_permission_is_checked_before_the_cache(client, network, headers_for, security_data):
    client.get("/reports/assets", headers=headers_for("admin"))
    assert client.get("/reports/assets", headers=headers_for("analyst")).status_code == 403


@pytest.mark.parametrize("value", ["true", "1", "TRUE"])
def test_refresh_skips_and_updates_the_cache(client, network, admin, insert, security_data, value):
    client.get("/reports/assets", headers=admin)
    insert("assets", asset_name="new", asset_type="Server", ip_address="10.9.9.9", department="IT",
           criticality_level="Low", status="Active", created_date="2026-12-04T08:00:00Z")
    stale = client.get("/reports/assets", headers=admin)
    fresh = client.get(f"/reports/assets?refresh={value}", headers=admin)
    after = client.get("/reports/assets", headers=admin)
    assert stale.get_json()["data"]["total_assets"] == 4 and stale.headers["X-Cache"] == "HIT"
    assert fresh.get_json()["data"]["total_assets"] == 5 and fresh.headers["X-Cache"] == "BYPASS"
    assert after.get_json()["data"]["total_assets"] == 5 and after.headers["X-Cache"] == "HIT"


@pytest.mark.parametrize("query", ["refresh=maybe", "refresh=", "nocache=1", "days=7"])
def test_bad_parameter_gives_400(client, network, admin, query):
    assert client.get(f"/reports/summary?{query}", headers=admin).status_code == 400
    assert network.calls == []


def test_entries_expire_after_the_ttl(app, client, network, admin, security_data):
    clock = Clock()
    app.extensions[EXTENSION] = TTLCache(ttl_seconds=30, clock=clock)
    client.get("/reports/threats", headers=admin)
    clock.now += 29.9
    assert client.get("/reports/threats", headers=admin).headers["X-Cache"] == "HIT"
    clock.now += 0.2
    assert client.get("/reports/threats", headers=admin).headers["X-Cache"] == "MISS"
    assert app.extensions[EXTENSION].stats()["expirations"] == 1


def test_errors_are_not_cached(client, network, admin, security_data):
    network.down.add("/threats")
    assert client.get("/reports/threats", headers=admin).status_code == 503
    network.down.clear()
    response = client.get("/reports/threats", headers=admin)
    assert response.status_code == 200 and response.headers["X-Cache"] == "MISS"


def test_cache_can_be_turned_off(db_path, network, headers_for, security_data):
    client = build_app(db_path, REPORT_CACHE_ENABLED="0").test_client()
    headers = headers_for("admin")
    responses = [client.get("/reports/threats", headers=headers) for _ in range(2)]
    assert [r.headers["X-Cache"] for r in responses] == ["OFF", "OFF"] and len(network.calls) == 2
    assert client.get("/reports/cache", headers=headers).get_json()["data"] == {"enabled": False}


def test_cache_statistics(client, network, headers_for, security_data):
    admin = headers_for("admin")
    client.get("/reports/summary", headers=admin)
    client.get("/reports/summary", headers=admin)
    stats = client.get("/reports/cache", headers=headers_for("auditor")).get_json()["data"]
    assert (stats["hits"], stats["misses"], stats["entries"], stats["hit_rate"]) == (5, 5, 5, 0.5)
    assert stats["ttl_seconds"] == 30.0 and stats["max_entries"] == 256


def test_admin_clears_the_cache(app, client, network, admin, security_data):
    client.get("/reports/summary", headers=admin)
    response = client.delete("/reports/cache", headers=admin)
    assert response.status_code == 200 and response.get_json()["data"] == {"removed_entries": 5}
    assert client.get("/reports/summary", headers=admin).headers["X-Cache"] == "MISS"
    from database import get_db
    with app.app_context():
        assert get_db().execute("SELECT action FROM logs ORDER BY log_id DESC LIMIT 1").fetchone()[0] \
            == "REPORT_CACHE_CLEARED"


@pytest.mark.parametrize("user, method, status", [("auditor", "delete", 403), ("analyst", "get", 403),
                                                  ("employee", "delete", 403), ("analyst", "delete", 403)])
def test_cache_endpoints_permissions(client, headers_for, user, method, status):
    assert getattr(client, method)("/reports/cache", headers=headers_for(user)).status_code == status


def test_cache_endpoints_need_a_token(client):
    assert client.get("/reports/cache").status_code == 401 and client.delete("/reports/cache").status_code == 401


# --- TTLCache on its own --------------------------------------------------------------

def test_least_recently_used_entry_is_evicted():
    cache = TTLCache(ttl_seconds=60, max_entries=2, clock=Clock())
    cache.set("a", 1)
    cache.set("b", 2)
    cache.get("a")                 # "a" is now the most recently used
    cache.set("c", 3)              # evicts "b"
    assert cache.get("b") == (False, None) and cache.get("a") == (True, 1) and cache.get("c") == (True, 3)
    assert cache.stats()["evictions"] == 1 and len(cache) == 2


def test_setting_again_replaces_and_renews():
    clock = Clock()
    cache = TTLCache(ttl_seconds=10, clock=clock)
    cache.set("k", 1)
    clock.now += 8
    cache.set("k", 2)
    clock.now += 8
    assert cache.get("k") == (True, 2)


def test_clear_and_empty_stats():
    cache = TTLCache()
    assert cache.stats()["hit_rate"] == 0.0
    cache.set("x", [1])
    assert cache.clear() == 1 and len(cache) == 0


@pytest.mark.parametrize("ttl, size", [(0, 10), (-1, 10), (10, 0)])
def test_invalid_settings_are_refused(ttl, size):
    with pytest.raises(ValueError):
        TTLCache(ttl_seconds=ttl, max_entries=size)


def test_cache_is_thread_safe():
    cache = TTLCache(ttl_seconds=60, max_entries=50)
    errors = []

    def work(n):
        try:
            for i in range(500):
                cache.set((n, i % 70), i)
                cache.get((n, (i * 7) % 70))
        except Exception as error:          # pragma: no cover - only on a race
            errors.append(error)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    stats = cache.stats()
    assert errors == [] and len(cache) == 50 and stats["hits"] + stats["misses"] == 8 * 500
