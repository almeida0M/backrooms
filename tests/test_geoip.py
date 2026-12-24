"""Tests for GeoIP lookup caching, offline fallback, and threat intel stats."""

from __future__ import annotations

from typing import Any

from backrooms.dashboard import TelemetryState
from backrooms.geoip import GeoIPLookup


def test_local_and_private_ips_skip_fetcher() -> None:
    calls = 0

    def _fetcher(ip: str, timeout: float) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {"status": "success", "countryCode": "US", "country": "United States"}

    geo = GeoIPLookup(_fetcher=_fetcher)
    assert geo.lookup_sync("127.0.0.1").country_code == "LOCAL"
    assert geo.lookup_sync("192.168.1.10").country_code == "LOCAL"
    assert geo.lookup_sync("10.0.0.5").country_code == "LOCAL"
    assert calls == 0


async def test_public_ip_is_cached_and_bounded() -> None:
    calls: list[str] = []

    def _fetcher(ip: str, timeout: float) -> dict[str, Any]:
        calls.append(ip)
        return {
            "status": "success",
            "countryCode": "DE",
            "country": "Germany",
            "city": "Frankfurt",
            "as": "AS24940 Hetzner",
        }

    geo = GeoIPLookup(max_cache_size=2, _fetcher=_fetcher)
    first = await geo.lookup("8.8.8.8")
    second = await geo.lookup("8.8.8.8")

    assert first.country_code == "DE"
    assert second == first
    assert calls == ["8.8.8.8"]

    await geo.lookup("1.1.1.1")
    await geo.lookup("9.9.9.9")
    assert len(geo._cache) == 2


def test_fetcher_error_falls_back_gracefully() -> None:
    def _boom(ip: str, timeout: float) -> dict[str, Any]:
        raise RuntimeError("network down")

    geo = GeoIPLookup(_fetcher=_boom)
    info = geo.lookup_sync("8.8.4.4")
    assert info.country_code == "??"
    assert info.country == "Unknown"


def test_telemetry_tracks_countries_users_and_passwords() -> None:
    state = TelemetryState()
    state.handle_event({"event": "geo_resolved", "peer_ip": "45.1.1.1", "country_code": "RU", "country": "Russia"})
    state.handle_event({"event": "auth_attempt", "peer_ip": "45.1.1.1", "username": "root", "password": "123456", "accepted": False})
    state.handle_event({"event": "auth_attempt", "peer_ip": "45.1.1.1", "username": "root", "password": "toor", "accepted": True})
    state.handle_event({"event": "auth_attempt", "peer_ip": "185.2.2.2", "country_code": "NL", "username": "admin", "password": "123456", "accepted": False})
    state.handle_event({"event": "session_start", "session_id": "s1", "peer_ip": "45.1.1.1", "username": "root"})

    assert state.country_counts["RU"] == 1
    assert state.country_counts["NL"] == 1
    assert state.username_counts["root"] == 2
    assert state.username_counts["admin"] == 1
    assert state.password_counts["123456"] == 2
    assert state.active_sessions["s1"].country_code == "RU"
