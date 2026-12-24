"""Lightweight async-safe GeoIP lookup with bounded LRU cache (ip-api.com)."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
import ipaddress
import json
from typing import Any
import urllib.request


@dataclass(frozen=True, slots=True)
class GeoInfo:
    """Resolved geographic and network metadata for an IP address."""

    ip: str
    country_code: str = "??"
    country: str = "Unknown"
    city: str = ""
    asn: str = ""


GeoFetcher = Callable[[str, float], dict[str, Any]]


def _default_fetcher(ip: str, timeout: float) -> dict[str, Any]:
    """Query ip-api.com for non-private IP metadata with a strict timeout."""
    url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,as"
    req = urllib.request.Request(url, headers={"User-Agent": "backrooms-honeypot/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    return data if isinstance(data, dict) else {}


def is_local_or_special_ip(ip: str) -> bool:
    """Return True if ``ip`` is loopback, private, link-local, or invalid."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


@dataclass(slots=True)
class GeoIPLookup:
    """Cached, non-blocking GeoIP resolver with safe offline fallback."""

    enabled: bool = True
    timeout: float = 2.0
    max_cache_size: int = 1024
    _fetcher: GeoFetcher = _default_fetcher
    _cache: OrderedDict[str, GeoInfo] = field(default_factory=OrderedDict, init=False, repr=False)

    def get_cached(self, ip: str) -> GeoInfo | None:
        """Return cached GeoInfo without performing I/O."""
        if is_local_or_special_ip(ip):
            return GeoInfo(ip=ip, country_code="LOCAL", country="Local Network")
        info = self._cache.get(ip)
        if info is not None:
            self._cache.move_to_end(ip)
        return info

    def _store(self, ip: str, info: GeoInfo) -> GeoInfo:
        self._cache[ip] = info
        self._cache.move_to_end(ip)
        while len(self._cache) > self.max_cache_size:
            self._cache.popitem(last=False)
        return info

    def lookup_sync(self, ip: str) -> GeoInfo:
        """Resolve an IP synchronously (prefer ``await lookup(ip)`` inside asyncio)."""
        cached = self.get_cached(ip)
        if cached is not None:
            return cached
        if not self.enabled:
            return GeoInfo(ip=ip)

        try:
            payload = self._fetcher(ip, self.timeout)
        except Exception:
            return self._store(ip, GeoInfo(ip=ip))

        if payload.get("status") != "success":
            return self._store(ip, GeoInfo(ip=ip))

        info = GeoInfo(
            ip=ip,
            country_code=str(payload.get("countryCode") or "??"),
            country=str(payload.get("country") or "Unknown"),
            city=str(payload.get("city") or ""),
            asn=str(payload.get("as") or ""),
        )
        return self._store(ip, info)

    async def lookup(self, ip: str) -> GeoInfo:
        """Resolve an IP without blocking the asyncio event loop."""
        cached = self.get_cached(ip)
        if cached is not None:
            return cached
        if not self.enabled:
            return GeoInfo(ip=ip)
        return await asyncio.to_thread(self.lookup_sync, ip)
