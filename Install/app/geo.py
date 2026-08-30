from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx

from . import OUTBOUND_HEADERS
from .security import safe_get_bytes

GEO_PROVIDER = "ipwho.is"
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def geo_daily_limit() -> int:
    try:
        return min(max(int(os.getenv("SIEM_GEO_DAILY_LIMIT", "900")), 0), 10_000)
    except ValueError:
        return 900


def geo_per_refresh() -> int:
    try:
        return min(max(int(os.getenv("SIEM_GEO_PER_REFRESH", "20")), 0), 100)
    except ValueError:
        return 20


def geo_enabled() -> bool:
    return os.getenv("SIEM_GEOLOOKUP_ENABLED", "true").strip().lower() in {"1", "true", "yes", "on"}


def _public_ip(value: str) -> str | None:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return address.compressed if address.is_global else None


def _number(value: Any) -> float | None:
    try:
        result = float(value)
    except (TypeError, ValueError):
        return None
    return result


def _valid_geo(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    latitude = _number(value.get("latitude"))
    longitude = _number(value.get("longitude"))
    country_code = str(value.get("country_code") or "").upper()[:2]
    has_coordinates = latitude is not None and longitude is not None and -90 <= latitude <= 90 and -180 <= longitude <= 180
    if not country_code and not has_coordinates:
        return None
    return {
        "country_code": country_code,
        "country": str(value.get("country") or country_code or "Nežinoma")[:100],
        "city": str(value.get("city") or "")[:100],
        "latitude": latitude if has_coordinates else None,
        "longitude": longitude if has_coordinates else None,
        "provider": str(value.get("provider") or "misp")[:40],
        "looked_up_at": value.get("looked_up_at"),
    }


async def _lookup_ip(client: httpx.AsyncClient, semaphore: asyncio.Semaphore, ip: str) -> tuple[str, dict[str, Any] | None]:
    url = (
        f"https://ipwho.is/{quote(ip, safe=':')}"
        "?fields=success,ip,country,country_code,city,latitude,longitude,continent_code"
    )
    try:
        async with semaphore:
            content, _, _ = await safe_get_bytes(client, url)
        payload = json.loads(content)
        if not payload.get("success"):
            return ip, None
        geo = _valid_geo(
            {
                "country_code": payload.get("country_code"),
                "country": payload.get("country"),
                "city": payload.get("city"),
                "latitude": payload.get("latitude"),
                "longitude": payload.get("longitude"),
                "provider": GEO_PROVIDER,
                "looked_up_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            }
        )
        return ip, geo
    except (httpx.HTTPError, OSError, ValueError, json.JSONDecodeError):
        return ip, None


async def enrich_indicators_with_geo(
    items: list[dict[str, Any]],
    cache: dict[str, Any] | None,
    usage: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, int]]:
    geo_cache = dict(cache or {})
    today = datetime.now(UTC).date().isoformat()
    geo_usage = dict(usage or {})
    if geo_usage.get("date") != today:
        geo_usage = {"date": today, "requests": 0}

    enriched = [dict(item) for item in items]
    unresolved: list[str] = []
    seen: set[str] = set()
    cached_hits = 0
    for item in enriched:
        if item.get("type") not in {"ip-src", "ip-dst"}:
            continue
        ip = _public_ip(str(item.get("value") or ""))
        if not ip:
            continue
        embedded = _valid_geo(item.get("geo"))
        cached = _valid_geo(geo_cache.get(ip))
        if embedded:
            item["geo"] = embedded
            geo_cache[ip] = embedded
            cached_hits += 1
        elif cached:
            item["geo"] = cached
            cached_hits += 1
        elif ip not in seen:
            unresolved.append(ip)
            seen.add(ip)

    available = max(0, geo_daily_limit() - int(geo_usage.get("requests", 0)))
    lookup_count = min(len(unresolved), geo_per_refresh(), available) if geo_enabled() else 0
    resolved = 0
    if lookup_count:
        semaphore = asyncio.Semaphore(4)
        timeout = httpx.Timeout(12.0, connect=5.0)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, headers=OUTBOUND_HEADERS) as client:
            results = await asyncio.gather(*[_lookup_ip(client, semaphore, ip) for ip in unresolved[:lookup_count]])
        geo_usage["requests"] = int(geo_usage.get("requests", 0)) + lookup_count
        for ip, geo in results:
            if geo:
                geo_cache[ip] = geo
                resolved += 1

    for item in enriched:
        if item.get("type") not in {"ip-src", "ip-dst"} or item.get("geo"):
            continue
        ip = _public_ip(str(item.get("value") or ""))
        cached = _valid_geo(geo_cache.get(ip)) if ip else None
        if cached:
            item["geo"] = cached

    if len(geo_cache) > 5_000:
        geo_cache = dict(list(geo_cache.items())[-5_000:])
    located = sum(1 for item in enriched if item.get("type") in {"ip-src", "ip-dst"} and _valid_geo(item.get("geo")))
    return enriched, geo_cache, geo_usage, {
        "attempted": lookup_count,
        "resolved": resolved,
        "cached": cached_hits,
        "located": located,
    }


def build_misp_map(items: list[dict[str, Any]], limit: int = 500) -> dict[str, Any]:
    ip_items = [item for item in items if item.get("type") in {"ip-src", "ip-dst"} and _public_ip(str(item.get("value") or ""))]
    points: list[dict[str, Any]] = []
    countries: dict[str, dict[str, Any]] = {}
    for item in ip_items:
        geo = _valid_geo(item.get("geo"))
        if not geo:
            continue
        country_code = geo.get("country_code") or ""
        key = country_code or str(geo.get("country") or "Nežinoma")
        severity = str(item.get("threat") or "medium")
        point = {
            "id": hashlib.sha256(f"{item.get('type')}:{item.get('value')}".encode()).hexdigest()[:16],
            "ip": item.get("value"),
            "type": item.get("type"),
            "severity": severity,
            "confidence": int(item.get("confidence") or 0),
            "country_code": country_code,
            "country": geo.get("country"),
            "city": geo.get("city"),
            "location": [geo["longitude"], geo["latitude"]] if geo.get("longitude") is not None and geo.get("latitude") is not None else None,
            "source": item.get("source"),
            "sources": item.get("sources") or [item.get("source")],
            "last_seen": item.get("last_seen"),
            "age": item.get("age"),
            "geo_provider": geo.get("provider"),
        }
        points.append(point)
        country = countries.setdefault(
            key,
            {
                "country_code": country_code,
                "country": geo.get("country") or country_code or "Nežinoma",
                "count": 0,
                "critical": 0,
                "high": 0,
                "severity": "low",
                "longitude_sum": 0.0,
                "latitude_sum": 0.0,
                "coordinate_count": 0,
            },
        )
        country["count"] += 1
        if severity in {"critical", "high"}:
            country[severity] += 1
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(country["severity"], 0):
            country["severity"] = severity
        if point["location"]:
            country["longitude_sum"] += point["location"][0]
            country["latitude_sum"] += point["location"][1]
            country["coordinate_count"] += 1

    country_rows = []
    for country in countries.values():
        coordinate_count = country.pop("coordinate_count")
        longitude_sum = country.pop("longitude_sum")
        latitude_sum = country.pop("latitude_sum")
        country["center"] = [longitude_sum / coordinate_count, latitude_sum / coordinate_count] if coordinate_count else None
        country_rows.append(country)
    country_rows.sort(key=lambda row: (-row["count"], -SEVERITY_RANK.get(row["severity"], 0), row["country"]))
    points.sort(key=lambda point: (-SEVERITY_RANK.get(point["severity"], 0), -point["confidence"], str(point["ip"])))
    return {
        "items": points[:limit],
        "countries": country_rows,
        "total_ips": len(ip_items),
        "located_ips": len(points),
        "unresolved_ips": max(0, len(ip_items) - len(points)),
    }
