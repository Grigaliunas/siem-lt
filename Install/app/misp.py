from __future__ import annotations

import csv
import io
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Iterable

SUPPORTED_TYPES = {
    "ip-src",
    "ip-dst",
    "domain",
    "hostname",
    "url",
    "md5",
    "sha1",
    "sha256",
    "sha512",
    "email-src",
    "email-dst",
}


def _age(value: Any) -> str:
    if value in (None, ""):
        return "nenurodyta"
    try:
        if isinstance(value, (int, float)) or str(value).isdigit():
            date = datetime.fromtimestamp(int(value), tz=UTC)
        else:
            date = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if date.tzinfo is None:
                date = date.replace(tzinfo=UTC)
        minutes = max(0, int((datetime.now(UTC) - date.astimezone(UTC)).total_seconds() / 60))
    except (ValueError, TypeError, OSError):
        return "nenurodyta"
    if minutes < 60:
        return f"{minutes} min."
    if minutes < 1440:
        return f"{minutes // 60} val."
    return f"{minutes // 1440} d."


def _severity(attribute: dict[str, Any], event: dict[str, Any] | None) -> str:
    threat_level = str((event or {}).get("threat_level_id") or "")
    if threat_level == "1":
        return "critical"
    if threat_level == "2":
        return "high"
    if threat_level == "4":
        return "low"
    tags = " ".join(
        str(tag.get("name", "")) if isinstance(tag, dict) else str(tag)
        for tag in [*((event or {}).get("Tag") or []), *(attribute.get("Tag") or [])]
    ).lower()
    if any(marker in tags for marker in ("critical", "high-risk", "priority:1")):
        return "critical"
    if attribute.get("to_ids") is True:
        return "high"
    return "medium"


def _confidence(attribute: dict[str, Any]) -> int:
    raw = attribute.get("confidence")
    if raw is not None:
        try:
            return min(max(int(raw), 0), 100)
        except (TypeError, ValueError):
            pass
    tags = " ".join(str(tag.get("name", "")) for tag in attribute.get("Tag", []) if isinstance(tag, dict)).lower()
    match = re.search(r"confidence(?:-level)?[^0-9]*(\d{1,3})", tags)
    return min(int(match.group(1)), 100) if match else (80 if attribute.get("to_ids") else 60)


def _geo_context(node: dict[str, Any]) -> dict[str, Any] | None:
    attributes = node.get("Attribute")
    if not isinstance(attributes, list):
        return None
    values: dict[str, Any] = {}
    for attribute in attributes:
        if not isinstance(attribute, dict):
            continue
        relation = str(attribute.get("object_relation") or attribute.get("type") or "").lower()
        value = attribute.get("value")
        if relation in {"latitude", "longitude", "country", "country-code", "country_code", "city"} and value not in (None, ""):
            values[relation.replace("-", "_")] = value
    if not values:
        return None
    return {
        "country_code": values.get("country_code", ""),
        "country": values.get("country", ""),
        "city": values.get("city", ""),
        "latitude": values.get("latitude"),
        "longitude": values.get("longitude"),
        "provider": "misp",
    }


def _attributes(
    node: Any,
    event: dict[str, Any] | None = None,
    geo: dict[str, Any] | None = None,
) -> Iterable[tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]]:
    if isinstance(node, list):
        for item in node:
            yield from _attributes(item, event, geo)
        return
    if not isinstance(node, dict):
        return
    current_event = node if "Attribute" in node and any(key in node for key in ("uuid", "info", "threat_level_id")) else event
    current_geo = _geo_context(node) or geo
    if "value" in node and "type" in node:
        yield node, event, current_geo
    for key, value in node.items():
        if key in {"Galaxy", "ShadowAttribute"}:
            continue
        yield from _attributes(value, current_event, current_geo)


def parse_misp_document(payload: Any, source: str) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    for attribute, event, geo in _attributes(payload):
        raw_type = str(attribute.get("type", "")).lower()
        raw_value = str(attribute.get("value", "")).strip()
        if not raw_value:
            continue
        types = raw_type.split("|")
        values = raw_value.split("|")
        for index, value in enumerate(values):
            kind = types[index] if index < len(types) else types[0]
            if kind not in SUPPORTED_TYPES:
                continue
            normalized_type = "domain" if kind == "hostname" else kind
            timestamp = attribute.get("last_seen") or attribute.get("timestamp") or (event or {}).get("timestamp")
            indicator = {
                    "value": value.strip(),
                    "type": normalized_type,
                    "source": source,
                    "sources": [source],
                    "threat": _severity(attribute, event),
                    "confidence": _confidence(attribute),
                    "first_seen": attribute.get("first_seen"),
                    "last_seen": attribute.get("last_seen") or attribute.get("timestamp"),
                    "age": _age(timestamp),
                    "tags": [tag.get("name") for tag in attribute.get("Tag", []) if isinstance(tag, dict) and tag.get("name")][:8],
                }
            if geo:
                indicator["geo"] = geo
            indicators.append(indicator)
    return indicators


def deduplicate_indicators(items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for item in items:
        key = (str(item.get("type", "")).lower(), str(item.get("value", "")).lower())
        if not all(key):
            continue
        if key not in merged:
            merged[key] = dict(item)
            merged[key]["sources"] = list(dict.fromkeys(item.get("sources") or [item.get("source", "Nežinomas")]))
            continue
        current = merged[key]
        current["sources"] = list(dict.fromkeys([*current.get("sources", []), *(item.get("sources") or [item.get("source")])]))
        current["source"] = ", ".join(current["sources"][:2]) + (f" +{len(current['sources']) - 2}" if len(current["sources"]) > 2 else "")
        current["confidence"] = max(int(current.get("confidence", 0)), int(item.get("confidence", 0)))
        if not current.get("geo") and item.get("geo"):
            current["geo"] = item["geo"]
        if severity_rank.get(item.get("threat"), 0) > severity_rank.get(current.get("threat"), 0):
            current["threat"] = item["threat"]
    return sorted(
        merged.values(),
        key=lambda item: (-severity_rank.get(item.get("threat"), 0), -int(item.get("confidence", 0)), item.get("value", "")),
    )


def export_csv(items: list[dict[str, Any]]) -> str:
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(["value", "type", "threat", "confidence", "source", "first_seen", "last_seen"])
    for item in items:
        writer.writerow([item.get(key, "") for key in ("value", "type", "threat", "confidence", "source", "first_seen", "last_seen")])
    return stream.getvalue()


def _stix_pattern(kind: str, value: str) -> str | None:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    mapping = {
        "ip-src": "ipv4-addr:value",
        "ip-dst": "ipv4-addr:value",
        "domain": "domain-name:value",
        "url": "url:value",
        "email-src": "email-addr:value",
        "email-dst": "email-addr:value",
    }
    if kind in mapping:
        return f"[{mapping[kind]} = '{escaped}']"
    hashes = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}
    if kind in hashes:
        return f"[file:hashes.'{hashes[kind]}' = '{escaped}']"
    return None


def export_stix(items: list[dict[str, Any]]) -> dict[str, Any]:
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    objects = []
    for item in items:
        pattern = _stix_pattern(str(item.get("type", "")), str(item.get("value", "")))
        if not pattern:
            continue
        object_id = uuid.uuid5(uuid.NAMESPACE_URL, f"siem.lt:{item.get('type')}:{item.get('value')}")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{object_id}",
                "created": now,
                "modified": now,
                "name": f"SIEM.LT {item.get('type')} indikatorius",
                "pattern": pattern,
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": now,
                "labels": [str(item.get("threat", "medium")), "osint"],
                "confidence": int(item.get("confidence", 60)),
            }
        )
    bundle_id = uuid.uuid5(uuid.NAMESPACE_URL, "siem.lt:" + ":".join(sorted(obj["id"] for obj in objects)))
    return {"type": "bundle", "id": f"bundle--{bundle_id}", "objects": objects}
