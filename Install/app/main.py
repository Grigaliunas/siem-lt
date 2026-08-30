from __future__ import annotations

import asyncio
import copy
import hmac
import json
import os
import sys
import uuid
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import VERSION
from .geo import build_misp_map, enrich_indicators_with_geo, geo_daily_limit, geo_enabled
from .misp import export_csv, export_stix
from .models import AiKeySettings, AiModelSettings, CustomFeed, EnabledIds, OpmlImport, RssFeedInput, RssIntervalSettings, TranslateRequest
from .security import UnsafeUrlError, ensure_public_url, redact_details
from .services import (
    DEMO_MISP,
    DEMO_NEWS,
    fetch_misp_top,
    fetch_rss_items,
    load_state,
    parse_opml,
    safe_public_config,
    save_state,
    stable_id,
    translate_news_items,
    translate_to_lithuanian,
    utc_now,
    validate_ai_key,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DEFAULTS_PATH = BASE_DIR / "data" / "misp-default-feeds.json"
DATA_DIR = Path(os.getenv("SIEM_DATA_DIR", BASE_DIR / "runtime"))
STATE_PATH = DATA_DIR / "settings.json"
AUDIT_PATH = DATA_DIR / "audit.jsonl"

state: dict[str, Any] = {}
state_lock = asyncio.Lock()
refresh_lock = asyncio.Lock()
rss_schedule_changed = asyncio.Event()


def refresh_minutes() -> int:
    try:
        return min(max(int(os.getenv("SIEM_REFRESH_MINUTES", "15")), 0), 1440)
    except ValueError:
        return 15


def ai_daily_limit() -> int:
    try:
        return min(max(int(os.getenv("SIEM_AI_DAILY_LIMIT", "50")), 0), 10_000)
    except ValueError:
        return 50


def rss_refresh_minutes() -> int:
    try:
        return min(max(int(state.get("settings", {}).get("rss_refresh_minutes", 180)), 0), 10_080)
    except (TypeError, ValueError):
        return 180


def _merge_statuses(previous: list[dict[str, Any]], current: list[dict[str, Any]]) -> list[dict[str, Any]]:
    old = {item.get("id"): item for item in previous}
    merged = []
    for item in current:
        prior = old.get(item.get("id"), {})
        copy_item = dict(item)
        copy_item["last_ok"] = item.get("last_ok") or prior.get("last_ok")
        copy_item["last_error"] = item.get("last_error") or prior.get("last_error")
        merged.append(copy_item)
    return merged


def _mode(cache: dict[str, Any], kind: str) -> str:
    if cache.get("live", {}).get(kind):
        return "live"
    if cache.get(kind):
        return "stale"
    return "demo"


async def audit(action: str, details: dict[str, Any] | None = None, request_id: str | None = None) -> None:
    entry = {
        "timestamp": utc_now(),
        "action": action,
        "actor": "admin-token" if os.getenv("SIEM_API_TOKEN", "").strip() else "local-unlocked",
        "request_id": request_id,
        "details": redact_details(details or {}),
    }
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    await asyncio.to_thread(_append_audit, line)


def _append_audit(line: str) -> None:
    with AUDIT_PATH.open("a", encoding="utf-8") as stream:
        stream.write(line)
    os.chmod(AUDIT_PATH, 0o600)


WEAK_TOKENS = {"change-me-local", "changeme", "change-me", "siem", "admin", "token", "test", "secret", "password"}
MIN_TOKEN_LENGTH = 16


def token_weakness(token: str) -> str | None:
    """Grąžina priežastį, jei administratoriaus tokenas nėra tinkamas naudoti."""
    value = token.strip()
    if not value:
        return "SIEM_API_TOKEN nenustatytas — MISP ir AI nustatymai neapsaugoti"
    if value.casefold() in WEAK_TOKENS:
        return "SIEM_API_TOKEN naudoja viešai žinomą numatytąją reikšmę"
    if len(value) < MIN_TOKEN_LENGTH:
        return f"SIEM_API_TOKEN trumpesnis nei {MIN_TOKEN_LENGTH} simbolių"
    return None


async def require_admin(request: Request) -> None:
    expected = os.getenv("SIEM_API_TOKEN", "").strip()
    if not expected:
        return
    supplied = request.headers.get("x-siem-token", "")
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        supplied = authorization[7:].strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Reikalingas galiojantis SIEM administratoriaus prieigos raktas")


async def refresh_rss_data(trigger: str) -> dict[str, Any]:
    async with state_lock:
        feeds = copy.deepcopy(state["rss_feeds"])
        ai = copy.deepcopy(state["ai"])
        translation_cache = copy.deepcopy(state["cache"].get("translations", {}))
        usage = copy.deepcopy(state["cache"].get("ai_usage", {"date": "", "requests": 0}))
    today = datetime.now(UTC).date().isoformat()
    if usage.get("date") != today:
        usage = {"date": today, "requests": 0}
    items, statuses = await fetch_rss_items(feeds)
    allow_ai = usage["requests"] < ai_daily_limit()
    items, translations, used_requests = await translate_news_items(items, ai, translation_cache, allow_request=allow_ai)
    usage["requests"] += used_requests
    successful = any(status.get("ok") for status in statuses)
    async with state_lock:
        cache = state["cache"]
        if items:
            cache["rss"] = items
        cache["live"]["rss"] = bool(items and successful)
        if successful:
            cache["updated_at"]["rss"] = utc_now()
        cache["feed_status"]["rss"] = _merge_statuses(cache["feed_status"].get("rss", []), statuses)
        cache["translations"] = translations
        cache["ai_usage"] = usage
        save_state(STATE_PATH, state)
        result = _items_response_unlocked("rss")
    await audit("rss.refresh", {"trigger": trigger, "items": len(items), "successful_feeds": sum(bool(item.get("ok")) for item in statuses)})
    return result


async def refresh_misp_data(trigger: str) -> dict[str, Any]:
    async with state_lock:
        feeds = copy.deepcopy(state["misp_feeds"])
        geo_cache = copy.deepcopy(state["cache"].get("geo", {}))
        geo_usage = copy.deepcopy(state["cache"].get("geo_usage", {"date": "", "requests": 0}))
    items, statuses = await fetch_misp_top(feeds)
    items, geo_cache, geo_usage, geo_status = await enrich_indicators_with_geo(items, geo_cache, geo_usage)
    successful = any(status.get("ok") for status in statuses)
    async with state_lock:
        cache = state["cache"]
        if items:
            cache["misp"] = items
        cache["live"]["misp"] = bool(items and successful)
        if successful:
            cache["updated_at"]["misp"] = utc_now()
        cache["feed_status"]["misp"] = _merge_statuses(cache["feed_status"].get("misp", []), statuses)
        cache["geo"] = geo_cache
        cache["geo_usage"] = geo_usage
        cache["geo_status"] = geo_status
        save_state(STATE_PATH, state)
        result = _items_response_unlocked("misp")
    await audit("misp.refresh", {"trigger": trigger, "items": len(items), "successful_feeds": sum(bool(item.get("ok")) for item in statuses)})
    return result


async def refresh_all(trigger: str = "manual") -> dict[str, Any]:
    if refresh_lock.locked():
        raise HTTPException(status_code=409, detail="Duomenų atnaujinimas jau vyksta")
    async with refresh_lock:
        rss, misp = await asyncio.gather(refresh_rss_data(trigger), refresh_misp_data(trigger))
        return {"rss": rss, "misp": misp}


async def misp_scheduler_loop() -> None:
    interval = refresh_minutes()
    if interval <= 0:
        return
    await asyncio.sleep(2)
    while True:
        try:
            async with refresh_lock:
                await refresh_misp_data("scheduler")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # Scheduler must survive individual feed failures.
            await audit("scheduler.misp_error", {"error": str(exc)[:180]})
        await asyncio.sleep(interval * 60)


async def rss_scheduler_loop() -> None:
    await asyncio.sleep(2)
    while True:
        interval = rss_refresh_minutes()
        if interval <= 0:
            await rss_schedule_changed.wait()
            rss_schedule_changed.clear()
            continue
        try:
            await asyncio.wait_for(rss_schedule_changed.wait(), timeout=interval * 60)
            rss_schedule_changed.clear()
            continue
        except TimeoutError:
            pass
        try:
            async with refresh_lock:
                await refresh_rss_data("scheduler")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # Scheduler must survive individual feed failures.
            await audit("scheduler.rss_error", {"error": str(exc)[:180]})


@asynccontextmanager
async def lifespan(_: FastAPI):
    global state, rss_schedule_changed
    state = load_state(STATE_PATH, DEFAULTS_PATH)
    weakness = token_weakness(os.getenv("SIEM_API_TOKEN", ""))
    if weakness:
        print(f"[SIEM.LT] DĖMESIO: {weakness}. Sugeneruokite: openssl rand -hex 32", file=sys.stderr, flush=True)
        await audit("startup.weak_token", {"reason": weakness})
    rss_schedule_changed = asyncio.Event()
    schedulers = [asyncio.create_task(rss_scheduler_loop())]
    if refresh_minutes() > 0:
        schedulers.append(asyncio.create_task(misp_scheduler_loop()))
    yield
    for scheduler in schedulers:
        scheduler.cancel()
    for scheduler in schedulers:
        with suppress(asyncio.CancelledError):
            await scheduler


app = FastAPI(title="SIEM.LT API", version=VERSION, lifespan=lifespan)
app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    request_id = request.headers.get("x-request-id", "")[:80] or str(uuid.uuid4())
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
        "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"
    )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def _items_response_unlocked(kind: str) -> dict[str, Any]:
    cache = state["cache"]
    cached = cache.get(kind, [])
    demo = DEMO_NEWS if kind == "rss" else DEMO_MISP
    items = cached or demo
    if kind == "misp":
        items = items[:5]
    return {
        "items": copy.deepcopy(items),
        "live": _mode(cache, kind) == "live",
        "mode": _mode(cache, kind),
        "updated_at": cache.get("updated_at", {}).get(kind),
        "feed_status": copy.deepcopy(cache.get("feed_status", {}).get(kind, [])),
    }


@app.get("/api/health")
async def health() -> dict[str, Any]:
    async with state_lock:
        cache = state.get("cache", {})
        statuses = [*cache.get("feed_status", {}).get("rss", []), *cache.get("feed_status", {}).get("misp", [])]
        return {
            "status": "ok",
            "service": "SIEM.LT",
            "version": VERSION,
            "misp_refresh_minutes": refresh_minutes(),
            "rss_refresh_minutes": rss_refresh_minutes(),
            "scheduler_running": refresh_minutes() > 0 or rss_refresh_minutes() > 0,
            "refresh_in_progress": refresh_lock.locked(),
            "auth_enabled": bool(os.getenv("SIEM_API_TOKEN", "").strip()),
            "auth_warning": token_weakness(os.getenv("SIEM_API_TOKEN", "")),
            "feeds_ok": sum(bool(item.get("ok")) for item in statuses),
            "feeds_error": sum(not item.get("ok") for item in statuses),
            "updated_at": copy.deepcopy(cache.get("updated_at", {})),
            "geolocation": {
                "enabled": geo_enabled(),
                "provider": "ipwho.is" if geo_enabled() else "misp-only",
                "located": cache.get("geo_status", {}).get("located", 0),
                "cached": len(cache.get("geo", {})),
                "requests_today": cache.get("geo_usage", {}).get("requests", 0),
                "daily_limit": geo_daily_limit(),
            },
        }


@app.get("/api/config")
async def config() -> dict[str, Any]:
    async with state_lock:
        return safe_public_config(copy.deepcopy(state))


@app.put("/api/misp/feeds", dependencies=[Depends(require_admin)])
async def set_misp_feeds(payload: EnabledIds, request: Request) -> dict[str, int]:
    enabled = set(payload.ids)
    async with state_lock:
        for feed in state["misp_feeds"]:
            feed["enabled"] = feed["id"] in enabled
        save_state(STATE_PATH, state)
        count = sum(1 for feed in state["misp_feeds"] if feed["enabled"])
    await audit("misp.selection", {"enabled": count}, request.state.request_id)
    return {"enabled": count}


@app.post("/api/misp/feeds", status_code=201, dependencies=[Depends(require_admin)])
async def add_misp_feed(payload: CustomFeed, request: Request) -> dict[str, Any]:
    url = str(payload.url)
    try:
        await ensure_public_url(url)
    except UnsafeUrlError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    item = {
        "id": stable_id("misp", payload.name + url),
        "name": payload.name,
        "provider": payload.provider,
        "url": url,
        "format": payload.format,
        "settings": "",
        "enabled": True,
        "custom": True,
    }
    async with state_lock:
        if any(feed["id"] == item["id"] for feed in state["misp_feeds"]):
            raise HTTPException(status_code=409, detail="Toks MISP šaltinis jau yra")
        state["misp_feeds"].insert(0, item)
        save_state(STATE_PATH, state)
    await audit("misp.add", {"id": item["id"], "name": item["name"], "format": item["format"]}, request.state.request_id)
    return item


@app.delete("/api/misp/feeds/{feed_id}", dependencies=[Depends(require_admin)])
async def delete_misp_feed(feed_id: str, request: Request) -> dict[str, bool]:
    async with state_lock:
        item = next((feed for feed in state["misp_feeds"] if feed["id"] == feed_id), None)
        if not item:
            raise HTTPException(status_code=404, detail="Šaltinis nerastas")
        if not item.get("custom"):
            raise HTTPException(status_code=400, detail="Numatytąjį MISP šaltinį galima tik išjungti")
        state["misp_feeds"] = [feed for feed in state["misp_feeds"] if feed["id"] != feed_id]
        save_state(STATE_PATH, state)
    await audit("misp.delete", {"id": feed_id, "name": item["name"]}, request.state.request_id)
    return {"deleted": True}


@app.get("/api/misp/top")
async def misp_top() -> dict[str, Any]:
    async with state_lock:
        return _items_response_unlocked("misp")


@app.get("/api/misp/map")
async def misp_map() -> dict[str, Any]:
    async with state_lock:
        cache = state["cache"]
        result = build_misp_map(copy.deepcopy(cache.get("misp", [])))
        result.update(
            {
                "live": _mode(cache, "misp") == "live",
                "mode": _mode(cache, "misp"),
                "updated_at": cache.get("updated_at", {}).get("misp"),
                "geo_status": copy.deepcopy(cache.get("geo_status", {})),
            }
        )
        return result


@app.post("/api/misp/sync", dependencies=[Depends(require_admin)])
async def sync_misp() -> dict[str, Any]:
    if refresh_lock.locked():
        raise HTTPException(status_code=409, detail="Duomenų atnaujinimas jau vyksta")
    async with refresh_lock:
        return await refresh_misp_data("manual")


@app.get("/api/misp/export")
async def export_misp(format: str = Query(default="csv", pattern="^(csv|stix)$")):
    async with state_lock:
        items = copy.deepcopy(state["cache"].get("misp", []))
    if format == "stix":
        return JSONResponse(export_stix(items), media_type="application/stix+json", headers={"Content-Disposition": 'attachment; filename="siem-lt-ioc.stix.json"'})
    return PlainTextResponse(export_csv(items), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="siem-lt-ioc.csv"'})


@app.put("/api/rss/feeds")
async def set_rss_feeds(payload: EnabledIds, request: Request) -> dict[str, int]:
    enabled = set(payload.ids)
    async with state_lock:
        for feed in state["rss_feeds"]:
            feed["enabled"] = feed["id"] in enabled
        save_state(STATE_PATH, state)
        count = sum(1 for feed in state["rss_feeds"] if feed["enabled"])
    await audit("rss.selection", {"enabled": count}, request.state.request_id)
    return {"enabled": count}


@app.post("/api/rss/feeds", status_code=201)
async def add_rss_feed(payload: RssFeedInput, request: Request) -> dict[str, Any]:
    url = str(payload.url)
    try:
        await ensure_public_url(url)
    except UnsafeUrlError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    item = {
        "id": stable_id("rss", payload.name + url),
        "name": payload.name,
        "url": url,
        "category": payload.category,
        "enabled": True,
        "custom": True,
    }
    async with state_lock:
        if any(feed["id"] == item["id"] for feed in state["rss_feeds"]):
            raise HTTPException(status_code=409, detail="Toks RSS šaltinis jau yra")
        state["rss_feeds"].insert(0, item)
        save_state(STATE_PATH, state)
    await audit("rss.add", {"id": item["id"], "name": item["name"]}, request.state.request_id)
    return item


@app.post("/api/rss/import-opml")
async def import_rss_opml(payload: OpmlImport, request: Request) -> dict[str, int]:
    try:
        imported = parse_opml(payload.content)
        for item in imported:
            await ensure_public_url(item["url"])
    except (UnsafeUrlError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Nepavyko saugiai perskaityti OPML: {exc}") from exc
    async with state_lock:
        existing = {feed["url"] for feed in state["rss_feeds"]}
        new_items = [item for item in imported if item["url"] not in existing]
        state["rss_feeds"] = new_items + state["rss_feeds"]
        save_state(STATE_PATH, state)
    await audit("rss.import_opml", {"imported": len(new_items), "found": len(imported)}, request.state.request_id)
    return {"imported": len(new_items), "found": len(imported)}


@app.delete("/api/rss/feeds/{feed_id}")
async def delete_rss_feed(feed_id: str, request: Request) -> dict[str, bool]:
    async with state_lock:
        item = next((feed for feed in state["rss_feeds"] if feed["id"] == feed_id), None)
        if not item:
            raise HTTPException(status_code=404, detail="Šaltinis nerastas")
        state["rss_feeds"] = [feed for feed in state["rss_feeds"] if feed["id"] != feed_id]
        save_state(STATE_PATH, state)
    await audit("rss.delete", {"id": feed_id, "name": item["name"]}, request.state.request_id)
    return {"deleted": True}


@app.get("/api/rss/items")
async def rss_items() -> dict[str, Any]:
    async with state_lock:
        return _items_response_unlocked("rss")


@app.post("/api/rss/refresh")
async def refresh_rss() -> dict[str, Any]:
    if refresh_lock.locked():
        raise HTTPException(status_code=409, detail="Duomenų atnaujinimas jau vyksta")
    async with refresh_lock:
        return await refresh_rss_data("manual")


@app.post("/api/refresh", dependencies=[Depends(require_admin)])
async def force_refresh() -> dict[str, Any]:
    return await refresh_all("manual-all")


@app.put("/api/settings/rss-interval")
async def set_rss_interval(payload: RssIntervalSettings, request: Request) -> dict[str, int]:
    async with state_lock:
        state.setdefault("settings", {})["rss_refresh_minutes"] = payload.minutes
        save_state(STATE_PATH, state)
    rss_schedule_changed.set()
    await audit("rss.interval", {"minutes": payload.minutes}, request.state.request_id)
    return {"minutes": payload.minutes}


@app.post("/api/ai/test-key", dependencies=[Depends(require_admin)])
async def test_ai_key(payload: AiKeySettings, request: Request) -> dict[str, Any]:
    try:
        provider, models = await validate_ai_key(payload.key_name, payload.api_key)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in {401, 403}:
            detail = "API raktas negalioja arba neturi prieigos"
        else:
            detail = f"API ryšio patikra nepavyko ({exc.response.status_code})"
        raise HTTPException(status_code=400, detail=detail) from exc
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"API ryšio patikra nepavyko: {exc}") from exc
    async with state_lock:
        ai = state["ai"]
        ai["provider"] = provider
        ai["openai_key"] = payload.api_key if provider == "openai" else ""
        ai["anthropic_key"] = payload.api_key if provider == "anthropic" else ""
        ai["key_name"] = payload.key_name
        ai["validated"] = True
        ai["models"] = models
        current_model = str(ai.get(f"{provider}_model", ""))
        if current_model not in models:
            ai[f"{provider}_model"] = ""
        save_state(STATE_PATH, state)
        result = safe_public_config(state)["ai"]
    await audit("ai.key_validated", {"key_name": payload.key_name, "models": len(models)}, request.state.request_id)
    return result


@app.put("/api/ai/model", dependencies=[Depends(require_admin)])
async def set_ai_model(payload: AiModelSettings, request: Request) -> dict[str, Any]:
    async with state_lock:
        ai = state["ai"]
        provider = ai.get("provider", "none")
        if not ai.get("validated") or provider == "none" or not ai.get(f"{provider}_key"):
            raise HTTPException(status_code=400, detail="Pirmiausia patikrinkite API ryšį")
        if payload.model not in ai.get("models", []):
            raise HTTPException(status_code=400, detail="Pasirinktas modelis nėra patikrintame modelių sąraše")
        ai[f"{provider}_model"] = payload.model
        save_state(STATE_PATH, state)
        result = safe_public_config(state)["ai"]
    await audit("ai.model", {"model": payload.model}, request.state.request_id)
    return result


@app.post("/api/ai/translate", dependencies=[Depends(require_admin)])
async def translate(payload: TranslateRequest) -> dict[str, str]:
    async with state_lock:
        ai = copy.deepcopy(state["ai"])
    try:
        result = await translate_to_lithuanian(payload.text, ai)
    except Exception as exc:
        detail = str(exc)
        if hasattr(exc, "response"):
            detail = f"AI paslauga grąžino klaidą ({getattr(exc.response, 'status_code', 'nežinoma')})"
        raise HTTPException(status_code=400, detail=detail) from exc
    return {"translation": result}


@app.post("/api/ai/test", dependencies=[Depends(require_admin)])
async def test_ai() -> dict[str, Any]:
    async with state_lock:
        ai = copy.deepcopy(state["ai"])
    try:
        result = await translate_to_lithuanian("Critical security update is available.", ai)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "translation": result}


@app.get("/api/attacks")
async def attacks() -> dict[str, Any]:
    return await misp_map()


@app.get("/api/metrics")
async def metrics() -> dict[str, Any]:
    async with state_lock:
        cache = state["cache"]
        rss = cache.get("rss") or DEMO_NEWS
        misp = cache.get("misp") or DEMO_MISP
        combined = [*rss, *misp]
        critical = sum(item.get("severity", item.get("threat")) == "critical" for item in combined)
        high = sum(item.get("severity", item.get("threat")) == "high" for item in combined)
        risk = min(100, round((critical * 25 + high * 12 + max(0, len(combined) - critical - high) * 3) / max(1, len(combined)) * 4))
        return {
            "signals_24h": len(combined),
            "active_threats": critical + high,
            "critical": critical,
            "risk_index": risk,
            "mode": "live" if any(cache.get("live", {}).values()) else "demo",
        }


@app.get("/api/feed-status")
async def feed_status() -> dict[str, Any]:
    async with state_lock:
        return copy.deepcopy(state["cache"].get("feed_status", {}))


@app.get("/api/audit", dependencies=[Depends(require_admin)])
async def audit_log(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    if not AUDIT_PATH.exists():
        return {"items": []}
    lines = await asyncio.to_thread(AUDIT_PATH.read_text, encoding="utf-8")
    items = []
    for line in lines.splitlines()[-limit:]:
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return {"items": list(reversed(items))}


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/{path:path}")
async def spa(path: str) -> FileResponse:
    candidate = STATIC_DIR / path
    if candidate.is_file():
        return FileResponse(candidate)
    return FileResponse(STATIC_DIR / "index.html")
