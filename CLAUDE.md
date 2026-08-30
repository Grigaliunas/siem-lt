# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository layout

Two independent projects, no shared code or tooling:

- `Install/` — the actual product: FastAPI backend + vanilla-JS dashboard, shipped as a Docker image. Runs locally, bound to `127.0.0.1:8088`.
- `Web/` — `siem.lt` marketing/presentation site (Next.js 16 App Router, deployed to Vercel, project `siem-lt`).

`ROADMAP.md` / `CHANGELOG.md` / `README.md` at the root describe scope. `update.txt` is a stale August 2026 code review — most of its findings are already fixed; do not treat it as a TODO list.

## Language

The entire product is Lithuanian: UI strings, API `detail` error messages, README/CHANGELOG/ROADMAP, and inline comments in Lithuanian-facing code. Tests assert on Lithuanian substrings (e.g. `assertIn("Privatūs", ...)`), so error text is part of the contract — changing wording breaks tests. Write new user-visible strings in Lithuanian.

## Commands

### Install (Python)

```sh
cd Install
pip install -r requirements-dev.txt

ruff check app tests                       # lint (line-length 160, py312)
python -m unittest discover -s tests -v    # full suite
python -m unittest tests.test_api.ApiTests.test_mutations_require_admin_token -v   # single test

cp .env.example .env                       # then set SIEM_API_TOKEN
docker compose up --build -d               # http://localhost:8088
docker compose exec -T siem-lt python -m unittest discover -s tests -v

uvicorn app.main:app --reload --port 8080  # run without Docker
```

CI (`.github/workflows/ci.yml`) runs ruff, unittest, and `docker build` for `Install`; `npm ci && npm run lint && npm run build` for `Web`.

Note: `tests/test_services.py` includes a live integration check against `https://danielmiessler.com/feed.rss`, so the suite needs network access.

### Web (Next.js)

```sh
cd Web
npm install
npm run dev
npm run lint      # eslint . --ignore-pattern .next
npm run build     # also what `npm test` runs — there are no unit tests
```

## Install architecture

**One in-memory `state` dict is the whole data model.** `app/main.py` holds a module-global `state` loaded in `lifespan` from `runtime/settings.json` (`SIEM_DATA_DIR`, `/data` in Docker). Shape: `misp_feeds`, `rss_feeds`, `ai`, `settings`, `cache`. Every read-modify-write goes through `async with state_lock:`, then `save_state(STATE_PATH, state)` while still holding the lock. `refresh_lock` separately serializes refreshes; `refresh_all` returns HTTP 409 if one is already in flight.

**Secrets never reach disk.** `services.save_state` deep-copies state and blanks `ai.openai_key`, `ai.anthropic_key`, `ai.validated`, `ai.models` before writing. `load_state` re-reads keys from env only. A key typed into the UI lives in process memory until restart. `safe_public_config` is the only shape sent to the browser (`/api/config`) — it exposes `configured`/`validated` booleans, never key material. `security.redact_details` strips anything with `key`/`token` in the name from audit entries. Keep all three of these in sync when adding an AI field.

**Data mode is derived, not stored.** `_mode()` returns `live` (fresh fetch succeeded), `stale` (cache has items, last fetch failed), or `demo` (nothing ever fetched — serves `DEMO_NEWS`/`DEMO_MISP`). All list endpoints return `{items, live, mode, updated_at, feed_status}`; the frontend badges depend on it.

**Two independent schedulers**, started in `lifespan`:
- `misp_scheduler_loop` — fixed `SIEM_REFRESH_MINUTES`, read once at startup; `0` disables it.
- `rss_scheduler_loop` — interval from `state["settings"]["rss_refresh_minutes"]`, user-editable at runtime via `PUT /api/settings/rss-interval`. It waits on the `rss_schedule_changed` `asyncio.Event` so an interval change takes effect immediately instead of after the old sleep.

Both swallow exceptions into `audit()` entries so a single bad feed never kills the loop.

**All outbound fetches must go through `security.safe_get_bytes`.** It re-validates on every redirect hop (max 3, manual — `follow_redirects=False`), enforces `SIEM_MAX_RESPONSE_BYTES` against both `Content-Length` and streamed bytes, and calls `ensure_public_url` → DNS resolve → `validate_public_addresses` (rejects non-global IPs, `localhost`, `.local`/`.internal`/`.localhost`, non-80/443 ports, credentials in URL). Any new URL a user can supply also needs `ensure_public_url` at the API boundary before it is stored. `parse_opml` rejects DTD/entity declarations.

**Split auth model** (deliberate, per v0.4): `require_admin` (via `X-SIEM-Token` or `Authorization: Bearer`, compared with `hmac.compare_digest`) guards MISP feed CRUD, `/api/refresh`, `/api/misp/sync`, all `/api/ai/*`, and `/api/audit`. RSS feed CRUD, OPML import, `/api/rss/refresh`, and the interval setting are intentionally unauthenticated. An empty `SIEM_API_TOKEN` disables the check entirely (audit actor becomes `local-unlocked`). `tests/test_api.py::test_mutations_require_admin_token` pins this split.

**Module roles:**
- `services.py` — state persistence, RSS/MISP fetching + parsing, OPML, AI provider calls (`infer_ai_provider` picks OpenAI vs Anthropic from the key name/prefix), batch translation with cache + daily limit + `looks_lithuanian` skip.
- `misp.py` — pure MISP parsing/normalization: manifest + Event JSON, severity/confidence, `deduplicate_indicators`, CSV and STIX 2.1 export.
- `geo.py` — `ipwho.is` lookups for public `ip-src`/`ip-dst` IOCs with a persisted cache, per-refresh and daily caps, and `build_misp_map` (country aggregation for the frontend map). Disabled by `SIEM_GEOLOOKUP_ENABLED=false`, which falls back to geo hints already in the MISP payload.
- `security.py` — SSRF + response-size guards, redaction.
- `models.py` — Pydantic request bodies only.

**Frontend is not a build artifact.** `app/static/{index.html,app.js,styles.css}` is hand-written vanilla JS served by FastAPI: `/assets` is a `StaticFiles` mount, `/` and a `/{path:path}` catch-all return `index.html`. There is no bundler, no npm in `Install`. The admin token is kept in `sessionStorage` (`siem-api-token`), theme in `localStorage`. Note the CSP in the `security_headers` middleware is `script-src 'self'` — no inline scripts, no CDNs.

Container hardening in `docker-compose.yml` (read-only rootfs, `cap_drop: ALL`, non-root uid 10001, tmpfs `/tmp`, mem/cpu/pid limits) means only `/data` (`./runtime`) is writable at runtime.

## Web architecture

Single static page: `app/page.tsx` (all copy inlined as `capabilities`/`flow` arrays), `app/layout.tsx` (LT metadata + OG), `app/theme-switch.tsx` (the only client component), and `app/globals.css` — one hand-minified stylesheet, no Tailwind, no CSS modules. Screenshots in `public/screens/` are copies of `Install/screenshots/`; refresh both when the dashboard UI changes.

`Web/` contains empty leftover directories (`db/`, `worker/`, `drizzle/`, `tests/`, `build/`, `examples/`, `.openai/`, `app/_sites-preview/`) from an abandoned D1/Cloudflare experiment — they are not part of the build.

## Version bumps

`0.4.0` is duplicated in `Install/app/main.py` (`VERSION`, returned by `/api/health` and set as the FastAPI app version), `Web/package.json`, and as `v0.4` prose in `README.md`, `Install/README.md`, `Web/app/page.tsx`, and `Web/app/layout.tsx`. Update all of them together, plus a `CHANGELOG.md` entry in the existing Lithuanian `### Pridėta` / `### Pakeista` format.
