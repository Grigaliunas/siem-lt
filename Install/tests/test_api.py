from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

os.environ["SIEM_REFRESH_MINUTES"] = "0"
os.environ["SIEM_RSS_REFRESH_MINUTES"] = "0"
os.environ["SIEM_API_TOKEN"] = "test-token"

from fastapi.testclient import TestClient

from app import main


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.previous_state_path = main.STATE_PATH
        self.previous_audit_path = main.AUDIT_PATH
        main.STATE_PATH = root / "settings.json"
        main.AUDIT_PATH = root / "audit.jsonl"
        self.client_context = TestClient(main.app)
        self.client = self.client_context.__enter__()
        self.admin = {"X-SIEM-Token": "test-token"}

    def tearDown(self):
        self.client_context.__exit__(None, None, None)
        main.STATE_PATH = self.previous_state_path
        main.AUDIT_PATH = self.previous_audit_path
        self.temp.cleanup()

    def test_weak_admin_tokens_are_reported(self):
        self.assertIsNotNone(main.token_weakness(""))
        self.assertIsNotNone(main.token_weakness("change-me-local"))
        self.assertIsNotNone(main.token_weakness("Change-Me-Local"))
        self.assertIsNotNone(main.token_weakness("trumpas"))
        self.assertIsNone(main.token_weakness("a" * 32))

    def test_health_exposes_auth_warning_for_the_configured_token(self):
        payload = self.client.get("/api/health").json()
        self.assertTrue(payload["auth_enabled"])
        self.assertIn("auth_warning", payload)
        self.assertEqual(payload["version"], main.VERSION)

    def test_read_endpoints_expose_mode_and_security_headers(self):
        response = self.client.get("/api/rss/items")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["mode"], "demo")
        self.assertIn("items", response.json())
        self.assertEqual(response.headers["x-frame-options"], "DENY")
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])

    def test_mutations_require_admin_token(self):
        response = self.client.put("/api/misp/feeds", json={"ids": []})
        self.assertEqual(response.status_code, 401)
        allowed = self.client.put("/api/misp/feeds", headers=self.admin, json={"ids": []})
        self.assertEqual(allowed.status_code, 200)
        rss_allowed = self.client.put("/api/rss/feeds", json={"ids": []})
        self.assertEqual(rss_allowed.status_code, 200)

    def test_private_feed_url_is_rejected(self):
        response = self.client.post(
            "/api/rss/feeds",
            json={"name": "Privatus RSS", "url": "http://127.0.0.1/feed", "category": "Testas"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Privatūs", response.json()["detail"])

    def test_custom_misp_formats_crud_and_audit(self):
        with patch("app.main.ensure_public_url", new=AsyncMock(return_value=None)):
            created = self.client.post(
                "/api/misp/feeds",
                headers=self.admin,
                json={"name": "CSV testas", "provider": "Test", "url": "https://example.com/ioc.csv", "format": "csv"},
            )
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.json()["format"], "csv")
        deleted = self.client.delete(f"/api/misp/feeds/{created.json()['id']}", headers=self.admin)
        self.assertEqual(deleted.status_code, 200)
        audit = self.client.get("/api/audit", headers=self.admin).json()["items"]
        self.assertTrue(any(item["action"] == "misp.add" for item in audit))

    def test_rss_crud_without_admin_uses_requested_feed(self):
        with patch("app.main.ensure_public_url", new=AsyncMock(return_value=None)):
            created = self.client.post(
                "/api/rss/feeds",
                json={"name": "Daniel Miessler", "url": "https://danielmiessler.com/feed.rss", "category": "Analizė"},
            )
        self.assertEqual(created.status_code, 201)
        feed_id = created.json()["id"]
        ids = [feed["id"] for feed in self.client.get("/api/config").json()["rss_feeds"]]
        disabled = self.client.put("/api/rss/feeds", json={"ids": [item for item in ids if item != feed_id]})
        self.assertEqual(disabled.status_code, 200)
        self.assertFalse(next(feed for feed in self.client.get("/api/config").json()["rss_feeds"] if feed["id"] == feed_id)["enabled"])
        enabled = self.client.put("/api/rss/feeds", json={"ids": ids})
        self.assertEqual(enabled.status_code, 200)
        self.assertTrue(next(feed for feed in self.client.get("/api/config").json()["rss_feeds"] if feed["id"] == feed_id)["enabled"])
        deleted = self.client.delete(f"/api/rss/feeds/{feed_id}")
        self.assertEqual(deleted.status_code, 200)

    def test_rss_interval_can_be_changed_without_admin(self):
        response = self.client.put("/api/settings/rss-interval", json={"minutes": 180})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["minutes"], 180)
        self.assertEqual(self.client.get("/api/config").json()["settings"]["rss_refresh_minutes"], 180)

    def test_ai_key_is_validated_before_model_selection_and_never_persisted(self):
        with patch("app.main.validate_ai_key", new=AsyncMock(return_value=("openai", ["gpt-5.6-terra", "gpt-4.1"]))) as validator:
            response = self.client.post(
                "/api/ai/test-key",
                headers=self.admin,
                json={"key_name": "Mano analizės raktas", "api_key": "sk-test-secret"},
            )
        self.assertEqual(response.status_code, 200)
        validator.assert_awaited_once_with("Mano analizės raktas", "sk-test-secret")
        self.assertTrue(response.json()["validated"])
        self.assertEqual(response.json()["key_name"], "Mano analizės raktas")
        self.assertNotIn("sk-test-secret", response.text)
        selected = self.client.put("/api/ai/model", headers=self.admin, json={"model": "gpt-5.6-terra"})
        self.assertEqual(selected.status_code, 200)
        self.assertEqual(selected.json()["model"], "gpt-5.6-terra")
        persisted = json.loads(main.STATE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(persisted["ai"]["openai_key"], "")
        self.assertNotIn("sk-test-secret", main.STATE_PATH.read_text(encoding="utf-8"))

    def test_misp_map_is_built_from_cached_ip_indicators(self):
        main.state["cache"]["misp"] = [
            {
                "value": "8.8.8.8",
                "type": "ip-dst",
                "threat": "high",
                "confidence": 90,
                "source": "Test MISP",
                "sources": ["Test MISP"],
                "age": "1 val.",
                "geo": {"country_code": "US", "country": "United States", "latitude": 37.4, "longitude": -122.1, "provider": "test"},
            }
        ]
        main.state["cache"]["live"]["misp"] = True
        main.state["cache"]["updated_at"]["misp"] = "2026-08-07T10:00:00Z"
        response = self.client.get("/api/misp/map")
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["mode"], "live")
        self.assertEqual(payload["located_ips"], 1)
        self.assertEqual(payload["items"][0]["ip"], "8.8.8.8")
        self.assertEqual(payload["countries"][0]["country_code"], "US")


if __name__ == "__main__":
    unittest.main()
