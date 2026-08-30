import asyncio
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from app import OUTBOUND_HEADERS, VERSION
from app.geo import build_misp_map, enrich_indicators_with_geo
from app.misp import deduplicate_indicators, export_csv, export_stix, parse_misp_document
from app.security import UnsafeUrlError, validate_public_addresses, validate_url_syntax
from app.services import (
    DEFAULT_ACTIVE_MISP,
    NEWS_TRANSLATION_SEPARATOR,
    _error_text,
    _fetch_misp_feed,
    apply_news_translation,
    classify_indicator,
    infer_ai_provider,
    normalize_misp_feeds,
    parse_opml,
)

ROOT = Path(__file__).resolve().parents[1]


class ServiceTests(unittest.TestCase):
    def test_all_official_misp_feeds_are_loaded_and_requested_defaults_are_first(self):
        feeds = normalize_misp_feeds(ROOT / "app" / "data" / "misp-default-feeds.json")
        self.assertGreaterEqual(len(feeds), 80)
        self.assertEqual([feed["name"] for feed in feeds[:3]], DEFAULT_ACTIVE_MISP)
        self.assertTrue(all(feed["enabled"] for feed in feeds[:3]))

    def test_outbound_headers_carry_version_and_accept(self):
        # CISA atmeta uzklausas be Accept antrastes, todel ji privaloma.
        self.assertIn(VERSION, OUTBOUND_HEADERS["User-Agent"])
        self.assertIn("application/xml", OUTBOUND_HEADERS["Accept"])
        self.assertIn("text/csv", OUTBOUND_HEADERS["Accept"])

    def test_default_misp_feeds_exclude_cloudflare_blocked_source(self):
        feeds = normalize_misp_feeds(ROOT / "app" / "data" / "misp-default-feeds.json")
        active = [feed["name"] for feed in feeds if feed["enabled"]]
        self.assertIn("blockrules of rules.emergingthreats.net", active)
        self.assertNotIn("All current domains belonging to known malicious DGAs", active)

    def test_oversized_misp_event_is_skipped_without_failing_the_feed(self):
        manifest = json.dumps({"aaa": {"info": "a"}, "bbb": {"info": "b"}, "ccc": {"info": "c"}}).encode()
        good = json.dumps({"Event": {"info": "geras", "Attribute": [{"type": "ip-dst", "value": "8.8.8.8"}]}}).encode()

        async def fake_get(client, url, **kwargs):
            if url.endswith("manifest.json"):
                return manifest, url, "application/json"
            if "bbb" in url:
                raise ValueError("Šaltinio atsakymas viršija leistiną dydį")
            return good, url, "application/json"

        feed = {"id": "f1", "name": "Manifest feed", "url": "https://example.com/feed", "format": "misp", "enabled": True}
        with patch("app.services.safe_get_bytes", side_effect=fake_get):
            items, status = asyncio.run(_fetch_misp_feed(None, asyncio.Semaphore(1), feed))

        self.assertTrue(status["ok"])
        self.assertEqual(status["skipped_events"], 1)
        self.assertTrue(items, "geri įvykiai turi būti išsaugoti")

    def test_manifest_feed_fails_only_when_every_event_fails(self):
        manifest = json.dumps({"aaa": {"info": "a"}}).encode()

        async def fake_get(client, url, **kwargs):
            if url.endswith("manifest.json"):
                return manifest, url, "application/json"
            raise ValueError("Šaltinio atsakymas viršija leistiną dydį")

        feed = {"id": "f2", "name": "Blogas feed", "url": "https://example.com/feed", "format": "misp", "enabled": True}
        with patch("app.services.safe_get_bytes", side_effect=fake_get):
            items, status = asyncio.run(_fetch_misp_feed(None, asyncio.Semaphore(1), feed))

        self.assertFalse(status["ok"])
        self.assertEqual(items, [])

    def test_timeout_errors_are_never_reported_as_empty_text(self):
        import httpx

        self.assertEqual(_error_text(httpx.ReadTimeout("")), "ReadTimeout")
        self.assertEqual(_error_text(ValueError("Per didelis atsakymas")), "Per didelis atsakymas")

    def test_opml_import_ignores_duplicate_and_unsafe_urls(self):
        opml = """<opml><body>
          <outline text="A" xmlUrl="https://example.com/a.xml" />
          <outline text="A2" xmlUrl="https://example.com/a.xml" />
          <outline text="Local" xmlUrl="file:///tmp/feed.xml" />
        </body></opml>"""
        feeds = parse_opml(opml)
        self.assertEqual(len(feeds), 1)
        self.assertEqual(feeds[0]["url"], "https://example.com/a.xml")

    def test_opml_rejects_entity_declarations(self):
        with self.assertRaises(ValueError):
            parse_opml('<!DOCTYPE x [<!ENTITY x "boom">]><opml><body /></opml>')

    def test_indicator_classification(self):
        self.assertEqual(classify_indicator("1.1.1.1"), "ip-dst")
        self.assertEqual(classify_indicator("example.com"), "domain")
        self.assertEqual(classify_indicator("44d88612fea8a8f36de82e1278abb02f"), "md5")
        self.assertIsNone(classify_indicator("# comment"))

    def test_ai_provider_is_inferred_without_a_provider_selector(self):
        self.assertEqual(infer_ai_provider("Komandos raktas", "sk-ant-test"), "anthropic")
        self.assertEqual(infer_ai_provider("OpenAI", "sk-test"), "openai")

    def test_news_translation_requires_the_separator(self):
        item = {"title": "Original", "summary": "Summary", "translated": False}
        translated = apply_news_translation(
            item,
            f"Lietuviškas pavadinimas\n{NEWS_TRANSLATION_SEPARATOR}\nLietuviška santrauka",
        )
        self.assertEqual(translated["title"], "Lietuviškas pavadinimas")
        self.assertEqual(translated["summary"], "Lietuviška santrauka")
        self.assertTrue(translated["translated"])
        self.assertEqual(apply_news_translation(item, "Sugadinta struktūra"), item)

    def test_private_and_local_urls_are_rejected(self):
        with self.assertRaises(UnsafeUrlError):
            validate_url_syntax("http://127.0.0.1/feed")
        with self.assertRaises(UnsafeUrlError):
            validate_public_addresses("metadata.example", ["169.254.169.254"])
        validate_public_addresses("example.com", ["93.184.216.34"])

    def test_misp_event_and_object_attributes_are_parsed_and_deduplicated(self):
        payload = {
            "Event": {
                "uuid": "event-1",
                "threat_level_id": "1",
                "Attribute": [{"type": "ip-dst", "value": "203.0.113.42", "to_ids": True, "timestamp": "1786000000"}],
                "Object": [{"Attribute": [{"type": "domain", "value": "evil.example", "to_ids": True}]}],
            }
        }
        first = parse_misp_document(payload, "MISP A")
        second = parse_misp_document({"Attribute": [{"type": "domain", "value": "evil.example", "confidence": 95}]}, "MISP B")
        merged = deduplicate_indicators([*first, *second])
        self.assertEqual(len(merged), 2)
        domain = next(item for item in merged if item["type"] == "domain")
        self.assertEqual(domain["confidence"], 95)
        self.assertEqual(domain["sources"], ["MISP A", "MISP B"])
        self.assertEqual(next(item for item in merged if item["type"] == "ip-dst")["threat"], "critical")

    def test_misp_object_geo_context_is_kept_with_ip(self):
        payload = {
            "Object": {
                "name": "geolocation",
                "Attribute": [
                    {"type": "ip-dst", "object_relation": "ip", "value": "8.8.8.8"},
                    {"type": "float", "object_relation": "latitude", "value": "37.4056"},
                    {"type": "float", "object_relation": "longitude", "value": "-122.0775"},
                    {"type": "text", "object_relation": "country-code", "value": "US"},
                ],
            }
        }
        items = parse_misp_document(payload, "MISP GEO")
        self.assertEqual(items[0]["geo"]["country_code"], "US")
        self.assertEqual(items[0]["geo"]["latitude"], "37.4056")

    def test_geo_cache_enriches_misp_ips_and_map_aggregates_countries(self):
        items = [
            {"value": "8.8.8.8", "type": "ip-dst", "threat": "high", "confidence": 90, "source": "MISP A", "age": "1 val."},
            {"value": "1.1.1.1", "type": "ip-src", "threat": "critical", "confidence": 95, "source": "MISP B", "age": "2 val."},
            {"value": "evil.example", "type": "domain", "threat": "high", "confidence": 80, "source": "MISP A"},
        ]
        cache = {
            "8.8.8.8": {"country_code": "US", "country": "United States", "latitude": 37.4, "longitude": -122.1, "provider": "test"},
            "1.1.1.1": {"country_code": "AU", "country": "Australia", "latitude": -33.5, "longitude": 151.2, "provider": "test"},
        }
        enriched, _, usage, status = asyncio.run(enrich_indicators_with_geo(items, cache, {"date": "", "requests": 0}))
        result = build_misp_map(enriched)
        self.assertEqual(status["located"], 2)
        self.assertEqual(usage["requests"], 0)
        self.assertEqual(result["total_ips"], 2)
        self.assertEqual(result["located_ips"], 2)
        self.assertEqual([country["country_code"] for country in result["countries"]], ["AU", "US"])
        self.assertEqual(result["items"][0]["ip"], "1.1.1.1")

    def test_ioc_exports_are_valid(self):
        items = [{"value": "8.8.8.8", "type": "ip-dst", "threat": "high", "confidence": 80, "source": "Test"}]
        self.assertIn("8.8.8.8", export_csv(items))
        bundle = export_stix(items)
        self.assertEqual(bundle["type"], "bundle")
        self.assertIn("ipv4-addr:value", bundle["objects"][0]["pattern"])


if __name__ == "__main__":
    unittest.main()
