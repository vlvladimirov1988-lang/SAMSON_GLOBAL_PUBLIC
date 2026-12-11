import base64
import json
import struct
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone

from scripts.publish import fetch, generate_qr, parse_uri, proof_is_valid, subscription_url, QR_BORDER, QR_ERROR_CORRECTION, brand_whitelist_line


class ParseUriTests(unittest.TestCase):
    def test_vless_host_and_fingerprint(self):
        item = parse_uri("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#node")
        self.assertEqual(item["protocol"], "VLESS")
        self.assertEqual(item["host"], "example.com")
        self.assertEqual(len(item["fingerprint"]), 64)

    def test_vmess_host(self):
        payload = base64.b64encode(json.dumps({"add": "edge.example", "port": "443"}).encode()).decode()
        item = parse_uri("vmess://" + payload)
        self.assertEqual(item["protocol"], "VMESS")
        self.assertEqual(item["host"], "edge.example")

    def test_non_configuration_lines_are_ignored(self):
        self.assertIsNone(parse_uri(""))
        self.assertIsNone(parse_uri("# comment"))
        self.assertIsNone(parse_uri("not-a-vpn-uri"))

    def test_malformed_vless_uri_is_rejected(self):
        self.assertIsNone(parse_uri("vless://missing-host"))

    def test_oversized_uri_is_rejected(self):
        self.assertIsNone(parse_uri("vless://" + "a" * 17000))


    def test_whitelist_vpn_uri_gets_fixed_russian_brand_without_changing_transport(self):
        original = "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls#🇫🇷 France | [*CIDR]"
        branded = brand_whitelist_line(original)
        self.assertEqual(branded.partition("#")[0], original.partition("#")[0])
        display = __import__("urllib.parse", fromlist=["unquote"]).unquote(branded.partition("#")[2])
        self.assertTrue(display.startswith("🇷🇺 ⏳ SAMSON | WHITELIST | VLESS"))
        self.assertNotIn("🇫🇷", display)

    def test_whitelist_non_uri_rule_is_preserved(self):
        rule = "198.51.100.0/24"
        self.assertEqual(brand_whitelist_line(rule), rule)

    def test_subscription_url_is_public_and_credential_free(self):
        url = subscription_url("SAMSON_TOP20")
        self.assertTrue(url.startswith("https://raw.githubusercontent.com/"))
        self.assertNotIn("@", url)
        self.assertNotIn("?", url)

    def test_subscription_url_rejects_untrusted_names(self):
        with self.assertRaises(ValueError):
            subscription_url("../private")

    def test_shadowsocks_requires_valid_endpoint(self):
        self.assertIsNone(parse_uri("ss://example.com"))

    def test_shadowsocks_legacy_base64_endpoint(self):
        payload = base64.urlsafe_b64encode(
            b"aes-256-gcm:password@edge.example:8388"
        ).decode().rstrip("=")
        item = parse_uri("ss://" + payload)
        self.assertEqual(item["host"], "edge.example")
        self.assertEqual(item["protocol"], "SS")

    def test_shadowsocksr_decodes_endpoint(self):
        payload = base64.urlsafe_b64encode(
            b"edge.example:8388:origin:aes-256-cfb:plain:password/"
        ).decode().rstrip("=")
        item = parse_uri("ssr://" + payload)
        self.assertEqual(item["host"], "edge.example")
        self.assertEqual(item["protocol"], "SSR")

    def test_source_fetch_rejects_untrusted_hosts_before_network(self):
        with self.assertRaises(RuntimeError):
            fetch("http://example.com/config.txt")

    def test_qr_png_and_svg_are_generated_for_public_url(self):
        with tempfile.TemporaryDirectory() as directory:
            png = Path(directory) / "subscription.png"
            svg = Path(directory) / "subscription.svg"
            generate_qr(subscription_url("SAMSON_TOP20"), png, svg)
            png_bytes = png.read_bytes()
            self.assertEqual(png_bytes[:8], b"\x89PNG\r\n\x1a\n")
            width, height = struct.unpack(">II", png_bytes[16:24])
            self.assertGreaterEqual(width, 600)
            self.assertGreaterEqual(height, 600)
            self.assertIn("<svg", svg.read_text(encoding="utf-8"))
            self.assertEqual(QR_BORDER, 4)
            self.assertEqual(QR_ERROR_CORRECTION, 2)

    def test_qr_rejects_credential_bearing_url(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                generate_qr(
                    "https://user:password@raw.githubusercontent.com/owner/repo/file.txt",
                    Path(directory) / "bad.png",
                    Path(directory) / "bad.svg",
                )


class ProofValidationTests(unittest.TestCase):
    def setUp(self):
        now = datetime.now(timezone.utc)
        self.item = {"fingerprint": "a" * 64}
        self.proof = {
            "fingerprint": self.item["fingerprint"],
            "status": "ПРОВЕРЕНО",
            "vpn_connected": True,
            "traffic_confirmed": True,
            "egress_ip_verified": True,
            "country_verified": True,
            "tested_at": (now - timedelta(hours=1)).isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat(),
            "evidence": "test-run-id-12345",
        }

    def test_valid_proof_is_accepted(self):
        self.assertTrue(proof_is_valid(self.proof, self.item, 24))

    def test_string_true_is_not_accepted_as_boolean_proof(self):
        self.proof["vpn_connected"] = "true"
        self.assertFalse(proof_is_valid(self.proof, self.item, 24))

    def test_expired_proof_is_rejected(self):
        self.proof["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        self.assertFalse(proof_is_valid(self.proof, self.item, 24))

    def test_ttl_longer_than_policy_is_rejected(self):
        now = datetime.now(timezone.utc)
        self.proof["tested_at"] = (now - timedelta(hours=2)).isoformat()
        self.proof["expires_at"] = (now + timedelta(hours=1)).isoformat()
        self.assertFalse(proof_is_valid(self.proof, self.item, 1))

    def test_future_test_timestamp_is_rejected(self):
        now = datetime.now(timezone.utc)
        self.proof["tested_at"] = (now + timedelta(minutes=2)).isoformat()
        self.assertFalse(proof_is_valid(self.proof, self.item, 24))

    def test_timezone_naive_timestamps_are_rejected(self):
        self.proof["tested_at"] = "2026-12-09T08:00:00"
        self.assertFalse(proof_is_valid(self.proof, self.item, 24))


if __name__ == "__main__":
    unittest.main()
