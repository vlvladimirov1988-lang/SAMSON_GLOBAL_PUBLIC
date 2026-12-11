import base64
import json
import unittest
import urllib.parse

from samson_branding import (
    BRANDING_VERSION, format_profile_name, set_uri_display_name,
    subscription_title, validate_profile_uri,
)
from scripts.publish import parse_uri


class BrandingTests(unittest.TestCase):
    def test_fixed_russian_flag_and_category_badge(self):
        name = format_profile_name("SAMSON_FAST", "VLESS", "ПРОВЕРЕНО", 42, 33, "UNITED_STATES", "NEW_YORK")
        self.assertTrue(name.startswith("🇷🇺 🚀 SAMSON | FAST | VLESS"))
        self.assertNotIn("🇺🇸", name)

    def test_repeated_samson_prefixes_are_removed_from_source_label(self):
        source = "🇷🇺 ⚡ SAMSON | FAST | VLESS | ПРОВЕРЕНО | PING-50MS ; 🇷🇺 🚀 SAMSON | GLOBAL | VMESS | ПРОВЕРЕНО"
        name = format_profile_name("SAMSON_PUBLIC", "VLESS", "ПРОВЕРЕНО", 50, source_label=source)
        self.assertEqual(name.count("SAMSON"), 1)
        self.assertNotIn("🇷🇺 ⚡ SAMSON | FAST", name)

    def test_candidate_profiles_are_not_marked_as_verified_fast(self):
        name = format_profile_name("SAMSON_GLOBAL", "VLESS", "ОЖИДАЕТ ПРОВЕРКИ", source_label="node.example")
        self.assertTrue(name.startswith("🇷🇺 ⏳ SAMSON | GLOBAL"))
        self.assertNotIn("🚀", name)

    def test_subscription_title(self):
        self.assertEqual(subscription_title("SAMSON_TOP10"), "🇷🇺 🔥 SAMSON | TOP10")

    def test_vmess_ps_and_fragment_keep_transport_fields(self):
        config = {"v":"2","ps":"old","add":"edge.example","port":"443","id":"abc","net":"ws","path":"/link","tls":"tls"}
        encoded = base64.urlsafe_b64encode(json.dumps(config).encode()).decode().rstrip("=")
        original = "vmess://" + encoded + "#old"
        display = format_profile_name("SAMSON_PUBLIC", "VMESS", "ПРОВЕРЕНО", 50, source_label="edge.example")
        updated = set_uri_display_name(original, display)
        raw = updated.split("#",1)[0].split("://",1)[1]
        raw += "=" * (-len(raw) % 4)
        result = json.loads(base64.urlsafe_b64decode(raw).decode())
        self.assertEqual(result["ps"], display)
        for key in ("add","port","id","net","path","tls"):
            self.assertEqual(result[key], config[key])
        self.assertTrue(validate_profile_uri(updated))
        self.assertEqual(urllib.parse.unquote(updated.split("#",1)[1]), display)

    def test_vmess_identity_fingerprint_ignores_display_name_only(self):
        config = {"v":"2","ps":"old","add":"edge.example","port":"443","id":"abc","net":"ws"}
        encoded = base64.urlsafe_b64encode(json.dumps(config).encode()).decode().rstrip("=")
        original = "vmess://" + encoded
        display = format_profile_name("SAMSON_PUBLIC", "VMESS", "ПРОВЕРЕНО", 50)
        updated = set_uri_display_name(original, display)
        before, after = parse_uri(original), parse_uri(updated)
        self.assertNotEqual(before["fingerprint"], after["fingerprint"])
        self.assertEqual(before["identity_fingerprint"], after["identity_fingerprint"])

    def test_branding_version(self):
        self.assertEqual(BRANDING_VERSION, "1.0.2")

    def test_opaque_vmess_payload_falls_back_to_fragment(self):
        original = "vmess://opaque-not-json#old"
        display = format_profile_name("SAMSON_PUBLIC", "VMESS", "ПРОВЕРЕНО", 50)
        updated = set_uri_display_name(original, display)
        self.assertEqual(updated.split("#", 1)[0], original.split("#", 1)[0])
        self.assertEqual(urllib.parse.unquote(updated.split("#", 1)[1]), display)

    def test_invalid_base64_vmess_payload_is_preserved_and_branded(self):
        original = "vmess://%%%INVALID%%%?mode=fast#old"
        display = format_profile_name("SAMSON_PUBLIC", "VMESS", "ПРОВЕРЕНО", 50)
        updated = set_uri_display_name(original, display)
        self.assertEqual(updated.split("#", 1)[0], original.split("#", 1)[0])
        self.assertEqual(urllib.parse.unquote(updated.split("#", 1)[1]), display)

    def test_vmess_query_parameters_are_preserved_during_branding(self):
        config = {"v":"2","ps":"old","add":"edge.example","port":"443","id":"abc","net":"ws"}
        encoded = base64.urlsafe_b64encode(json.dumps(config).encode()).decode().rstrip("=")
        original = "vmess://" + encoded + "?mode=fast#old"
        display = format_profile_name("SAMSON_PUBLIC", "VMESS", "ПРОВЕРЕНО", 50)
        updated = set_uri_display_name(original, display)
        self.assertIn("?mode=fast#", updated)
        payload = updated.split("://",1)[1].split("?",1)[0]
        payload += "=" * (-len(payload) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(payload).decode("utf-8"))
        self.assertEqual(decoded["ps"], display)
        self.assertEqual(parse_uri(updated)["identity_fingerprint"], parse_uri(original)["identity_fingerprint"])


if __name__ == "__main__":
    unittest.main()
