import unittest

from scripts.validate_publication import SECRET_PATTERNS


class PublicationSecurityPatternTests(unittest.TestCase):
    def test_private_key_pattern_is_detected(self):
        sample = "-----BEGIN PRIVATE KEY-----"
        self.assertTrue(any(pattern.search(sample) for pattern in SECRET_PATTERNS))

    def test_github_token_pattern_is_detected(self):
        sample = "ghp_" + "A" * 30
        self.assertTrue(any(pattern.search(sample) for pattern in SECRET_PATTERNS))

    def test_normal_subscription_uri_is_not_a_token_pattern(self):
        sample = "vless://11111111-1111-4111-8111-111111111111@example.com:443"
        self.assertFalse(any(pattern.search(sample) for pattern in SECRET_PATTERNS))


if __name__ == "__main__":
    unittest.main()
