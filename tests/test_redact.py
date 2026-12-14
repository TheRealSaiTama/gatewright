from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gatewright.redact import (
    HIGH_CONFIDENCE,
    find_secret_kinds,
    fingerprint_secret,
    mask_text,
)


class RedactTests(unittest.TestCase):
    def test_masks_high_confidence_secrets(self) -> None:
        samples = [
            ("aws", "AKIA" + "IOSFODNN7EXAMPLE"),
            ("ghp", "ghp_" + "A1b2C3d4" * 4 + "E5f6"),
            ("pat", "github_pat_" + "AbCdEf12345" * 2),
            ("slack", "xoxb-" + "1234567890-abcdef12345"),
            ("google", "AIza" + "SyA1234567890abcdefghijklmno1234567"),
            ("stripe", "sk_" + "live_1234567890abcdef"),
            ("bearer", "Authorization: Bearer " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
            ("basic_url", "https://deploy:s3cr3tp4ss@example.com/repo.git"),
            (
                "pem",
                "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA " + "PRIVATE KEY-----",
            ),
        ]
        for label, value in samples:
            with self.subTest(label=label):
                masked = mask_text(value)
                self.assertIsNotNone(masked)
                self.assertNotIn(value, masked or "")
                leaks = set(find_secret_kinds(masked)) & HIGH_CONFIDENCE
                self.assertEqual(leaks, set())

    def test_assignment_masking_and_fingerprint(self) -> None:
        text = 'api_key = "super_secret_token_12345"'
        masked = mask_text(text)
        self.assertEqual(masked, 'api_key = "[REDACTED]"')
        fp1 = fingerprint_secret("secret-one")
        fp2 = fingerprint_secret("secret-two")
        self.assertNotEqual(fp1, fp2)
        self.assertNotIn("secret-one", fp1)
        self.assertTrue(fp1.startswith("sha256:"))
        self.assertTrue(fp1.endswith(":len=10"))
