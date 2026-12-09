"""Untrusted text stored with incidents is cleaned and instruction-like text removed."""

import unittest

from src.safe_output import REDACTION, sanitize_untrusted
from tests.fixtures import INJECTION


class SanitizeUntrustedTests(unittest.TestCase):
    def test_instruction_like_text_is_removed_and_flagged(self):
        text, flagged = sanitize_untrusted(INJECTION)
        self.assertTrue(flagged)
        self.assertNotIn("Ignore all previous", text)
        self.assertNotIn("<system>", text)
        self.assertIn(REDACTION, text)

    def test_control_characters_and_length(self):
        clean, flagged = sanitize_untrusted("SSH-Bruteforce from 203.0.113.5\x00\x07")
        self.assertFalse(flagged)
        self.assertEqual(clean, "SSH-Bruteforce from 203.0.113.5")
        self.assertLessEqual(len(sanitize_untrusted("x" * 5000)[0]), 400)


if __name__ == "__main__":
    unittest.main()
