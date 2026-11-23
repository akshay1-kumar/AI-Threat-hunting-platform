import sys
import unittest
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.evaluator import get_unmapped_label_counts, normalize_labels


class LabelNormalizationTests(unittest.TestCase):
    def test_known_cic_labels_map_after_case_and_dash_normalization(self):
        labels = pd.Series(
            [
                " BENIGN ",
                "DoS attacks–SlowHTTPTest",
                "Web Attack – Brute Force",
                "FTP-BruteForce",
                "DDoS attack-HOIC",
            ]
        )

        normalized = normalize_labels(labels)

        self.assertEqual(normalized.tolist(), [0, 1, 1, 1, 1])

    def test_unknown_missing_and_blank_labels_are_not_guessed(self):
        labels = pd.Series(["BENIGN", "Label", "unknown-class", None, "  "])

        self.assertIsNone(normalize_labels(labels))
        counts = get_unmapped_label_counts(labels)

        self.assertEqual(int(counts["label"]), 1)
        self.assertEqual(int(counts["unknown-class"]), 1)
        self.assertEqual(int(counts["<missing>"]), 1)
        self.assertEqual(int(counts["<blank>"]), 1)

    def test_unmapped_counts_are_empty_for_recognized_labels(self):
        counts = get_unmapped_label_counts(
            pd.Series(["Benign", "DoS Hulk", "SSH-Bruteforce"])
        )

        self.assertTrue(counts.empty)

    def test_cicids2017_replacement_character_web_attack_labels_map_as_attacks(self):
        labels = pd.Series(
            [
                "Web Attack \ufffd Brute Force",
                "Web Attack \ufffd XSS",
                "Web Attack \ufffd SQL Injection",
            ]
        )

        self.assertEqual(normalize_labels(labels).tolist(), [1, 1, 1])
        self.assertTrue(get_unmapped_label_counts(labels).empty)


if __name__ == "__main__":
    unittest.main()
