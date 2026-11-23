import sys
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.evaluator import evaluate_torch_autoencoder


class TorchAutoencoderEvaluatorTests(unittest.TestCase):
    def test_uses_validation_for_cutoff_and_returns_heldout_metrics(self):
        rng = np.random.default_rng(23)
        benign_count = 210
        attack_count = 90
        benign = rng.normal(0.0, 1.0, size=(benign_count, 6))
        attacks = rng.normal(0.0, 1.0, size=(attack_count, 6))
        attacks[:, [0, 2, 4]] += 2.5
        features = np.vstack((benign, attacks))
        labels = np.concatenate((
            np.full(benign_count, "Benign", dtype=object),
            np.full(attack_count, "Attack", dtype=object),
        ))
        order = rng.permutation(len(labels))
        frame = pd.DataFrame(
            features[order],
            columns=[f"flow_feature_{index}" for index in range(features.shape[1])],
        )
        frame["Label"] = labels[order]

        result = evaluate_torch_autoencoder(
            frame,
            random_state=31,
            max_epochs=6,
            batch_size=64,
            patience=2,
            hidden_dims=(12, 6),
            latent_dim=2,
        )

        self.assertTrue(result["available"], result.get("reason"))
        self.assertEqual(len(result["validation_scores"]), result["validation_records"])
        self.assertEqual(len(result["validation_labels"]), result["validation_records"])
        self.assertEqual(len(result["predictions"]), result["testing_records"])
        self.assertTrue(np.isfinite(result["threshold"]))
        self.assertLessEqual(
            result["validation_metrics"]["false_positive_rate"],
            result["max_validation_fpr"] + 1e-12,
        )
        for metric in (
            "accuracy",
            "balanced_accuracy",
            "precision",
            "recall",
            "f1_score",
            "false_positive_rate",
            "roc_auc",
            "pr_auc",
            "training_time_seconds",
            "inference_time_seconds",
        ):
            self.assertIn(metric, result["metrics"])
            self.assertTrue(np.isfinite(result["metrics"][metric]))


if __name__ == "__main__":
    unittest.main()
