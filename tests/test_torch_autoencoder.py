import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.torch_autoencoder import (
    load_autoencoder_checkpoint,
    predict_autoencoder,
    reconstruction_errors,
    save_autoencoder_checkpoint,
    select_validation_threshold,
    train_autoencoder,
)


class TorchAutoencoderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rng = np.random.default_rng(19)
        cls.features = [f"feature_{index}" for index in range(6)]
        cls.train = pd.DataFrame(
            rng.normal(0.0, 1.0, size=(160, len(cls.features))),
            columns=cls.features,
        )
        cls.validation = pd.DataFrame(
            rng.normal(0.0, 1.0, size=(48, len(cls.features))),
            columns=cls.features,
        )
        cls.model = train_autoencoder(
            cls.train,
            cls.validation,
            hidden_dims=(12, 6),
            latent_dim=2,
            batch_size=32,
            max_epochs=8,
            patience=3,
            random_state=7,
        )

    def test_training_records_loss_history_and_restores_best_model(self):
        self.assertGreaterEqual(len(self.model.history["train_loss"]), 1)
        self.assertEqual(
            len(self.model.history["train_loss"]),
            len(self.model.history["validation_loss"]),
        )
        self.assertTrue(np.isfinite(self.model.best_validation_loss))
        self.assertTrue(all(np.isfinite(self.model.history["train_loss"])))

    def test_reconstruction_and_prediction_shapes(self):
        errors = reconstruction_errors(self.model, self.validation)
        progress = []
        predictions = predict_autoencoder(
            self.model,
            self.validation,
            threshold=float(errors.mean(axis=1).median()),
            batch_size=11,
            progress_callback=progress.append,
        )
        self.assertEqual(errors.shape, self.validation.shape)
        self.assertTrue((errors.to_numpy() >= 0).all())
        self.assertEqual(len(predictions), len(self.validation))
        self.assertTrue({"anomaly_score", "predicted", "status"}.issubset(predictions.columns))
        np.testing.assert_allclose(
            predictions["anomaly_score"].to_numpy(),
            errors.mean(axis=1).to_numpy(),
            rtol=1e-6,
            atol=1e-7,
        )
        self.assertEqual(progress[-1], 1.0)

    def test_validation_threshold_uses_both_classes(self):
        threshold, validation_f1 = select_validation_threshold(
            [0, 0, 1, 1],
            [0.05, 0.10, 0.90, 0.95],
        )
        self.assertAlmostEqual(threshold, 0.90)
        self.assertEqual(validation_f1, 1.0)

    def test_validation_threshold_respects_false_positive_budget(self):
        threshold, validation_f1 = select_validation_threshold(
            [0, 0, 0, 0, 1, 1],
            [0.10, 0.20, 0.30, 0.40, 0.25, 0.35],
            max_false_positive_rate=0.25,
        )
        self.assertAlmostEqual(threshold, 0.35)
        self.assertAlmostEqual(validation_f1, 0.5)

    def test_validation_threshold_uses_budget_when_recall_is_tied(self):
        threshold, validation_f1 = select_validation_threshold(
            [0, 0, 0, 0, 1, 1],
            [0.10, 0.20, 0.30, 0.40, 0.25, 0.35],
            max_false_positive_rate=0.50,
        )
        self.assertAlmostEqual(threshold, 0.25)
        self.assertAlmostEqual(validation_f1, 2 / 3)

    def test_checkpoint_round_trip_preserves_scores(self):
        errors = reconstruction_errors(self.model, self.validation)
        threshold = float(errors.mean(axis=1).median())
        expected = predict_autoencoder(self.model, self.validation, threshold=threshold)
        with tempfile.TemporaryDirectory() as directory:
            checkpoint = Path(directory) / "autoencoder.pt"
            save_autoencoder_checkpoint(self.model, checkpoint)
            restored = load_autoencoder_checkpoint(checkpoint)
            actual = predict_autoencoder(restored, self.validation, threshold=threshold)
        np.testing.assert_allclose(
            expected["anomaly_score"].to_numpy(),
            actual["anomaly_score"].to_numpy(),
            rtol=1e-6,
            atol=1e-7,
        )

    def test_invalid_feature_schema_and_missing_threshold_are_rejected(self):
        with self.assertRaises(ValueError):
            reconstruction_errors(self.model, self.validation.drop(columns=["feature_0"]))
        with self.assertRaises(ValueError):
            predict_autoencoder(self.model, self.validation)


if __name__ == "__main__":
    unittest.main()
