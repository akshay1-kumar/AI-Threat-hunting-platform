import unittest

import numpy as np
import pandas as pd

from src.anomaly_detector import predict_anomalies, train_detector


class AnomalyDetectorBatchingTests(unittest.TestCase):
    def test_batched_scoring_matches_isolation_forest_reference(self):
        rng = np.random.default_rng(31)
        features = pd.DataFrame(
            rng.normal(size=(43, 5)),
            columns=[f"feature_{index}" for index in range(5)],
            index=np.arange(100, 143),
        )
        model = train_detector(features.iloc[:30], n_estimators=24, random_state=13)
        progress = []

        actual = predict_anomalies(
            model,
            features,
            batch_size=11,
            progress_callback=progress.append,
        )

        expected_scores = -model.decision_function(features)
        expected_predictions = model.predict(features)
        np.testing.assert_allclose(actual["anomaly_score"], expected_scores)
        np.testing.assert_array_equal(actual["prediction"], expected_predictions)
        self.assertEqual(actual.index.tolist(), features.index.tolist())
        self.assertEqual(progress, [11 / 43, 22 / 43, 33 / 43, 1.0])


if __name__ == "__main__":
    unittest.main()
