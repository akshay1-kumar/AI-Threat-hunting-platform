"""Regression tests for data-pipeline bugs (no external datasets required)."""

import unittest

import numpy as np
import pandas as pd

from src.evaluator import evaluate_model, evaluate_supervised_model
from src.anomaly_detector import predict_anomalies, train_detector
from src.feature_selector import is_excluded_column, select_features
from src.soc_visualizations import build_geospatial_threats


def noise_frame_with_label_copy(rows=600, seed=0):
    """Pure-noise traffic features plus a numeric second copy of the label."""
    rng = np.random.default_rng(seed)
    y = rng.integers(0, 2, rows)
    return pd.DataFrame(
        {
            "f1": rng.normal(size=rows),
            "f2": rng.normal(size=rows),
            "f3": rng.normal(size=rows),
            "Label": np.where(y == 1, "DDoS", "BENIGN"),
            "Traffic Type": y,
        }
    )


class FeatureSelectionKeywordTests(unittest.TestCase):
    def test_idle_timing_features_are_not_treated_as_identifiers(self):
        # CIC-IDS2017/2018 "Idle *" columns matched the "id" substring.
        frame = pd.DataFrame({
            "Idle Mean": [1.0, 2.0, 3.0, 4.0],
            "Idle Max": [2.0, 3.0, 9.0, 1.0],
            "is_sm_ips_ports": [0, 1, 0, 1],
            "Flow ID": ["a", "b", "c", "d"],
        })
        features, report = select_features(frame)
        self.assertEqual(list(features.columns), ["Idle Mean", "Idle Max", "is_sm_ips_ports"])
        self.assertIn("Flow ID", report["excluded_features"])

    def test_identifier_and_label_columns_remain_excluded(self):
        for name in ("id", "Flow ID", "flow_id", "Src IP", "dstip", "srcip",
                     "Timestamp", "Label", "attack_cat", "session_id"):
            self.assertTrue(is_excluded_column(name), name)
        for name in ("Idle Std", "Dst Port", "Protocol", "sinpkt", "Init Fwd Win Byts"):
            self.assertFalse(is_excluded_column(name), name)


class LabelLeakageTests(unittest.TestCase):
    def test_supervised_accuracy_is_not_inflated_by_secondary_label_column(self):
        frame = noise_frame_with_label_copy()
        result = evaluate_supervised_model(frame, n_estimators=50)
        self.assertTrue(result["available"], result.get("reason"))
        self.assertNotIn("Traffic Type", result["selected_features"])
        # Features are pure noise: held-out accuracy must stay near chance.
        self.assertLess(result["metrics"]["accuracy"], 0.70)

    def test_isolation_forest_evaluation_excludes_secondary_label_column(self):
        frame = noise_frame_with_label_copy()
        result = evaluate_model(
            frame,
            train_detector=train_detector,
            predict_anomalies=predict_anomalies,
        )
        self.assertTrue(result["available"], result.get("reason"))
        self.assertNotIn("Traffic Type", result["selected_features"])


class GeospatialFilterTests(unittest.TestCase):
    def test_attack_type_filter_matches_labels_with_surrounding_spaces(self):
        rows = 20
        dataset = pd.DataFrame({
            "Attack Type": np.where(np.arange(rows) % 2, " DoS", "Bot "),
            "src_lat": 40.7, "src_lon": -74.0,
        })
        results = pd.DataFrame(
            {"prediction": -1, "severity": "High", "anomaly_score": 1.0},
            index=dataset.index,
        )
        # The dashboard builds its options from stripped values.
        map_data = build_geospatial_threats(
            dataset, results, attack_type_column="Attack Type", attack_type_filter="Bot"
        )
        self.assertTrue(map_data["available"], map_data.get("reason"))
        self.assertEqual(map_data["filtered_event_count"], rows // 2)
        self.assertEqual(set(map_data["points"]["event_type"]), {"Bot"})


if __name__ == "__main__":
    unittest.main()
