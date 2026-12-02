"""Phase 6 tests: confidence indicator, agreement comparison, saved runs, defaults."""

import json
import os
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from streamlit.testing.v1 import AppTest

from src.anomaly_detector import predict_anomalies, train_detector
from src.model_comparison import (
    MODEL_NAMES,
    compare_detectors_agreement,
    reference_percentiles,
    signal_strength,
)
from src.run_registry import (
    dashboard_settings,
    list_runs,
    load_run_autoencoder,
    load_run_config,
    save_run,
)
from src.torch_autoencoder import train_autoencoder
from tests.test_soc_dashboard_app import make_smoke_dataset


APP_PATH = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def traffic(rows=400, seed=3):
    rng = np.random.default_rng(seed)
    frame = pd.DataFrame(rng.normal(size=(rows, 5)), columns=[f"f{i}" for i in range(5)])
    frame.iloc[:10] += 8  # a few clear outliers
    return frame


class ConfidenceIndicatorTests(unittest.TestCase):
    def test_reference_percentile_and_bands(self):
        reference = np.arange(1, 1001, dtype=float)
        values = reference_percentiles([0, 500, 990, 1000, 5000], reference)
        np.testing.assert_allclose(values, [0.0, 50.0, 99.0, 100.0, 100.0])
        self.assertEqual(signal_strength(100.0), "Very strong")
        self.assertEqual(signal_strength(99.5), "Strong")
        self.assertEqual(signal_strength(96.0), "Moderate")
        self.assertEqual(signal_strength(50.0), "Weak")
        self.assertEqual(signal_strength(float("nan")), "Not available")
        self.assertTrue(np.isnan(reference_percentiles([1.0], [])).all())


class AgreementTests(unittest.TestCase):
    def test_counts_are_consistent_and_deterministic(self):
        features = traffic()
        first = compare_detectors_agreement(features, features, autoencoder_max_epochs=5)
        second = compare_detectors_agreement(features, features, autoencoder_max_epochs=5)
        self.assertTrue(first["available"])
        self.assertEqual(first, second)
        self.assertEqual(
            first["both_flagged"] + first["only_isolation_forest"], first["flagged"][MODEL_NAMES[0]]
        )
        self.assertEqual(
            first["both_flagged"] + first["only_autoencoder"], first["flagged"][MODEL_NAMES[1]]
        )
        self.assertTrue(0.0 <= first["jaccard"] <= 1.0)
        self.assertGreaterEqual(first["top_k_overlap"], 1)  # injected outliers rank high for both
        self.assertNotIn("accuracy", json.dumps(first))


class RunRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.runs = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_save_list_load_and_settings(self):
        features = traffic(120)
        model = train_autoencoder(features.iloc[:100], features.iloc[100:], max_epochs=2)
        model.threshold = 0.5
        run_id = save_run(
            {"model": "PyTorch Deep Autoencoder",
             "dashboard_settings": {"detection_model_choice": "PyTorch Deep Autoencoder",
                                    "torch_detection_epochs": 2, "unexpected": 1}},
            autoencoder=model, runs_dir=self.runs,
        )
        config = load_run_config(run_id, runs_dir=self.runs)
        self.assertIn("torch", config["environment"])
        self.assertEqual([run["run_id"] for run in list_runs(runs_dir=self.runs)], [run_id])
        self.assertEqual(dashboard_settings(config), {
            "detection_model_choice": "PyTorch Deep Autoencoder", "torch_detection_epochs": 2,
        })
        restored = load_run_autoencoder(run_id, runs_dir=self.runs)
        self.assertEqual(restored.threshold, 0.5)
        self.assertFalse(list(self.runs.rglob("*.pkl")) + list(self.runs.rglob("*.joblib")))

        again = save_run({"model": "PyTorch Deep Autoencoder"}, runs_dir=self.runs)
        self.assertNotEqual(again, run_id)

    def test_path_traversal_is_rejected(self):
        for bad in ("../secrets", "..\\x", "20260101T000000Z-../../etc", ""):
            with self.assertRaises(ValueError):
                load_run_config(bad, runs_dir=self.runs)


class DashboardBehaviourTests(unittest.TestCase):
    def test_default_isolation_forest_results_are_unchanged(self):
        app = AppTest.from_file(APP_PATH, default_timeout=120).run()
        frame = make_smoke_dataset(200)
        app.file_uploader[0].set_value(("d.csv", frame.to_csv(index=False).encode(), "text/csv")).run()
        self.assertEqual(app.select_slider(key="if_contamination").value, 0.10)
        next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
        self.assertEqual([str(error.value) for error in app.exception], [])

        results = app.session_state["detection_results"]
        reference = app.session_state["benign_reference"]
        features = app.session_state["detection_features"]
        expected = predict_anomalies(
            train_detector(reference, contamination=0.10, random_state=42, n_estimators=100),
            features,
        )
        pd.testing.assert_series_equal(
            results["anomaly_score"].sort_index(), expected["anomaly_score"].sort_index(),
            check_names=False,
        )
        self.assertIn("signal_strength", results.columns)
        run_id = app.session_state["detection_info"]["run_id"]
        self.assertTrue(run_id.endswith("isolation-forest"))
        self.assertTrue((Path(os.environ["MODEL_RUNS_DIR"]) / run_id / "config.json").is_file())
        project_runs = Path(__file__).resolve().parents[1] / "models" / "runs" / run_id
        self.assertFalse(project_runs.exists())

    def test_model_performance_page_applies_saved_run(self):
        app = AppTest.from_file(APP_PATH, default_timeout=120).run()
        app.radio(key="app_page").set_value("Model Performance").run()
        self.assertEqual([str(error.value) for error in app.exception], [])

        app.radio(key="app_page").set_value("Threat Dashboard").run()
        frame = make_smoke_dataset(200)
        app.file_uploader[0].set_value(("d.csv", frame.to_csv(index=False).encode(), "text/csv")).run()
        app.select_slider(key="if_contamination").set_value(0.05).run()
        next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
        first = app.session_state["detection_results"]["anomaly_score"].sort_index()
        run_id = app.session_state["detection_info"]["run_id"]

        app.select_slider(key="if_contamination").set_value(0.20).run()
        app.radio(key="app_page").set_value("Model Performance").run()
        app.selectbox(key="model_saved_run").set_value(run_id).run()
        next(b for b in app.button if b.key == "apply_run_config").click().run()
        self.assertEqual(app.radio(key="app_page").value, "Threat Dashboard")
        self.assertEqual(app.select_slider(key="if_contamination").value, 0.05)
        next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
        second = app.session_state["detection_results"]["anomaly_score"].sort_index()
        pd.testing.assert_series_equal(first, second)
        self.assertEqual([str(error.value) for error in app.exception], [])


if __name__ == "__main__":
    unittest.main()
