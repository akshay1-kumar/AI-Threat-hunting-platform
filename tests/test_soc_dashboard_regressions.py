"""Streamlit AppTest regressions for dashboard bugs found during bug hunting."""

import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from streamlit.testing.v1 import AppTest

from tests.test_soc_dashboard_app import make_smoke_dataset


APP_PATH = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def run_detection(frame, name="regression.csv"):
    app = AppTest.from_file(APP_PATH, default_timeout=120).run()
    app.file_uploader[0].set_value(
        (name, frame.to_csv(index=False).encode("utf-8"), "text/csv")
    ).run()
    next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
    return app


def exceptions(app):
    return [str(error.value) for error in app.exception]


def page_text(app):
    return (
        [item.value for item in app.markdown]
        + [item.value for item in app.caption]
        + [item.value for item in app.info]
    )


class DashboardRegressionTests(unittest.TestCase):
    def test_same_feature_on_both_scatter_axes_does_not_crash(self):
        app = run_detection(make_smoke_dataset(120))
        x_feature = app.selectbox(key="anomaly_scatter_x").value
        app.selectbox(key="anomaly_scatter_y").set_value(x_feature).run()

        self.assertEqual(exceptions(app), [])
        self.assertTrue(any("two different features" in text for text in page_text(app)))

    def test_medium_severity_alert_filter_lists_matching_alerts(self):
        app = run_detection(make_smoke_dataset(400))
        app.multiselect(key="monitor_severity_filter").set_value(["Medium"]).run()

        summary = next(m.value for m in app.markdown if "matching alert records" in m.value)
        matching = int(summary.split("**")[1].split()[0].replace(",", ""))
        self.assertGreater(matching, 0)
        action_buttons = [b for b in app.button if b.label in ("Acknowledge", "Unacknowledge")]
        self.assertEqual(len(action_buttons), min(matching, 8))

    def test_missing_alert_fields_are_shown_as_not_provided(self):
        frame = make_smoke_dataset(200)
        # Keep one value so the loader does not drop the columns as all-empty.
        frame["Source IP"] = frame["Source IP"].where(frame.index == 0)
        frame["Destination IP"] = frame["Destination IP"].where(frame.index == 0)
        app = run_detection(frame)
        texts = page_text(app)

        self.assertFalse(any("Source: nan" in text or "Destination: nan" in text for text in texts))
        self.assertTrue(any("Source: Not provided" in text for text in texts))

    def test_numeric_label_column_is_not_used_as_a_model_feature(self):
        frame = make_smoke_dataset(200).drop(columns=["Label", "Attack Type"])
        frame["Type"] = (np.arange(len(frame)) % 2).astype(int)
        app = run_detection(frame)

        self.assertEqual(exceptions(app), [])
        features = app.session_state["cached_selected_features"]
        self.assertNotIn("Type", features.columns)
        excluded = app.session_state["cached_feature_report"]["excluded_features"]
        self.assertIn("Type", excluded)

    def test_two_class_label_with_attack_name_is_used_as_attack_type(self):
        frame = make_smoke_dataset(300).drop(columns=["Attack Type"])
        frame["Label"] = np.where(np.arange(len(frame)) % 3 == 0, "PortScan", "BENIGN")
        app = run_detection(frame)

        texts = page_text(app)
        self.assertFalse(
            any("does not provide a specific attack category" in text for text in texts)
        )
        self.assertTrue(any("Using 'Label' from the uploaded dataset" in text for text in texts))

    def test_xss_label_gets_web_attack_remedy(self):
        frame = make_smoke_dataset(200).drop(columns=["Attack Type"])
        frame["Label"] = np.where(np.arange(len(frame)) % 2, "BENIGN", "Brute Force -XSS")
        app = run_detection(frame)
        app.radio(key="app_page").set_value("Investigate Threats & Remedies").run()
        app.selectbox(key="investigation_severity_filter").set_value("All").run()
        results = app.session_state["detection_results"]
        flagged = results.index[results["prediction"] == -1]
        xss_record = next(
            index for index in flagged if frame.loc[index, "Label"] == "Brute Force -XSS"
        )
        app.selectbox(key="investigation_anomaly_record").set_value(xss_record).run()

        self.assertEqual(exceptions(app), [])
        self.assertTrue(any(m.value == "**Web-attack triage**" for m in app.markdown))

    def test_unlabelled_reference_is_not_called_benign(self):
        frame = make_smoke_dataset(200).drop(columns=["Label", "Attack Type"])
        app = run_detection(frame)
        app.radio(key="app_page").set_value("Investigate Threats & Remedies").run()

        texts = page_text(app)
        self.assertEqual(exceptions(app), [])
        self.assertTrue(any("not confirmed benign" in text for text in texts))
        self.assertFalse(any("benign reference distribution" in text for text in texts))
        why = next(m.value for m in app.markdown if m.value.startswith("**Why the event was flagged:**"))
        self.assertNotIn("benign reference", why)


if __name__ == "__main__":
    unittest.main()
