import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from streamlit.testing.v1 import AppTest

from tests.fixtures import open_hunt_tab, visit_hunt_tabs


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def make_smoke_dataset(rows=120):
    """Create disposable traffic telemetry for the Streamlit interaction test."""
    rng = np.random.default_rng(8)
    positions = np.arange(rows)
    labels = np.where(positions % 2, "BENIGN", "DDoS")
    return pd.DataFrame(
        {
            "flow_duration": rng.integers(1, 20_000, rows),
            "total_fwd_packets": rng.integers(1, 100, rows),
            "total_bwd_packets": rng.integers(1, 80, rows),
            "flow_bytes_s": rng.random(rows) * 10_000,
            "flow_packets_s": rng.random(rows) * 100,
            "fwd_packet_length_mean": rng.random(rows) * 1_500,
            "bwd_packet_length_mean": rng.random(rows) * 1_500,
            "flow_iat_mean": rng.random(rows) * 100,
            "protocol": rng.choice([6, 17], rows),
            "Timestamp": pd.date_range("2026-11-22", periods=rows, freq="min").astype(str),
            "Source IP": [f"192.0.2.{index % 254 + 1}" for index in positions],
            "Destination IP": [f"198.51.100.{index % 254 + 1}" for index in positions],
            "src_lat": np.where(positions % 2, 37.77, 40.71),
            "src_lon": np.where(positions % 2, -122.42, -74.0),
            "dst_lat": np.where(positions % 2, 47.61, 51.50),
            "dst_lon": np.where(positions % 2, -122.33, -0.12),
            "Attack Type": labels,
            "Label": labels,
        }
    )


class SocDashboardAppTests(unittest.TestCase):
    def test_no_empty_charts_or_map_before_upload(self):
        # Dynamic dashboard: nothing is drawn until a dataset supports it.
        app_path = PROJECT_ROOT / "dashboard" / "app.py"
        app = AppTest.from_file(str(app_path)).run(timeout=30)

        self.assertFalse([str(error.value) for error in app.exception])
        self.assertEqual(len(app.get("plotly_chart")), 0)
        self.assertFalse(any("Global threat map" in item.value for item in app.subheader))
        self.assertTrue(any("Upload a CSV dataset to begin" in item.value for item in app.info))

    def test_upload_detection_alert_acknowledgement_and_investigation(self):
        app_path = PROJECT_ROOT / "dashboard" / "app.py"
        app = AppTest.from_file(str(app_path)).run(timeout=30)
        frame = make_smoke_dataset()

        app.file_uploader[0].set_value(
            ("soc-smoke.csv", frame.to_csv(index=False).encode("utf-8"), "text/csv")
        ).run(timeout=30)
        next(button for button in app.button if "Start Threat Detection" in button.label).click().run(timeout=60)

        self.assertFalse([str(error.value) for error in app.exception])
        # Results are split across tabs that render only when open.
        charts = {}
        for tab, view in visit_hunt_tabs(app):
            self.assertFalse([str(error.value) for error in view.exception], tab)
            charts[tab] = len(view.get("plotly_chart"))
        self.assertGreaterEqual(sum(charts.values()), 7, charts)
        self.assertGreaterEqual(charts["Overview"], 3, charts)
        open_hunt_tab(app, "Events")

        next(button for button in app.button if button.label == "Acknowledge").click().run(timeout=30)
        self.assertFalse([str(error.value) for error in app.exception])
        self.assertTrue(app.session_state.get("soc_acknowledged_alert_ids"))

        next(button for button in app.button if button.label == "Investigate").click().run(timeout=30)
        self.assertFalse([str(error.value) for error in app.exception])
        self.assertEqual(app.radio[0].value, "Investigate Threats & Remedies")
        self.assertIsNotNone(app.session_state.get("investigation_anomaly_record"))


if __name__ == "__main__":
    unittest.main()
