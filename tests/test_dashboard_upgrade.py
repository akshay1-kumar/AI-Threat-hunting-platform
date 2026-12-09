"""Phase 8 tests: navigation, Security Overview, colours, timestamps, CTI statistics."""

import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from streamlit.testing.v1 import AppTest

from src.soc_visualizations import SEVERITY_COLORS, build_geospatial_threats
from src.threat_intelligence.service import summarize_history
from src.timestamps import infer_dayfirst, parse_timestamps
from tests.fixtures import HUNT_TABS, open_hunt_tab
from tests.test_soc_dashboard_app import make_smoke_dataset

ROOT = Path(__file__).resolve().parents[1]
APP_PATH = str(ROOT / "dashboard" / "app.py")
# Internal page values (stable: other pages navigate by them) and the labels
# the sidebar shows for them, in sidebar order.
PAGES = [
    "Security Overview", "Threat Dashboard", "Security Events", "Network Analysis", "Anomaly Detection",
    "Investigate Threats & Remedies", "Incident Management", "Threat Intelligence", "MITRE ATT&CK",
    "MITRE D3FEND", "Model Performance", "Reports & Analytics",
]
PAGE_LABELS = [
    "Overview", "Threat Hunting", "Security Events", "Network Analysis", "Anomaly Detection",
    "Investigations", "Incidents", "Threat Intelligence", "MITRE ATT&CK", "MITRE D3FEND",
    "Detection Models", "Reports",
]


class NavigationTests(unittest.TestCase):
    def test_every_page_renders_without_upload_and_results_tabs_follow_detection(self):
        app = AppTest.from_file(APP_PATH, default_timeout=120).run()
        self.assertEqual(app.radio(key="app_page").options, PAGE_LABELS)
        self.assertEqual(app.radio(key="app_page").value, "Threat Dashboard")
        for page in PAGES:
            app.radio(key="app_page").set_value(page).run()
            self.assertEqual([str(e.value) for e in app.exception], [], page)
            # No results exist before an upload, so no results tabs either.
            self.assertNotEqual([tab.label for tab in app.tabs][:len(HUNT_TABS)], HUNT_TABS, page)

        app.radio(key="app_page").set_value("Threat Dashboard").run()
        frame = make_smoke_dataset(200)
        app.file_uploader[0].set_value(("n.csv", frame.to_csv(index=False).encode(), "text/csv")).run()
        next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
        self.assertEqual([tab.label for tab in app.tabs], HUNT_TABS)
        open_hunt_tab(app, "Network")
        self.assertIn("Global Threat Map", [s.value for s in app.subheader])  # smoke data has coordinates
        app.radio(key="app_page").set_value("Security Overview").run()
        self.assertEqual([str(e.value) for e in app.exception], [])
        # The dataset stays loaded on other pages (uploader moves to the sidebar).
        self.assertIn("uploaded_dataset", app.session_state)

    def test_overview_after_detection(self):
        frame = make_smoke_dataset(200).drop(columns=["Attack Type"])
        frame["Label"] = np.where(np.arange(len(frame)) % 2, "BENIGN", "SSH-Bruteforce")
        app = AppTest.from_file(APP_PATH, default_timeout=120).run()
        app.file_uploader[0].set_value(("o.csv", frame.to_csv(index=False).encode(), "text/csv")).run()
        next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
        app.radio(key="app_page").set_value("Security Overview").run()

        self.assertEqual([str(e.value) for e in app.exception], [])
        metrics = {m.label: m.value for m in app.metric}
        self.assertEqual(metrics["Records analysed"], "200")
        self.assertEqual(metrics["Held-out accuracy"], "Not measured")
        self.assertEqual(metrics["ATT&CK techniques"], "1")
        self.assertGreaterEqual(len(app.get("plotly_chart")), 3)
        coverage = next(d.value for d in app.dataframe if "enables" in d.value.columns)
        status = dict(zip(coverage["field"], coverage["status"]))
        self.assertEqual(status["Source and destination IP"], "Available")
        self.assertEqual(status["Latitude / longitude"], "Available")

        next(b for b in app.button if b.key == "overview_link_MITRE ATT&CK").click().run()
        self.assertEqual(app.radio(key="app_page").value, "MITRE ATT&CK")


class ConsistencyTests(unittest.TestCase):
    def test_critical_is_red_everywhere(self):
        # Palette from the UI brief; Python charts, the design system CSS and
        # the React control room must agree.
        expected = {"Critical": "#FF405B", "High": "#FF9F43", "Medium": "#FACC15", "Low": "#22D3A6"}
        react_css = (ROOT / "dashboard/components/soc_control_room/src/styles.css").read_text(encoding="utf-8").lower()
        design_css = (ROOT / "dashboard/design_system.css").read_text(encoding="utf-8").lower()
        for severity, colour in expected.items():
            self.assertEqual(SEVERITY_COLORS[severity], colour)
            self.assertIn(colour.lower(), design_css)
        for severity in ("Critical", "High", "Medium", "Low"):
            self.assertIn(expected[severity].lower(), react_css)

    def test_day_first_decision_is_shared_across_subsets(self):
        column = pd.Series(["02/03/2018 10:00:00"] * 5 + ["14/03/2018 09:00:00"])
        self.assertTrue(infer_dayfirst(column))
        subset = parse_timestamps(column.iloc[:5], dayfirst=infer_dayfirst(column))
        self.assertEqual((subset.iloc[0].day, subset.iloc[0].month), (2, 3))

    def test_map_time_window_uses_consistent_dates(self):
        dataset = pd.DataFrame({
            "Timestamp": ["02/03/2018 10:00:00", "14/03/2018 09:30:00", "14/03/2018 10:00:00"],
            "lat": [1.0, 2.0, 3.0], "lon": [1.0, 2.0, 3.0],
        })
        results = pd.DataFrame({"prediction": -1, "severity": "High", "anomaly_score": 1.0}, index=dataset.index)
        data = build_geospatial_threats(dataset, results, time_range="Last 1 hour in file")
        # 02/03 is 2 March, twelve days earlier: only the two 14 March events remain.
        self.assertEqual(data["filtered_event_count"], 2)


class IntelStatisticsTests(unittest.TestCase):
    def test_latest_answer_per_provider_and_aggregate_rule(self):
        rows = [  # newest first, as returned by ThreatIntelStore.history()
            {"indicator": "1.1.1.1", "provider": "AbuseIPDB", "verdict": "not_flagged"},
            {"indicator": "1.1.1.1", "provider": "AbuseIPDB", "verdict": "malicious"},
            {"indicator": "1.1.1.1", "provider": "VirusTotal", "verdict": "unknown"},
            {"indicator": "2.2.2.2", "provider": "OTX", "verdict": "suspicious"},
            {"indicator": "3.3.3.3", "provider": "OTX", "verdict": "error"},
        ]
        self.assertEqual(summarize_history(rows), {"not_flagged": 1, "suspicious": 1, "unknown": 1})


if __name__ == "__main__":
    unittest.main()
