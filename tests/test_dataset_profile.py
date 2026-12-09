"""Capability profile and dynamic dashboard: each CSV shows only what its data supports.

The frames below are synthetic test inputs built for these checks; they are
never shown by the application.
"""

import importlib.util
import io
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from streamlit.testing.v1 import AppTest

from src.data_loader import load_csv
from src.dataset_profile import MIN_ML_FEATURES, build_profile
from src.evaluator import detect_label_column
from tests.fixtures import open_hunt_tab, visit_hunt_tabs

ROOT = Path(__file__).resolve().parents[1]
APP_PATH = str(ROOT / "dashboard" / "app.py")
RNG = np.random.default_rng(7)


def numeric_features(rows):
    return {
        "flow_duration": RNG.integers(1, 20_000, rows),
        "total_fwd_packets": RNG.integers(1, 100, rows),
        "total_bwd_packets": RNG.integers(1, 80, rows),
        "fwd_packet_length_mean": RNG.random(rows) * 1_500,
        "flow_iat_mean": RNG.random(rows) * 100,
    }


def network_frame(rows=300):
    """Scenario 1: source/destination IPs, ports, protocol, bytes, packets; no coordinates."""
    positions = np.arange(rows)
    return pd.DataFrame({
        **numeric_features(rows),
        "src_ip": [f"192.0.2.{i % 250 + 1}" for i in positions],
        "dst_ip": [f"198.51.100.{i % 40 + 1}" for i in positions],
        "dst_port": RNG.choice([22, 80, 443, 3389], rows),
        "protocol": RNG.choice([6, 17], rows),
        "bytes": RNG.integers(40, 9_000, rows),
        "Timestamp": pd.date_range("2026-11-22", periods=rows, freq="min").astype(str),
    })


def geo_frame(rows=300):
    """Scenario 2: valid coordinates, timestamps and an attack category."""
    positions = np.arange(rows)
    return pd.DataFrame({
        **numeric_features(rows),
        "latitude": np.where(positions % 2, 37.77, 51.50),
        "longitude": np.where(positions % 2, -122.42, -0.12),
        "event_time": pd.date_range("2026-11-22", periods=rows, freq="min").astype(str),
        "attack_category": np.where(positions % 3, "Normal", "DoS"),
    })


def numeric_only_frame(rows=300):
    """Scenario 6 (and 3, 5): numeric traffic features only."""
    return pd.DataFrame(numeric_features(rows))


def profile_of(frame):
    return build_profile(frame, label_column=detect_label_column(frame))


class CapabilityProfileTests(unittest.TestCase):
    def test_1_network_dataset_supports_network_and_endpoint_analysis(self):
        profile = profile_of(network_frame())
        for capability in ("has_source_ip", "has_destination_ip", "has_destination_port", "has_protocol",
                           "has_network_metrics", "supports_network_analysis",
                           "supports_source_destination_analysis", "supports_anomaly_detection"):
            self.assertTrue(profile.supports(capability), capability)
        self.assertEqual(profile.column("source_ip"), "src_ip")
        self.assertFalse(profile.supports("supports_geographical_analysis"))

    def test_2_valid_coordinates_enable_the_map(self):
        profile = profile_of(geo_frame())
        self.assertTrue(profile.supports("supports_geographical_analysis"))
        self.assertEqual(profile.coordinate_pairs, [("latitude", "longitude")])
        self.assertTrue(profile.supports("supports_timeline_analysis"))
        self.assertTrue(profile.supports("supports_attack_distribution"))

    def test_3_no_geographic_information_means_no_map_with_a_reason(self):
        profile = profile_of(network_frame())
        self.assertFalse(profile.supports("has_coordinates"))
        self.assertIn("latitude and longitude", profile.reason("supports_geographical_analysis"))

    def test_4_and_5_timeline_follows_valid_timestamps(self):
        self.assertTrue(profile_of(network_frame()).supports("supports_timeline_analysis"))
        without = profile_of(numeric_only_frame())
        self.assertFalse(without.supports("supports_timeline_analysis"))
        self.assertTrue(without.reason("supports_timeline_analysis"))

    def test_6_numeric_features_support_anomaly_detection(self):
        profile = profile_of(numeric_only_frame())
        self.assertTrue(profile.supports("supports_anomaly_detection"))
        self.assertEqual(len(profile.ml_feature_columns), 5)
        for capability in ("supports_geographical_analysis", "supports_timeline_analysis",
                           "supports_source_destination_analysis", "supports_attack_distribution"):
            self.assertFalse(profile.supports(capability), capability)

    def test_7_attack_labels(self):
        frame = numeric_only_frame()
        frame["Label"] = np.where(np.arange(len(frame)) % 2, "BENIGN", "PortScan")
        profile = profile_of(frame)
        self.assertTrue(profile.supports("has_attack_labels"))
        # A label naming the attack doubles as the attack category...
        self.assertEqual(profile.column("attack_type"), "Label")
        # ...but a binary label alone cannot identify the attack type.
        frame["Label"] = np.where(np.arange(len(frame)) % 2, "BENIGN", "ATTACK")
        binary = profile_of(frame)
        self.assertTrue(binary.supports("has_attack_labels"))
        self.assertFalse(binary.supports("supports_attack_distribution"))

    def test_8_missing_values_are_counted_and_sparse_fields_rejected(self):
        frame = network_frame()
        frame.loc[frame.index[: int(len(frame) * 0.7)], "src_ip"] = None
        frame.loc[frame.index[::2], "bytes"] = np.nan
        profile = profile_of(frame)
        self.assertFalse(profile.supports("has_source_ip"))
        self.assertIn("filled", profile.fields["source_ip"].reason)
        self.assertGreater(profile.missing_cells, 0)
        self.assertIn("src_ip", profile.columns_with_excessive_missing)
        self.assertTrue(any("more than" in warning for warning in profile.warnings))

    def test_9_malformed_or_placeholder_coordinates_never_enable_the_map(self):
        out_of_range = geo_frame()
        out_of_range["latitude"] = 200.0
        text = geo_frame()
        text["longitude"] = "not a number"
        zeros = geo_frame()
        zeros[["latitude", "longitude"]] = 0.0
        partner_missing = geo_frame().drop(columns=["longitude"])
        for name, frame in (("out of range", out_of_range), ("text", text), ("0,0", zeros),
                            ("no partner", partner_missing)):
            profile = profile_of(frame)
            self.assertFalse(profile.supports("supports_geographical_analysis"), name)
            self.assertIn("Geographical analysis unavailable", profile.reason("supports_geographical_analysis"))

    def test_10_insufficient_ml_features(self):
        frame = pd.DataFrame({"only_feature": RNG.random(50), "note": ["x"] * 50})
        profile = profile_of(frame)
        self.assertFalse(profile.supports("supports_anomaly_detection"))
        self.assertIn(str(MIN_ML_FEATURES), profile.reason("supports_anomaly_detection"))

    def test_11_empty_and_unreadable_csv_are_rejected_with_a_message(self):
        for payload in (b"", b"a,b\n", b"\n\n"):
            with self.assertRaises(ValueError):
                load_csv(io.BytesIO(payload))

    def test_12_large_csv_profiles_on_a_sample(self):
        rows = 250_000
        frame = pd.DataFrame({
            **{f"f{i}": RNG.random(rows) for i in range(6)},
            "Source IP": [f"10.0.{i % 200}.{i % 250}" for i in range(rows)],
            "Timestamp": pd.date_range("2026-01-01", periods=rows, freq="s").astype(str),
        })
        profile = profile_of(frame)
        self.assertEqual(profile.rows, rows)
        self.assertTrue(profile.supports("has_source_ip"))
        self.assertTrue(profile.supports("supports_timeline_analysis"))

    def test_names_alone_never_classify_a_column(self):
        frame = numeric_only_frame()
        frame["src_ip"] = "host-a.example"          # a hostname, not an IP address
        frame["time"] = RNG.integers(0, 10, len(frame))  # a counter, not a time
        frame["dst_port"] = 70_000                   # outside 0-65535
        profile = profile_of(frame)
        self.assertFalse(profile.supports("has_source_ip"))
        self.assertFalse(profile.supports("has_timestamp"))
        self.assertFalse(profile.supports("has_destination_port"))

    def test_aliases_are_configurable(self):
        frame = numeric_only_frame()
        frame["origin_host_addr"] = "203.0.113.9"
        self.assertFalse(profile_of(frame).supports("has_source_ip"))
        custom = build_profile(frame, aliases={"source_ip": ("origin host addr",)})
        self.assertTrue(custom.supports("has_source_ip"))


def upload(app, frame, name):
    app.file_uploader[0].set_value((name, frame.to_csv(index=False).encode(), "text/csv")).run()
    return app


def detect(app):
    next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
    return app


def subheaders(app):
    return [item.value for item in app.subheader]


def markdown_text(app):
    return [item.value for item in app.markdown]


class DynamicDashboardTests(unittest.TestCase):
    def new_app(self):
        return AppTest.from_file(APP_PATH, default_timeout=180).run()

    def assert_clean(self, app):
        self.assertEqual([str(e.value) for e in app.exception], [])

    def test_network_dataset_shows_endpoint_charts_but_no_map(self):
        app = detect(upload(self.new_app(), network_frame(), "network.csv"))
        self.assert_clean(app)
        self.assertIn("#### Flagged activity over time · uploaded file", markdown_text(app))
        open_hunt_tab(app, "Network")
        self.assert_clean(app)
        self.assertNotIn("Global Threat Map", subheaders(app))
        self.assertIn("#### Most frequent source IPs among flagged records", markdown_text(app))
        self.assertIn("Suspicious communication paths", subheaders(app))

    def test_geo_dataset_shows_map_timeline_and_attack_distribution(self):
        app = detect(upload(self.new_app(), geo_frame(), "geo.csv"))
        self.assert_clean(app)
        self.assertIn("#### Flagged activity over time · uploaded file", markdown_text(app))
        self.assertIn("#### Attack types among flagged records", markdown_text(app))
        open_hunt_tab(app, "Network")
        self.assertIn("Global Threat Map", subheaders(app))

    def test_numeric_only_dataset_shows_no_unsupported_sections(self):
        app = detect(upload(self.new_app(), numeric_only_frame(), "numeric.csv"))
        self.assert_clean(app)
        supported_caption = [c.value for c in app.caption]
        for tab, view in visit_hunt_tabs(app):
            self.assert_clean(view)
            text = markdown_text(view)
            for hidden in ("Global Threat Map", "Suspicious communication paths", "Protocol distribution"):
                self.assertNotIn(hidden, subheaders(view), tab)
            self.assertNotIn("#### Flagged activity over time · uploaded file", text, tab)
            self.assertNotIn("#### Most frequent source IPs among flagged records", text, tab)
            self.assertFalse(any("Attack types among" in item for item in text), tab)
        self.assertTrue(supported_caption)
        supported = next(c.value for c in app.caption if c.value.startswith("Supported for this file:"))
        self.assertIn("Anomaly detection", supported)
        for hidden in ("Geographical map", "Timeline", "Source / destination", "Attack distribution"):
            self.assertNotIn(hidden, supported)

    def test_insufficient_features_hide_detection(self):
        frame = pd.DataFrame({"only_feature": RNG.random(80), "comment": ["x"] * 80})
        app = upload(self.new_app(), frame, "thin.csv")
        self.assert_clean(app)
        self.assertTrue(any("usable numeric feature" in w.value for w in app.warning))
        self.assertFalse(any("Start Threat Detection" in b.label for b in app.button))

    def test_empty_csv_shows_a_message_not_a_traceback(self):
        app = self.new_app()
        app.file_uploader[0].set_value(("empty.csv", b"", "text/csv")).run()
        self.assert_clean(app)
        self.assertTrue(any("Unable to load dataset" in e.value for e in app.error))
        self.assertFalse(any("Traceback" in e.value for e in app.error))

    def test_switching_datasets_leaves_no_stale_results(self):
        app = open_hunt_tab(detect(upload(self.new_app(), geo_frame(), "first.csv")), "Network")
        self.assertIn("Global Threat Map", subheaders(app))
        app.selectbox(key="map_severity_filter").set_value("High").run()
        first_results = app.session_state["detection_results"]

        upload(app, numeric_only_frame(120), "second.csv")
        self.assert_clean(app)
        self.assertNotIn("detection_results", app.session_state)
        self.assertNotIn("map_severity_filter", app.session_state)
        self.assertNotIn("Global Threat Map", subheaders(app))
        # The Network Analysis route now explains that detection has not run.
        self.assertTrue(any("Detection not run" in h.value for h in app.html))
        app.radio(key="app_page").set_value("Threat Dashboard").run()
        self.assertTrue(any("Click Start Threat Detection" in i.value for i in app.info))
        self.assertEqual(app.session_state["dataset_profile"].rows, 120)

        detect(app)
        self.assertEqual(len(app.session_state["detection_results"]), 120)
        self.assertNotEqual(len(first_results), len(app.session_state["detection_results"]))


class RemovedFeatureTests(unittest.TestCase):
    def test_no_ai_agent_remains(self):
        self.assertIsNone(importlib.util.find_spec("src.genai"))
        self.assertFalse((ROOT / "dashboard" / "views" / "ai_analyst.py").exists())
        for path in [ROOT / "dashboard" / "app.py", *(ROOT / "dashboard" / "views").glob("*.py"),
                     ROOT / "requirements.txt", ROOT / "README.md"]:
            text = path.read_text(encoding="utf-8").lower()
            for term in ("ai security analyst", "ollama", "groq", "src.genai"):
                self.assertNotIn(term, text, f"{term} in {path.name}")

    def test_no_terminal_style_interface(self):
        app = detect(upload(AppTest.from_file(APP_PATH, default_timeout=180).run(), network_frame(), "n.csv"))
        for tab, view in visit_hunt_tabs(app):
            self.assertEqual(len(view.get("code")), 0, tab)
            self.assertEqual(len(view.get("exception")), 0, tab)
        config = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")
        self.assertIn('showErrorDetails = "none"', config)


if __name__ == "__main__":
    unittest.main()
