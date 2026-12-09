"""Streamlit AppTest regressions for dashboard bugs found during bug hunting."""

import html
import re
import unittest
from pathlib import Path

import numpy as np
from streamlit.testing.v1 import AppTest

from tests.fixtures import open_hunt_tab
from tests.test_soc_dashboard_app import make_smoke_dataset


APP_PATH = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def run_detection(frame, name="regression.csv", tab="Events"):
    app = AppTest.from_file(APP_PATH, default_timeout=120).run()
    app.file_uploader[0].set_value(
        (name, frame.to_csv(index=False).encode("utf-8"), "text/csv")
    ).run()
    next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
    return open_hunt_tab(app, tab)


def exceptions(app):
    return [str(error.value) for error in app.exception]


def alert_titles(app):
    """Titles of the shared alert items (dashboard/alerts.py) rendered on the page."""
    return [
        html.unescape(title)
        for block in app.html
        for title in re.findall(r'class="ax-item-title" title="[^"]*">([^<]*)</div>', block.value)
    ]


def alert_sources(app):
    """The "src" metadata value of each alert item."""
    return [
        html.unescape(value).strip()
        for block in app.html
        for value in re.findall(r"<span><i>src</i>([^<]*)</span>", block.value)
    ]


def page_text(app):
    return (
        [item.value for item in app.markdown]
        + [item.value for item in app.caption]
        + [item.value for item in app.info]
        + [re.sub(r"<[^>]+>", " ", item.value) for item in app.html]
    )


class DashboardRegressionTests(unittest.TestCase):
    def test_same_feature_on_both_scatter_axes_does_not_crash(self):
        app = run_detection(make_smoke_dataset(120), tab="Network")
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

        self.assertFalse(any("nan" in value.lower() for value in alert_sources(app)))
        self.assertFalse(any(re.search(r"<i>(src|dst)</i> nan<", block.value, re.I) for block in app.html))
        # A column that is 0.5% filled is not accepted as the source IP field.
        self.assertTrue(alert_sources(app))
        self.assertTrue(all(value == "not in this CSV" for value in alert_sources(app)))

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
        app = run_detection(frame, tab="Overview")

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


def labelled_flows(rows=300, separable=True):
    """Benign traffic plus DDoS rows that are either extreme or benign-looking."""
    frame = make_smoke_dataset(rows).drop(columns=["Attack Type"])
    attack = np.arange(rows) % 3 == 0
    frame["Label"] = np.where(attack, "DDoS", "BENIGN")
    if separable:
        for column in ("flow_duration", "total_fwd_packets", "flow_bytes_s"):
            frame.loc[attack, column] = frame.loc[attack, column] * 50 + 10_000
    else:
        benign_median = frame.loc[~attack].median(numeric_only=True)
        for column in benign_median.index:
            frame[column] = frame[column].astype(float)
            frame.loc[attack, column] = benign_median[column]
    return frame


class AlertContextRegressionTests(unittest.TestCase):
    def test_missing_ip_columns_are_explained_once(self):
        frame = labelled_flows().drop(columns=["Source IP", "Destination IP"])
        app = run_detection(frame)

        self.assertEqual(exceptions(app), [])
        self.assertTrue(any("no source or destination IP address columns" in i.value for i in app.info))
        sources = alert_sources(app)
        self.assertTrue(sources)
        self.assertTrue(all(value == "not in this CSV" for value in sources))

    def test_benign_labelled_alerts_are_described_and_attack_filter_works(self):
        app = run_detection(labelled_flows())
        captions = [c.value for c in app.caption]
        self.assertTrue(any(c.startswith("Dataset labels ('Label') on the") and "DDoS" in c for c in captions))

        app.multiselect(key="monitor_severity_filter").set_value(["Critical", "High", "Medium", "Low"]).run()
        titles = [t for t in alert_titles(app) if t in ("DDoS", "BENIGN (dataset label: no attack)")]
        self.assertTrue(titles)
        self.assertNotIn("BENIGN", alert_titles(app))

        app.toggle(key="monitor_attack_only").set_value(True).run()
        titles = [t for t in alert_titles(app) if "DDoS" in t or "BENIGN" in t]
        self.assertTrue(titles)
        self.assertTrue(all(title == "DDoS" for title in titles))

    def test_warning_when_no_flagged_record_carries_an_attack_label(self):
        app = run_detection(labelled_flows(separable=False))
        results = app.session_state["detection_results"]
        frame = app.session_state["uploaded_dataset"]
        flagged_labels = set(frame.loc[results["prediction"] == -1, "Label"])
        if flagged_labels != {"BENIGN"}:
            self.skipTest(f"detector flagged attack rows: {flagged_labels}")
        self.assertTrue(any("None of the flagged records carries an attack label" in w.value
                            for w in app.warning))

    def test_investigation_record_shows_destination_ip(self):
        app = run_detection(labelled_flows())
        next(b for b in app.button if b.label == "Investigate").click().run()

        lines = [m.value for m in app.markdown if m.value.startswith("**Destination IP address:**")]
        self.assertEqual(len(lines), 1)
        self.assertIn("198.51.100.", lines[0])


if __name__ == "__main__":
    unittest.main()
