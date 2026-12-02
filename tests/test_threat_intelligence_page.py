"""AppTest coverage for the Threat Intelligence dashboard page (no network)."""

import os
import unittest
from pathlib import Path
from unittest import mock

import pandas as pd
from streamlit.testing.v1 import AppTest


APP_PATH = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")
KEY_VARS = ("ABUSEIPDB_API_KEY", "VIRUSTOTAL_API_KEY", "OTX_API_KEY")


def open_page(frame=None):
    app = AppTest.from_file(APP_PATH, default_timeout=120).run()
    if frame is not None:
        app.file_uploader[0].set_value(
            ("ti.csv", frame.to_csv(index=False).encode("utf-8"), "text/csv")
        ).run()
    app.radio(key="app_page").set_value("Threat Intelligence").run()
    return app


@mock.patch.dict(os.environ, {name: "" for name in KEY_VARS})
class ThreatIntelligencePageTests(unittest.TestCase):
    def test_page_works_without_upload_or_keys_and_sends_nothing(self):
        with mock.patch("requests.Session.get") as network:
            app = open_page()
            self.assertEqual([str(e.value) for e in app.exception], [])
            self.assertTrue(any("No API keys are configured" in i.value for i in app.info))
            self.assertFalse(app.toggle(key="cti_allow_external").value)

            app.text_area(key="cti_manual_text").set_value(
                "8.8.8.8\n192.168.1.10\nhxxp://bad[.]example[.]org/x\nnot-an-indicator"
            ).run()
            next(b for b in app.button if b.key == "cti_check_manual").click().run()

            self.assertEqual([str(e.value) for e in app.exception], [])
            network.assert_not_called()
        frames = [d.value for d in app.dataframe]
        results = next(frame for frame in frames if "verdict" in frame.columns and "indicator" in frame.columns)
        self.assertEqual(set(results["indicator"]), {"8.8.8.8", "192.168.1.10", "http://bad.example.org/x"})
        self.assertTrue(results["verdict"].str.startswith("Unknown").all())
        self.assertTrue(any("Ignored 1 line" in w.value for w in app.warning))

    def test_dataset_indicators_are_extracted_and_private_ones_explained(self):
        frame = pd.DataFrame({
            "Source IP": ["192.168.1.10", "192.168.1.11"],
            "Destination IP": ["10.0.0.5", "10.0.0.6"],
            "Bytes": [100, 200],
            "Label": ["BENIGN", "DDoS"],
        })
        app = open_page(frame)
        self.assertEqual([str(e.value) for e in app.exception], [])
        captions = [c.value for c in app.caption]
        self.assertTrue(any("Found 4 distinct indicators (0 public, 4 private" in c for c in captions))
        self.assertTrue(any("never sent to external services" in i.value for i in app.info))


if __name__ == "__main__":
    unittest.main()
