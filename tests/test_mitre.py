"""Tests for MITRE ATT&CK / D3FEND knowledge, mapping, and dashboard pages."""

import hashlib
import json
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from streamlit.testing.v1 import AppTest

from src.mitre.attack_mapper import (
    BRUTE_FORCE_MIN_FLOWS,
    PORT_SCAN_MIN_PORTS,
    build_timeline,
    label_mapping,
    map_detections,
    parse_timestamps,
)
from src.mitre.defend_mapper import recommendations_for
from src.mitre.label_mappings import LABEL_RULES, normalize_attack_label, techniques_used
from src.mitre.technique_database import MITRE_DIR, load_knowledge_base
from tests.test_soc_dashboard_app import make_smoke_dataset


KB = load_knowledge_base()
APP_PATH = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def flagged_results(index, flagged):
    return pd.DataFrame({
        "prediction": np.where(flagged, -1, 1),
        "severity": np.where(flagged, "High", "Normal"),
        "anomaly_score": np.linspace(1, 0, len(index)),
    }, index=index)


class KnowledgeBaseTests(unittest.TestCase):
    def test_bundled_data_matches_manifest_and_covers_every_rule(self):
        manifest = json.loads((MITRE_DIR / "MANIFEST.json").read_text(encoding="utf-8"))
        for name, digest in manifest["outputs"].items():
            actual = hashlib.sha256((MITRE_DIR / name).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, name)
        self.assertEqual(KB.attack_version, manifest["attack"]["version"])
        self.assertGreater(len(KB.techniques), 500)
        for technique_id in techniques_used():
            self.assertIsNotNone(KB.technique(technique_id), technique_id)
            self.assertIn(technique_id, KB.d3fend_mappings, technique_id)
        self.assertEqual(KB.display_name("T1110.001"), "Brute Force: Password Guessing")
        self.assertEqual(KB.tactic_names("T1110.001"), ["Credential Access"])

    def test_label_normalization_covers_dataset_spellings(self):
        expectations = {
            "SSH-Bruteforce": "T1110.001",
            "FTP-Patator": "T1110.001",
            "Web Attack – Brute Force": "T1110.001",
            "Web Attack � XSS": "T1190",
            "Brute Force -XSS": "T1190",
            "SQL Injection": "T1190",
            "DoS Hulk": "T1499.002",
            "DDOS attack-LOIC-UDP": "T1498.001",
            " PortScan ": "T1046",
            "Bot": "T1071",
            " Fuzzers": "T1595.002",
        }
        for label, technique in expectations.items():
            self.assertEqual(LABEL_RULES[normalize_attack_label(label)].technique_id, technique, label)
        self.assertIsNone(label_mapping("Generic")[0])
        self.assertIn("block ciphers", label_mapping("Generic")[1])
        self.assertIsNone(label_mapping("BENIGN")[0])
        self.assertIsNone(label_mapping("Infilteration")[0])
        self.assertIsNone(label_mapping(None)[0])


class AttackMapperTests(unittest.TestCase):
    def test_only_flagged_records_with_evidence_are_mapped(self):
        dataset = pd.DataFrame({
            "Label": ["SSH-Bruteforce", "BENIGN", "Generic", "SSH-Bruteforce", None, "PortScan"],
            "Timestamp": ["14/02/2018 08:31:01"] * 6,
        })
        flagged = np.array([True, True, True, False, True, True])
        report = map_detections(
            dataset, flagged_results(dataset.index, flagged), KB,
            attack_type_column="Label", timestamp_column="Timestamp",
        )
        mapped = dict(zip(report.observations["record_index"], report.observations["technique_id"]))
        self.assertEqual(mapped, {0: "T1110.001", 5: "T1046"})
        self.assertEqual(report.flagged_total, 5)
        self.assertEqual(report.benign_labelled_flagged, 1)
        self.assertEqual(report.anomaly_only_flagged, 1)  # record 4: no label, no pattern
        self.assertEqual(report.unmapped_labels.iloc[0]["dataset_label"], "Generic")
        self.assertTrue(report.notes)  # behavioural rules not applied
        self.assertEqual(report.observations.iloc[0]["timestamp"].month, 2)

    def test_score_only_dataset_produces_no_mapping(self):
        dataset = pd.DataFrame({"Bytes": range(10)})
        report = map_detections(dataset, flagged_results(dataset.index, np.ones(10, bool)), KB)
        self.assertTrue(report.observations.empty)
        self.assertEqual(report.anomaly_only_flagged, 10)
        self.assertTrue(report.technique_summary().empty)

    def test_behavioural_rules_need_thresholds(self):
        scan_ports = list(range(1000, 1000 + PORT_SCAN_MIN_PORTS))
        rows = (
            [("203.0.113.5", port) for port in scan_ports]
            + [("203.0.113.9", 22)] * BRUTE_FORCE_MIN_FLOWS
            + [("203.0.113.7", port) for port in scan_ports[:-1]]       # one port short
            + [("203.0.113.8", 3389)] * (BRUTE_FORCE_MIN_FLOWS - 1)     # one flow short
        )
        dataset = pd.DataFrame(rows, columns=["Src IP", "Dst Port"])
        report = map_detections(
            dataset, flagged_results(dataset.index, np.ones(len(dataset), bool)), KB,
            source_ip_column="Src IP", destination_port_column="Dst Port",
        )
        sources = report.observations.assign(
            source=dataset.loc[report.observations["record_index"], "Src IP"].to_numpy()
        ).groupby("technique_id")["source"].unique()
        self.assertEqual(list(sources["T1046"]), ["203.0.113.5"])
        self.assertEqual(list(sources["T1110"]), ["203.0.113.9"])
        self.assertTrue((report.observations["confidence"] == "medium").all())
        self.assertIn("to SSH port 22", " ".join(report.observations["evidence"]))

    def test_timeline_and_day_first_parsing(self):
        parsed = parse_timestamps(pd.Series(["02/03/2018 10:00:00", "14/02/2018 08:31:01"]))
        self.assertEqual((parsed.iloc[0].day, parsed.iloc[0].month), (2, 3))
        observations = pd.DataFrame({
            "record_index": [1, 2, 3],
            "technique_id": ["T1046", "T1046", "T1110"],
            "technique": ["Network Service Discovery", "Network Service Discovery", "Brute Force"],
            "timestamp": pd.to_datetime(["2018-02-14 08:00:00", "2018-02-14 08:00:30", None], utc=True),
        })
        timeline = build_timeline(observations)
        self.assertEqual(timeline["records"].tolist(), [2])


class DefendMapperTests(unittest.TestCase):
    def test_countermeasures_come_from_mitre_mappings_only(self):
        brute_force, scanning = recommendations_for(["T1110.001", "T1046"], KB)
        self.assertIn("D3-MFA", set(brute_force.countermeasures["d3fend_id"]))
        self.assertTrue(brute_force.countermeasures["definition"].str.len().gt(0).all())
        self.assertTrue(brute_force.countermeasures["url"].str.startswith("https://d3fend.mitre.org/").all())
        self.assertTrue(scanning.countermeasures.empty)
        self.assertIn("has no countermeasures mapped", scanning.note)

        detect_only = recommendations_for(["T1110.001"], KB, tactics=["Detect"])[0]
        self.assertEqual(set(detect_only.countermeasures["d3fend_tactic"]), {"Detect"})


class MitrePageTests(unittest.TestCase):
    def test_pages_render_without_upload(self):
        app = AppTest.from_file(APP_PATH, default_timeout=120).run()
        for page in ("MITRE ATT&CK", "MITRE D3FEND"):
            app.radio(key="app_page").set_value(page).run()
            self.assertEqual([str(error.value) for error in app.exception], [], page)

    def test_detection_run_maps_labels_and_links_to_d3fend(self):
        frame = make_smoke_dataset(200).drop(columns=["Attack Type"])
        frame["Label"] = np.where(np.arange(len(frame)) % 2, "BENIGN", "SSH-Bruteforce")
        app = AppTest.from_file(APP_PATH, default_timeout=120).run()
        app.file_uploader[0].set_value(("m.csv", frame.to_csv(index=False).encode(), "text/csv")).run()
        next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
        app.radio(key="app_page").set_value("MITRE ATT&CK").run()

        self.assertEqual([str(error.value) for error in app.exception], [])
        summary = next(d.value for d in app.dataframe if "technique_id" in d.value.columns)
        self.assertEqual(summary["technique_id"].tolist(), ["T1110.001"])
        self.assertEqual(summary["confidence"].tolist(), ["high"])

        next(b for b in app.button if b.label == "View D3FEND countermeasures").click().run()
        self.assertEqual(app.radio(key="app_page").value, "MITRE D3FEND")
        self.assertEqual(app.multiselect(key="d3fend_techniques").value, ["T1110.001"])
        self.assertEqual([str(error.value) for error in app.exception], [])


if __name__ == "__main__":
    unittest.main()
