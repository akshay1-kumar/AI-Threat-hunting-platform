"""Regression tests for the December 2026 stabilization fixes (see BUG_FIX_REPORT.md)."""

import io
import json
import re
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from streamlit.testing.v1 import AppTest

from src.evaluator import (
    MIN_HELDOUT_RECORDS_PER_CLASS,
    evaluate_supervised_model,
    evaluate_torch_autoencoder,
    heldout_size_problem,
)
from src.safe_output import csv_export_bytes, escape_markdown, neutralize_formula
from tests.fixtures import visit_hunt_tabs


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_CSV = PROJECT_ROOT / "dataset" / "sample" / "test_network_traffic.csv"
APP_PATH = str(PROJECT_ROOT / "dashboard" / "app.py")


def labelled_traffic(rows=400, seed=3):
    rng = np.random.default_rng(seed)
    attack = np.arange(rows) % 3 == 0
    return pd.DataFrame({
        "Flow Duration": np.where(attack, rng.integers(1, 50, rows), rng.integers(500, 5_000, rows)),
        "Total Fwd Packets": rng.integers(1, 60, rows),
        "Total Backward Packets": rng.integers(1, 60, rows),
        "Flow Bytes/s": rng.random(rows) * 10_000,
        "Fwd Packet Length Mean": rng.random(rows) * 1_500,
        "Label": np.where(attack, "DDoS", "BENIGN"),
    })


class HeldOutSizeGuardTests(unittest.TestCase):
    """M1: held-out metrics must not be reported from a handful of rows."""

    def test_bundled_ten_row_sample_is_refused_by_both_evaluations(self):
        frame = pd.read_csv(SAMPLE_CSV)
        supervised = evaluate_supervised_model(frame)
        self.assertFalse(supervised["available"])
        self.assertIn("at least", supervised["reason"])
        autoencoder = evaluate_torch_autoencoder(frame, max_epochs=5)
        self.assertFalse(autoencoder["available"])
        self.assertIn("at least", autoencoder["reason"])

    def test_guard_reports_which_partition_is_short(self):
        reason = heldout_size_problem(np.array([0] * 20 + [1] * 20), np.array([0] * 20 + [1] * 2))
        self.assertIn("test partition has 20 normal and 2 attack", reason)
        self.assertIsNone(heldout_size_problem(
            np.array([0, 1] * MIN_HELDOUT_RECORDS_PER_CLASS),
            np.array([0, 1] * MIN_HELDOUT_RECORDS_PER_CLASS),
        ))

    def test_adequately_sized_dataset_is_still_evaluated(self):
        result = evaluate_supervised_model(labelled_traffic())
        self.assertTrue(result["available"], result.get("reason"))
        confusion = result["metrics"]["confusion_matrix"]
        self.assertGreaterEqual(confusion["false_negative"] + confusion["true_positive"],
                                MIN_HELDOUT_RECORDS_PER_CLASS)


class MarkdownEscapingTests(unittest.TestCase):
    """M3: dataset values must display literally, not as Markdown."""

    def test_images_links_and_colour_directives_are_neutralised(self):
        for payload in ("![x](https://attacker.example/beacon.png)",
                        "[click](https://attacker.example)", ":red[CRITICAL]", "# heading", "$x$"):
            escaped = escape_markdown(payload)
            # Every "[" or "]" must be backslash-escaped so no link, image, or
            # Streamlit colour directive can form.
            self.assertIsNone(re.search(r"(?<!\\)[\[\]]", escaped), escaped)
            self.assertFalse(escaped.startswith("#"))
            self.assertNotIn("$x$", escaped)

    def test_ordinary_traffic_values_are_unchanged(self):
        for value in ("198.51.100.151", "2018-02-14 08:31:01", "-5", "FTP-BruteForce", "port:21"):
            self.assertEqual(escape_markdown(value), value)

    def test_newlines_cannot_open_new_markdown_blocks(self):
        self.assertNotIn("\n", escape_markdown("benign\n# Fake heading\n- item"))


class CsvFormulaInjectionTests(unittest.TestCase):
    """M4: exported CSVs must not carry executable spreadsheet formulas."""

    def test_formula_cells_are_prefixed_and_numbers_untouched(self):
        self.assertEqual(neutralize_formula("=HYPERLINK(\"http://x\")"), "'=HYPERLINK(\"http://x\")")
        self.assertEqual(neutralize_formula("@SUM(A1)"), "'@SUM(A1)")
        self.assertEqual(neutralize_formula("-5"), "-5")
        self.assertEqual(neutralize_formula("+1.5e3"), "+1.5e3")
        self.assertEqual(neutralize_formula(-5), -5)
        self.assertEqual(neutralize_formula("BENIGN"), "BENIGN")

    def test_export_round_trip(self):
        frame = pd.DataFrame({"=evil": ["=cmd|' /C calc'!A0", "ok"], "score": [-1.25, 2.0]})
        exported = pd.read_csv(io.BytesIO(csv_export_bytes(frame)))
        self.assertEqual(list(exported.columns), ["'=evil", "score"])
        self.assertEqual(exported.iloc[0, 0], "'=cmd|' /C calc'!A0")
        self.assertEqual(exported["score"].tolist(), [-1.25, 2.0])


class DashboardRegressionTests(unittest.TestCase):
    def _upload(self, frame, name="regression.csv"):
        app = AppTest.from_file(APP_PATH, default_timeout=120).run()
        app.file_uploader[0].set_value((name, frame.to_csv(index=False).encode("utf-8"), "text/csv")).run()
        return app

    def test_tiny_labelled_upload_shows_reason_instead_of_perfect_accuracy(self):
        app = self._upload(pd.read_csv(SAMPLE_CSV), "test_network_traffic.csv")
        app.radio(key="analysis_mode").set_value("Supervised held-out evaluation").run()
        next(b for b in app.button if b.label == "Run supervised evaluation").click().run()
        self.assertFalse(app.exception)
        self.assertTrue(any("at least" in w.value for w in app.warning))
        self.assertFalse(any(m.value == "100.00%" for m in app.metric))

    def test_injected_dataset_label_is_escaped_and_summary_grammar_fixed(self):
        frame = labelled_traffic(rows=200)
        frame["Attack Type"] = np.where(frame["Label"] == "DDoS",
                                        "![x](https://attacker.example/b.png)", "BENIGN")
        app = self._upload(frame)
        next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
        self.assertFalse(app.exception)
        for tab, view in visit_hunt_tabs(app):
            self.assertFalse(view.exception, tab)
            rendered = " ".join(item.value for item in view.markdown)
            self.assertNotIn("![x](https://attacker.example", rendered, tab)
        summary = next(e.value for e in app.error if "suspicious records detected" in e.value)
        self.assertNotIn(", and", summary.split("Medium")[0])


class IncidentIdAllocationTests(unittest.TestCase):
    """Two sessions sharing one database must never overwrite each other's incidents."""

    def test_two_sessions_on_one_database_get_unique_ids_and_matching_audit(self):
        import tempfile

        from src.incident.evidence_collector import collect_evidence
        from src.incident.incident_manager import IncidentStore
        from tests.fixtures import detection_context

        with tempfile.TemporaryDirectory() as folder:
            database = Path(folder) / "incidents.sqlite3"
            audit = Path(folder) / "audit.jsonl"
            first_session = IncidentStore(database, audit_path=audit)
            second_session = IncidentStore(database, audit_path=audit)
            context = detection_context()
            results = context["results"]
            flagged = results.index[results["prediction"] == -1][:3].tolist()
            collected = collect_evidence(
                context["dataset"], results, flagged, columns=context["columns"],
                mitre_report=context["mitre_report"], kb=context["kb"], enrichments=[],
            )
            first = first_session.create(title="First", severity="High", collected=collected, dataset={})
            clash = second_session.create(title="Second", severity="Low", collected=collected, dataset={})
            third = first_session.create(title="Third", severity="Low", collected=collected, dataset={})
            ids = [incident.id for incident in second_session.list()]
            self.assertEqual(len(ids), 3)
            self.assertEqual(len(set(ids)), 3)
            self.assertEqual(second_session.get(first.id).title, "First")
            self.assertEqual(second_session.get(clash.id).title, "Second")
            self.assertEqual(second_session.get(third.id).title, "Third")
            audit_ids = [json.loads(line)["details"]["incident"]
                         for line in audit.read_text(encoding="utf-8").splitlines()
                         if json.loads(line)["action"] == "incident.created"]
            self.assertEqual(sorted(audit_ids), sorted(ids))
            for store in (first_session, second_session):
                store._db.close()

    def test_preexisting_row_with_next_number_is_not_overwritten(self):
        import tempfile

        from src.incident.evidence_collector import collect_evidence
        from src.incident.incident_manager import IncidentStore
        from tests.fixtures import detection_context

        with tempfile.TemporaryDirectory() as folder:
            store = IncidentStore(Path(folder) / "incidents.sqlite3", audit_path=Path(folder) / "a.jsonl")
            context = detection_context()
            results = context["results"]
            collected = collect_evidence(
                context["dataset"], results, results.index[results["prediction"] == -1][:2].tolist(),
                columns=context["columns"], mitre_report=context["mitre_report"], kb=context["kb"],
                enrichments=[],
            )
            first = store.create(title="Existing 1", severity="High", collected=collected, dataset={})
            # Another session already wrote number 0003. Two rows exist, so the
            # count-based guess for the next ID is 0003: the original code's
            # INSERT OR REPLACE silently overwrote that incident.
            third_id = first.id[:-4] + "0003"
            original = store.get(first.id)
            original.id, original.title = third_id, "Written by another session"
            with store._db:
                store._db.execute("INSERT INTO incidents VALUES (?, ?, ?)",
                                  (third_id, original.created_at, original.to_json()))
            created = store.create(title="New", severity="Low", collected=collected, dataset={})
            self.assertEqual(created.id, first.id[:-4] + "0004")
            self.assertEqual(store.get(third_id).title, "Written by another session")
            store._db.close()


if __name__ == "__main__":
    unittest.main()
