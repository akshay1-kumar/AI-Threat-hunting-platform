import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src import soc_visualizations
from src.soc_visualizations import (
    assign_relative_severity,
    build_geospatial_threats,
    make_global_threat_map,
)
from src.soc_dashboard_queue import select_ranked_events_per_severity


class SocVisualizationTests(unittest.TestCase):
    def setUp(self):
        self.dataset = pd.DataFrame(
            {
                "src_lat": [37.77, 40.71, 0.0],
                "src_lon": [-122.42, -74.0, 0.0],
                "dst_lat": [47.61, 51.50, 91.0],
                "dst_lon": [-122.33, -0.12, 0.0],
                "Timestamp": ["2026-11-20 10:00:00", "2026-11-20 10:30:00", "2026-11-20 10:45:00"],
                "Source IP": ["192.0.2.10", "198.51.100.12", "203.0.113.8"],
                "Destination IP": ["203.0.113.21", "192.0.2.55", "192.0.2.99"],
                "Attack Type": ["Scan", "Brute Force", "Scan"],
            },
            index=[10, 11, 12],
        )
        self.results = pd.DataFrame(
            {
                "prediction": [-1, -1, -1],
                "severity": ["Critical", "High", "Low"],
                "anomaly_score": [0.99, 0.82, 0.45],
            },
            index=self.dataset.index,
        )

    def test_routes_only_use_valid_source_and_destination_coordinates(self):
        data = build_geospatial_threats(self.dataset, self.results)

        self.assertTrue(data["available"])
        self.assertEqual(data["filtered_event_count"], 3)
        self.assertEqual(len(data["routes"]), 2)
        self.assertEqual(len(data["points"]), 5)
        self.assertEqual(data["routes"].iloc[0]["_record_index"], 10)

    def test_severity_and_attack_filters_are_applied(self):
        data = build_geospatial_threats(
            self.dataset,
            self.results,
            severity_filter="High",
            attack_type_column="Attack Type",
            attack_type_filter="Brute Force",
        )

        self.assertTrue(data["available"])
        self.assertEqual(data["filtered_event_count"], 1)
        self.assertEqual(data["events"].iloc[0]["_record_index"], 11)

    def test_map_time_filter_is_relative_to_latest_dataset_timestamp(self):
        data = build_geospatial_threats(
            self.dataset,
            self.results,
            time_range="Last 1 hour in file",
        )

        self.assertTrue(data["available"])
        self.assertEqual(data["filtered_event_count"], 3)

    def test_missing_geolocation_does_not_fabricate_map_points(self):
        data = build_geospatial_threats(
            self.dataset.drop(columns=["src_lat", "src_lon", "dst_lat", "dst_lon"]),
            self.results,
        )

        self.assertFalse(data["available"])
        self.assertIn("not geolocated automatically", data["reason"])

    def test_map_figure_has_country_boundaries_and_marker_hover_data(self):
        data = build_geospatial_threats(self.dataset, self.results)
        figure = make_global_threat_map(data)

        self.assertGreaterEqual(len(figure.data), 2)
        self.assertFalse(figure.layout.geo.showcountries)
        self.assertTrue(
            any(trace.name.startswith("Country boundaries") for trace in figure.data)
        )
        self.assertIn("Source", figure.data[-1].hovertemplate)
        self.assertTrue(any(trace.name == "Critical concentration" for trace in figure.data))

    def test_unavailable_location_data_still_renders_neutral_world_map(self):
        figure = make_global_threat_map({
            "available": False,
            "reason": "No supplied coordinates",
        })

        self.assertEqual(len(figure.data), 1)
        self.assertEqual(figure.data[0].type, "scattergeo")
        self.assertTrue(figure.data[0].name.startswith("Country boundaries"))
        self.assertGreater(sum(value is not None for value in figure.data[0].lon), 1_000)
        self.assertFalse(figure.layout.geo.showcountries)
        annotation = figure.layout.annotations[0].text
        self.assertTrue(annotation.startswith("No mapped events yet"))
        self.assertIn("No supplied coordinates", annotation)

    def test_country_boundaries_load_from_encoded_archive_fallback(self):
        encoded_archive = (
            PROJECT_ROOT
            / "assets"
            / "geodata"
            / "ne_110m_admin_0_countries.zip.b64"
        )
        missing_archive = encoded_archive.with_suffix(".missing")

        with (
            patch.object(soc_visualizations, "COUNTRY_BOUNDARIES_ARCHIVE", missing_archive),
            patch.object(
                soc_visualizations,
                "COUNTRY_BOUNDARIES_ARCHIVE_BASE64",
                encoded_archive,
            ),
        ):
            longitude, latitude = (
                soc_visualizations._country_boundary_coordinates.__wrapped__()
            )

        self.assertGreater(sum(value is not None for value in longitude), 1_000)
        self.assertEqual(len(longitude), len(latitude))

    def test_relative_severity_keeps_normal_and_uses_four_flagged_tiers(self):
        scores = pd.Series([0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0])
        flagged = pd.Series([True] * 9 + [False])

        severity = assign_relative_severity(scores, flagged)

        self.assertEqual(severity.iloc[0], "Low")
        self.assertIn("Medium", severity.iloc[:9].values)
        self.assertIn("High", severity.iloc[:9].values)
        self.assertEqual(severity.iloc[8], "Critical")
        self.assertEqual(severity.iloc[9], "Normal")

    def test_priority_queue_keeps_top_records_for_every_severity(self):
        severities = ["Critical", "High", "Medium", "low"]
        rows = pd.DataFrame(
            {
                "severity": [severity for severity in severities for _ in range(65)],
                "anomaly_score": list(range(65)) * len(severities),
            }
        )

        queue = select_ranked_events_per_severity(rows, per_severity=3)

        self.assertEqual(len(queue), 12)
        for severity in severities:
            group = queue.loc[queue["severity"].str.casefold() == severity.casefold()]
            self.assertEqual(group["anomaly_score"].tolist(), [64, 63, 62])


if __name__ == "__main__":
    unittest.main()
