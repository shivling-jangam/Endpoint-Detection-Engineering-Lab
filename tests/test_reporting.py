import json
import csv
import tempfile
import unittest

from pathlib import Path

from endpoint_lab.log_parser import load_events, summarize_events
from endpoint_lab.detection.engine import run_detections
from endpoint_lab.reporting import export_reports


class TestReporting(unittest.TestCase):

    def test_csv_and_json_report_generation(self):

        events = load_events(
            "data/sample_logs/windows_events.json"
        )

        alerts = run_detections(events)
        summary = summarize_events(events)

        with tempfile.TemporaryDirectory() as temp_dir:

            reports = export_reports(
                alerts,
                summary,
                temp_dir
            )

            self.assertTrue(reports["csv"].exists())
            self.assertTrue(reports["json"].exists())

            with reports["json"].open(
                encoding="utf-8"
            ) as file:
                data = json.load(file)

            self.assertEqual(data["total_alerts"], 6)
            self.assertTrue(data["simulation"])
            self.assertEqual(len(data["alerts"]), 6)

            with reports["csv"].open(
                encoding="utf-8"
            ) as file:
                rows = list(csv.DictReader(file))

            self.assertEqual(len(rows), 6)


if __name__ == "__main__":
    unittest.main()