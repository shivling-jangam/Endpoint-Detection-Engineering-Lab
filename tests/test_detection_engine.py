import unittest

from endpoint_lab.log_parser import load_events
from endpoint_lab.detection.engine import run_detections


class TestDetectionEngine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.events = load_events(
            "data/sample_logs/windows_events.json"
        )
        cls.alerts = run_detections(cls.events)

    def test_expected_alert_count(self):
        self.assertEqual(len(self.alerts), 6)

    def test_all_alerts_are_synthetic(self):
        for alert in self.alerts:
            self.assertTrue(alert["simulation"])

    def test_encoded_powershell_detection(self):
        titles = [alert["title"] for alert in self.alerts]
        self.assertIn("Encoded PowerShell Execution", titles)

    def test_office_parent_process_detection(self):
        titles = [alert["title"] for alert in self.alerts]
        self.assertIn(
            "Office Application Spawned PowerShell",
            titles
        )

    def test_failed_logon_detection(self):
        titles = [alert["title"] for alert in self.alerts]
        self.assertIn("Multiple Failed Logon Attempts", titles)

    def test_account_creation_detection(self):
        titles = [alert["title"] for alert in self.alerts]
        self.assertIn("New Windows User Account Created", titles)

    def test_privileged_group_detection(self):
        titles = [alert["title"] for alert in self.alerts]
        self.assertIn("Privileged Group Membership Change", titles)

    def test_alerts_have_required_fields(self):
        required = {
            "alert_id",
            "rule_id",
            "title",
            "severity",
            "computer",
            "timestamp",
            "mitre_attack",
            "simulation",
        }

        for alert in self.alerts:
            self.assertTrue(required.issubset(alert.keys()))


if __name__ == "__main__":
    unittest.main()