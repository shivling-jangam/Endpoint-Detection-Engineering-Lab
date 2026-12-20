import unittest
import json
import tempfile

from endpoint_lab.log_parser import load_events, summarize_events


class TestLogParser(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.events = load_events(
            "data/sample_logs/windows_events.json"
        )

    def test_load_event_count(self):
        self.assertEqual(len(self.events), 8)

    def test_all_events_are_synthetic(self):
        for event in self.events:
            self.assertIs(event["simulation"], True)

    def test_event_summary(self):
        summary = summarize_events(self.events)

        self.assertEqual(summary["total_events"], 8)
        self.assertEqual(summary["unique_computers"], 2)
        self.assertEqual(summary["synthetic_events"], 8)

    def test_event_id_counts(self):
        summary = summarize_events(self.events)

        self.assertEqual(summary["event_counts"]["1"], 2)
        self.assertEqual(summary["event_counts"]["4625"], 3)
        self.assertEqual(summary["event_counts"]["4732"], 1)

    def test_rejects_non_synthetic_event(self):
        event = dict(self.events[0])
        event["simulation"] = False

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            encoding="utf-8"
        ) as file:
            json.dump([event], file)
            file.flush()

            with self.assertRaises(ValueError):
                load_events(file.name)


if __name__ == "__main__":
    unittest.main()