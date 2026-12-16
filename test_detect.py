import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from detect import detect


def rows(minutes, event="4625"):
    return [dict(timestamp=f"2026-01-01T10:{m:02}:00", event_id=event,
                 src_ip="192.0.2.10", user="labuser") for m in minutes]


class Tests(unittest.TestCase):
    def test_alert(self):
        self.assertEqual(len(detect(rows([0, 1, 2, 3, 4]))), 1)

    def test_below_threshold(self):
        self.assertEqual(detect(rows([0, 1, 2, 3])), [])

    def test_spread_out(self):
        self.assertEqual(detect(rows([0, 2, 4, 6, 8])), [])

    def test_success(self):
        self.assertEqual(detect(rows([0, 1, 2, 3, 4], "4624")), [])

    def test_separate_users(self):
        r = rows([0, 1, 2, 3, 4])
        r[-1]["user"] = "other"
        self.assertEqual(detect(r), [])

    def test_boundary(self):
        self.assertEqual(len(detect(rows([0, 1, 2, 3, 5]))), 1)

    def test_just_outside_boundary(self):
        r = rows([0, 1, 2, 3, 5])
        r[-1]["timestamp"] = "2026-01-01T10:05:00.001"
        self.assertEqual(detect(r), [])

    def test_separate_sources(self):
        r = rows([0, 1, 2, 3, 4])
        r[-1]["src_ip"] = "192.0.2.20"
        self.assertEqual(detect(r), [])

    def test_out_of_order(self):
        self.assertEqual(detect(reversed(rows([0, 1, 2, 3, 4])))[0]["timestamp"],
                         "2026-01-01T10:04:00")

    def test_suppression_and_rearm(self):
        alerts = detect(rows([0, 1, 2, 3, 4, 5, 20, 21, 22, 23, 24]))
        self.assertEqual([a["timestamp"] for a in alerts],
                         ["2026-01-01T10:04:00", "2026-01-01T10:24:00"])

    def test_normalization(self):
        r = rows([0, 1, 2, 3, 4])
        r[0]["user"] = " LABUSER "
        r[1]["src_ip"] = "::ffff:192.0.2.10"
        self.assertEqual(len(detect(r)), 1)

    def test_ipv6(self):
        r = rows([0, 1, 2, 3, 4])
        for e in r:
            e["src_ip"] = "2001:db8::1"
        r[0]["src_ip"] = "2001:0db8:0:0:0:0:0:1"
        self.assertEqual(detect(r)[0]["src_ip"], "2001:db8::1")

    def test_missing_and_invalid_identity(self):
        for value in ["-", "", "not-an-ip", "0.0.0.0", "::"]:
            r = rows([0, 1, 2, 3, 4])
            r[-1]["src_ip"] = value
            self.assertEqual(detect(r), [])
        r = rows([0, 1, 2, 3, 4])
        r[-1]["user"] = "-"
        self.assertEqual(detect(r), [])

    def test_timezones(self):
        r = rows([0, 1, 2, 3, 4])
        r[0]["timestamp"] = "2026-01-01T05:00:00-05:00"
        r[-1]["timestamp"] += "Z"
        self.assertEqual(len(detect(r)), 1)

    def test_configurable(self):
        self.assertEqual(len(detect(rows([0, 1, 2]), 3, 2)), 1)
        self.assertEqual(detect(rows([0, 1, 2]), 3, 1), [])
        with self.assertRaises(ValueError):
            detect([], threshold=0)

    def test_invalid_timestamp(self):
        r = rows([0])
        r[0]["timestamp"] = "not-a-date"
        with self.assertRaisesRegex(ValueError, "invalid ISO timestamp"):
            detect(r)

    def test_missing_field(self):
        with self.assertRaisesRegex(ValueError, "missing required field"):
            detect([{"event_id": "4625"}])

    def test_empty(self):
        self.assertEqual(detect([]), [])

    def test_same_timestamp(self):
        self.assertEqual(len(detect(rows([0, 0, 0, 0, 0, 0]))), 1)

    def test_cli_sample_json(self):
        directory = Path(__file__).resolve().parent
        result = subprocess.run([sys.executable, str(directory / "detect.py"),
                                 str(directory / "sample-logs.csv"), "--json"],
                                capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout), [{
            "timestamp": "2026-01-01T10:04:00", "src_ip": "192.0.2.10",
            "user": "labuser", "failures": 5, "technique": "T1110.001"}])

    def test_cli_invalid_header(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bad.csv"
            path.write_text("irrelevant\nvalue\n")
            result = subprocess.run([sys.executable, str(Path(__file__).with_name("detect.py")),
                                     str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("required CSV columns", result.stderr)


if __name__ == "__main__":
    unittest.main()
