import unittest
import json
from pathlib import Path
from detect import detect

class DetectionTests(unittest.TestCase):
    def test_samples(self):
        events = json.loads(Path(__file__).with_name("events.json").read_text())
        expected = ["T1059.001",None,"T1003.001",None,"T1566",None,"T1136.001",None]
        for event, result in zip(events, expected):
            with self.subTest(event=event["id"]):
                self.assertEqual(detect(event), result)

if __name__ == "__main__":
    unittest.main()
