"""Optional Streamlit UI tests; skipped when dashboard extra is absent."""
import importlib.util
import unittest
from pathlib import Path

if importlib.util.find_spec("streamlit"):
    from streamlit.testing.v1 import AppTest


@unittest.skipUnless(importlib.util.find_spec("streamlit"), "Install requirements-dashboard.txt")
class DashboardTests(unittest.TestCase):
    def launch(self):
        at = AppTest.from_file(str(Path(__file__).with_name("dashboard.py")), default_timeout=20).run()
        self.assertFalse(at.exception)
        return at

    def test_initial_unknown(self):
        at = self.launch()
        self.assertEqual(at.metric[0].value, "0/100")
        self.assertEqual(at.metric[2].value, "0/9")

    def test_demo_and_reset(self):
        at = self.launch()
        at.button(key="demo").click().run()
        self.assertFalse(at.exception)
        self.assertEqual(at.metric[0].value, "80/100")
        self.assertEqual(at.metric[1].value, "P1")
        self.assertEqual(at.metric[2].value, "7/9")
        self.assertIn("SYNTH-EDR-005", at.code[0].value)
        at.button(key="reset").click().run()
        self.assertEqual(at.metric[0].value, "0/100")
        self.assertEqual(at.metric[2].value, "0/9")

    def test_existing_detector_sample(self):
        at = self.launch()
        at.button(key="detector_sample").click().run()
        self.assertFalse(at.exception)
        self.assertEqual(at.metric[0].value, "20/100")
        self.assertEqual(at.metric[2].value, "1/9")
        self.assertIn("SYNTH-CSV:2026-01-01T10:04:00:192.0.2.10:labuser", at.code[0].value)

    def test_evidence_validation_and_weight(self):
        at = self.launch()
        at.selectbox(key="state_repeated_failures").set_value("Present").run()
        self.assertFalse(at.exception)
        self.assertEqual(len(at.metric), 0)
        self.assertTrue(any("Complete evidence references" in w.value for w in at.warning))
        at.text_input(key="ref_repeated_failures").set_value("test-event").run()
        self.assertEqual(at.metric[0].value, "20/100")
        at.number_input(key="weight_repeated_failures").set_value(40).run()
        self.assertEqual(at.metric[0].value, "40/100")
        self.assertEqual(at.metric[1].value, "P3")


if __name__ == "__main__":
    unittest.main()
