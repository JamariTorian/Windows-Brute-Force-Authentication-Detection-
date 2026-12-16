import json
import unittest
from pathlib import Path

from risk_engine import Evidence, State, assess, classify, load_case, validate_weights


def present(ref):
    return Evidence(State.PRESENT, ref)


class RiskTests(unittest.TestCase):
    def test_default_unknown(self):
        result = assess()
        self.assertEqual((result.score, result.evidence_coverage), (0, 0))
        self.assertEqual(len(result.unknown), 9)

    def test_absent_distinct_from_unknown(self):
        result = assess({"repeated_failures": Evidence(State.ABSENT, "audit-1")})
        self.assertEqual(result.evidence_coverage, 1)
        self.assertEqual(result.contributions[0].state, State.ABSENT)
        self.assertNotIn("Repeated authentication failures", result.unknown)

    def test_original_score(self):
        self.assertEqual(assess({"repeated_failures": present("a")}).score, 20)

    def test_fixed_auth_overlap(self):
        result = assess({"repeated_failures": present("a"), "success_after_failures": present("b")})
        self.assertEqual(result.score, 30)
        self.assertEqual(result.contributions[0].applied, 0)

    def test_source_overlap(self):
        self.assertEqual(assess({"unusual_source": present("a"), "malicious_ip": present("b")}).score, 25)

    def test_shared_observation_casefold(self):
        self.assertEqual(assess({"multiple_accounts": present("ID1"), "suspicious_mfa": present("id1")}).score, 15)

    def test_transitive_overlap(self):
        result = assess({"repeated_failures": present("a"), "success_after_failures": present("b"),
                         "privileged_account": present("A")})
        self.assertEqual(result.score, 30)

    def test_independent_indicators_sum(self):
        self.assertEqual(assess({"repeated_failures": present("a"), "privileged_account": present("b")}).score, 45)

    def test_reduction(self):
        self.assertEqual(assess({"repeated_failures": present("a"), "privileged_account": present("b"),
                                 "verified_legitimate": present("c")}).score, 25)

    def test_duplicate_mitigation_blocked(self):
        self.assertEqual(assess({"repeated_failures": present("a"), "verified_legitimate": present("A")}).score, 20)

    def test_floor_zero(self):
        self.assertEqual(assess({"verified_legitimate": present("a")}).score, 0)

    def test_cap_100(self):
        result = assess({"repeated_failures": present("a"), "privileged_account": present("b")},
                        {"repeated_failures": 100, "privileged_account": 100})
        self.assertEqual((result.raw_score, result.score), (200, 100))

    def test_edr_override(self):
        result = assess({"success_after_failures": present("a"), "edr_alert": present("b"),
                         "verified_legitimate": present("c")})
        self.assertEqual((result.score, result.severity, result.priority), (80, "Critical", "P1"))
        self.assertEqual(result.contributions[-1].applied, 0)
        self.assertIn("EDR", result.override)

    def test_ti_override(self):
        self.assertEqual(assess({"success_after_failures": present("a"), "malicious_ip": present("b")}).score, 80)

    def test_duplicate_corroboration_no_override(self):
        result = assess({"success_after_failures": present("a"), "edr_alert": present("A")})
        self.assertEqual((result.score, result.override), (30, ""))

    def test_override_custom_weights(self):
        result = assess({"success_after_failures": present("a"), "edr_alert": present("b")},
                        {"success_after_failures": 0, "edr_alert": 0})
        self.assertEqual(result.score, 80)

    def test_weight_validation(self):
        for weights in ({"unknown": 10}, {"edr_alert": -5}, {"verified_legitimate": 4},
                        {"edr_alert": True}, {"edr_alert": 101}):
            with self.subTest(weights=weights), self.assertRaises(ValueError):
                validate_weights(weights)

    def test_all_severity_boundaries(self):
        for score, label, priority in [(0,"Informational","P4"), (14,"Informational","P4"),
                (15,"Low","P4"), (34,"Low","P4"), (35,"Medium","P3"), (59,"Medium","P3"),
                (60,"High","P2"), (79,"High","P2"), (80,"Critical","P1"), (100,"Critical","P1")]:
            self.assertEqual(classify(score)[:2], (label, priority))

    def test_missing_reference_rejected(self):
        for state in (State.PRESENT, State.ABSENT):
            with self.assertRaises(ValueError):
                Evidence(state, " ")

    def test_invalid_json_case(self):
        for data in ({"evidence": {"bad": {}}}, {"evidence": {"edr_alert": {"state": "maybe"}}},
                     {"evidence": {"edr_alert": {"state": "present"}}}, {"extra": 1}):
            with self.assertRaises(ValueError):
                load_case(data)

    def test_sample_report(self):
        data = json.loads(Path(__file__).with_name("examples").joinpath("synthetic-risk-case.json").read_text())
        findings, weights = load_case(data)
        result = assess(findings, weights)
        self.assertEqual((result.score, result.raw_score, result.evidence_coverage), (80, 65, 7))
        report = result.report()
        for fragment in ("Critical", "P1", "SYNTH-EDR-005", "UNKNOWN", "Reduction blocked",
                         "not confirmed compromise"):
            self.assertIn(fragment, report)


if __name__ == "__main__":
    unittest.main()
