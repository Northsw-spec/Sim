"""Adversarial, engine-independent checks of the shared evidence oracle."""
import unittest

from sim.assess import (
    classify_assertion_result,
    evaluate_assertions,
    evaluate_log_assertions,
    validate_expectations,
)

NAMES = {"host-a": "m_a123"}
SCALAR = {"module": "sim.generated.Network.m_a123.app[0]", "name": "packetReceived:count", "rawValue": "10", "line": 8}
EXPECTED = {"schemaVersion": 1, "assertions": [
    {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "packetReceived:count", "operator": ">=", "value": 5}
]}


class AssessmentTests(unittest.TestCase):
    def test_log_only_is_never_scenario_verified(self):
        item = {"schemaVersion": 1, "assertions": [], "logContains": ["Version:"]}
        self.assertEqual(classify_assertion_result(item, [], evaluate_log_assertions(item, "Version: 6.4.0")), "ENGINE_TESTED")

    def test_matching_engine_scalar_is_verified(self):
        evaluated = evaluate_assertions(EXPECTED, NAMES, [SCALAR])
        self.assertEqual(classify_assertion_result(EXPECTED, evaluated, []), "SCENARIO_VERIFIED")

    def test_duplicate_engine_scalars_do_not_silently_pass(self):
        evaluated = evaluate_assertions(EXPECTED, NAMES, [SCALAR, SCALAR])
        self.assertEqual(evaluated[0]["matches"], 2)
        self.assertEqual(classify_assertion_result(EXPECTED, evaluated, []), "SCENARIO_REJECTED")

    def test_missing_engine_scalar_does_not_pass(self):
        evaluated = evaluate_assertions(EXPECTED, NAMES, [])
        self.assertEqual(classify_assertion_result(EXPECTED, evaluated, []), "SCENARIO_REJECTED")

    def test_nan_and_infinity_never_pass_ordered_comparison(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(value=value):
                actual = evaluate_assertions(EXPECTED, NAMES, [{**SCALAR, "rawValue": value}])
                self.assertFalse(actual[0]["passed"])

    def test_unrecognized_fields_and_operators_fail_closed(self):
        for data in ({**EXPECTED, "untrusted": True},
                     {"schemaVersion": 1, "assertions": [{**EXPECTED["assertions"][0], "operator": "exec"}]},
                     {"schemaVersion": 1, "assertions": [{**EXPECTED["assertions"][0], "moduleSuffix": "../tmp"}]}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                validate_expectations(data)

    def test_missing_one_log_requirement_prevents_success(self):
        item = {**EXPECTED, "logContains": ["expected marker"]}
        scalars = evaluate_assertions(item, NAMES, [SCALAR])
        self.assertEqual(classify_assertion_result(item, scalars, evaluate_log_assertions(item, "unrelated log")), "SCENARIO_REJECTED")

    def test_scalar_value_and_line_are_replayable(self):
        result = evaluate_assertions(EXPECTED, NAMES, [SCALAR])[0]
        self.assertEqual((result["actual"], result["sourceLine"], result["matches"]), ("10", 8, 1))

    def test_numeric_equality_is_not_sensitive_to_scalar_float_format(self):
        expected = {"schemaVersion": 1, "assertions": [
            {"moduleId": "host-a", "moduleSuffix": "app[0]", "scalar": "packetReceived:count", "operator": "=", "value": 10}
        ]}
        evaluation = evaluate_assertions(expected, NAMES, [{**SCALAR, "rawValue": "10.0"}])
        self.assertEqual(classify_assertion_result(expected, evaluation, []), "SCENARIO_VERIFIED")

    def test_numeric_not_equal_does_not_accept_nan_infinity_or_malformed_scalar(self):
        expectation = {"schemaVersion": 1, "assertions": [
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "packetReceived:count", "operator": "!=", "value": 10}
        ]}
        for raw in ("NaN", "nan", "Infinity", "-Infinity", "not-a-number", ""):
            with self.subTest(raw=raw):
                result = evaluate_assertions(expectation, NAMES, [{**SCALAR, "rawValue": raw}])
                self.assertFalse(result[0]["passed"])
                self.assertEqual(classify_assertion_result(expectation, result, []), "SCENARIO_REJECTED")
        valid = evaluate_assertions(expectation, NAMES, [{**SCALAR, "rawValue": "11"}])
        self.assertTrue(valid[0]["passed"])

if __name__ == "__main__":
    unittest.main()
