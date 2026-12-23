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
        self.assertEqual(classify_assertion_result(EXPECTED, evaluated, []), "NOT_OBSERVABLE")

    def test_missing_engine_scalar_does_not_pass(self):
        evaluated = evaluate_assertions(EXPECTED, NAMES, [])
        self.assertEqual(classify_assertion_result(EXPECTED, evaluated, []), "NOT_OBSERVABLE")

    def test_nan_and_infinity_never_pass_ordered_comparison(self):
        for value in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(value=value):
                actual = evaluate_assertions(EXPECTED, NAMES, [{**SCALAR, "rawValue": value}])
                self.assertFalse(actual[0]["passed"])

    def test_unrecognized_fields_and_operators_fail_closed(self):
        for data in ({**EXPECTED, "untrusted": True},
                     {**EXPECTED, "schemaVersion": 1.0},
                     {**EXPECTED, "schemaVersion": True},
                     {"schemaVersion": 1, "assertions": [{**EXPECTED["assertions"][0], "operator": "exec"}]},
                     {"schemaVersion": 1, "assertions": [{**EXPECTED["assertions"][0], "operator": []}]},
                     {"schemaVersion": 1, "assertions": [{**EXPECTED["assertions"][0], "operator": {}}]},
                     {"schemaVersion": 1, "assertions": [{**EXPECTED["assertions"][0], "moduleSuffix": "../tmp"}]}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                validate_expectations(data)

    def test_missing_one_log_requirement_prevents_success(self):
        item = {**EXPECTED, "logContains": ["expected marker"]}
        scalars = evaluate_assertions(item, NAMES, [SCALAR])
        self.assertEqual(classify_assertion_result(item, scalars, evaluate_log_assertions(item, "unrelated log")), "SCENARIO_REJECTED")

    def test_missing_or_substituted_log_observation_cannot_pass(self):
        item = {**EXPECTED, "logContains": ["required marker"]}
        scalars = evaluate_assertions(item, NAMES, [SCALAR])
        for log_results in ([], [{"contains": "different marker", "passed": True}]):
            with self.subTest(log_results=log_results):
                self.assertEqual(classify_assertion_result(item, scalars, log_results), "NOT_OBSERVABLE")

    def test_substituted_scalar_or_false_pass_marker_cannot_pass(self):
        scalars = evaluate_assertions(EXPECTED, NAMES, [SCALAR])
        for changes in ({"scalar": "other:count"}, {"moduleId": "other-host"},
                        {"operator": "<="}, {"expected": 0}):
            with self.subTest(changes=changes):
                self.assertEqual(classify_assertion_result(
                    EXPECTED, [{**scalars[0], **changes}], []), "NOT_OBSERVABLE")
        self.assertEqual(classify_assertion_result(
            EXPECTED, [{**scalars[0], "actual": "0", "passed": True}], []), "SCENARIO_REJECTED")

    def test_classifier_rejects_boolean_alias_for_numeric_expected_value(self):
        expectation = {"schemaVersion": 1, "assertions": [
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "packetReceived:count", "operator": "=", "value": 1}
        ]}
        evaluated = evaluate_assertions(expectation, NAMES, [{**SCALAR, "rawValue": "1"}])
        self.assertEqual(classify_assertion_result(expectation, evaluated, []), "SCENARIO_VERIFIED")
        forged = [{**evaluated[0], "expected": True}]
        self.assertEqual(classify_assertion_result(expectation, forged, []), "NOT_OBSERVABLE")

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


    def test_scoped_scalar_suffix_matching_remains_exact_and_ambiguous_fails_closed(self):
        same_leaf = [
            {"module": "sim.generated.Network.west.host.app[0]", "name": "packetReceived:count",
             "rawValue": "10", "line": 10},
            {"module": "sim.generated.Network.east.host.app[0]", "name": "packetReceived:count",
             "rawValue": "11", "line": 11},
            {"module": "sim.generated.Network.west.hostname.app[0]", "name": "packetReceived:count",
             "rawValue": "99", "line": 12},
        ]
        ambiguous = evaluate_assertions(EXPECTED, {"host-a": "host"}, same_leaf)
        self.assertEqual(ambiguous[0]["matches"], 2)
        self.assertIsNone(ambiguous[0]["actual"])
        self.assertEqual(classify_assertion_result(EXPECTED, ambiguous, []), "NOT_OBSERVABLE")
        west = evaluate_assertions(EXPECTED, {"host-a": "west.host"}, same_leaf)[0]
        self.assertEqual((west["matches"], west["actual"], west["sourceLine"]), (1, "10", 10))
        self.assertTrue(west["passed"])
        self.assertEqual(evaluate_assertions(EXPECTED, {"host-a": "other"}, same_leaf)[0]["matches"], 0)

    def test_assertions_index_native_raw_scalars_in_one_pass(self):
        class CountedScalars(list):
            def __init__(self, values):
                super().__init__(values)
                self.scans = 0

            def __iter__(self):
                self.scans += 1
                return super().__iter__()

        scalars = CountedScalars(
            [{"module": f"sim.generated.Network.unrelated{i}.app[0]",
              "name": "packetReceived:count", "rawValue": str(i), "line": i}
             for i in range(2500)] + [SCALAR]
        )
        many = {"schemaVersion": 1, "assertions": EXPECTED["assertions"] * 100}
        results = evaluate_assertions(many, NAMES, scalars)
        self.assertEqual(scalars.scans, 1)
        self.assertEqual(len(results), 100)
        self.assertTrue(all(result["passed"] and result["matches"] == 1 for result in results))
        self.assertEqual(classify_assertion_result(many, results, []), "SCENARIO_VERIFIED")

    def test_unknown_module_fails_before_interpreting_raw_observations(self):
        missing = {"schemaVersion": 1, "assertions": [
            {**EXPECTED["assertions"][0], "moduleId": "missing"}
        ]}
        with self.assertRaisesRegex(ValueError, "unknown module"):
            evaluate_assertions(missing, NAMES, [{"module": None, "name": "irrelevant"}])

if __name__ == "__main__":
    unittest.main()
