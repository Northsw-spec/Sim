"""Bounded JSON adversarial input without recursion or silent key replacement."""
from __future__ import annotations

import unittest

from sim.domain import DocumentError, validate_document
from sim.json_contract import check_json_complexity, loads_strict, same_json_value


class JsonContractTests(unittest.TestCase):
    def test_duplicate_fields_and_nonfinite_constants_are_rejected(self):
        for value in (b'{"a":1,"a":2}', b'{"x":{"a":1,"a":2}}',
                      b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}',
                      b'{"x":1e400}', b'{"x":-1e400}',
                      b'{"x":1e-4000}', b'{"x":-1e-4000}'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                loads_strict(value)

    def test_finite_exact_zero_and_normal_json_floats_remain_accepted(self):
        value=loads_strict(b'{"rate":0.5,"zero":0e+9999,"tiny":5e-324}')
        self.assertEqual(value["rate"],0.5)
        self.assertEqual(value["zero"],0.0)
        self.assertGreater(value["tiny"],0.0)

    def test_utf8_and_unicode_scalars_are_required_even_without_size_checks(self):
        for raw in ('{"x":1}'.encode("utf-16"), '{"x":1}'.encode("utf-32"),
                    b'{"x":"\\ud800"}', b'{"\\udfff":1}', b'["\\udc00"]'):
            for bounded in (True, False):
                with self.subTest(raw=raw, bounded=bounded), self.assertRaises(ValueError):
                    loads_strict(raw, validate_complexity=bounded)
        self.assertEqual(loads_strict(b'{"x":"\\ud83d\\ude00"}'), {"x": "😀"})
        with self.assertRaises(ValueError):
            check_json_complexity({"bad": "\ud800"})
        with self.assertRaises(ValueError):
            check_json_complexity({1: "not a JSON key"})
        for number in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(number=number), self.assertRaisesRegex(ValueError, "finite"):
                check_json_complexity({"value": number})

    def test_json_identity_distinguishes_nested_types_and_signed_zero(self):
        self.assertTrue(same_json_value({"a": [True, 1, 0.0]}, {"a": [True, 1, 0.0]}))
        for first, second in ((True, 1), (False, 0), (1, 1.0), (0.0, -0.0)):
            with self.subTest(first=first, second=second):
                self.assertFalse(same_json_value({"a": [first]}, {"a": [second]}))

    def test_deep_containers_fail_before_recursive_validators_are_called(self):
        nested = {}
        root = nested
        for _ in range(60):
            nested["value"] = {}
            nested = nested["value"]
        with self.assertRaisesRegex(ValueError, "nesting-depth"):
            check_json_complexity(root)
        with self.assertRaisesRegex(DocumentError, "RESOURCE_LIMIT"):
            validate_document(root)

    def test_cycles_and_element_budgets_are_bounded(self):
        cyclic = []
        cyclic.append(cyclic)
        with self.assertRaisesRegex(ValueError, "cyclic"):
            check_json_complexity(cyclic)
        with self.assertRaisesRegex(ValueError, "element-count"):
            check_json_complexity(list(range(10)), max_elements=5)

    def test_boundary_nested_json_is_valid_under_limit(self):
        self.assertEqual(loads_strict(b'{"a":[1,2,{"c":3}]}'), {"a": [1, 2, {"c": 3}]})


if __name__ == "__main__":
    unittest.main()
