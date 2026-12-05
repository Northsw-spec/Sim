"""Bounded JSON adversarial input without recursion or silent key replacement."""
from __future__ import annotations

import unittest

from sim.domain import DocumentError, validate_document
from sim.json_contract import check_json_complexity, loads_strict


class JsonContractTests(unittest.TestCase):
    def test_duplicate_fields_and_nonfinite_constants_are_rejected(self):
        for value in (b'{"a":1,"a":2}', b'{"x":{"a":1,"a":2}}',
                      b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                loads_strict(value)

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
