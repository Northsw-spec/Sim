"""Typed EngineIR and final execution contract remain independently owned."""
from __future__ import annotations

import json
import unittest
from dataclasses import replace
from pathlib import Path

from sim.domain import DocumentError
from sim.engine_ir import EngineIR, validate_engine_ir
from sim.ir_validation import validate_engine_ir as validate_ir_contracts

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


class IrValidationBoundaryTests(unittest.TestCase):
    def _plan(self):
        fixture = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(
            encoding="utf-8"))
        return EngineIR.from_legacy(fixture)

    def test_public_boundary_delegates_to_exact_same_ir_validation(self):
        plan = self._plan()
        self.assertIs(validate_engine_ir(plan, INV), plan)
        self.assertIs(validate_ir_contracts(plan, INV), plan)
        invalid = replace(plan, nodes=plan.nodes + (plan.nodes[0],))
        for check in (validate_engine_ir, validate_ir_contracts):
            with self.subTest(check=check.__module__):
                with self.assertRaisesRegex(DocumentError, "DUPLICATE_ID"):
                    check(invalid, INV)

    def test_data_contract_has_no_compile_or_runtime_dependency(self):
        model = (ROOT / "sim/engine_ir.py").read_text(encoding="utf-8")
        final = (ROOT / "sim/ir_validation.py").read_text(encoding="utf-8")
        self.assertLess(len(model.splitlines()), 400)
        self.assertGreater(len(final.splitlines()), 300)
        self.assertIn("from .ir_validation import validate_engine_ir as validate",
                      model)
        self.assertIn("def validate_engine_ir(", final)
        self.assertNotIn("from .compiler", final)
        self.assertNotIn("from .protocol_projection", final)
        self.assertNotIn("from .binding_registry", final)
        self.assertNotIn("from .inet_", final)


if __name__ == "__main__":
    unittest.main()
