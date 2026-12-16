"""Typed EngineIR and final execution contract remain independently owned."""
from __future__ import annotations

import ast
import json
import unittest
from dataclasses import replace
from pathlib import Path
from hashlib import sha256

from sim.compiler import compile_document
from sim.semantic_v3 import project_v3_for_engine
from tools.typed_v3_compound_fixture import cross_pod_document, cross_pod_ethernet_document
from tools.typed_v3_multiapp_fixture import three_family_document
from tools.typed_v3_directed_fixture import directed_packet_document

from sim.domain import DocumentError
from sim.engine_ir import EngineGroup, EngineIR, validate_engine_ir
from sim.ir_validation import validate_engine_ir as validate_ir_contracts

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


class IrValidationBoundaryTests(unittest.TestCase):
    def _plan(self):
        fixture = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json").read_text(
            encoding="utf-8"))
        return EngineIR.from_graph(fixture)

    def test_public_boundary_delegates_to_exact_same_ir_validation(self):
        plan = self._plan()
        self.assertIs(validate_engine_ir(plan, INV), plan)
        self.assertIs(validate_ir_contracts(plan, INV), plan)
        invalid = replace(plan, nodes=plan.nodes + (plan.nodes[0],))
        for check in (validate_engine_ir, validate_ir_contracts):
            with self.subTest(check=check.__module__):
                with self.assertRaisesRegex(DocumentError, "DUPLICATE_ID"):
                    check(invalid, INV)

    def test_projection_and_rendering_match_reviewed_fingerprints(self):
        # These fingerprints bind the canonical IR, NED and INI for each
        # product fixture. The OSPF source was corrected to direct v3 and no
        # longer carries false legacy naming metadata, so its v3 fingerprint
        # intentionally uses the canonical-v3 naming policy.
        baselines = {
            cross_pod_document: (
                "3f9f5e75fb31bbb072e66ed7d1f5af4e4317a43f1007a8e77396f1cf3c6d82ef",
                "640ed82dcba835efa6930be173dde9b6bb7bbb68b3b14ec8413b4816b1e58db0",
                "50744f8b6ec8349af698b737cb424f7fc7aff2a42c20d85916cc893bf7e6c71d",
            ),
            cross_pod_ethernet_document: (
                "614f6d959673c30c90316d096c96a5f78c47a7848157fa415f4d5f811c9667c5",
                "9e467d74ca23165fa97b22d255e4bc83784f0dc32406da48f4ce6bf1a3646f55",
                "b81dbbf5a216a8d98f8fee2c578658249ae882a8dbe09e1e08ef40023ab27848",
            ),
            three_family_document: (
                # The pinned IPv4 adapter now owns the explicit global Cmdenv
                # setting needed to retain INET's native route snapshot. Since
                # the canonical NED name binds the full EngineIR fingerprint,
                # the generated network identifier changes with that setting.
                "e24c94fd3a3b64479d35fed1dcca9d5c4d54b9d046c7845b0f67137553b5b898",
                "9b90c5885a2d5e03b4a1c6d64dbf9435fa4c6316b51373a576b63d4d9601cb93",
                "92d66deed41b927012409e53704c52cf29fa21015b30c2ae383dfdbd4d9bf396",
            ),
            directed_packet_document: (
                "dc0e6a58a41c32322315fdb022f663f7429e2aa0bb0954ca031de36f09fe12a1",
                "09545f2dbd28edd5bbdece733a640f858373c302caa2c2ca2e3a0f7de3f9fca3",
                "f1c6ee2e8af022eaaf5939d06aa75e65718ca6d4a1969c5ebeebfaa05a314163",
            ),
        }
        for build, expected in baselines.items():
            with self.subTest(fixture=build.__name__):
                doc = build()
                plan = project_v3_for_engine(doc, INV)
                if build is three_family_document:
                    self.assertNotIn("migrationMetadata", doc)
                    self.assertEqual(plan.naming_policy, "canonical-v3")
                model = compile_document(doc, INV)
                outputs = (json.dumps(plan.stable_fingerprint(), sort_keys=True),
                           model.ned_source, model.ini_source)
                self.assertEqual(tuple(sha256(v.encode()).hexdigest() for v in outputs), expected)

    def test_pre_split_diagnostics_and_precedence(self):
        plan = self._plan()
        node, *others = plan.nodes
        link, = plan.connections
        cases = [
            (replace(plan, naming_policy="unknown"), "INVALID_NAMING_POLICY", "$"),
            (replace(plan, nodes=(replace(node, gate_sizes={"ethg": True}), *others),
                     connections=(replace(link, direction="bad"),)),
             "INVALID_GATE_SIZE", "$.elements[0]"),
            (replace(plan, connections=(replace(link, target=link.source),)),
             "SELF_LINK", "$.relations[0]"),
            (replace(plan, connections=(replace(link, channel_type=node.ned_type),)),
             "INVALID_CHANNEL_TYPE", "$.relations[0]"),
            (replace(plan, settings=plan.settings[:1] * 2),
             "DUPLICATE_SETTING", "$.settings[1]"),
            (replace(plan, nodes=(replace(node, parameters={"fcsMode": "fixed"}), *others)),
             "DUPLICATE_SEMANTIC_AUTHORITY", "$.settings[0]"),
        ]
        for invalid, code, path in cases:
            with self.subTest(code=code):
                with self.assertRaises(DocumentError) as caught:
                    validate_engine_ir(invalid, INV)
                self.assertEqual((caught.exception.code, caught.exception.path), (code, path))

    def test_missing_ancestor_does_not_depend_on_group_order(self):
        for missing in ("absent", []):
            groups = (EngineGroup("child", "parent"), EngineGroup("parent", missing))
            for order in (groups, groups[::-1]):
                with self.subTest(groups=order):
                    with self.assertRaises(DocumentError) as caught:
                        validate_engine_ir(replace(self._plan(), groups=order), INV)
                    self.assertEqual(caught.exception.code, "MISSING_REFERENCE")
                    self.assertEqual(caught.exception.path, "$")

    def test_data_contract_has_no_compile_or_runtime_dependency(self):
        model = (ROOT / "sim/engine_ir.py").read_text(encoding="utf-8")
        final = (ROOT / "sim/ir_validation.py").read_text(encoding="utf-8")
        self.assertLess(len(model.splitlines()), 400)
        self.assertGreater(len(final.splitlines()), 300)
        self.assertIn("from .ir_validation import validate_engine_ir as validate",
                      model)
        self.assertIn("def validate_engine_ir(", final)
        for name in ("ir_validation", "ir_connections"):
            source = (ROOT / f"sim/{name}.py").read_text(encoding="utf-8")
            for fn in ast.walk(ast.parse(source)):
                if isinstance(fn, ast.FunctionDef):
                    self.assertLessEqual(fn.end_lineno - fn.lineno + 1, 80, fn.name)
            self.assertNotIn("from .compiler", source)
            self.assertNotIn("from .protocol_projection", source)
            self.assertNotIn("from .binding_registry", source)
            self.assertNotIn("from .inet_", source)


if __name__ == "__main__":
    unittest.main()
