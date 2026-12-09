"""Reject contradictory authored gate sizes without inventing NED evaluation."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import unittest

from sim.domain import DocumentError
from sim.engine_ir import (
    EngineIR, EngineNode, EngineSetting, validate_engine_ir,
)
from sim.compiler import compile_document
from sim.gate_size_authority import validate_authored_gate_size_authorities
from sim.ned_gate_vector_size_contracts import NedGateVectorSizeSource

HOST = "inet.node.inet.StandardHost"
AP = "inet.node.wireless.AccessPoint"
UNREVIEWED = "inet.node.inet.Router"


def node(*, owner=HOST, gates=None, params=None):
    return EngineNode(
        "host", owner, "host",
        gates if gates is not None else {"ethg": 1},
        params if params is not None else {},
    )


def module_override(name, value, *, owner="host"):
    return EngineSetting("module", name, value, module_id=owner)


def audit(n=None, settings=(), version="4.7.0", contracts=None):
    kwargs = {"contracts": contracts} if contracts is not None else {}
    validate_authored_gate_size_authorities(
        (n or node(),), settings, version, **kwargs,
    )


class AuthoredNedGateSizeAuthorityTests(unittest.TestCase):
    def test_explicit_gate_and_matching_integer_parameter_agree(self):
        for size in (0, 1, 2):
            with self.subTest(size=size):
                audit(node(gates={"ethg": size},
                           params={"numEthInterfaces": size}))
                audit(node(gates={"ethg": size}),
                      (module_override("numEthInterfaces", size),))
                audit(node(gates={"ethg": size},
                           params={"numEthInterfaces": size}),
                      (module_override("numEthInterfaces", size),))

    def test_conflicting_fixed_ned_parameter_fails(self):
        for wrong in (0, 2, True, 1.0, "1", {"type": "list", "value": []}):
            with self.subTest(wrong=wrong):
                with self.assertRaisesRegex(DocumentError, "CONFLICTING_GATE_SIZE_AUTHORITY"):
                    audit(node(params={"numEthInterfaces": wrong}))

    def test_conflicting_module_ini_parameter_fails(self):
        for wrong in (0, 2, True, 1.0, "1"):
            with self.subTest(wrong=wrong):
                with self.assertRaisesRegex(DocumentError, "CONFLICTING_GATE_SIZE_AUTHORITY"):
                    audit(settings=(module_override("numEthInterfaces", wrong),))

    def test_other_module_and_unrelated_path_do_not_conflict(self):
        audit(settings=(
            module_override("numEthInterfaces", 2, owner="other"),
            module_override("numApps", 3),
            module_override("wlan[0].numEthInterfaces", 3),
        ))
        audit(node(params={"numApps": 2}))

    def test_wildcard_size_override_is_ambiguous_when_explicit_gate_exists(self):
        for pattern in ("**", "host*", "unrelated"):
            with self.subTest(pattern=pattern):
                with self.assertRaisesRegex(DocumentError, "AMBIGUOUS_GATE_SIZE_AUTHORITY"):
                    audit(settings=(EngineSetting(
                        "pattern", "numEthInterfaces", 1, pattern=pattern,
                    ),))
        audit(settings=(EngineSetting(
            "pattern", "numApps", 3, pattern="**",
        ),))

    def test_parameter_only_does_not_claim_a_gate_length(self):
        audit(node(gates={}, params={"numEthInterfaces": 2}))
        audit(node(gates={}, params={"numEthInterfaces": 2}),
              (module_override("numEthInterfaces", 2),))
        audit(node(gates={}), (
            EngineSetting("pattern", "numEthInterfaces", 2, pattern="**"),
        ))

    def test_no_guesses_for_unsized_or_unreviewed_module_gate(self):
        audit(node(owner=AP, gates={"ethg": 1},
                   params={"numEthInterfaces": 2}))
        audit(node(owner=UNREVIEWED, gates={"ethg": 1},
                   params={"numEthInterfaces": 2}))
        audit(node(owner="inet.node.inet.StandardHost", gates={"someFuture": 1},
                   params={"numEthInterfaces": 2}))

    def test_all_reviewed_vector_symbol_families_are_checked(self):
        for gate, symbol in (
            ("radioIn", "numWlanInterfaces"),
            ("pppg", "numPppInterfaces"),
            ("ethg", "numEthInterfaces"),
        ):
            with self.subTest(gate=gate):
                audit(node(gates={gate: 1}, params={symbol: 1}))
                with self.assertRaisesRegex(DocumentError, "CONFLICTING_GATE_SIZE_AUTHORITY"):
                    audit(node(gates={gate: 1}, params={symbol: 2}))

    def test_version_gate_and_duplicate_reviewed_binding_fail_closed(self):
        # No source contract may be projected across a different engine pin.
        audit(node(params={"numEthInterfaces": 2}), version="5.0.0")
        duplicate = (
            NedGateVectorSizeSource(HOST, "ethg", "numEthInterfaces"),
            NedGateVectorSizeSource(HOST, "ethg", "numEthInterfaces"),
        )
        with self.assertRaisesRegex(DocumentError, "AMBIGUOUS_GATE_SIZE_AUTHORITY"):
            audit(contracts=duplicate)

    def test_source_validator_scales_with_bounded_number_of_ini_settings(self):
        # The source documents permit 50k INI settings. Ensure a large
        # unrelated list does not change semantics or introduce false hits.
        settings = tuple(
            module_override("otherParameter" + str(i), i, owner="other")
            for i in range(2500)
        )
        audit(settings=settings)
        with self.assertRaisesRegex(DocumentError, "CONFLICTING_GATE_SIZE_AUTHORITY"):
            audit(settings=settings + (module_override("numEthInterfaces", 2),))


class ProductGateSizeIngressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.inventory = json.loads(
            (root / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8")
        )
        cls.document = json.loads(
            (root / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8")
        )

    def test_final_engine_ir_refuses_conflicting_fixed_size_parameter(self):
        plan = EngineIR.from_legacy(self.document)
        self.assertIs(validate_engine_ir(plan, self.inventory), plan)
        changed = replace(plan, nodes=tuple(
            replace(n, parameters={**n.parameters, "numEthInterfaces": 2})
            if n.identity == "host-a" else n
            for n in plan.nodes
        ))
        with self.assertRaisesRegex(DocumentError, "CONFLICTING_GATE_SIZE_AUTHORITY"):
            validate_engine_ir(changed, self.inventory)

    def test_final_engine_ir_refuses_module_ini_and_wildcard_conflicts(self):
        plan = EngineIR.from_legacy(self.document)
        for setting, code in (
            (module_override("numEthInterfaces", 2, owner="host-a"),
             "CONFLICTING_GATE_SIZE_AUTHORITY"),
            (EngineSetting("pattern", "numEthInterfaces", 1, pattern="**"),
             "AMBIGUOUS_GATE_SIZE_AUTHORITY"),
        ):
            with self.subTest(setting=setting):
                changed = replace(plan, settings=plan.settings + (setting,))
                with self.assertRaisesRegex(DocumentError, code):
                    validate_engine_ir(changed, self.inventory)

    def test_compiler_rejects_conflicting_authored_gate_size_before_ned_emit(self):
        import copy
        baseline = copy.deepcopy(self.document)
        self.assertEqual(compile_document(baseline, self.inventory).status,
                         "GENERATED_NOT_RUN")
        for mutation in ("parameter", "ini"):
            doc = copy.deepcopy(self.document)
            if mutation == "parameter":
                next(m for m in doc["modules"] if m["id"] == "host-a")[
                    "parameters"]["numEthInterfaces"] = 2
            else:
                doc["settings"].append({
                    "scope": "module", "moduleId": "host-a",
                    "path": "numEthInterfaces", "value": 2,
                })
            from sim.semantic import migrate_v1_to_v2
            # The legacy fixture contains configurator XML; v2 intentionally
            # refuses that unrelated legacy network authority without typed
            # addresses. Remove only that XML setting to isolate this gate
            # conflict in its supported, source-only v2 projection.
            v2_source = copy.deepcopy(doc)
            v2_source["settings"] = [
                item for item in v2_source["settings"]
                if not (item["scope"] == "module" and item["path"] == "config")
            ]
            migrated = migrate_v1_to_v2(v2_source, self.inventory)
            for schema, input_document in ((1, doc), (2, migrated)):
                with self.subTest(mutation=mutation, schema=schema):
                    with self.assertRaisesRegex(
                        DocumentError, "CONFLICTING_GATE_SIZE_AUTHORITY"
                    ):
                        compile_document(input_document, self.inventory)


    def test_document_only_skips_exactly_authority_not_ir_structure(self):
        plan = EngineIR.from_legacy(self.document)
        changed = replace(plan, nodes=tuple(
            replace(n, parameters={**n.parameters, "numEthInterfaces": 2})
            if n.identity == "host-a" else n
            for n in plan.nodes
        ))
        self.assertIs(
            validate_engine_ir(
                changed, self.inventory, enforce_gate_size_authority=False,
            ),
            changed,
        )
        with self.assertRaisesRegex(DocumentError, "CONFLICTING_GATE_SIZE_AUTHORITY"):
            validate_engine_ir(changed, self.inventory)
        malformed = replace(changed, nodes=tuple(
            replace(n, gate_sizes={"ethg": -1})
            if n.identity == "host-a" else n for n in changed.nodes
        ))
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE_SIZE"):
            validate_engine_ir(
                malformed, self.inventory, enforce_gate_size_authority=False,
            )

    def test_editable_v2_v3_documents_preserve_gate_conflicts_as_readiness(self):
        import copy
        from sim.domain import validate_document
        from sim.semantic import migrate_v1_to_v2, engine_binding_readiness
        from sim.semantic_v3 import migrate_v1_to_v3

        clean = copy.deepcopy(self.document)
        clean["settings"] = [
            setting for setting in clean["settings"]
            if not (setting["scope"] == "module" and setting["path"] == "config")
        ]
        for schema, migrated in (
            (2, migrate_v1_to_v2(clean, self.inventory)),
            (3, migrate_v1_to_v3(clean, self.inventory)),
        ):
            with self.subTest(schema=schema):
                self.assertTrue(
                    engine_binding_readiness(migrated, self.inventory)[
                        "engineCompilable"
                    ]
                )
                document = copy.deepcopy(migrated)
                if schema == 2:
                    bound = next(
                        d["binding"] for d in document["devices"]
                        if d["binding"]["nedType"] == HOST
                    )
                else:
                    bound = next(
                        e["properties"]["binding"] for e in document["elements"]
                        if e["kind"] == "network.device"
                        and e["properties"]["binding"]["nedType"] == HOST
                    )
                bound["parameters"]["numEthInterfaces"] = 2
                snapshot = copy.deepcopy(document)
                self.assertEqual(validate_document(document, self.inventory), snapshot)
                readiness = engine_binding_readiness(document, self.inventory)
                self.assertFalse(readiness["engineCompilable"])
                self.assertEqual(
                    readiness["engineBlocker"]["code"],
                    "CONFLICTING_GATE_SIZE_AUTHORITY",
                )
                self.assertEqual(document, snapshot)

    def test_ambiguous_size_wildcard_is_readiness_blocker_not_document_loss(self):
        import copy
        from sim.domain import validate_document
        from sim.semantic import engine_binding_readiness
        from sim.semantic_v3 import migrate_v1_to_v3

        clean = copy.deepcopy(self.document)
        clean["settings"] = [
            setting for setting in clean["settings"]
            if not (setting["scope"] == "module" and setting["path"] == "config")
        ]
        document = migrate_v1_to_v3(clean, self.inventory)
        document["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**",
            "path": "numEthInterfaces", "value": 1,
        })
        snapshot = copy.deepcopy(document)
        self.assertEqual(validate_document(document, self.inventory), snapshot)
        readiness = engine_binding_readiness(document, self.inventory)
        self.assertFalse(readiness["engineCompilable"])
        self.assertEqual(
            readiness["engineBlocker"]["code"], "AMBIGUOUS_GATE_SIZE_AUTHORITY",
        )
        self.assertEqual(document, snapshot)


if __name__ == "__main__":
    unittest.main()
