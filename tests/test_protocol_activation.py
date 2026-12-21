"""Model activation must retain its dependencies alongside native-root activation."""
import unittest

from sim.domain import DocumentError
from sim.protocol_contracts import GraphBindingContract, plan_graph_bindings


def registrations():
    base = GraphBindingContract(
        id="base", inet_version="4.7.0", kinds=frozenset({"network.test.base@1"}),
        renderer=lambda *_: None,
    )
    combined = GraphBindingContract(
        id="combined", inet_version="4.7.0", kinds=frozenset({"network.test.root@1"}),
        renderer=lambda *_: None, requires=frozenset({"base"}),
        native_root_app_kinds=frozenset({"network.test.root@1"}),
        native_root_app_source_contract=lambda *_: (),
        native_root_app_manifest_contract=lambda *_: {},
        activation_node_types=frozenset({"inet.test.Model"}),
        setting_claims=frozenset({"testMode"}),
        setting_source_contract=lambda *_: (),
    )
    return base, combined


def source(*, model=False, root=False, base=False):
    return {
        "facts": [{"kind": "network.test.base", "kindVersion": 1}] if base else [],
        "elements": [{"kind": "network.device", "properties": {
            "binding": {"nedType": "inet.test.Model"},
        }}] if model else [],
        "simulation": {"nativeRoot": {"applications": [
            {"kind": "network.test.root", "kindVersion": 1},
        ] if root else []}},
    }


class ProtocolActivationTests(unittest.TestCase):
    def test_native_root_alone_does_not_require_model_dependencies(self):
        plan = plan_graph_bindings(source(root=True), registrations())
        self.assertEqual([item.id for item in plan], ["combined"])

    def test_model_requires_its_dependencies_with_or_without_native_root(self):
        for root in (False, True):
            with self.subTest(root=root):
                with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
                    plan_graph_bindings(source(model=True, root=root), registrations())

    def test_combined_activation_orders_dependency_once(self):
        plan = plan_graph_bindings(source(model=True, root=True, base=True), registrations())
        self.assertEqual([item.id for item in plan], ["base", "combined"])


if __name__ == "__main__":
    unittest.main()
