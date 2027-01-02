"""Short compiler checks for the BFD, IPFIX and VXLAN exercise adapters."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.model_binding import executable_ned_types_for_document
from tools.typed_v3_ripng_fixture import ripng_direct_pair_document

ROOT = Path(__file__).resolve().parents[1]


class ProductProtocolBindingTests(unittest.TestCase):
    def test_ripng_selects_its_native_ipv6_module(self):
        inventory = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
        document = ripng_direct_pair_document()
        result = compile_document(document, inventory)
        self.assertIn("sim.observers.SimRipng", executable_ned_types_for_document(document))
        self.assertIn('app[0].typename = "sim.observers.SimRipng"', result.ini_source)

    def test_incident_and_repair_documents_select_the_native_app(self):
        inventory = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
        catalogue = json.loads((ROOT / "capabilities/scenarios.json").read_text())
        for scenario_id, module in (
            ("bfd-peer-silent", "sim.observers.SimBfd"),
            ("ipfix-missing-template", "sim.observers.SimIpfix"),
            ("vxlan-vni-mismatch", "sim.observers.SimVxlan"),
        ):
            scenario = next(s for s in catalogue["scenarios"] if s["id"] == scenario_id)
            sources = []
            for field in ("document", "repairDocument"):
                with self.subTest(scenario=scenario_id, field=field):
                    document = json.loads((ROOT / scenario[field]).read_text())
                    result = compile_document(document, inventory)
                    self.assertIn(module, executable_ned_types_for_document(document))
                    self.assertIn(f'.typename = "{module}"', result.ini_source)
                    sources.append(result.ini_source)
            self.assertNotEqual(*sources, scenario_id + " must change native settings")


if __name__ == "__main__":
    unittest.main()
