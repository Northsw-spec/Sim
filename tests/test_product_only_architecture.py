"""Product-only repository invariants: enforce canonical executable architecture."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from tools.audit_product_scope import active_sources, audit_paths

ROOT = Path(__file__).resolve().parents[1]


class ProductOnlyArchitectureTests(unittest.TestCase):
    def test_no_prohibited_files_or_nonproduct_source_text(self):
        violations = audit_paths(active_sources())
        self.assertEqual(violations, [], "\n".join(violations[:40]))

    def test_source_bundle_and_native_ci_only_ship_product_files(self):
        manifest = json.loads(
            (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["files"], sorted(set(manifest["files"])),
                         "the offline source allowlist must be sorted and unique")
        self.assertIn("tools/audit_product_scope.py", manifest["files"])
        self.assertIn("tests/test_product_only_architecture.py", manifest["files"])
        self.assertIn("tests/test_http_disconnect.py", manifest["files"])
        self.assertIn("tests/test_interface_contracts.py", manifest["files"])
        self.assertIn("sim/protocol_contracts.py", manifest["files"])
        self.assertIn("sim/protocol_projection.py", manifest["files"])
        self.assertIn("tests/test_protocol_architecture_layers.py", manifest["files"])
        self.assertIn("sim/inet_bgpv4_binding.py", manifest["files"])
        self.assertIn("sim/verified_bgp_routes.py", manifest["files"])
        self.assertIn("tests/test_inet_bgpv4_binding.py", manifest["files"])
        self.assertIn("tools/run_v3_bgp_integration.py", manifest["files"])
        self.assertIn("tools/typed_v3_bgp_fixture.py", manifest["files"])
        self.assertIn("sim/inet_ospfv3_binding.py", manifest["files"])
        self.assertIn("sim/pcap_ospfv3.py", manifest["files"])
        self.assertIn("tests/test_inet_ospfv3_binding.py", manifest["files"])
        self.assertIn("tests/test_pcap_ospfv3.py", manifest["files"])
        self.assertIn("tools/run_v3_ospfv3_integration.py", manifest["files"])
        self.assertIn("tools/typed_v3_ospfv3_fixture.py", manifest["files"])
        self.assertIn("sim/inet_ipv4_nat_binding.py", manifest["files"])
        self.assertIn("sim/pcap_udp.py", manifest["files"])
        self.assertIn("sim/pcap_ipv4_nat.py", manifest["files"])
        self.assertIn("tests/test_inet_ipv4_nat_binding.py", manifest["files"])
        self.assertIn("tests/test_pcap_udp.py", manifest["files"])
        self.assertIn("tools/run_v3_nat_integration.py", manifest["files"])
        self.assertIn("tools/typed_v3_nat_fixture.py", manifest["files"])
        for path in ("sim/inet_pim_binding.py", "sim/pcap_pim.py",
                     "tests/test_inet_pim_binding.py", "tools/run_v3_pim_integration.py",
                     "tools/typed_v3_pim_fixture.py", "docs/TYPED_PIM_BINDING.md"):
            self.assertIn(path, manifest["files"])
        for path in ("sim/observers/SimRipng.ned", "sim/observers/cpp/SimRipng.cc",
                     "sim/pcap_ripng.py", "tools/run_v3_ripng_integration.py"):
            self.assertIn(path, manifest["files"])
        self.assertIn("sim/run_lifecycle.py", manifest["files"])
        self.assertIn("sim/run_evidence_store.py", manifest["files"])
        self.assertIn("sim/run_observations.py", manifest["files"])
        self.assertIn("tests/test_run_service_boundaries.py", manifest["files"])
        for path in manifest["files"]:
            self.assertTrue((ROOT / path).is_file(), path)
        catalogue = json.loads((ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))
        scenario_sources = {
            entry[key] for entry in catalogue["scenarios"]
            for key in ("document", "repairDocument", "expectations", "repairExpectations")
            if entry.get(key)
        }
        self.assertFalse(scenario_sources - set(manifest["files"]),
                         "offline packages must contain every catalogue source and rubric")
        workflow = (ROOT / ".github/workflows/pinned-v3-engine.yml").read_text(
            encoding="utf-8"
        )
        required = json.loads(
            (ROOT / "capabilities/engine-proof-coverage-v1.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(len(required["suites"]), 39)
        wlan = next(s for s in required["suites"] if s["id"] == "v3-wlan-infrastructure-evidence")
        self.assertEqual(wlan["expectedCases"], 2)
        self.assertEqual(sum(s["expectedCases"] for s in required["suites"] if s != wlan), 170)
        self.assertEqual(sum(len(s.get("observationOnlyIds", []))
                             for s in required["suites"]), 9)
        for suite in required["suites"]:
            self.assertIn(suite["id"], workflow)
        self.assertIn("run_v3_dhcp_product_integration.py", workflow)
        self.assertIn("run_v3_bgp_integration.py", workflow)
        self.assertIn("run_v3_nat_integration.py", workflow)
        self.assertIn("run_v3_acl_integration.py", workflow)
        self.assertIn("run_v3_pim_integration.py", workflow)
        self.assertIn("run_v3_ripng_integration.py", workflow)
        static = (ROOT / ".github/workflows/static-ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("python tools/audit_product_scope.py", static)

    def test_native_extensions_are_only_registered_product_extensions(self):
        from sim.model_binding import EXTRA_NEDS, PRODUCT_EXTENSION_SOURCES
        allowed = {"ForwardingGraph.h"}
        for extension, sources in PRODUCT_EXTENSION_SOURCES.items():
            if extension == "SimLiveScheduler":
                continue  # Its source is in sim/native.
            allowed.update(name + ".cc" for name in sources)
            allowed.update(name + ".ned" for name in (*sources, *EXTRA_NEDS.get(extension, ())))
        paths = {
            path.name for path in (ROOT / "sim/observers").rglob("*")
            if path.is_file()
        }
        self.assertEqual(paths, allowed)


if __name__ == "__main__":
    unittest.main()
