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
        self.assertIn("sim/run_lifecycle.py", manifest["files"])
        self.assertIn("sim/run_evidence_store.py", manifest["files"])
        self.assertIn("sim/run_observations.py", manifest["files"])
        self.assertIn("tests/test_run_service_boundaries.py", manifest["files"])
        for path in manifest["files"]:
            self.assertTrue((ROOT / path).is_file(), path)
        workflow = (ROOT / ".github/workflows/pinned-v3-engine.yml").read_text(
            encoding="utf-8"
        )
        required = json.loads(
            (ROOT / "capabilities/engine-proof-coverage-v1.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(len(required["suites"]), 29)
        wlan = next(s for s in required["suites"] if s["id"] == "v3-wlan-infrastructure-evidence")
        self.assertEqual(wlan["expectedCases"], 2)
        self.assertEqual(sum(s["expectedCases"] for s in required["suites"] if s != wlan), 135)
        self.assertEqual(sum(len(s.get("observationOnlyIds", []))
                             for s in required["suites"]), 9)
        for suite in required["suites"]:
            self.assertIn(suite["id"], workflow)
        self.assertIn("run_v3_dhcp_product_integration.py", workflow)
        self.assertIn("run_v3_bgp_integration.py", workflow)
        self.assertIn("run_v3_nat_integration.py", workflow)
        self.assertIn("run_v3_acl_integration.py", workflow)
        static = (ROOT / ".github/workflows/static-ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("python tools/audit_product_scope.py", static)

    def test_native_extensions_are_only_registered_product_extensions(self):
        allowed = {
            "SimDhcpv6Information.ned", "SimDhcpv6Information.cc",
            "SimDns.ned", "SimDns.cc", "SimTftp.ned", "SimTftp.cc", "SimNtp.ned", "SimNtp.cc", "SimSyslog.ned", "SimSyslog.cc", "SimSnmp.ned", "SimSnmp.cc",
            "SimDhcpv6IaNa.ned", "SimDhcpv6IaNa.cc", "SimIpv6NetworkLayer.ned",
            "SimIpv6NeighbourDiscovery.ned",
            "CheckedDhcpServer.ned", "Rfc2131DhcpClient.ned",
            "StpResultRecorder.ned", "CheckedDhcpServer.cc",
            "Rfc2131DhcpClient.cc", "StpResultRecorder.cc",
            "ForwardingGraph.h",
        }
        paths = {
            path.name for path in (ROOT / "sim/observers").rglob("*")
            if path.is_file()
        }
        self.assertEqual(paths, allowed)


if __name__ == "__main__":
    unittest.main()
