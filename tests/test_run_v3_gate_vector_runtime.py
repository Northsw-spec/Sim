"""NED fixture mutations for live gateSize testing must stay bounded."""
from __future__ import annotations

import unittest

from tools.run_v3_gate_vector_runtime import augment_ned


NED = '''package sim.generated;
network SimNetwork_nativeproof
{
    submodules:
        accessPoint: AccessPoint {
            gates:
                ethg[1];
        }
        hostB: StandardHost {
            parameters:
                numApps = 1;
            gates:
                ethg[1];
        }
    connections:
        accessPoint.ethg[0] <--> hostB.ethg[0];
}
'''


class GateVectorRuntimeFixtureTests(unittest.TestCase):
    def test_only_hostB_port_vector_changes_in_control(self):
        baseline = augment_ned(NED, host_ethg_count=1)
        changed = augment_ned(NED, host_ethg_count=2)
        self.assertIn("gateProbe: GateVectorSizeProbe", baseline)
        self.assertIn("import sim.observers.GateVectorSizeProbe;", changed)
        self.assertIn("accessPoint: AccessPoint {\n            gates:\n                ethg[1];",
                      changed)
        self.assertIn("hostB: StandardHost {\n            parameters:\n"
                      "                numApps = 1;\n            gates:\n"
                      "                ethg[2];", changed)
        self.assertEqual(changed.replace("ethg[2];", "ethg[1];"), baseline)
        self.assertEqual(changed.count("gateProbe:"), 1)

    def test_untrusted_or_missing_native_fixture_is_rejected(self):
        for invalid in (
            NED.replace("hostB: StandardHost", "hostB: WrongHost"),
            NED.replace("                ethg[1];\n        }\n    connections",
                        "                ethg[0];\n        }\n    connections"),
            NED.replace("    connections:", "    noConnections:"),
            NED + NED,
            NED.replace("    connections:", "    connections:\n    connections:"),
            NED.replace("    connections:", "        gateProbe: GateVectorSizeProbe {}\n    connections:"),
        ):
            with self.subTest(length=len(invalid)), self.assertRaises(ValueError):
                augment_ned(invalid, host_ethg_count=2)
        with self.assertRaises(ValueError):
            augment_ned(NED, host_ethg_count=3)


if __name__ == "__main__":
    unittest.main()
