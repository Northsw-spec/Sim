"""Independent engine-scale topology contract retained during native-v3 cleanup.

The scale generator is a separate historical native matrix and is not
silently discarded when the IPv4/static-route integration suite moves to v3.
"""
import unittest

from tools import run_engine_scale_matrix as scale_matrix


class EngineScaleGeneratorContractTests(unittest.TestCase):
    def test_scale_matrix_builds_switch_topologies_and_can_disable_traffic(self):
        star, active_assertions = scale_matrix.build_topology(
            25, topology="one-switch", traffic=True, label="unit"
        )
        two_switch, inactive_assertions = scale_matrix.build_topology(
            25, topology="two-switch", traffic=False, label="unit"
        )
        self.assertEqual(len([m for m in star["modules"]
                              if m["nedType"] == "inet.node.inet.StandardHost"]), 25)
        self.assertEqual(len([m for m in star["modules"]
                              if m["nedType"] == "inet.node.ethernet.EthernetSwitch"]), 1)
        self.assertEqual(len([m for m in two_switch["modules"]
                              if m["nedType"] == "inet.node.ethernet.EthernetSwitch"]), 2)
        self.assertEqual(len(two_switch["links"]), 26)
        self.assertEqual(len(active_assertions["assertions"]), 3)
        self.assertEqual(inactive_assertions["assertions"], [])
        self.assertEqual(sum(setting["path"] == "app[0].typename"
                             for setting in star["settings"]), 1)
        self.assertEqual(sum(setting["path"] == "app[0].typename"
                             for setting in two_switch["settings"]), 0)
        self.assertEqual(star["simTimeLimit"], "2s")


if __name__ == "__main__":
    unittest.main()
