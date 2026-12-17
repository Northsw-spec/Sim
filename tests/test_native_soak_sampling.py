"""Resource sampling must not hold product locks during deep measurements."""
from __future__ import annotations

import threading
import unittest
from unittest.mock import patch

import tests.native_soak_acceptance as soak
from tools.typed_v3_ppp_fixture import ethernet_ppp_document, ppp_direct_document


class TrackingLock:
    def __init__(self) -> None:
        self.held = False

    def __enter__(self):
        if self.held:
            raise AssertionError("run lock was recursively acquired")
        self.held = True
        return self

    def __exit__(self, *_args) -> None:
        self.held = False


class FakeState:
    ACTIVE_RUN_STATUSES = {"QUEUED", "PREPARING", "RUNNING"}

    def __init__(self) -> None:
        self.lock = TrackingLock()
        self.runs = {
            "active": {"id": "active", "status": "RUNNING",
                       "diagnostics": {"samples": [1, 2, 3]}},
            "finished": {"id": "finished", "status": "CUSTOM_ASSERTIONS_PASSED"},
        }
        self.workers = {"active": threading.current_thread()}
        self.extensions = {"inet": object()}


class RunStateSamplingTests(unittest.TestCase):
    def test_detailed_gc_diagnostics_do_not_enumerate_live_objects(self):
        with patch.object(
            soak.gc, "get_objects",
            side_effect=AssertionError("live GC census can perturb tuple construction"),
        ):
            sample = soak._python_gc_diagnostics()

        self.assertEqual(len(sample["pythonGcCounts"]), 3)
        self.assertTrue(all(type(value) is int for value in sample["pythonGcCounts"]))
        for field in ("pythonGcObjects", "pythonGcDictObjects", "pythonGcListObjects",
                      "pythonGcTupleObjects", "pythonGcSetObjects"):
            self.assertIsNone(sample[field], field)

    def test_deep_size_runs_after_global_run_lock_is_released(self):
        state = FakeState()
        measure = soak.deep_container_size

        def measure_unlocked(snapshot, *args):
            self.assertFalse(state.lock.held)
            return measure(snapshot, *args)

        with patch.object(soak, "deep_container_size", side_effect=measure_unlocked):
            sample = soak.sample_run_state(state, detailed=True)

        self.assertEqual(sample["runHistoryCount"], 2)
        self.assertEqual(sample["runStatuses"], {
            "RUNNING": 1, "CUSTOM_ASSERTIONS_PASSED": 1,
        })
        self.assertEqual(sample["activeRuns"], 1)
        self.assertEqual(sample["runWorkerRegistryCount"], 1)
        self.assertEqual(sample["aliveRunWorkerThreads"], 1)
        self.assertEqual(sample["extensionCacheCount"], 1)
        self.assertGreater(sample["runMetadataGraphBytes"], 0)

    def test_non_detailed_sample_skips_deep_graph_walk(self):
        state = FakeState()
        with patch.object(soak, "deep_container_size", side_effect=AssertionError):
            sample = soak.sample_run_state(state, detailed=False)
        self.assertIsNone(sample["runMetadataGraphBytes"])
        self.assertEqual(sample["runHistoryCount"], 2)

    def test_changing_nested_mapping_omits_only_approximate_size(self):
        state = FakeState()
        with patch.object(
            soak, "deep_container_size",
            side_effect=RuntimeError("concurrent mutation"),
        ):
            sample = soak.sample_run_state(state, detailed=True)
        self.assertIsNone(sample["runMetadataGraphBytes"])
        self.assertEqual(sample["activeRuns"], 1)
        self.assertEqual(sample["runHistoryCount"], 2)

    def test_concurrency_horizon_extends_simulation_and_ping_app(self):
        for source in (ppp_direct_document(), ethernet_ppp_document()):
            with self.subTest(document=source["id"]):
                extended = soak.extend_concurrent_fixture_horizon(source, seconds=3600)
                self.assertEqual(extended["simulation"]["simTimeLimit"], "3600s")
                probes = [fact for fact in extended["facts"]
                          if fact["kind"] == "network.traffic.icmp"
                          and fact["kindVersion"] == 2]
                self.assertTrue(probes)
                self.assertTrue(all(fact["data"]["stopTime"] == "3600s"
                                    for fact in probes))
                # The source fixture stays a short ordinary packet test.
                original_probe = next(fact for fact in source["facts"]
                                      if fact["kind"] == "network.traffic.icmp")
                self.assertEqual(source["simulation"]["simTimeLimit"], "6s")
                self.assertEqual(original_probe["data"]["stopTime"], "5s")

    def test_concurrency_horizon_rejects_a_fixture_without_typed_icmp(self):
        source = {"simulation": {"simTimeLimit": "6s"}, "facts": []}
        with self.assertRaisesRegex(ValueError, "executable typed ICMP"):
            soak.extend_concurrent_fixture_horizon(source, seconds=3600)
        self.assertEqual(source["simulation"]["simTimeLimit"], "6s")

    def test_concurrency_horizon_rejects_invalid_bound(self):
        source = ppp_direct_document()
        with self.assertRaisesRegex(ValueError, "integer number of seconds"):
            soak.extend_concurrent_fixture_horizon(source, seconds=True)


if __name__ == "__main__":
    unittest.main()
