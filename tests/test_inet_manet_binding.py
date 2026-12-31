"""Focused native MANET source, ownership, and replay contract tests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.verified_manet_routes import verify_manet_routes
from tools.typed_v3_manet_fixture import CASE_IDS, manet_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class ManetBindingTests(unittest.TestCase):
    def test_native_router_settings_and_ping_composition(self):
        for case in CASE_IDS:
            with self.subTest(case=case):
                model = compile_document(manet_document(case), INVENTORY)
                self.assertIn('hostA.app[0].typename = "PingApp"', model.ini_source)
                if "-gpsr-" in case:
                    mode = "RNG" if case.endswith("rng") else "GG"
                    self.assertIn(f'hostA.gpsr.planarizationMode = "{mode}"', model.ini_source)
                    self.assertIn("hostA.gpsr.beaconInterval = 1s", model.ini_source)
                    self.assertIn("hostA.gpsr.maxJitter = 0.5s", model.ini_source)
                else:
                    self.assertIn("hostA.dsdv.helloInterval = 2s", model.ini_source)
                    self.assertIn("hostA.dsdv.routeLifetime = 8s", model.ini_source)

    def test_rejects_untyped_or_conflicting_native_router(self):
        for fault in ("missing", "duplicate", "wrong-type", "bad-timing", "bool",
                      "raw", "missing-address", "source-drift"):
            with self.subTest(fault=fault):
                doc = manet_document(CASE_IDS[0])
                inventory = json.loads(json.dumps(INVENTORY))
                fact = next(f for f in doc["facts"] if f["kind"] == "network.routing.gpsr")
                node = next(e for e in doc["elements"] if e["id"] == "host-a")
                if fault == "missing":
                    doc["facts"].remove(fact)
                elif fault == "duplicate":
                    doc["facts"].append({**fact, "id": "duplicate-gpsr"})
                elif fault == "wrong-type":
                    node["properties"]["binding"]["nedType"] = "inet.node.dsdv.DsdvRouter"
                elif fault == "bad-timing":
                    fact["data"]["validitySeconds"] = 2
                    fact["data"]["beaconSeconds"] = 2
                elif fault == "bool":
                    fact["data"]["beaconSeconds"] = True
                elif fault == "raw":
                    doc["inetOverrides"]["settings"].append({
                        "scope": "module", "moduleId": "host-a",
                        "path": "gpsr.beaconInterval", "value": {"type": "duration", "value": "3s"}})
                elif fault == "missing-address":
                    doc["facts"] = [f for f in doc["facts"] if f["id"] != "ip-a"]
                else:
                    next(d for d in inventory["declarations"]
                         if d["type"] == "inet.node.gpsr.GpsrRouter")["sourceSha256"] = "0" * 64
                with self.assertRaises(DocumentError):
                    compile_document(doc, inventory)

    def test_replay_checks_hash_and_causal_route_or_neighbor_evidence(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "run.log"
            def write(raw):
                log.write_bytes(raw)
                return {"rawFilesSha256": {"run.log": hashlib.sha256(raw).hexdigest()}}

            raw = (b"Processing beacon: address = 192.168.42.2, position = ...\n"
                   b"Next hop found: source = 192.168.42.1, destination = 192.168.42.2, nextHop: 192.168.42.2")
            manifest = write(raw)
            self.assertEqual(verify_manet_routes(root, manifest, manet_document(CASE_IDS[0]))
                             ["counts"]["nextHopsToDestination"], 1)
            log.write_bytes(raw + b"tampered")
            with self.assertRaises(ValueError):
                verify_manet_routes(root, manifest, manet_document(CASE_IDS[0]))
            with self.assertRaises(ValueError):
                verify_manet_routes(root, write(raw), manet_document(CASE_IDS[2]))
            dropped = (b"[WARN] No next hop found, dropping packet: source = <unspec>, "
                       b"destination = 192.168.42.2\n")
            self.assertEqual(verify_manet_routes(root, write(dropped), manet_document(CASE_IDS[2]))
                             ["counts"]["droppedWithoutNextHop"], 1)
            manifest = write(b"add route ??? 192.168.42.2/32 gw:192.168.42.2 metric:1 if:wlan0 seqNo:2 expiryTime:8.5")
            self.assertEqual(verify_manet_routes(root, manifest, manet_document(CASE_IDS[3]))
                             ["destinationRouteAdditions"], 1)
            with self.assertRaises(ValueError):
                verify_manet_routes(root, manifest, manet_document(CASE_IDS[4]))
            verify_manet_routes(root, write(b""), manet_document(CASE_IDS[4]))


if __name__ == "__main__":
    unittest.main()
