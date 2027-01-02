"""Focused source, ownership, application composition and evidence tests for AODV."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.verified_aodv_discovery import verify_aodv_discovery
from tools.typed_v3_aodv_fixture import aodv_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class AodvBindingTests(unittest.TestCase):
    def test_native_app_and_ping_share_distinct_slots(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                model = compile_document(aodv_document(destination_enabled=enabled), INVENTORY)
                self.assertIn('hostA.app[0].typename = "Aodv"', model.ini_source)
                self.assertIn('hostA.app[1].typename = "PingApp"', model.ini_source)
                self.assertIn("hostA.app[0].activeRouteTimeout = 3s", model.ini_source)
                self.assertEqual('hostB.app[0].typename = "Aodv"' in model.ini_source, enabled)

    def test_invalid_facts_interfaces_and_conflicting_authorities(self):
        for fault in ("duplicate", "wrong-host", "missing-ip", "raw-app", "bad-value", "source-drift"):
            with self.subTest(fault=fault):
                doc = aodv_document()
                inventory = json.loads(json.dumps(INVENTORY))
                aodv = next(f for f in doc["facts"] if f["kind"] == "network.routing.aodv")
                if fault == "duplicate":
                    doc["facts"].append({**aodv, "id": "duplicate-aodv"})
                elif fault == "wrong-host":
                    next(e for e in doc["elements"] if e["id"] == "host-a")["properties"]["binding"]["nedType"] = "inet.node.inet.StandardHost"
                elif fault == "missing-ip":
                    doc["facts"] = [f for f in doc["facts"] if f["id"] != "ip-a"]
                elif fault == "raw-app":
                    doc["inetOverrides"]["settings"].append(
                        {"scope": "module", "moduleId": "host-a", "path": "numApps", "value": 1})
                elif fault == "bad-value":
                    aodv["data"]["retries"] = True
                else:
                    next(d for d in inventory["declarations"] if d["type"] == "inet.routing.aodv.Aodv")["sourceSha256"] = "0" * 64
                with self.assertRaises(DocumentError):
                    compile_document(doc, inventory)

    def test_replay_requires_hash_and_native_discovery_reply(self):
        from sim.verified_aodv_discovery import _DISCOVERY, _REQUEST, _REPLY
        with TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "run.log"
            doc = aodv_document()
            raw = "\n".join((_DISCOVERY, _REQUEST, _REPLY)).encode()
            log.write_bytes(raw)
            manifest = {"rawFilesSha256": {"run.log": hashlib.sha256(raw).hexdigest()}}
            self.assertEqual(verify_aodv_discovery(root, manifest, doc)["counts"]["replies"], 1)
            log.write_bytes(raw + b"changed")
            with self.assertRaises(ValueError):
                verify_aodv_discovery(root, manifest, doc)
            raw = _DISCOVERY.encode()
            log.write_bytes(raw)
            manifest["rawFilesSha256"]["run.log"] = hashlib.sha256(raw).hexdigest()
            with self.assertRaises(ValueError):
                verify_aodv_discovery(root, manifest, doc)
            control = verify_aodv_discovery(root, manifest, aodv_document(destination_enabled=False))
            self.assertEqual(control["counts"]["replies"], 0)


if __name__ == "__main__":
    unittest.main()
