from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from sim.app import AppState, apply_import


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities" / "inet-4.7.0.json").read_text(encoding="utf-8"))


class AppServiceTests(unittest.TestCase):
    def test_project_save_is_atomic_and_rejects_stale_revision(self):
        document = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            first = state.save_project({"name": "Regression", "document": document, "viewLayout": {"positions": {}, "zoom": 1}})
            stale = {
                "projectId": first["id"],
                "baseRevision": 0,
                "name": "Regression stale write",
                "document": document,
                "viewLayout": {"positions": {}, "zoom": 1},
            }
            with self.assertRaisesRegex(RuntimeError, "changed on disk"):
                state.save_project(stale)
            loaded = state.load_project(first["id"])
            self.assertEqual(loaded["document"]["revision"], 1)
            self.assertEqual(len(loaded["document"]["modules"]), 3)

    def test_import_apply_preserves_sources_and_does_not_mutate_input(self):
        source = b"id,nedType,nedName,gateSizes,parameters\nnode-01,inet.node.inet.StandardHost,Host01,\"{\"\"ethg\"\": 1}\",{}\n"
        document = {"schemaVersion": 1, "id": "empty", "revision": 0, "simTimeLimit": "2s", "seed": 1, "modules": [], "links": [], "settings": []}
        result = apply_import({
            "document": document,
            "files": [{"fileName": "Devices.csv", "contentBase64": base64.b64encode(source).decode("ascii")}],
            "mappings": [{"fileName": "Devices.csv", "tableIndex": 0, "target": "devices", "columns": {"id": 0, "nedType": 1, "nedName": 2, "gateSizes": 3, "parameters": 4}}],
        }, INVENTORY)
        self.assertEqual(len(document["modules"]), 0)
        self.assertEqual(result["document"]["modules"][0]["id"], "node-01")
        receipt = result["receipt"]["objects"][0]
        self.assertEqual(receipt["sourceCells"]["id"], "Devices.csv:R2C1")
        self.assertEqual(len(result["document"]["provenance"]["imports"]), 1)


if __name__ == "__main__":
    unittest.main()
