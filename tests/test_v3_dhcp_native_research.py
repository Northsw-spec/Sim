"""Source-only assertions about the experimental native DHCP boundary."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from sim.compiler import compile_document
from sim.domain import validate_document
from tools.run_v3_dhcp_native import (
    _check_fixture, _verified_native_log, POSITIVE, NO_OFFER,
)
from tools.typed_v3_dhcp_native_fixture import (
    native_dhcp_document, native_dhcp_expectations,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class DhcpNativeResearchSourceTests(unittest.TestCase):
    def test_two_research_documents_validate_without_executable_dhcp_facts(self):
        for delayed in (False, True):
            with self.subTest(delayed=delayed):
                document = native_dhcp_document(unavailable_server=delayed)
                original = copy.deepcopy(document)
                self.assertEqual(validate_document(document, INV), original)
                self.assertEqual(document["facts"], [])
                self.assertEqual(len(document["relations"]), 1)
                self.assertEqual(
                    {item["id"] for item in document["elements"]
                     if item["kind"] == "network.interface"},
                    {"server-if", "client-if"},
                )

    def test_compiler_generates_only_research_overrides_no_fake_client_lease(self):
        for delayed in (False, True):
            with self.subTest(delayed=delayed):
                document = native_dhcp_document(unavailable_server=delayed)
                result = compile_document(document, INV)
                _check_fixture(document, result, unavailable_server=delayed)
                xml = next(setting["value"]["value"]
                           for setting in document["inetOverrides"]["settings"]
                           if setting["moduleId"] == "configurator"
                           and setting["path"] == "config")
                self.assertIn('hosts="server" names="eth0" address="192.0.2.1"', xml)
                self.assertIn('<interface hosts="client" names="eth0" />', xml)
                self.assertNotIn('hosts="client" names="eth0" address=', xml)
                self.assertNotIn("192.0.2.100", result.ini_source)

    def test_native_control_has_exact_one_changed_engine_start_setting(self):
        positive = native_dhcp_document(unavailable_server=False)
        negative = native_dhcp_document(unavailable_server=True)
        self.assertEqual(positive["simulation"], negative["simulation"])
        self.assertEqual(positive["elements"], negative["elements"])
        self.assertEqual(positive["relations"], negative["relations"])
        self.assertEqual(positive["facts"], negative["facts"])
        self.assertEqual(len(positive["inetOverrides"]["settings"]),
                         len(negative["inetOverrides"]["settings"]))
        changed = [(x["moduleId"], x["path"], x["value"], y["value"])
                   for x, y in zip(positive["inetOverrides"]["settings"],
                                   negative["inetOverrides"]["settings"])
                   if x != y]
        self.assertEqual(changed, [
            ("server", "app[0].startTime",
             {"type": "duration", "value": "0s"},
             {"type": "duration", "value": "100s"}),
        ])

    def test_positive_and_negative_have_nonempty_scalar_oracles(self):
        pos = native_dhcp_expectations()
        neg = native_dhcp_expectations(unavailable_server=True)
        for expected in (pos, neg):
            self.assertEqual(expected["schemaVersion"], 1)
            self.assertEqual(len(expected["assertions"]), 2)
            self.assertEqual(expected["assertions"][0]["scalar"], "Pings sent")
            self.assertGreaterEqual(len(expected["logContains"]), 1)
        self.assertEqual(pos["assertions"][1]["operator"], ">=")
        self.assertEqual(neg["assertions"][1]["operator"], "=")
        self.assertEqual(neg["assertions"][1]["value"], 0)

    def test_preflight_rejects_source_with_embedded_executable_fact(self):
        doc = native_dhcp_document()
        doc["facts"].append({
            "id": "future", "kind": "network.future.made-up",
            "kindVersion": 1, "ownerId": "client",
            "data": {}, "references": [],
        })
        result = compile_document(native_dhcp_document(), INV)
        with self.assertRaisesRegex(RuntimeError, "must not use executable"):
            _check_fixture(doc, result, unavailable_server=False)

    def test_preflight_rejects_unexpected_server_start(self):
        doc = native_dhcp_document()
        doc["inetOverrides"]["settings"] = [
            ({**s, "value": {"type": "duration", "value": "1s"}}
             if s["moduleId"] == "server" and s["path"] == "app[0].startTime"
             else s)
            for s in doc["inetOverrides"]["settings"]
        ]
        result = compile_document(doc, INV)
        with self.assertRaisesRegex(RuntimeError, "control did not isolate"):
            _check_fixture(doc, result, unavailable_server=False)

    @staticmethod
    def _archived_log(root: Path, label: str, log: str):
        folder = root / label / "scenario-source-fixture"
        folder.mkdir(parents=True)
        raw = log.encode()
        (folder / "run.log").write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        manifest = {"commitSha": "0123456789abcdef" * 2 + "01234567",
                    "rawFilesSha256": {"run.log": digest}}
        (folder / "manifest.json").write_text(json.dumps(manifest))
        claimed = {"commitSha": manifest["commitSha"],
                   "rawFilesSha256": {"run.log": digest},
                   "status": "CUSTOM_ASSERTIONS_PASSED"}
        return folder, claimed

    def test_native_log_probe_refuses_out_of_order_and_missing_dora(self):
        good = "\n".join(native_dhcp_expectations()["logContains"]) + "\n"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, claimed = self._archived_log(root, POSITIVE, good)
            self.assertTrue(
                _verified_native_log(root, POSITIVE, claimed, negative=False)
                ["messageSequenceChecked"])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shuffled = "\n".join(reversed(native_dhcp_expectations()["logContains"]))
            _, claimed = self._archived_log(root, POSITIVE, shuffled)
            with self.assertRaisesRegex(RuntimeError, "order is contradictory"):
                _verified_native_log(root, POSITIVE, claimed, negative=False)

    def test_negative_log_probe_refuses_a_spurious_lease(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, claimed = self._archived_log(
                root, NO_OFFER, "Sending DHCPDISCOVER.\n"
            )
            self.assertTrue(
                _verified_native_log(root, NO_OFFER, claimed, negative=True)
                ["negativeNoLeaseChecked"])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            _, claimed = self._archived_log(
                root, NO_OFFER,
                "Sending DHCPDISCOVER.\nDHCPACK message arrived in REQUESTING state\n"
            )
            with self.assertRaisesRegex(RuntimeError, "bound a lease"):
                _verified_native_log(root, NO_OFFER, claimed, negative=True)

    def test_original_native_log_sha_binding_is_mandatory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder, claim = self._archived_log(
                root, NO_OFFER, "Sending DHCPDISCOVER.\n")
            (folder / "run.log").write_text("changed")
            with self.assertRaisesRegex(RuntimeError, "not SHA-bound"):
                _verified_native_log(root, NO_OFFER, claim, negative=True)


if __name__ == "__main__":
    unittest.main()
