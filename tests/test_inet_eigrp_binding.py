"""Focused EIGRP source projection and native route-log replay tests."""
from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from sim.binding_registry import GRAPH_BINDINGS
from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.engine_ir import EngineIR, EngineSetting
from sim.inet_eigrp_binding import (
    BINDING_ID, KINDS, PATHS, PROCESS, project_v3_eigrp_to_ir, source_eigrp_settings,
)
from sim.verified_eigrp_routes import verify_eigrp_route_state
from tools.typed_v3_eigrp_fixture import eigrp_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class EigrpBindingTests(unittest.TestCase):
    def test_native_projection_and_source_ownership(self):
        binding, = (b for b in GRAPH_BINDINGS if b.id == BINDING_ID)
        self.assertEqual(binding.kinds, KINDS)
        self.assertEqual(binding.setting_claims, PATHS)
        for passive in (False, True):
            with self.subTest(passive=passive):
                doc = eigrp_document(passive_peer=passive)
                original = copy.deepcopy(doc)
                plan = EngineIR.from_graph(doc)
                projected = project_v3_eigrp_to_ir(doc, plan, INVENTORY)
                settings = projected.settings[len(plan.settings):]
                self.assertEqual(settings, source_eigrp_settings(doc, plan, INVENTORY))
                self.assertEqual(doc, original)
                config = {s.module_id: ET.fromstring(s.value["value"])
                          for s in settings if s.path == "eigrp.configData"}
                a = config["router-a"].find("./Routing/EIGRP/ProcessIPv4")
                self.assertEqual(a.attrib, {"asNumber": "100"})
                self.assertEqual(a.findtext("MaximumPath"), "4")
                self.assertEqual(a.findtext("Variance"), "1")
                self.assertEqual([x.text for x in a.findall("PassiveInterface")],
                                 ["eth0", "eth1"] if passive else ["eth0"])
                self.assertEqual(
                    [(n.findtext("IPAddress"), n.findtext("Wildcard"))
                     for n in a.findall("./Networks/Network")],
                    [("192.168.1.0", "0.0.0.255"), ("192.168.60.0", "0.0.0.3")])
                self.assertEqual(config["router-b"].findtext(
                    "./Routing/EIGRP/ProcessIPv4/PassiveInterface"), "eth1")
                self.assertEqual([(s.module_id, s.value) for s in settings
                                  if s.path == "eigrp.routingTableModule6"],
                                 [("router-a", ""), ("router-b", "")])
                self.assertEqual([(s.module_id, s.value) for s in settings
                                  if s.path == "eigrp.routingTableModule"],
                                 [("router-a", "^.^.ipv4.routingTable"),
                                  ("router-b", "^.^.ipv4.routingTable")])
                compiled = compile_document(doc, INVENTORY)
                self.assertIn("*.R1.hasEigrp = true", compiled.ini_source)
                self.assertIn("*.R2.eigrp.configData = xml(", compiled.ini_source)
                self.assertIn('.R1.eigrp.routingTableModule6 = ""', compiled.ini_source)
                self.assertIn('*.R1.eigrp.routingTableModule = "^.^.ipv4.routingTable"',
                              compiled.ini_source)
                self.assertIn(".addStaticRoutes = false", compiled.ini_source)

    def test_rejects_bad_profiles_and_competing_authorities(self):
        base = eigrp_document()
        plan = EngineIR.from_graph(base)

        def fact(doc, identity):
            return next(f for f in doc["facts"] if f["id"] == identity)

        mutations = [
            lambda d: fact(d, "eigrp-router-a")["data"].update(asNumber=True),
            lambda d: fact(d, "eigrp-router-a")["data"].update(variance=129),
            lambda d: fact(d, "eigrp-router-a")["data"].update(maximumPaths=0),
            lambda d: fact(d, "eigrp-router-a")["references"].append(
                {"role": "passive", "targetId": "if-router-b-eth1"}),
            lambda d: fact(d, "ip-router-a-eth1")["data"].update(address="192.168.1.3"),
            lambda d: fact(d, "ip-router-a-eth1")["data"].update(address="255.255.255.255"),
            lambda d: d["facts"].remove(fact(d, "ip-router-a-eth0")),
            lambda d: d["facts"].append({**copy.deepcopy(fact(d, "eigrp-router-a")), "id": "duplicate"}),
            lambda d: d["facts"].append({"id": "extra-route", "kind": "network.ipv4.static-route",
                "kindVersion": 1, "ownerId": "router-a", "data": {}, "references": []}),
            lambda d: d["facts"].append({"id": "other-routing", "kind": "network.routing.ripv2.instance",
                "kindVersion": 1, "ownerId": "router-a", "data": {}, "references": []}),
            lambda d: fact(d, "ip-router-b-eth0")["data"].update(address="192.168.60.1"),
        ]
        for mutate in mutations:
            doc = copy.deepcopy(base)
            mutate(doc)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                project_v3_eigrp_to_ir(doc, plan, INVENTORY)
        for path in ("hasEigrp", "eigrp.configData", "hasIpv6", "ipv4.routingTable.routerId"):
            override = EngineSetting("module", path, False, module_id="router-a")
            with self.subTest(path=path), self.assertRaises(DocumentError):
                project_v3_eigrp_to_ir(base, replace(plan, settings=plan.settings + (override,)), INVENTORY)

    def test_rejects_source_drift(self):
        inventory = copy.deepcopy(INVENTORY)
        next(d for d in inventory["declarations"] if d["type"] == PROCESS)["sourceSha256"] = "0" * 64
        doc = eigrp_document()
        with self.assertRaises(DocumentError):
            project_v3_eigrp_to_ir(doc, EngineIR.from_graph(doc), inventory)


class EigrpRouteReplayTests(unittest.TestCase):
    def test_hash_bound_route_and_passive_control(self):
        line = "+R #12 5s SimNetwork.R1 192.168.60.1 192.168.2.0/24 192.168.60.2 eth1\n"
        for passive in (False, True):
            with self.subTest(passive=passive), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "results").mkdir()
                path = root / "results/routes.rt"
                raw = ("" if passive else line).encode()
                path.write_bytes(raw)
                manifest = {"rawFilesSha256": {"results/routes.rt": hashlib.sha256(raw).hexdigest()}}
                observed = verify_eigrp_route_state(root, manifest, eigrp_document(passive_peer=passive))
                self.assertEqual(observed["presentAtProbe"], not passive)
                path.write_bytes(raw + b"changed")
                with self.assertRaises(ValueError):
                    verify_eigrp_route_state(root, manifest, eigrp_document(passive_peer=passive))

    def test_rejects_wrong_route_or_late_installation(self):
        for line in (
            "+R #12 15s SimNetwork.R1 192.168.60.1 192.168.2.0/24 192.168.60.2 eth1\n",
            "+R #12 5s SimNetwork.R1 192.168.60.1 192.168.2.0/24 192.168.60.3 eth1\n",
            "+R #12 5s SimNetwork.R1 192.168.60.1 192.168.2.0/24 192.168.60.2 eth0\n",
        ):
            with self.subTest(line=line), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "results").mkdir()
                raw = line.encode()
                (root / "results/routes.rt").write_bytes(raw)
                manifest = {"rawFilesSha256": {"results/routes.rt": hashlib.sha256(raw).hexdigest()}}
                with self.assertRaises(ValueError):
                    verify_eigrp_route_state(root, manifest, eigrp_document())


if __name__ == "__main__":
    unittest.main()
