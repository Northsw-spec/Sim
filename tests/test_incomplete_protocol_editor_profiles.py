"""Paired UI facts remain editable while incomplete engine profiles are blocked."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from sim.engine_readiness import engine_binding_readiness
from tools.typed_v3_ipv4_fixture import (
    _add_interface, _add_link, _device, _new_document,
)

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


def direct_document() -> dict:
    document = _new_document("incomplete-protocol-editor", [
        _device("matrix-server", "host", 1),
        _device("matrix-client", "host", 1),
        _device("configurator", "configurator", 0),
    ], 1710)
    server_port = _add_interface(document, "matrix-server", 0, "192.0.2.123")
    client_port = _add_interface(document, "matrix-client", 0, "192.0.2.10")
    _add_link(document, "matrix-direct-link", server_port, client_port)
    document["simulation"]["simTimeLimit"] = "40s"
    return document


class IncompleteProtocolEditorProfileTests(unittest.TestCase):
    def test_partial_service_pairs_are_source_editable_but_not_engine_ready(self):
        profiles = (
            ("NTP", "network.service.ntp-server", 2,
             {"offsetMs": 125, "respond": True},
             "network.traffic.ntp-query", 1,
             {"samples": 2, "startTime": "2s"}),
            ("SNMP", "network.service.snmp-agent", 1,
             {"systemName": "matrix-server"},
             "network.traffic.snmp-get", 1,
             {"objectId": "1.3.6.1.2.1.1.5.0", "samples": 2,
              "intervalSeconds": 2, "startTime": "2s"}),
            ("Syslog", "network.service.syslog-collector", 1,
             {"maxSeverity": 5},
             "network.traffic.syslog-send", 1,
             {"facility": 16, "severity": 5, "messageText": "Matrix log",
              "messageCount": 2, "startTime": "2s"}),
            ("TFTP", "network.service.tftp-server", 1,
             {"fileName": "router.cfg", "fileText": "hostname router"},
             "network.traffic.tftp-read", 1,
             {"fileName": "switch.cfg", "startTime": "2s"}),
        )
        for label, server_kind, server_version, server_data, client_kind, client_version, client_data in profiles:
            facts = (
                {"id": label.lower() + "-server", "kind": server_kind,
                 "kindVersion": server_version, "ownerId": "matrix-server",
                 "data": server_data,
                 "references": [{"role": "interface", "targetId": "if-matrix-server-eth0"}]},
                {"id": label.lower() + "-client", "kind": client_kind,
                 "kindVersion": client_version, "ownerId": "matrix-client",
                 "data": client_data,
                 "references": [
                     {"role": "interface", "targetId": "if-matrix-client-eth0"},
                     {"role": "destination", "targetId": "matrix-server"},
                 ]},
            )
            for partial in facts:
                with self.subTest(protocol=label, fact=partial["kind"]):
                    document = direct_document()
                    document["facts"].append(partial)
                    readiness = engine_binding_readiness(document, INVENTORY)
                    self.assertFalse(readiness["engineCompilable"])
                    self.assertEqual(readiness["engineBlocker"]["code"], "MISSING_BINDING")


if __name__ == "__main__":
    unittest.main()
