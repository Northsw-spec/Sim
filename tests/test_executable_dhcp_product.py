"""Product compiler tests for real @3 DHCP NED/INI, not mock leases."""
from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import unittest
from xml.etree import ElementTree as ET

from sim.assess import (
    classify_assertion_result, evaluate_assertions,
    evaluate_log_assertions, validate_expectations,
)
from sim.compiler import compile_document
from sim.binding_registry import project_v3_network
from sim.engine_ir import EngineIR
from sim.domain import DocumentError, validate_document
from sim.model_binding import executable_ned_types_for_document
from sim.engine_readiness import engine_binding_readiness
from sim.engine_artifacts import PRODUCT_EXTENSION_ENGINE_FIELDS
from tools.run_v3_dhcp_product_integration import (
    _is_expected_native_dhcp_manifest,
)
from tools.typed_v3_dhcp_product_fixture import (
    typed_v3_dhcp_document, typed_v3_dhcp_staggered_document,
    typed_v3_dhcp_no_offer_document, typed_v3_dhcp_last_host_document,
    typed_v3_dhcp_t1_renew_document, typed_v3_dhcp_t2_rebind_document,
    typed_v3_dhcp_dual_t1_document,
    typed_v3_dhcp_expectations,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class ExecutableDhcpProductTests(unittest.TestCase):
    def model(self, document=None):
        return compile_document(
            typed_v3_dhcp_document() if document is None else document,
            INV,
        )

    def test_dhcp_native_extension_registry_pins_exact_cpp_and_ned_bytes(self):
        # Catch stale product source hashes in fast static CI before the
        # expensive compiled INET job starts. The actual engine runner
        # independently enforces the same fail-closed source identity.
        modules = [
            item for item in INV["productModules"]
            if item.get("extension") == "SimCheckedDhcp"
        ]
        self.assertEqual(
            {m["type"] for m in modules},
            {"sim.observers.CheckedDhcpServer",
             "sim.observers.Rfc2131DhcpClient"},
        )
        for module in modules:
            for field, sha_field in (
                ("cppSource", "cppSourceSha256"),
                ("nedSource", "nedSourceSha256"),
            ):
                with self.subTest(module=module["type"], field=field):
                    source = ROOT / module[field]
                    self.assertTrue(source.is_file())
                    self.assertEqual(
                        hashlib.sha256(source.read_bytes()).hexdigest(),
                        module[sha_field],
                        "product source SHA256 registry must be updated "
                        "atomically with source code",
                    )

    def test_native_dhcp_integration_accepts_current_manifest_and_rejects_legacy(self):
        manifest = {
            "schemaVersion": 2,
            "extensions": [{
                "name": "SimCheckedDhcp",
                "nedTypes": [
                    "sim.observers.CheckedDhcpServer",
                    "sim.observers.Rfc2131DhcpClient",
                ],
            }],
            "engine": {field: "pinned" for field in PRODUCT_EXTENSION_ENGINE_FIELDS},
        }
        self.assertTrue(_is_expected_native_dhcp_manifest(manifest))

        mutations = (
            {**manifest, "schemaVersion": 1},
            {**manifest, "schemaVersion": True},
            {**manifest, "extensions": []},
            {**manifest, "engine": {"inet": "4.7.0"}},
            {**manifest, "extensions": [{
                **manifest["extensions"][0], "name": "OtherExtension",
            }]},
            {**manifest, "extensions": [{
                **manifest["extensions"][0],
                "nedTypes": manifest["extensions"][0]["nedTypes"] * 2,
            }]},
        )
        for invalid in mutations:
            with self.subTest(manifest=invalid):
                self.assertFalse(_is_expected_native_dhcp_manifest(invalid))

    def test_bound_ipv4_probe_includes_its_pinned_inet_type_header(self):
        # The real native build previously failed despite source-only tests
        # passing: DhcpClient.h does not transitively declare
        # Ipv4InterfaceData. Keep this explicit C++ dependency visible in
        # fast CI; the compiled native job remains the final authority.
        cpp = (ROOT / "sim/observers/cpp/Rfc2131DhcpClient.cc").read_text(
            encoding="utf-8")
        self.assertIn(
            '#include "inet/networklayer/ipv4/Ipv4InterfaceData.h"',
            cpp,
        )
        self.assertIn(
            'ie->getProtocolData<Ipv4InterfaceData>()->getIPAddress()',
            cpp,
        )
        self.assertIn('DhcpClient::handleDhcpAck(ack)', cpp)
        self.assertLess(
            cpp.index('DhcpClient::handleDhcpAck(ack)'),
            cpp.index('ie->getProtocolData<Ipv4InterfaceData>()'),
        )
        self.assertIn(
            'recordScalar("dhcpLastBoundIpv4U32"', cpp,
        )
        self.assertIn('recordScalar("dhcpT2RebindRequestsSent"', cpp)
        self.assertIn('recordScalar("dhcpT2RebindAcksAccepted"', cpp)
        self.assertIn('const bool wasRebinding = clientState == REBINDING', cpp)

    def test_t1_renewal_evidence_requires_real_native_ack_not_only_ping(self):
        # Both genuine PingApp scalars AND *native client lifecycle scalars*
        # must be present. A noisy or suppressed Cmdenv log cannot be
        # misinterpreted as a successful lease.
        expected = typed_v3_dhcp_expectations(t1_renewal=True)
        validate_expectations(expected)
        names = {"client-a": "clientA"}
        icmp = [
            {"module": "Lab.clientA.app[1]", "name": "Pings sent",
             "rawValue": "5", "line": 1},
            {"module": "Lab.clientA.app[1]", "name": "pingRxSeq:count",
             "rawValue": "5", "line": 2},
        ]
        native = [
            {"module": "Lab.clientA.app[0]", "name": "dhcpT1RenewRequestsSent",
             "rawValue": "1", "line": 3},
            {"module": "Lab.clientA.app[0]", "name": "dhcpT1RenewAcksAccepted",
             "rawValue": "1", "line": 4},
            {"module": "Lab.clientA.app[0]", "name": "dhcpLastBoundIpv4U32",
             "rawValue": "3221226084", "line": 5},
        ]
        result = evaluate_assertions(expected, names, icmp + native)
        self.assertTrue(all(x["passed"] for x in result))
        self.assertEqual(classify_assertion_result(expected, result, []),
                         "SCENARIO_VERIFIED")
        for missing in native:
            with self.subTest(missing=missing["name"]):
                incomplete = evaluate_assertions(expected, names,
                                                 icmp + [x for x in native if x != missing])
                self.assertEqual(classify_assertion_result(expected, incomplete, []),
                                 "NOT_OBSERVABLE")
        for index in (0, 1, 2):
            with self.subTest(bad=native[index]["name"]):
                zero = copy.deepcopy(native)
                zero[index]["rawValue"] = "0"
                wrong = evaluate_assertions(expected, names, icmp + zero)
                self.assertEqual(classify_assertion_result(expected, wrong, []),
                                 "SCENARIO_REJECTED")

    def test_exact_v3_source_compiles_to_real_checked_inet_apps(self):
        doc = typed_v3_dhcp_document()
        before = copy.deepcopy(doc)
        result = validate_document(doc, INV)
        self.assertEqual(before, result)
        model = self.model(doc)
        self.assertEqual(model.status, "GENERATED_NOT_RUN")
        for value in ("sim.observers.CheckedDhcpServer",
                      "sim.observers.Rfc2131DhcpClient", "PingApp"):
            self.assertIn(value, model.ini_source)
        for value in ("app[0].numReservedAddresses = 100",
                      "app[0].maxNumClients = 100",
                      'app[0].gateway = "192.0.2.1"',
                      'app[0].interface = "eth0"'):
            self.assertIn(value, model.ini_source)
        self.assertIn("192.0.2.100", doc["facts"][1]["data"]["poolStart"])
        self.assertNotIn("192.0.2.100", model.ini_source)
        self.assertIn("192.0.2.1", model.ini_source)
        self.assertTrue(engine_binding_readiness(doc, INV)["engineCompilable"])
        self.assertEqual(doc, before)

    def test_product_extension_types_selected_from_fact_ownership(self):
        actual = executable_ned_types_for_document(typed_v3_dhcp_document())
        self.assertEqual(
            actual & {"sim.observers.CheckedDhcpServer",
                      "sim.observers.Rfc2131DhcpClient"},
            {"sim.observers.CheckedDhcpServer",
             "sim.observers.Rfc2131DhcpClient"},
        )
        self.assertIn("inet.node.inet.StandardHost", actual)

    def test_single_dhcp_client_without_ping_is_compilable(self):
        doc = typed_v3_dhcp_document(with_ping=False, second_client=False)
        model = self.model(doc)
        self.assertIn("CheckedDhcpServer", model.ini_source)
        self.assertIn("Rfc2131DhcpClient", model.ini_source)
        self.assertNotIn("PingApp", model.ini_source)

    def test_legacy_source_only_v2_dhcp_stays_nonexecutable(self):
        doc = typed_v3_dhcp_document(with_ping=False)
        for fact in doc["facts"]:
            if fact["kind"].startswith("network.service.dhcp"):
                fact["kindVersion"] = 2
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            self.model(doc)
        self.assertNotIn("sim.observers.CheckedDhcpServer",
                         executable_ned_types_for_document(doc))

    def test_invalid_subnet_source_and_leases_rejected_before_runtime(self):
        for mutate in (
            lambda d: d["facts"][1]["data"].update(subnet="192.0.2.0/25"),
            lambda d: d["facts"][1]["data"].update(poolStart="192.0.2.1"),
            lambda d: d["facts"][1]["data"].update(dnsServers=["192.0.2.53"]),
            lambda d: d["facts"][1]["data"].update(router="192.0.2.254"),
            # Leases below the native product minimum remain unsupported;
            # a 14s lease is now valid because T2 is exercised separately.
            lambda d: d["facts"][1]["data"].update(leaseTime="9s"),
            lambda d: d["elements"][0]["properties"]["binding"]["parameters"].update(numApps=1),
            lambda d: d["inetOverrides"]["settings"].append({
                "scope": "module", "moduleId": "server",
                "path": "app[0].typename", "value": "DhcpServer",
            }),
        ):
            doc = typed_v3_dhcp_document()
            mutate(doc)
            with self.subTest(mut=mutate), self.assertRaises(DocumentError):
                self.model(doc)

    def test_no_fake_client_static_address_and_no_unwired_client(self):
        doc = typed_v3_dhcp_document()
        doc["facts"].append({
            "id": "fake-assigned-client", "kind": "network.ipv4.address",
            "kindVersion": 1, "ownerId": "client-a-eth0",
            "data": {"address": "192.0.2.100", "prefixLength": 24},
            "references": [],
        })
        with self.assertRaises(DocumentError):
            self.model(doc)
        doc = typed_v3_dhcp_document()
        doc["relations"].pop()
        with self.assertRaises(DocumentError):
            self.model(doc)

    def test_native_lease_time_is_exact_int32_seconds_not_fractional(self):
        for authored, canonical in (
            ("60s", "60s"), ("60.0s", "60s"), ("1min", "60s"),
            ("60000ms", "60s"), ("0.5min", "30s"), ("1.5min", "90s"),
        ):
            with self.subTest(author=authored):
                doc = typed_v3_dhcp_document()
                doc["facts"][1]["data"]["leaseTime"] = authored
                before = copy.deepcopy(doc)
                model = self.model(doc)
                self.assertIn(
                    f"*.{model.module_names['server']}.app[0].leaseTime = {canonical}",
                    model.ini_source,
                )
                self.assertEqual(doc, before)

        for invalid in ("60.5s", "60500ms", "2147483648s"):
            with self.subTest(invalid=invalid):
                doc = typed_v3_dhcp_document()
                doc["facts"][1]["data"]["leaseTime"] = invalid
                with self.assertRaisesRegex(DocumentError, "integral"):
                    self.model(doc)

    def test_t1_renewal_has_real_native_runtime_contract(self):
        doc = typed_v3_dhcp_t1_renew_document()
        original = copy.deepcopy(doc)
        result = validate_document(doc, INV)
        self.assertEqual(result, original)
        model = self.model(doc)
        self.assertEqual(model.status, "GENERATED_NOT_RUN")
        self.assertIn(
            f"*.{model.module_names['server']}.app[0].leaseTime = 30s",
            model.ini_source)
        self.assertIn(
            f"*.{model.module_names['client-a']}.app[1].startTime = 18s",
            model.ini_source)
        self.assertIn(
            f"*.{model.module_names['client-a']}.app[1].stopTime = 23s",
            model.ini_source)
        self.assertNotIn("192.0.2.100", model.ini_source)
        self.assertEqual(doc, original)
        rubric = typed_v3_dhcp_expectations(t1_renewal=True)
        self.assertEqual(len(rubric["assertions"]), 5)
        self.assertEqual(rubric["assertions"][2]["scalar"],
                         "dhcpT1RenewRequestsSent")
        self.assertEqual(rubric["assertions"][3]["scalar"],
                         "dhcpT1RenewAcksAccepted")
        self.assertEqual(rubric["assertions"][4]["scalar"],
                         "dhcpLastBoundIpv4U32")
        self.assertEqual(rubric["assertions"][4]["value"], 3221226084)
        self.assertEqual(rubric.get("logContains", []), [])

    def test_dual_clients_renew_distinct_bound_ipv4_addresses(self):
        doc = typed_v3_dhcp_dual_t1_document()
        original = copy.deepcopy(doc)
        result = validate_document(doc, INV)
        self.assertEqual(result, original)
        model = self.model(doc)
        self.assertEqual(model.status, "GENERATED_NOT_RUN")
        self.assertEqual(doc, original)
        self.assertIn('*.clientB.app[0].startTime = 2s', model.ini_source)
        for host, start, stop in (("clientA", "18s", "23s"),
                                  ("clientB", "19s", "23s")):
            with self.subTest(host=host):
                for key, value in (("app[1].typename", '"PingApp"'),
                                   ("app[1].startTime", start),
                                   ("app[1].stopTime", stop)):
                    self.assertIn(f"*.{host}.{key} = {value}", model.ini_source)
                self.assertIn(f'*.{host}.app[0].typename = '
                              '"sim.observers.Rfc2131DhcpClient"', model.ini_source)
        self.assertIn("*.server.app[0].leaseTime = 30s", model.ini_source)
        # Client IPv4 assignments must only arise in the actual native
        # packet exchange, not through an authored INI or simulator fake.
        self.assertNotIn("192.0.2.100", model.ini_source)
        self.assertNotIn("192.0.2.101", model.ini_source)
        self.assertEqual(doc["inetOverrides"]["settings"], [])
        rubric = typed_v3_dhcp_expectations(t1_renewal=True, dual_t1=True)
        self.assertEqual(len(rubric["assertions"]), 10)
        assigned = [a for a in rubric["assertions"]
                    if a["scalar"] == "dhcpLastBoundIpv4U32"]
        self.assertEqual([(a["moduleId"], a["value"]) for a in assigned],
                         [("client-a", 3221226084),
                          ("client-b", 3221226085)])
        self.assertEqual({a["moduleId"] for a in rubric["assertions"]},
                         {"client-a", "client-b"})

    def test_dual_t1_native_evidence_rejects_duplicate_lease_or_missing_ack(self):
        rubric = typed_v3_dhcp_expectations(t1_renewal=True, dual_t1=True)
        names = {"client-a": "clientA", "client-b": "clientB"}
        sca = [
            {"module": f"Lab.{names[item['moduleId']]}.{item['moduleSuffix']}",
             "name": item["scalar"],
             "rawValue": str(item["value"] if item["operator"] == "="
                             else item["value"] + 1),
             "line": i + 1}
            for i, item in enumerate(rubric["assertions"])
        ]
        good = evaluate_assertions(rubric, names, sca)
        self.assertEqual(len(good), 10)
        self.assertEqual(classify_assertion_result(rubric, good, []),
                         "SCENARIO_VERIFIED")
        for host in ("client-a", "client-b"):
            for name in ("dhcpT1RenewRequestsSent",
                         "dhcpT1RenewAcksAccepted"):
                with self.subTest(host=host, missing=name):
                    cut = [x for x in sca if not (
                        x["name"] == name
                        and x["module"].endswith(names[host] + ".app[0]"))]
                    checked = evaluate_assertions(rubric, names, cut)
                    self.assertEqual(classify_assertion_result(
                        rubric, checked, []), "NOT_OBSERVABLE")
        # A duplicated lease must fail even if both clients have successful
        # PingApp replies and at least one accepted native renewal.
        wrong = copy.deepcopy(sca)
        next(x for x in wrong
             if x["module"] == "Lab.clientB.app[0]"
             and x["name"] == "dhcpLastBoundIpv4U32")[
                 "rawValue"] = "3221226084"
        checked = evaluate_assertions(rubric, names, wrong)
        self.assertEqual(classify_assertion_result(rubric, checked, []),
                         "SCENARIO_REJECTED")
        # A duplicate original .sca record must never be treated as one
        # successful observation.
        repeated = sca + [copy.deepcopy(sca[-1])]
        checked = evaluate_assertions(rubric, names, repeated)
        self.assertEqual(classify_assertion_result(rubric, checked, []),
                         "NOT_OBSERVABLE")

    def test_t2_native_rebinding_compiles_only_for_bounded_server_outage(self):
        doc = typed_v3_dhcp_t2_rebind_document()
        before = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), before)
        model = self.model(doc)
        self.assertEqual(model.status, "GENERATED_NOT_RUN")
        self.assertIn("scenarioManager: ScenarioManager", model.ned_source)
        for marker in ("scenarioManager.script", "disconnect", "14.9s",
                       "connect", "25.9s", "Eth100M"):
            self.assertIn(marker, model.ini_source)
        scenario_script = next(
            line for line in model.ini_source.splitlines()
            if "scenarioManager.script" in line
        )
        encoded_xml = scenario_script.split(" = xml(", 1)[1][:-1]
        events = ET.fromstring(ast.literal_eval(encoded_xml))
        self.assertEqual(len(events.findall("disconnect")), 1)
        self.assertEqual(events.find("disconnect").attrib, {
            "t": "14.9s", "src-module": "switch", "src-gate": "ethg[0]",
        })
        self.assertEqual(len(events.findall("connect")), 1)
        self.assertEqual(events.find("connect").attrib, {
            "t": "25.9s", "src-module": "switch", "src-gate": "ethg[0]",
            "dest-module": "server", "dest-gate": "ethg[0]",
            "channel-type": "inet.node.ethernet.Eth100M",
        })
        self.assertEqual(doc, before)

        # A long enough horizon without an outage remains valid: native
        # INET owns whether a renewal reaches T2 in that particular run.
        for limit in ("26s", "27s", "29s", "30s"):
            with self.subTest(limit=limit):
                doc = typed_v3_dhcp_t1_renew_document()
                doc["simulation"]["simTimeLimit"] = limit
                self.assertEqual(self.model(doc).status, "GENERATED_NOT_RUN")

    def test_t2_recovery_rejects_unproven_or_misdirected_link_sequences(self):
        def move_both_transitions_to_client_link(document):
            for fact in document["facts"]:
                if fact["kind"] in (
                    "network.fault.link-down", "network.fault.link-up",
                ):
                    fact["ownerId"] = "link-client-a"

        def remove_scenario_manager(document):
            document["elements"] = [
                element for element in document["elements"]
                if element["id"] != "scenario-manager"
            ]

        mutations = (
            ("missing-link-up", lambda d: d["facts"].remove(next(
                f for f in d["facts"] if f["kind"] == "network.fault.link-up"
            ))),
            ("missing-manager", remove_scenario_manager),
            ("down-after-t1", lambda d: next(
                f for f in d["facts"] if f["kind"] == "network.fault.link-down"
            )["data"].update(at="15s")),
            ("up-at-t2", lambda d: next(
                f for f in d["facts"] if f["kind"] == "network.fault.link-up"
            )["data"].update(at="26s")),
            ("wrong-link", lambda d: next(
                f for f in d["facts"] if f["kind"] == "network.fault.link-down"
            ).update(ownerId="link-client-a")),
            ("wrong-up-link", lambda d: next(
                f for f in d["facts"] if f["kind"] == "network.fault.link-up"
            ).update(ownerId="link-client-a")),
            ("client-link-pair", move_both_transitions_to_client_link),
            ("horizon-before-t2", lambda d: d["simulation"].update(simTimeLimit="26s")),
            ("offset-server-start", lambda d: next(
                f for f in d["facts"] if f["id"] == "dhcp-server"
            )["data"].update(startTime="1s")),
        )
        for label, mutate in mutations:
            with self.subTest(case=label):
                doc = typed_v3_dhcp_t2_rebind_document()
                mutate(doc)
                with self.assertRaises(DocumentError):
                    self.model(doc)

    def test_t2_rebinding_evidence_requires_lost_t1_and_bound_t2_ack(self):
        expected = typed_v3_dhcp_expectations(t2_rebinding=True)
        validate_expectations(expected)
        names = {"client-a": "clientA"}
        values = {
            "Pings sent": "5", "pingRxSeq:count": "5",
            "dhcpT1RenewRequestsSent": "1",
            "dhcpT1RenewAcksAccepted": "0",
            "dhcpT2RebindRequestsSent": "1",
            "dhcpT2RebindAcksAccepted": "1",
            "dhcpLastBoundIpv4U32": "3221226084",
        }
        scalars = [
            {"module": "Lab.clientA." + item.get("moduleSuffix", "app[1]"),
             "name": item["scalar"], "rawValue": values[item["scalar"]],
             "line": index + 1}
            for index, item in enumerate(expected["assertions"])
        ]
        result = evaluate_assertions(expected, names, scalars)
        self.assertEqual(len(result), 7)
        self.assertTrue(all(item["passed"] for item in result))
        by_scalar = {item["scalar"]: item for item in result}
        # Native .sca scalar values remain text in evidence reports.
        self.assertEqual(by_scalar["dhcpT1RenewAcksAccepted"]["actual"], "0")
        self.assertEqual(by_scalar["dhcpLastBoundIpv4U32"]["actual"],
                         "3221226084")
        self.assertEqual(classify_assertion_result(expected, result, []),
                         "SCENARIO_VERIFIED")
        for required in ("dhcpT1RenewRequestsSent", "dhcpT1RenewAcksAccepted",
                         "dhcpT2RebindRequestsSent", "dhcpT2RebindAcksAccepted",
                         "dhcpLastBoundIpv4U32"):
            with self.subTest(missing=required):
                incomplete = evaluate_assertions(expected, names,
                    [row for row in scalars if row["name"] != required])
                self.assertEqual(classify_assertion_result(expected, incomplete, []),
                                 "NOT_OBSERVABLE")
        for scalar, bad_value in (("dhcpT1RenewAcksAccepted", "1"),
                                  ("dhcpT2RebindRequestsSent", "0"),
                                  ("dhcpT2RebindAcksAccepted", "0"),
                                  ("dhcpLastBoundIpv4U32", "3221226085")):
            with self.subTest(invalid=scalar):
                corrupted = copy.deepcopy(scalars)
                next(row for row in corrupted if row["name"] == scalar)[
                    "rawValue"] = bad_value
                checked = evaluate_assertions(expected, names, corrupted)
                self.assertEqual(classify_assertion_result(expected, checked, []),
                                 "SCENARIO_REJECTED")

    def test_server_must_use_real_host_address_not_network_or_broadcast(self):
        from sim.inet_dhcp_binding import _static_ip
        for address in ("192.0.2.0", "192.0.2.255"):
            with self.subTest(address=address):
                doc = typed_v3_dhcp_document()
                doc["facts"][0]["data"]["address"] = address
                doc["facts"][1]["data"]["router"] = address
                with self.assertRaisesRegex(DocumentError, "usable host"):
                    _static_ip(doc, "server-eth0", doc["facts"][1]["data"])

    def test_dhcp_reversed_cables_and_disabled_switch_port(self):
        # Bidirectional Ethernet does not depend on source/target order.
        doc = typed_v3_dhcp_document()
        for link in doc["relations"]:
            link["sourceId"], link["targetId"] = link["targetId"], link["sourceId"]
        self.assertEqual(self.model(doc).status, "GENERATED_NOT_RUN")

        # An administratively disabled switch port must never silently
        # receive a valid executable DHCP application.
        doc = typed_v3_dhcp_document()
        switch_port = next(e for e in doc["elements"]
                           if e["id"] == "switch-eth1")
        switch_port["properties"]["adminState"] = "down"
        with self.assertRaises(DocumentError):
            self.model(doc)

    def test_staggered_dhcp_source_schedules_real_native_app_startup(self):
        doc = typed_v3_dhcp_staggered_document()
        before = copy.deepcopy(doc)
        model = self.model(doc)
        self.assertEqual(model.status, "GENERATED_NOT_RUN")
        for host, seconds in (("server", "1s"), ("client-a", "2s"),
                              ("client-b", "3s")):
            name = model.module_names[host]
            self.assertIn(
                f"*.{name}.app[0].startTime = {seconds}", model.ini_source,
            )
        self.assertIn('app[1].typename = "PingApp"', model.ini_source)
        self.assertEqual(before, doc)

    def test_dhcp_negative_source_changes_only_server_start(self):
        positive = typed_v3_dhcp_document()
        negative = typed_v3_dhcp_no_offer_document()
        self.assertEqual(negative["simulation"], positive["simulation"])
        self.assertEqual(negative["relations"], positive["relations"])
        self.assertEqual(negative["elements"], positive["elements"])
        server = next(f for f in negative["facts"] if f["id"] == "dhcp-server")
        self.assertEqual(server["data"].pop("startTime"), "11.9s")
        negative["id"] = positive["id"]
        self.assertEqual(positive, negative)

        actual = typed_v3_dhcp_no_offer_document()
        model = self.model(actual)
        self.assertEqual(model.status, "GENERATED_NOT_RUN")
        self.assertIn(
            f"*.{model.module_names['server']}.app[0].startTime = 11.9s",
            model.ini_source,
        )
        self.assertEqual(
            [x["operator"] for x in typed_v3_dhcp_expectations(
                no_offer=True)["assertions"]],
            [">=", "="],
        )

    def test_dhcp_startup_source_oracle_rejects_swapped_client_timers(self):
        document = validate_document(typed_v3_dhcp_staggered_document(), INV)
        plan = project_v3_network(document, EngineIR.from_graph(document), INV)
        starts = {
            s.module_id: s.value["value"] for s in plan.settings
            if s.scope == "module" and s.path == "app[0].startTime"
        }
        self.assertEqual(starts, {
            "server": "1s", "client-a": "2s", "client-b": "3s",
        })
        # A compiler that swaps client ownership is not allowed to pass
        # merely because all three numeric start times are still present.
        from sim.inet_dhcp_binding import project_v3_dhcp_to_ir
        from dataclasses import replace

        def swap_render(document, before, inventory):
            after = project_v3_dhcp_to_ir(document, before, inventory)
            return replace(after, settings=tuple(
                replace(s, value={"type": "duration", "value": (
                    "3s" if s.module_id == "client-a" else "2s")})
                if s.path == "app[0].startTime" and s.module_id in {
                    "client-a", "client-b",
                } else s for s in after.settings
            ))

        from sim.binding_registry import GRAPH_BINDINGS
        adapters = tuple(
            replace(adapter, renderer=swap_render)
            if adapter.id == "inet-4.7.0-checked-dhcp-ethernet-v1"
            else adapter for adapter in GRAPH_BINDINGS
        )
        with self.assertRaisesRegex(DocumentError, "mismatched|INVALID_APPLICATION_BUNDLE"):
            compile_document(document, INV, bindings=adapters)

    def test_last_usable_host_single_address_pool_is_executable(self):
        doc = typed_v3_dhcp_last_host_document()
        original = copy.deepcopy(doc)
        result = validate_document(doc, INV)
        self.assertEqual(original, result)
        model = self.model(doc)
        self.assertEqual(model.status, "GENERATED_NOT_RUN")
        server = model.module_names["server"]
        self.assertIn(f"*.{server}.app[0].numReservedAddresses = 254",
                      model.ini_source)
        self.assertIn(f"*.{server}.app[0].maxNumClients = 1",
                      model.ini_source)
        self.assertNotIn("192.0.2.254", model.ini_source)
        self.assertEqual(original, doc)
        bound = typed_v3_dhcp_expectations(last_host=True)["assertions"]
        self.assertEqual(len(bound), 3)
        self.assertEqual(bound[-1]["scalar"], "dhcpLastBoundIpv4U32")
        self.assertEqual(bound[-1]["value"], 3221226238)

        rejected = typed_v3_dhcp_last_host_document()
        server_fact = next(
            f for f in rejected["facts"] if f["id"] == "dhcp-server")
        server_fact["data"].update(poolStart="192.0.2.255",
                                   poolEnd="192.0.2.255")
        with self.assertRaises(DocumentError):
            self.model(rejected)

    def test_dhcp_startup_rejects_an_app_that_would_never_start(self):
        for identity in ("dhcp-server", "dhcp-client-a", "dhcp-client-b"):
            for value in ("12s", "13s", "100s"):
                with self.subTest(identity=identity, value=value):
                    doc = typed_v3_dhcp_document()
                    next(f for f in doc["facts"] if f["id"] == identity)[
                        "data"]["startTime"] = value
                    with self.assertRaisesRegex(DocumentError, "startTime"):
                        self.model(doc)

    def test_real_ping_assertions_use_actual_client_app_slot(self):
        expectations = typed_v3_dhcp_expectations()
        self.assertEqual(expectations["assertions"][1]["moduleSuffix"], "app[1]")
        self.assertEqual(expectations["assertions"][1]["scalar"], "pingRxSeq:count")


if __name__ == "__main__":
    unittest.main()
