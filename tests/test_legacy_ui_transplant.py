"""Legacy UI fidelity contracts and explicitly source-only regression.

Real interactions/ELK worker need Chrome; these tests do not claim packets.
"""
import hashlib
import json
import shutil
import subprocess
import unittest
from pathlib import Path

from tools.legacy_ui_100_fixture import hundred_host_document

ROOT = Path(__file__).resolve().parents[1]
ASSET = ROOT / "webapp/legacy"


class LegacyUiTransplantTests(unittest.TestCase):
    def test_source_documentation_js_modules_are_served_on_same_origin(self):
        # A module present in the checkout but missing from the explicit
        # HTTP allowlist produces a 404 and silently prevents the entire
        # Legacy presentation from booting in a REAL browser.
        from sim.app import SimRequestHandler
        handler = object.__new__(SimRequestHandler)
        for name in ("documentation-layout.js", "documentation-rail-router.js",
                     "sim-projects.js", "sim-run-evidence.js",
                     "sim-run-timeline.js", "sim-run-controller.js", "sim-inspector.js",
                     "sim-documentation.js"):
            with self.subTest(asset=name):
                supplied = handler._legacy_asset("/legacy/" + name)
                self.assertIsNotNone(supplied)
                body, mime = supplied
                self.assertEqual(body, (ASSET / name).read_bytes())
                self.assertEqual(mime, "text/javascript; charset=utf-8")
        self.assertIsNone(handler._legacy_asset("/legacy/unknown-module.js"))
        self.assertIsNone(handler._legacy_asset("/legacy/../../sim/app.py"))

    def test_original_shell_and_source_only_visual_extension_contracts(self):
        expected = {
            "index.html": "33e0fee054f8279ab15779f9cc7c5dac95e71e534fd1d726394565de96d08531",
            "styles.css": "17f4c4010596f7c7d1ef95a61d87e0d57f70f223b42a345e4bad450178542cdf",
            "canvas.js": "8c1cc7a785029a50c7d08999f30df058ba6a8046c8f891ff7a0753fcbcac2182",
            "model.js": "fb5162ce9aa141814c96f9909ac3cbf360393476732fc26e3474549640fce030",
            "ui/dom.js": "fa2298c4e3c7d7f15960c44904f7882899f79e5fe1d754c01f3a54c21fec2967",
            "ui/workspace-panels.js": "707b40ca2795eb13070669a2f4921875b9965a873d36de4f1d6e9e798fbe9ade",
            "features/layout/elk.js": "39bc6ddba4e725120968778388a22b98594eab9d60a25373a3ab58a49ce8ad31",
            "vendor/elk-api.js": "ccca46175c05bbd280b5de6c9853103711e52c666a101f145b717e345363e24d",
        }
        for name, expected_sha in expected.items():
            with self.subTest(asset=name):
                actual=hashlib.sha256((ASSET/name).read_bytes()).hexdigest()
                self.assertEqual(actual, expected_sha)

    def test_non_device_v3_coordinates_are_presentation_only(self):
        from sim.projects import _document_device_ids, _project_layout
        from tools.typed_v3_compound_fixture import hierarchical_document
        document=hierarchical_document()
        ids=_document_device_ids(document)
        self.assertIn("site",ids)
        self.assertIn("west-pod",ids)
        self.assertIn("east-sink",ids)
        result=_project_layout({
            "positions":{
                "site":{"x":10,"y":20},
                "east-sink":{"x":300,"y":100},
            },"zoom":1
        },ids)
        self.assertEqual(result["positions"]["east-sink"],{"x":300.0,"y":100.0})
        self.assertNotIn("positions",document)
        with self.assertRaises(ValueError):
            _project_layout({"positions":{"nonexistent":{"x":1,"y":2}}},ids)

    def test_original_local_elk_worker_reassembled_exactly(self):
        names=[ASSET/"vendor"/f"elk-worker-part-{i:02d}.txt" for i in range(25)]
        self.assertTrue(all(f.is_file() for f in names))
        worker=b"".join(path.read_bytes() for path in names)
        self.assertEqual(len(worker), 4899976)
        self.assertEqual(hashlib.sha256(worker).hexdigest(),
                         "275e6caf4af71c06f5afd673939bdb4c9a0edf6ad97b32476cb7bc6cfdc09d86")

    def test_supplied_large_topology_shape_exact(self):
        path=ROOT/"tests/fixtures/ui/Sim_100_hostar_2_switchar_ICMP(1).json"
        data=path.read_bytes()
        self.assertEqual(len(data),145572)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "b4e2a7878e778664c805d2ced11b3c590a8e3d513f16133f357461068662cb89")
        doc=json.loads(data)
        devices=[x for x in doc["elements"] if x["kind"]=="network.device"]
        ports=[x for x in doc["elements"] if x["kind"]=="network.interface"]
        self.assertEqual((len(devices),len(ports),len(doc["relations"]),len(doc["facts"])),
                         (103,202,101,101))
        self.assertEqual(doc["relations"][0]["id"],"core-switch-a-switch-b")
        self.assertEqual(doc["relations"][0]["sourceId"],"switch-a-ethg-050")
        self.assertEqual(doc["relations"][0]["targetId"],"switch-b-ethg-050")
        self.assertEqual(doc["facts"][-1]["data"]["destinationAddress"],"10.77.0.100")

    def test_vlan_source_membership_is_valid_alongside_typed_inet_policy(self):
        import json
        from sim.domain import validate_document
        from sim.semantic import engine_binding_readiness
        from tools.typed_v3_vlan_fixture import typed_vlan_document
        document=typed_vlan_document()
        port=next(e["id"] for e in document["elements"]
                  if e["kind"]=="network.interface" and e.get("parentId")=="host-a"
                  and e.get("properties",{}).get("mediaKind")=="network.ethernet")
        document["facts"].append({
            "id":"ui-vlan-00000000000000000001",
            "kind":"network.layer2.vlan","kindVersion":1,
            "data":{"vlanId":42},
            "references":[{"role":"member.access","targetId":port}],
        })
        inventory=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text())
        verified=validate_document(document,inventory)
        self.assertIn("ui-vlan-00000000000000000001",
                      [fact["id"] for fact in verified["facts"]])
        readiness=engine_binding_readiness(verified,inventory)
        self.assertIn("engineCompilable",readiness)

    def test_versioned_presentation_layout_preserves_source_bound_routes(self):
        from sim.projects import _document_device_ids, _project_layout
        doc=hundred_host_document()
        ports={r["id"]:(r["sourceId"],r["targetId"]) for r in doc["relations"]}
        route={"sourcePortId":"switch-a-ethg-050",
               "targetPortId":"switch-b-ethg-050",
               "documentId":doc["id"],"layoutVersion":"elkjs-0.13.0",
               "path":"M 10 10 L 10 20 L 30 20"}
        layout={"positions":{},"zoom":1,"layoutRevision":2,
                "pan":{"x":0,"y":0,"w":1200,"h":800},
                "panelStates":[True,False],
                "routes":{"core-switch-a-switch-b":route}}
        validated=_project_layout(layout,_document_device_ids(doc),ports,doc["id"])
        self.assertEqual(validated["routes"]["core-switch-a-switch-b"],route)
        self.assertEqual(validated["layoutRevision"],2)
        for override in ({"sourcePortId":"wrong-port"},
                         {"documentId":"wrong-document"},
                         {"path":"M 10 10 L 20 20"}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                bad={**layout,"routes":{"core-switch-a-switch-b":{**route,**override}}}
                _project_layout(bad,_document_device_ids(doc),ports,doc["id"])
        self.assertEqual(doc["revision"],0)

    def test_legacy_html_button_and_context_identifiers_preserved(self):
        html=(ASSET/"index.html").read_text(encoding="utf-8")
        for identity in (
            "new-project","import-project","external-import","preview-tables",
            "export-project","export-xlsx","export-ods","save-project",
            "layout-preview","layout-apply","layout-cancel","topology",
            "probe-toggle","probe-source","probe-send","probe-replay",
            "zoom-in","zoom-out","zoom-fit","toggle-dropdowns",
            "canvas-context-menu","inspector","saved-projects",
            "node-list","link-list","zone-list","local-api-auth-dialog",
        ):
            with self.subTest(identity=identity):
                self.assertIn(f'id="{identity}"',html)

    def test_inspector_uses_validated_source_edits_for_ipv4_ports_and_routes(self):
        controller=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        inspector=(ASSET/"sim-inspector.js").read_text(encoding="utf-8")
        source=controller+"\n"+inspector
        for label in ("Lägg till Ethernetport", "Ta bort sista oanvända port",
                      "Lägg till IPv4-adress", "Stäng port administrativt",
                      "Lägg till statisk route", "Ta bort statisk route",
                      "Ta bort enhet"):
            with self.subTest(label=label):
                self.assertIn(label, source)
        self.assertIn("await validateSource(candidate,validLayout)", controller)
        self.assertNotIn("network_core/", source)

    def test_v3_vlan_inspector_distinguishes_document_membership_from_inet_policy(self):
        controller=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        inspector=(ASSET/"sim-inspector.js").read_text(encoding="utf-8")
        source=controller+"\n"+inspector
        for marker in ('inspectorVlanMembership(', 'inspectorBoundVlanPolicy(',
                       'Lägg till VLAN-medlemskap', 'Ta bort VLAN ',
                       'network.layer2.vlan.policy', 'KÄLLFAKTA, inte INET-policy',
                       'Spara VLAN-policy ', 'await validateSource(candidate,validLayout)'):
            with self.subTest(marker=marker):
                self.assertIn(marker,source)
        self.assertIn('Lägg till VLAN-medlemskap',source)
        self.assertNotIn('/api/dhcp/dora',source)

    def test_isolated_inet_link_fault_lab_rejects_fabricated_packet_outcomes(self):
        controller=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        lab=(ASSET/"sim-fault-lab.js").read_text(encoding="utf-8")
        self.assertIn('attachSimFaultLab',controller)
        for marker in ('fault-run-submit','fault-run-link','fault-run-down',
                       'fault-run-restore', '"/api/probes/link-fault"',
                       'packetLossObserved!==false','recoveryVerified!==false',
                       'REAL_INET_LINK_FAULT_RUN_WITHOUT_PACKET_DELIVERY_PROOF'):
            with self.subTest(marker=marker):
                self.assertIn(marker,lab)
        self.assertNotIn('network_core/',lab)

    def test_isolated_run_source_bindings_survive_local_archive(self):
        controller=((ASSET/"sim-ui.js").read_text(encoding="utf-8")+
                    (ASSET/"sim-run-controller.js").read_text(encoding="utf-8"))
        self.assertIn('entry.sourceBinding',controller)
        self.assertIn('ISOLERAT MOTORPROV',controller)
        self.assertIn('sourceDocumentSha256',controller)

    def test_curated_training_workbench_uses_catalogue_and_real_inet(self):
        controller=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        lab=(ASSET/"sim-training.js").read_text(encoding="utf-8")
        self.assertIn('attachSimTraining',controller)
        self.assertIn('trainingContinuation:true',controller)
        for marker in ('"/api/scenarios"', '"/api/projects/migrate"',
                       '"/api/runs"', 'training-run-reference',
                       'training-assess', 'training-scenario',
                       'REPAIR', 'REFERENCE', 'graphFingerprint(',
                       'Endast utfallskontroll', 'REPAIR_OUTCOME_PASSED'):
            with self.subTest(marker=marker):
                self.assertIn(marker,lab)
        self.assertNotIn("network_core/",lab)

    def test_run_archive_uses_local_sim_history_without_faking_inet_evidence(self):
        controller=(ASSET/"sim-run-controller.js").read_text(encoding="utf-8")
        for marker in ('setupRunArchive()', 'run-archive-refresh',
                       'run-archive-list', '"/api/runs"',
                       'Hämta råevidens (ej automatisk verifiering)',
                       'inte ett nytt motorbevis'):
            with self.subTest(marker=marker):
                self.assertIn(marker,controller)

    def test_route_lookup_explicitly_disclaims_engine_forwarding(self):
        controller=(ASSET/"sim-documentation.js").read_text(encoding="utf-8")
        self.assertIn("runSourceRouteLookup",controller)
        self.assertIn("SOURCE_DOCUMENTATION_ONLY",controller)
        self.assertIn("EJ motorobserverad",controller)
        self.assertNotIn("route lookup succeeded",controller)

    def test_kernel_replay_verifies_exact_validated_source_digest(self):
        app=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        run=(ASSET/"sim-run-controller.js").read_text(encoding="utf-8")
        replay=(ASSET/"sim-kernel-replay.js").read_text(encoding="utf-8")
        fault=(ASSET/"sim-fault-lab.js").read_text(encoding="utf-8")
        for marker in ('sourceDocumentSha256=verified.sourceDocumentSha256',
                       'getSourceSha:()=>state.sourceDocumentSha256'):
            with self.subTest(marker=marker):
                self.assertIn(marker,app)
        self.assertIn('run.sourceDocumentSha256!==state.sourceDocumentSha256',run)
        self.assertIn('sourceSha256!==getSourceSha()',replay)
        self.assertIn('result.sourceDocumentSha256!==sourceSha256',replay)
        self.assertIn('receipt.sourceDocumentSha256!==getSourceSha()',fault)
        self.assertIn('receipt.sourceDocumentSha256',fault)

    def test_kernel_cable_replay_requires_real_eventlog_port_pair(self):
        main=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        lab=(ASSET/"sim-kernel-replay.js").read_text(encoding="utf-8")
        self.assertIn('attachSimKernelReplay(',main)
        self.assertIn('showCableEvidence:kernelReplay.load',main)
        for marker in ('"/api/runs/"+runId+"/cable-hops"',
                       'ENGINE_KERNEL_SENDHOP_ON_DECLARED_CABLE_ONLY',
                       'packetDeliveryVerified!==false',
                       'icmpSuccessVerified!==false',
                       'relation.sourceId===h.sourcePortId',
                       'highlight(h.relationId)',
                       'Stoppa och ta bort markering'):
            with self.subTest(marker=marker):
                self.assertIn(marker,lab)
        self.assertNotIn('documentedGraphPath(',lab)
        self.assertNotIn('packetJourneyFrames(',lab)

    def test_kernel_marker_uses_legacy_motion_and_exact_source_port_direction(self):
        main=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        lab=(ASSET/"sim-kernel-replay.js").read_text(encoding="utf-8")
        canvas=(ASSET/"canvas.js").read_text(encoding="utf-8")
        self.assertIn('playMarker:(frames,callbacks)=>canvas.playJourney(frames,callbacks)',main)
        self.assertIn('highlightPath:relationId=>',main)
        self.assertIn('export function kernelFramesFromEvidence',lab)
        self.assertIn('shown.b?.port===h.sourcePortId',lab)
        self.assertIn('shown.a?.port===h.targetPortId',lab)
        self.assertIn('canonicalForward',lab)
        self.assertIn('canonicalReverse',lab)
        self.assertIn('showStep(i,false)',lab)
        self.assertIn('stage:"verifierad kernel SendHop"',lab)
        self.assertIn("520 ms",lab)
        self.assertIn("class: 'packet-marker'",canvas)
        self.assertIn("frame.reverse ? 1 - fraction : fraction",canvas)

    def test_isolated_real_icmp_reply_counter_is_fail_closed(self):
        main=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        evidence=(ASSET/"sim-run-evidence.js").read_text(encoding="utf-8")
        run=(ASSET/"sim-run-controller.js").read_text(encoding="utf-8")
        source=main+"\n"+evidence+"\n"+run
        self.assertIn('showVerifiedIcmpReplies(runId,status)',source)
        self.assertIn('"/api/runs/"+runId+"/icmp-replies"',source)
        self.assertIn('REAL_INET_PINGAPP_REPLY_COUNTS_ONLY',source)
        self.assertIn('pingRepliesObserved',source)
        self.assertIn('perRequestReplyMatched!==false',source)
        self.assertIn('rttVerified!==false',source)
        self.assertIn('sourceDocumentSha256!==token.sourceDocumentSha256',source)
        self.assertIn('verified-icmp-replies-button',source)
        self.assertIn('showVerifiedArpCounters(runId,status)',source)
        self.assertIn('"/api/runs/"+runId+"/arp-counters"',source)
        self.assertIn('REAL_INET_ARP_ENDPOINT_COUNTERS_ONLY',source)
        self.assertIn('verified-arp-counters-button',source)
        self.assertIn('showVerifiedEthernetPcap(runId,status)',source)
        self.assertIn('"/api/runs/"+runId+"/ethernet-pcap"',source)
        self.assertIn('verified-pcap-button',source)
        self.assertIn('verified.sourceIcmpPortId!==token.sourceInterfaceId',source)
        self.assertIn('UNIQUE_ARP_REQUEST_REPLY_HEADER_CANDIDATES_IN_ONE_PCAP_ONLY',source)
        self.assertIn('ARP-rubrikmatchning bevisar INTE en session',source)
        self.assertIn('IDENTICAL_CHECKSUM_VALID_ICMP_ECHO_BYTES_ON_DECLARED_CABLES_ONLY',source)
        self.assertIn('cableEcho.comparisonComplete',source)
        self.assertIn('sourceEcho.comparisonComplete',source)
        self.assertIn('EJ VERIFIERBART – ofullständig ICMP-inspelning',source)
        self.assertIn('cableBytes.incompleteCables',source)
        self.assertIn('entry.truncatedPacketRecords',source)
        self.assertIn('ingen unikhetsgaranti',source)
        self.assertIn('matched.comparisonComplete',source)
        self.assertIn('EJ VERIFIERBART – ofullständig ARP-inspelning',source)
        self.assertIn('cableEcho.incompleteCables',source)
        self.assertIn('ENDAST HELT OBSERVERADE KABLAR HAR JÄMFÖRTS',source)
        self.assertIn('ICMP-ramarnas bytejämförelse bevisar INTE paketidentitet',source)
        self.assertIn('mountProbeCaptureOption()',main)
        self.assertIn('actions.before(label)',main)
        self.assertIn('captureEthernetPcap:$("probe-capture-pcap").checked',run)
        self.assertIn('verkligt observerade ICMP-ekosvar',source)

    def test_probe_uses_real_inet_and_explicitly_disclaims_unbound_ttl(self):
        controller=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        evidence=(ASSET/"sim-run-evidence.js").read_text(encoding="utf-8")
        run=(ASSET/"sim-run-controller.js").read_text(encoding="utf-8")
        controller+=evidence+run
        self.assertIn('"/api/probes/icmp"',controller)
        self.assertIn('"/api/runs/"',controller)
        self.assertIn('acknowledgeUnboundTtl:true',controller)
        self.assertIn('downloadProbeEvidence',controller)
        self.assertIn('sourceIps.length!==1',controller)
        self.assertIn('enteredAddress!==selectedAddress',controller)
        self.assertIn('INET:s ICMP@2-adapter',controller)
        self.assertIn('window.confirm(',controller)
        self.assertIn('Paketresa animeras först efter verifierade',controller)
        self.assertNotIn('hopLimit",8',controller)

    def test_legacy_tabular_import_maps_explicit_sources_through_sim(self):
        module=(ASSET/"sim-import.js").read_text(encoding="utf-8")
        self.assertIn('"/api/import/inspect"',module)
        self.assertIn('"/api/import/apply"',module)
        self.assertIn("MappingView",module)
        self.assertIn('candidateEpoch===getEpoch()',module)
        self.assertIn('external-warning',module)
        self.assertNotIn("/api/import/xlsx",module)
        self.assertNotIn("network_core",module)


    def test_import_ui_rebinds_profiles_and_validates_reattached_sources(self):
        module=(ASSET/"sim-import.js").read_text(encoding="utf-8")
        for marker in ('"external-profile-export"', '"external-profile-confirm"',
                       '"external-bundle-export"', '"external-reattach-files"',
                       '"external-bundle-file"', 'matchingSources(', 'profileRules(',
                       'profileEpoch!==getEpoch()', 'refreshHistory()'):
            with self.subTest(marker=marker):
                self.assertIn(marker,module)
        self.assertIn('"/api/import/inspect"',module)
        self.assertIn("SHA-256",module)
        self.assertNotIn("eval(",module)

    def test_export_controls_replay_only_source_documentation(self):
        ui=(ASSET/"sim-ui.js").read_text(encoding="utf-8")
        projects=(ASSET/"sim-projects.js").read_text(encoding="utf-8")
        self.assertIn('click("export-xlsx"',ui)
        self.assertIn('click("export-ods"',ui)
        self.assertIn('"/api/export/spreadsheet"',projects)
        self.assertIn("SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE",projects)
        self.assertIn("response.sha256",projects)
        self.assertIn("excludesViewLayout",projects)

    def test_legacy_frontend_cannot_import_old_network_core(self):
        source="\n".join(p.read_text(encoding="utf-8") for p in
                         [ASSET/"sim-ui.js",ASSET/"sim-adapter.js",
                          ASSET/"sim-projects.js",ASSET/"sim-run-evidence.js",
                          ASSET/"sim-run-timeline.js",ASSET/"sim-run-controller.js",
                          ASSET/"sim-documentation.js"])
        for bad in ("/api/icmp/echo","/api/dhcp/dora","network_core/",
                    "import {simulate", "legacyNetworkEngine"):
            self.assertNotIn(bad,source)
        self.assertIn('"/api/probes/icmp"',source)
        self.assertIn('ENGINE_VECTOR_OBSERVATION_ONLY',source)
        self.assertIn('"/api/runs/"',source)
        self.assertIn('"/api/projects/validate"',source)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for JavaScript UI contracts")
    def test_legacy_project_lifecycle_rejects_stale_open_and_import_responses(self):
        result=subprocess.run(
            ["node",str(ROOT/"tests/legacy_projects_test.mjs")],cwd=ROOT,
            capture_output=True,text=True,timeout=15,check=False,
        )
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertEqual(result.stdout.count("PASS "),2)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for JavaScript UI contracts")
    def test_legacy_run_evidence_and_timeline_ignore_stale_responses(self):
        result=subprocess.run(
            ["node",str(ROOT/"tests/legacy_runs_test.mjs")],cwd=ROOT,
            capture_output=True,text=True,timeout=15,check=False,
        )
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertEqual(result.stdout.count("PASS "),4)
        self.assertIn("PASS legacy probe status polling rejects delayed stale replies",
                      result.stdout)
        self.assertIn("PASS same-epoch mutations cannot attach obsolete native evidence",
                      result.stdout)


if __name__=="__main__":
    unittest.main()
