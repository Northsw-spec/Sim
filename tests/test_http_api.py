Warning: truncated output (original token count: 16408)
Total output lines: 1150

"""Real loopback HTTP/API smoke tests with no substitute network engine."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from sim.app import AppState, SimHTTPServer

ROOT = Path(__file__).resolve().parents[1]


class HttpApiTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.state = AppState(Path(self.temporary.name) / "missing-engine",
                              Path(self.temporary.name) / "data", "test-key", "test-csrf")
        self.server = SimHTTPServer(("127.0.0.1", 0), self.state)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.root = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.temporary.cleanup()

    def call(self, method, path, payload=None, authenticated=True, origin=True):
        headers = {}
        if authenticated:
            headers["X-Sim-Access-Key"] = "test-key"
        if method == "POST":
            headers.update({"Content-Type": "application/json", "X-Sim-CSRF": "test-csrf"})
            if origin:
                headers["Origin"] = self.root
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = Request(self.root + path, data=body, headers=headers, method=method)
        try:
            with urlopen(request, timeout=4) as response:
                raw = response.read()
                return response.status, json.loads(raw) if response.headers.get_content_type() == "application/json" else raw
        except HTTPError as error:
            return error.code, json.loads(error.read())

    @staticmethod
    def fixture():
        # HTTP is v3-only; historical g2/v1 examples remain internal raw
        # engine-provenance fixtures, never public compatibility formats.
        from tools.typed_v3_fault_fixture import direct_link_document
        return direct_link_document(broken=False)

    def test_real_dhcp_pcap_analyzer_http_and_access_control(self):
        # This is a real USER-VISIBLE API call, not native engine evidence.
        from test_pcap_dhcp import packet, pcap
        raw = pcap(
            packet(1), packet(2, offered="192.0.2.100"),
            packet(3, xid=0xA1B2C3D5),
            packet(5, xid=0xA1B2C3D5, offered="192.0.2.100"),
        )
        payload = {
            "pcapBase64": base64.b64encode(raw).decode("ascii"),
            "expectedPool": {"start": "192.0.2.100", "end": "192.0.2.199"},
        }
        endpoint = "/api/tools/dhcp-pcap/analyze"
        self.assertEqual(self.call("POST", endpoint, payload, authenticated=False)[0], 401)
        self.assertEqual(self.call("POST", endpoint, payload, origin=False)[0], 403)
        status, response = self.call("POST", endpoint, payload)
        self.assertEqual(status, 200, response)
        self.assertEqual(response["status"], "DHCP_PCAP_DECODED")
        self.assertEqual(response["clients"][0]["lastAckAddress"], "192.0.2.100")
        self.assertEqual(response["observedDhcpFrames"], 4)
        self.assertEqual(response["issues"][0]["code"],
                         "DISCOVER_REQUEST_XID_DISCONTINUITY")
        self.assertEqual(response["captureSha256"], hashlib.sha256(raw).hexdigest())
        self.assertFalse(response["productDhcpBindingAuthorized"])
        self.assertFalse(response["actualClientInterfaceAssignmentVerified"])
        self.assertEqual(self.call("POST", endpoint,
                                  {"pcapBase64": "***="})[0], 400)
        self.assertEqual(self.call("POST", endpoint,
                                  {**payload, "path": "/etc/passwd"})[0], 400)
        page_status, page = self.call("GET", "/", authenticated=False)
        self.assertEqual(page_status, 200)
        self.assertIn(b'id="dhcp-analyze"', page)
        self.assertIn(b'id="dhcp-pcap-file"', page)
        self.assertIn(b'src="/legacy/sim-ui.js"', page)
        for retired in ("/advanced", "/classic", "/v3", "/legacy",
                        "/app.js", "/classic-runs.js"):
            self.assertEqual(self.call("GET", retired, authenticated=False)[0], 404)

        # No second form editor is served; all native tools use one YadiLab v3 UI.
        for retired_asset in ("/v3.js", "/v3.css", "/v3-run.js",
                              "/v3-native-root.js", "/v3-renderer.js",
                              "/v3-dhcp.js", "/styles.css"):
            self.assertEqual(self.call("GET", retired_asset, authenticated=False)[0], 404)
        status, module = self.call("GET", "/legacy/sim-native-workbench.js",
                                   authenticated=False)
        self.assertEqual(status, 200)
        self.assertIn(b"attachNativeWorkbench", module)
        self.assertIn(b"/api/runs", module)
        self.assertIn(b"controlToken", module)
        self.assertIn(b"simulation.nativeRoot", module)
        proof_status, proof_module = self.call(
            "GET", "/run-proof-label.js", authenticated=False)
        self.assertEqual(proof_status, 200)
        self.assertIn(b"CONSTRUCTION_ONLY", proof_module)
        self.assertIn(b'src="/run-proof-label.js"', page)
        self.assertLess(page.index(b'src="/api-client.js"'),
                        page.index(b'src="/legacy/sim-ui.js"'))
        self.assertLess(page.index(b'src="/run-proof-label.js"'),
                        page.index(b'src="/legacy/sim-ui.js"'))

    def test_public_product_routes_reject_v1_v2_without_migration(self):
        for version in (1, 2):
            with self.subTest(version=version):
                document = {"schemaVersion": version}
                self.assertEqual(self.call("POST", "/api/projects/validate",
                    {"project": {"document": document, "viewLayout": {}}})[0], 400)
                self.assertEqual(self.call("POST", "/api/projects/save",
                    {"name": "retired", "document": document})[0], 400)
                self.assertEqual(self.call("POST", "/api/runs",
                    {"document": document})[0], 400)
        self.assertEqual(self.call("POST", "/api/projects/migrate",
                    {"document": {"schemaVersion": 1}})[0], 404)

    def test_reference_scenario_run_without_document_is_accepted_over_http(self):
        def finish_without_native_run(run_id, _request, _run_root, **_kwargs):
            self.state.runs[run_id]["status"] = "ENGINE_ERROR"
            self.state._persist_run(self.state.runs[run_id])

        with mock.patch.object(self.state, "_run_worker",
                               side_effect=finish_without_native_run):
            status, response = self.call("POST", "/api/runs",
                                         {"scenarioId": "direct-hosts"})
        self.assertEqual(status, 202, response)
        self.assertEqual(response["scenarioId"], "direct-hosts")
        self.assertEqual(response["evaluationMode"], "REFERENCE")
        self.assertRegex(response["id"], r"^[a-f0-9]{32}$")
        self.state.workers[response["id"]].join(timeout=3)
        self.assertEqual(self.state.get_run(response["id"])["status"], "ENGINE_ERROR")

    def test_health_is_cheap_and_engine_verification_is_explicit(self):
        with mock.patch.object(self.state, "engine_info",
                               side_effect=AssertionError("health hashed engine files")) as verify:
            status, health = self.call("GET", "/api/health", authenticated=False)
        self.assertEqual(status, 200)
        self.assertEqual(health, {"status": "ready", "product": "Sim"})
        verify.assert_not_called()

        expected = {"available": False, "engineArtifactsMatchInventory": False}
        with mock.patch.object(self.state, "engine_info", return_value=expected) as verify:
            status, engine = self.call("GET", "/api/engine/verification")
        self.assertEqual(status, 200)
        self.assertEqual(engine, expected)
        verify.assert_called_once_with()

    def test_engine_verification_http_status_changes_when_a_pinned_file_changes(self):
        root = self.state.engine_root
        files = {
            "library": root / "inet-4.7.0/src/libINET.so",
            "opp_run": root / "omnetpp-6.4.0/bin/opp_run",
            "opp_env": root / "opp-env-venv/bin/opp_env",
            "activate": root / "activate.sh",
        }
        for path in files.values():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(path.name.encode("utf-8"))
        files["opp_run"].chmod(0o700)
        hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest()
                  for name, path in files.items()}
        self.state.inventory["inet"]["sharedLibrary"].update(
            {"path": "src/libINET.so", "sha256": hashes["library"]})
        self.state.inventory["engineArtifacts"] = {
            "inetLibrarySha256": hashes["library"],
            "oppRunPath": "omnetpp-6.4.0/bin/opp_run",
            "oppRunSha256": hashes["opp_run"],
            "oppEnvPath": "opp-env-venv/bin/opp_env",
            "oppEnvSha256": hashes["opp_env"],
            "activateScriptSha256": hashes["activate"],
        }
        status, verified = self.call("GET", "/api/engine/verification")
        self.assertEqual(status, 200)
        self.assertTrue(verified["available"])
        self.assertTrue(verified["engineArtifactsMatchInventory"])

        files["opp_env"].write_bytes(b"changed pinned opp_env")
        status, changed = self.call("GET", "/api/engine/verification")
        self.assertEqual(status, 200)
        self.assertTrue(changed["available"])
        self.assertFalse(changed["engineArtifactsMatchInventory"])
        self.assertNotEqual(changed["engineArtifactHashes"]["opp_env"], hashes["opp_env"])

    def test_authentication_cors_and_real_web_assets(self):
        self.assertEqual(self.call("GET", "/api/scenarios", authenticated=False)[0], 401)
        self.assertEqual(self.call("POST", "/api/auth/check", {})[0], 200)
        self.assertEqual(self.call("POST", "/api/auth/check", {}, origin=False)[0], 403)
        status, html = self.call("GET", "/", authenticated=False)
        self.assertEqual(status, 200)
        self.assertIn(b"Sim", html)
        self.assertEqual(self.call("GET", "/legacy/sim-ui.js", authenticated=False)[0], 200)

    def test_exact_api_route_matching_preserves_transport_authorization(self):
        # Similar-looking paths are not aliases to a valid source, run,
        # project or verification endpoint. Access checks still happen
        # before the pure endpoint dispatcher sees the path.
        for path in (
            "/api/capabilities/extra",
            "/api/models/extra",
            "/api/projects/id/extra",
            "/api/runs/id/observations/extra",
            "/api/runs/id/evidence/extra",
            "/api/runs/id/cancel",
            "/api/scenarios/x/document/extra",
        ):
            with self.subTest(method="GET", path=path):
                self.assertEqual(self.call("GET", path, authenticated=False)[0], 401)
                self.assertEqual(self.call("GET", path)[0], 404)

        for path in (
            "/api/runs/id/cancel/extra",
            "/api/runs/id/delete/extra",
            "/api/projects/save/extra",
            "/api/import/inspect/extra",
        ):
            with self.subTest(method="POST", path=path):
                self.assertEqual(self.call("POST", path, {}, origin=False)[0], 403)
                self.assertEqual(self.call("POST", path, {}, authenticated=False)[0], 401)
                self.assertEqual(self.call("POST", path, {})[0], 404)

    def test_v3_editor_assets_are_served_with_csp_and_schema_is_authenticated(self):
        for path, snippet in (("/", b'id="topology"'),
                              ("/legacy/sim-ui.js", b"createWorkbenchRuntime"),
                              ("/legacy/ui/workbench-runtime.js", b"createWorkbenchRuntime"),
                              ("/legacy/ui/workbench-editor.js", b"new TopologyCanvas"),
                              ("/legacy/ui/workbench-execution.js", b"attachSimRunController"),
                              ("/legacy/ui/workbench-controls.js", b"attachWorkbenchControls"),
                              ("/legacy/sim-import-coverage.js", b"attachImportCoverage"),
                              ("/legacy/sim-import-documentation.js", b"documentationProfileCandidates"),
                              ("/legacy/sim-import-mapping.js", b"createMappingView"),
                              ("/legacy/sim-import-source-evidence.js", b"attachImportSourceEvidence"),
                              ("/legacy/ui/workspace-session.js", b"projectFromV3"),
                              ("/legacy/ui/layout-controller.js", b"computeElkPreview"),
                              ("/legacy/ui/workspace-actions.js", b"attachSimProjects"),
                              ("/legacy/ui/topology-actions.js", b"guardUnsupportedActions"),
                              ("/legacy/canvas.js", b"TopologyCanvas")):
            code, content = self.call("GET", path, authenticated=False)
            self.assertEqual(code, 200, path)
            self.assertIn(snippet, content)
        inspector_modules = (
            "sim-inspector-contracts.js", "sim-inspector-facts.js",
            "sim-inspector-layer2.js", "sim-inspector-routing.js",
            "sim-inspector-services.js", "sim-inspector-applications.js",
            "sim-inspector-media.js", "sim-inspector-operations.js",
        )
        for asset in inspector_modules:
            with self.subTest(asset=asset):
                asset_status, asset_body = self.call(
                    "GET", "/legacy/" + asset, authenticated=False)
                self.assertEqual(asset_status, 200)
                self.assertIn(b"export function", asset_body)
        for retired in ("/v3", "/legacy", "/classic", "/advanced"):
            self.assertEqual(self.call("GET", retired, authenticated=False)[0], 404)
        self.assertEqual(self.call("GET", "/api/fact-schema-v3", authenticated=False)[0], 401)
        code, schema = self.call("GET", "/api/fact-schema-v3")
        self.assertEqual(code, 200)
        self.assertIn("network.ipv4.address@1", schema["kinds"])

    def test_exact_v3_source_only_xlsx_and_ods_export(self):
        from tools.legacy_ui_100_fixture import hundred_host_document
        network=hundred_host_document()
        for fmt in ("xlsx","ods"):
            with self.subTest(format=fmt):
                status,result=self.call("POST","/api/export/spreadsheet",{
                    "document":network,"format":fmt,
                })
                self.assertEqual(status,200)
                self.assertEqual(result["filename"],"network-documentation."+fmt)
                self.assertEqual(result["sourceDocumentId"],network["id"])
                self.assertTrue(result["excludesViewLayout"])
                self.assertEqual(result["claim"],
                                 "SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE")
                raw=base64.b64decode(result["contentBase64"],validate=True)
                self.assertEqual(result["sha256"],hashlib.sha256(raw).hexdigest())
                with zipfile.ZipFile(io.BytesIO(raw)) as workbook:
                    self.assertIsNone(workbook.testzip())
                    self.assertIn("content.xml" if fmt=="ods"
                                  else "xl/workbook.xml",workbook.namelist())
        self.assertEqual(self.call("POST","/api/export/spreadsheet",{
            "document":network,"format":"csv",
        })[0],400)

    def test_http_strict_json_rejects_duplicate_fields_and_nan(self):
        for raw in (b'{"document":{},"document":{}}',
                    b'{"value":NaN}', b'{"value":Infinity}'):
            request = Request(self.root + "/api/projects/validate", data=raw,
                              headers={"Content-Type": "application/json",
                                       "X-Sim-CSRF": "test-csrf",
                                       "X-Sim-Access-Key": "test-key",
                                       "Origin": self.root}, method="POST")
            with self.subTest(raw=raw):
                with self.assertRaises(HTTPError) as rejected:
                    urlopen(request, timeout=4)
                self.assertEqual(rejected.exception.code, 400)

    def test_project_save_open_and_stale_conflict(self):
        document = self.fixture()
        payload = {"name": "HTTP smoke", "document": document, "viewLayout": {"positions": {}, "zoom": 1}}
        status, saved = self.call("POST", "/api/projects/save", payload)
        self.assertEqual(status, 200)
        self.assertEqual(saved["revision"], 1)
        self.assertEqual(self.call("GET", f"/api/projects/{saved['id']}")[1]["document"]["id"], document["id"])
        status, fresh = self.call("POST", "/api/projects/save", {**payload, "projectId": saved["id"], "baseRevision": 1})
        self.assertEqual(status, 200)
        self.assertEqual(fresh["revision"], 2)
        self.assertEqual(self.call("POST", "/api/projects/save", {**payload, "projectId": saved["id"], "baseRevision": 1})[0], 409)

    def test_layout_only_http_requires_auth_and_both_revision_guards(self):
        document=self.fixture()
        status,saved=self.call("POST","/api/projects/save",{
            "name":"layout-auth","document":document,"viewLayout":{}
        })
        self.assertEqual(status,200)
        request={"projectId":saved["id"],"baseDocumentRevision":saved["revision"],
                 "baseLayoutRevision":0,
                 "viewLayout":{"positions":{},"zoom":1,"layoutRevision":0}}
        self.assertEqual(self.call("POST","/api/projects/layout",request,
                                   authenticated=False)[0],401)
        self.assertEqual(self.call("POST","/api/projects/layout",request,
                                   origin=False)[0],403)
        # A no-op is still an authorized, guarded Save, but does not create
        # an artificial layout revision or an avoidable conflict.
        status,result=self.call("POST","/api/projects/layout",request)
        self.assertEqual(status,200)
        self.assertEqual(result["document"]["revision"],saved["revision"])
        self.assertEqual(result["layoutRevision"],0)
        self.assertEqual(result["viewLayout"].get("layoutRevision",0),0)
        status,result=self.call("POST","/api/projects/layout",request)
        self.assertEqual(status,200)
        self.assertEqual(result["layoutRevision"],0)
        # A real geometry edit creates generation one, after which stale
        # requests are still correctly rejected on both revision guards.
        changed={**request,"viewLayout":{
            "positions":{"host-a":{"x":101,"y":202}},
            "zoom":1,"layoutRevision":0}}
        status,result=self.call("POST","/api/projects/layout",changed)
        self.assertEqual(status,200)
        self.assertEqual(result["document"]["revision"],saved["revision"])
        self.assertEqual(result["layoutRevision"],1)
        self.assertEqual(self.call("POST","/api/projects/layout",request)[0],409)
        self.assertEqual(self.call("POST","/api/projects/layout",
                                  {**changed,"baseDocumentRevision":-1,
                                   "baseLayoutRevision":1})[0],409)

    def test_api_never_reports_success_when_saved_project_fails_load_validation(self):
        payload = {"name": "Must not be reported saved", "document": self.fixture(), "viewLayout": {}}
        with mock.patch.object(self.state, "_read_project_at", side_effect=ValueError("injected Load reject…6408 tokens truncated…"linkId"],base["linkId"])
        self.assertEqual(run["sourcePortId"],"if-host-a-eth0")
        self.assertFalse(run["packetLossObserved"])
        self.assertFalse(run["recoveryVerified"])
        self.assertFalse(run["originalNetworkModified"])
        self.assertEqual(run["claim"],
                         "REAL_INET_LINK_FAULT_RUN_WITHOUT_PACKET_DELIVERY_PROOF")
        self.assertIn(run["id"],self.state.runs)
        stored=self.state.get_run(run["id"])
        self.assertEqual(stored["sourceBinding"]["kind"],"LINK_FAULT")
        self.assertIs(stored["sourceBinding"]["kernelEventlogRequested"],True)
        self.assertEqual(stored["sourceBinding"]["linkId"],"access-cable")
        self.assertEqual(stored["sourceBinding"]["sourceDocumentId"],base["document"]["id"])
        self.assertEqual(stored["sourceBinding"]["sourceDocumentSha256"],run["sourceDocumentSha256"])
        listing=self.call("GET","/api/runs")[1]["items"]
        self.assertEqual(listing[0]["sourceBinding"],stored["sourceBinding"])
        raw=json.loads((self.state.runs_root/run["id"]/"run.json").read_text())
        self.assertEqual(raw["sourceBinding"],stored["sourceBinding"])

    def test_isolated_icmp_probe_api_requires_auth_origin_and_exact_source(self):
        from tools.legacy_ui_100_fixture import hundred_host_document
        base={"document":hundred_host_document(),
              "sourceInterfaceId":"host-000-ethg-000",
              "sourceIPv4":"10.77.0.1","destinationIPv4":"10.77.0.100",
              "requestTtl":8,"replyTtl":64,"acknowledgeUnboundTtl":True}
        self.assertEqual(self.call("POST","/api/probes/icmp",base,authenticated=False)[0],401)
        self.assertEqual(self.call("POST","/api/probes/icmp",base,origin=False)[0],403)
        self.assertEqual(self.call("POST","/api/probes/icmp",
                                  {**base,"acknowledgeUnboundTtl":False})[0],400)
        self.assertEqual(self.call("POST","/api/probes/icmp",
                                  {**base,"sourceIPv4":"10.77.0.123"})[0],422)
        self.assertEqual(self.call("POST","/api/probes/icmp",
                                  {**base,"captureEthernetPcap":"yes"})[0],400)
        self.assertEqual(self.call("POST","/api/probes/icmp",
                                  {**base,"captureEthernetPcap":True})[0],422)
        self.assertEqual(self.state.list_runs(),[])
        status,run=self.call("POST","/api/probes/icmp",base)
        self.assertEqual(status,202)
        self.assertEqual(run["sourceDocumentId"],base["document"]["id"])
        self.assertEqual(run["sourceRevision"],base["document"]["revision"])
        self.assertEqual(run["probeSourceInterfaceId"],"host-000-ethg-000")
        self.assertFalse(run["ttlApplied"])
        self.assertFalse(run["packetPathObservable"])
        self.assertFalse(run["captureEthernetPcapRequested"])
        self.assertEqual(self.call("GET",f"/api/runs/{run['id']}/ethernet-pcap")[0],409)
        self.assertIn(run["id"],self.state.runs)

    def test_explicit_small_network_native_pcap_opt_in_records_only_an_intent(self):
        from tools.typed_v3_fault_fixture import direct_link_document
        base={"document":direct_link_document(broken=False),
              "sourceInterfaceId":"if-host-a-eth0",
              "sourceIPv4":"192.168.42.1","destinationIPv4":"192.168.42.2",
              "requestTtl":8,"replyTtl":64,"acknowledgeUnboundTtl":True,
              "captureEthernetPcap":True}
        status,run=self.call("POST","/api/probes/icmp",base)
        self.assertEqual(status,202)
        self.assertIs(run["captureEthernetPcapRequested"],True)
        saved=self.state.get_run(run["id"])
        self.assertIs(saved["sourceBinding"]["pcapCaptureRequested"],True)
        self.assertIs(saved["sourceBinding"]["kernelEventlogRequested"],True)
        self.assertEqual(self.call("GET",f"/api/runs/{run['id']}/ethernet-pcap")[0],409)
        # 202 means queued only. No raw packet frame is asserted without
        # independent real engine verification.

    def test_native_pcap_http_replays_only_exact_signed_bytes_and_source_ports(self):
        # The independent verifier is mocked for this HTTP integration fixture
        # ONLY. The pinned real-engine matrix proves native INET PCAP output.
        import struct
        from sim.compiler import compile_document
        from sim.pcap import verify_pcap_capture_set
        from tools.typed_v3_fault_fixture import direct_link_document

        doc=direct_link_document(broken=False)
        model=compile_document(doc,self.state.inventory,
                               record_eventlog=True,record_pcap=True)
        self.assertEqual(len(model.pcap_captures),2)
        run_id="9"*32
        folder=self.state.runs_root/run_id
        runtime=folder/"engine-evidence"/"case"
        (runtime/"results").mkdir(parents=True)
        source=runtime/"document.json"
        source.write_text(json.dumps(doc),encoding="utf-8")
        src_mac=bytes.fromhex("020000000001")
        arp=(struct.pack("!HHBBH",1,0x0800,6,4,1)+src_mac+
             bytes([192,168,42,1])+bytes(6)+bytes([192,168,42,2]))
        frame=bytes.fromhex("ffffffffffff")+src_mac+b"\x08\x06"+arp
        raw=(bytes.fromhex("d4c3b2a1")+struct.pack("<HHIIII",2,4,0,0,65535,1)+
             struct.pack("<IIII",1,125,len(frame),len(frame))+frame)
        digest=lambda data:hashlib.sha256(data).hexdigest()
        raw_hashes={"document.json":digest(source.read_bytes())}
        for item in model.pcap_captures:
            filename=runtime/item["relativePath"]
            filename.write_bytes(raw)
            raw_hashes[item["relativePath"]]=digest(raw)
        captures=verify_pcap_capture_set(runtime,model.pcap_captures,raw_hashes)
        manifest=runtime/"manifest.json"
        manifest.write_text(json.dumps({
            "pcapCaptureRequested":True,
            "pcapCaptures":list(model.pcap_captures),
            "pcapObservations":captures,
            "rawFilesSha256":raw_hashes,
        }),encoding="utf-8")
        binding={"kind":"ICMP","sourceDocumentId":doc["id"],
                 "sourceRevision":doc["revision"],
                 "sourceDocumentSha256":"a"*64,
                 "probeSourceId":"host-a",
                 "probeSourceInterfaceId":"if-host-a-eth0",
                 "probeSourceIPv4":"192.168.42.1",
                 "probeDestinationIPv4":"192.168.42.2",
                 "kernelEventlogRequested":True,
                 "pcapCaptureRequested":True}
        record={"id":run_id,"status":"ENGINE_TESTED",
                "manifestPath":str(manifest),
                "runDirectory":str(folder),"sourceBinding":binding}
        evidence_manifest=json.loads(manifest.read_text(encoding="utf-8"))
        evidence_manifest["probeSourceBinding"]=record["sourceBinding"]
        manifest.write_text(json.dumps(evidence_manifest),encoding="utf-8")
        self.state.runs[run_id]=record
        self.state._persist_run(record)
        proof={"verified":True,"status":"ENGINE_TESTED",
               "commitSha":"mocked-http-contract-only",
               "manifestSha256":digest(manifest.read_bytes())}
        with mock.patch("sim.run_observations.verify_evidence",return_value=proof):
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/ethernet-pcap",
                                       authenticated=False)[0],401)
            status,out=self.call("GET",f"/api/runs/{run_id}/ethernet-pcap")
            self.assertEqual(status,200)
            self.assertEqual(out["claim"],"REAL_INET_ETHERNET_ARP_CAPTURE_BYTES_ONLY")
            self.assertEqual(out["sourceDocumentId"],doc["id"])
            self.assertEqual(out["sourceDocumentSha256"],"a"*64)
            self.assertEqual(len(out["captures"]),2)
            self.assertEqual(out["sourceIcmpModuleId"],"host-a")
            self.assertEqual(out["sourceIcmpPortId"],"if-host-a-eth0")
            self.assertEqual(out["sourceIcmpEchoCandidates"]["uniqueHeaderCandidates"],0)
            self.assertFalse(out["sourceIcmpEchoCandidates"]["rttVerified"])
            self.assertTrue(all(x["arpFrames"]==1 for x in out["captures"]))
            self.assertFalse(out["requestReplyPaired"])
            self.assertFalse(out["packetPathVerified"])
            self.assertFalse(out["deliveredAtDestinationVerified"])
            self.assertEqual(out["identicalArpFrameBytes"]["rawByteMatches"],1)
            self.assertEqual(out["identicalArpFrameBytes"]["declaredDirectCableId"],"access-cable")
            self.assertEqual(out["declaredCableArpFrameBytes"]["rawByteMatches"],1)
            self.assertEqual(out["declaredCableArpFrameBytes"]["declaredCablesCompared"],1)
            self.assertFalse(out["declaredCableArpFrameBytes"]["cableDeliveryVerified"])
            self.assertFalse(out["identicalArpFrameBytes"]["packetPathVerified"])
            first=runtime/model.pcap_captures[0]["relativePath"]
            first.write_bytes(raw+b"x")
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/ethernet-pcap")[0],409)
            first.write_bytes(raw)
            # Even with intact hashes and the same parent host, a different
            # canonical source port may not inherit this port's PCAP.
            record["sourceBinding"]={**binding,"probeSourceInterfaceId":"if-host-b-eth0"}
            self.state._persist_run(record)
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/ethernet-pcap")[0],409)
            record["sourceBinding"]=binding
            self.state._persist_run(record)
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/ethernet-pcap")[0],200)
            # A matching capture port cannot legitimize a false source IP
            # or a destination different from the one actually compiled.
            for field,value in (("probeSourceIPv4","192.168.42.99"),
                                ("probeDestinationIPv4","192.168.42.99")):
                with self.subTest(field=field):
                    record["sourceBinding"]={**binding,field:value}
                    self.state._persist_run(record)
                    self.assertEqual(self.call("GET",f"/api/runs/{run_id}/ethernet-pcap")[0],409)
            record["sourceBinding"]=binding
            self.state._persist_run(record)
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/ethernet-pcap")[0],200)
            with mock.patch("sim.run_observations.verify_evidence",
                            return_value={**proof,"manifestSha256":"0"*64}):
                self.assertEqual(self.call("GET",f"/api/runs/{run_id}/ethernet-pcap")[0],409)
            record["sourceBinding"]={**binding,"pcapCaptureRequested":False}
            self.state._persist_run(record)
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/ethernet-pcap")[0],409)

    def test_authenticated_run_history_and_explicit_evidence_delete(self):
        run_id = "a" * 32
        folder = self.state.runs_root / run_id
        folder.mkdir()
        record = {"id": run_id, "status": "ENGINE_ERROR", "runDirectory": str(folder),
                  "createdAt": "2026-12-05T00:00:00+00:00", "processGroupId": 123}
        self.state.runs[run_id] = record
        self.state._persist_run(record)
        self.assertEqual(self.call("GET", "/api/runs", authenticated=False)[0], 401)
        status, history = self.call("GET", "/api/runs")
        self.assertEqual(status, 200)
        self.assertEqual(history["items"][0]["id"], run_id)
        self.assertNotIn("processGroupId", history["items"][0])
        self.assertNotIn("runDirectory", history["items"][0])
        status, result = self.call("POST", f"/api/runs/{run_id}/delete", {})
        self.assertEqual(status, 200)
        self.assertTrue(result["deleted"])
        self.assertEqual(self.call("GET", "/api/runs")[1]["items"], [])
        self.assertEqual(self.call("GET", f"/api/runs/{run_id}")[0], 404)
    def test_scenario_catalog_never_claims_unexecuted_current_commit_verification(self):
        status, catalog = self.call("GET", "/api/scenarios")
        self.assertEqual(status, 200)
        self.assertEqual(len(catalog["items"]), 16)
        self.assertEqual({item["status"] for item in catalog["items"]}, {"REFERENCE_SCENARIO"})
        self.assertIn("historiska", catalog["statusNote"].lower())
        self.assertEqual(catalog["learningPath"]["schemaVersion"], 1)
        self.assertEqual(len(catalog["learningPath"]["lessons"]), 16)


    def test_custom_rubric_with_nonexistent_module_refuses_before_enqueue(self):
        doc = self.fixture()
        expected = {"schemaVersion": 1, "assertions": [
            {"moduleId": "nonexistent-device", "scalar": "packetReceived:count",
             "operator": "=", "value": 1}
        ]}
        status, response = self.call("POST", "/api/runs", {
            "document": doc, "expectations": expected,
        })
        self.assertEqual(status, 422)
        self.assertEqual(response["error"]["code"], "INVALID_ASSERTION_TARGET")
        self.assertEqual(self.state.list_runs(), [])

    def test_source_v3_renamed_device_rejects_stale_assertion_target(self):
        doc = self.fixture()
        # Rename an authored device and its source-owned references, never
        # create a second compatible v1 run path in the public API.
        old = "host-a"
        new = "student-renamed-device"
        device = next(e for e in doc["elements"] if e["id"] == old)
        device["id"] = new
        for item in doc["elements"]:
            if item.get("parentId") == old:
                item["parentId"] = new
        for item in doc["facts"]:
            if item.get("ownerId") == old:
                item["ownerId"] = new
            for ref in item.get("references", []):
                if ref["targetId"] == old:
                    ref["targetId"] = new
        expected = {"schemaVersion": 1, "assertions": [
            {"moduleId": old, "scalar": "packetReceived:count",
             "operator": "=", "value": 1}
        ]}
        status, response = self.call("POST", "/api/runs", {
            "document": doc, "expectations": expected,
        })
        self.assertEqual(status, 422, response)
        self.assertEqual(response["error"]["code"], "INVALID_ASSERTION_TARGET")
        self.assertEqual(self.state.list_runs(), [])

    def test_completed_run_raw_evidence_can_be_exported_without_implicit_verification(self):
        import io
        import tarfile
        run_id = "e" * 32
        folder = self.state.runs_root / run_id
        folder.mkdir()
        (folder / "engine-evidence").mkdir()
        (folder / "engine-evidence" / "manifest.json").write_text('{"status":"ENGINE_ERROR"}', encoding="utf-8")
        (folder / "run.json").write_text('{"status":"ENGINE_ERROR"}', encoding="utf-8")
        self.state.runs[run_id] = {"id": run_id, "status": "ENGINE_ERROR", "runDirectory": str(folder)}
        self.assertEqual(self.call("GET", f"/api/runs/{run_id}/evidence", authenticated=False)[0], 401)
        status, content = self.call("GET", f"/api/runs/{run_id}/evidence")
        self.assertEqual(status, 200)
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
            names = archive.getnames()
            self.assertIn(f"sim-evidence/{run_id}/run.json", names)
            self.assertIn(f"sim-evidence/{run_id}/engine-evidence/manifest.json", names)
            self.assertEqual(
                archive.extractfile(f"sim-evidence/{run_id}/engine-evidence/manifest.json").read(),
                b'{"status":"ENGINE_ERROR"}',
            )
            self.assertFalse(any(name.startswith("/") or ".." in name.split("/") for name in names))

    def test_active_run_export_and_external_symlinks_are_rejected(self):
        run_id = "f" * 32
        folder = self.state.runs_root / run_id
        folder.mkdir()
        self.state.runs[run_id] = {"id": run_id, "status": "RUNNING", "runDirectory": str(folder)}
        status, error = self.call("GET", f"/api/runs/{run_id}/evidence")
        self.assertEqual(status, 409)
        self.assertEqual(error["error"]["code"], "EVIDENCE_UNAVAILABLE")
        self.state.runs[run_id]["status"] = "ENGINE_ERROR"
        external = Path(self.temporary.name) / "secret.txt"
        external.write_text("private", encoding="utf-8")
        (folder / "unsafe").symlink_to(external)
        status, error = self.call("GET", f"/api/runs/{run_id}/evidence")
        self.assertEqual(status, 409)
        self.assertIn("symlink", error["error"]["message"])
        self.assertEqual(external.read_text(encoding="utf-8"), "private")


class HttpHeaderContractTests(unittest.TestCase):
    def handler(self, headers, body=b""):
        from email.message import Message
        from sim.app import SimRequestHandler
        handler = object.__new__(SimRequestHandler)
        handler.headers = Message()
        for key, value in headers:
            handler.headers[key] = value
        handler.rfile = io.BytesIO(body)
        handler.server = type("Server", (), {"server_port": 8765})()
        handler.server.app_state = type("State", (), {"access_key": "test-key", "csrf_token": "test-csrf"})()
        return handler

    def test_non_ascii_and_duplicate_credentials_fail_closed(self):
        for headers in ([("X-Sim-Access-Key", "å")],
                        [("X-Sim-Access-Key", "test-key"), ("X-Sim-Access-Key", "other")]):
            self.assertFalse(self.handler(headers)._authorized())
        self.assertFalse(self.handler([("X-Sim-CSRF", "å")])._csrf_valid())
        self.assertTrue(self.handler([("X-Sim-Access-Key", "test-key")])._authorized())
        self.assertFalse(self.handler([("Host", "127.0.0.1:8765"), ("Host", "other")])._host_allowed())

    def test_body_requires_one_length_and_exact_bytes(self):
        base = [("Content-Type", "application/json")]
        self.assertEqual(self.handler(base + [("Content-Length", "2")], b"{}")._body(), {})
        for headers in ([("Content-Length", "3")],
                        [("Content-Length", "2"), ("Content-Length", "2")],
                        [("Content-Length", "2"), ("Transfer-Encoding", "chunked")],
                        [("Content-Length", "2"), ("Content-Type", "text/plain")],
                        [("Content-Length", "+2")]):
            with self.subTest(headers=headers), self.assertRaises(ValueError):
                self.handler(base + headers, b"{}")._body()


class LiveCommandContractTests(unittest.TestCase):
    def test_invalid_token_is_rejected_before_snapshot(self):
        from sim.live_control import LiveControlMixin
        state = LiveControlMixin()
        state.lock = threading.RLock()
        state._live_control_key = b"test-key"
        state.live_snapshot = mock.Mock()
        with self.assertRaises(KeyError):
            state.live_command("run", {"command": "step", "sequence": 0, "controlToken": "å"})
        state.live_snapshot.assert_not_called()

    def test_command_does_not_follow_predictable_temporary_symlink(self):
        from sim.live_control import LiveControlMixin
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "live").mkdir()
            target = root / "private"
            target.write_text("unchanged", encoding="ascii")
            (root / "live" / "command.tmp").symlink_to(target)
            state = LiveControlMixin()
            state.lock = threading.RLock()
            state._live_control_key = b"test-key"
            state.runs = {"run": {"runDirectory": directory}}
            state.live_snapshot = mock.Mock(return_value={"observation": {"sequence": 0}, "commands": ["step"]})
            state.live_command("run", {"command": "step", "sequence": 0, "controlToken": state._live_token("run")})
            self.assertEqual(target.read_text(encoding="ascii"), "unchanged")
            self.assertEqual((root / "live" / "command").read_text(encoding="ascii"), "1 step\n")


if __name__ == "__main__":
    unittest.main()
