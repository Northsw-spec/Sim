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
        return json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))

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
        page_status, page = self.call("GET", "/advanced", authenticated=False)
        self.assertEqual(page_status, 200)
        self.assertIn(b'id="dhcp-analyze"', page)
        self.assertIn(b'id="dhcp-pcap-file"', page)
        root_status, root = self.call("GET", "/", authenticated=False)
        self.assertEqual(root_status, 200)
        self.assertIn(b'href="/advanced"', root)
        self.assertIn(b'DHCP-PCAP', root)
        self.assertLess(root.index(b'src="/api-client.js"'),
                        root.index(b'type="module" src="/legacy/sim-ui.js"'))
        classic_status, classic = self.call("GET", "/classic", authenticated=False)
        self.assertEqual(classic_status, 200)
        self.assertLess(classic.index(b'src="/api-client.js"'),
                        classic.index(b'src="/classic-document.js"'))
        self.assertLess(classic.index(b'src="/classic-document.js"'),
                        classic.index(b'src="/app.js"'))
        self.assertLess(classic.index(b'src="/classic-runs.js"'),
                        classic.index(b'src="/app.js"'))
        self.assertLess(classic.index(b'src="/classic-canvas.js"'),
                        classic.index(b'src="/app.js"'))
        self.assertLess(classic.index(b'src="/classic-document-controller.js"'),
                        classic.index(b'src="/app.js"'))
        self.assertLess(classic.index(b'src="/classic-projects.js"'),
                        classic.index(b'src="/app.js"'))
        self.assertLess(classic.index(b'src="/classic-import.js"'),
                        classic.index(b'src="/app.js"'))
        self.assertLess(classic.index(b'src="/classic-inspector.js"'),
                        classic.index(b'src="/app.js"'))
        self.assertLess(classic.index(b'src="/classic-scenarios.js"'),
                        classic.index(b'src="/app.js"'))
        self.assertLess(classic.index(b'src="/classic-models.js"'),
                        classic.index(b'src="/app.js"'))
        self.assertLess(page.index(b'src="/api-client.js"'),
                        page.index(b'src="/v3.js"'))
        api_status, api_client = self.call("GET", "/api-client.js", authenticated=False)
        self.assertEqual(api_status, 200)
        self.assertIn(b"SimApiClient", api_client)
        runs_status, runs_module = self.call(
            "GET", "/classic-runs.js", authenticated=False)
        self.assertEqual(runs_status, 200)
        self.assertIn(b"SimClassicRuns", runs_module)
        canvas_status, canvas_module = self.call(
            "GET", "/classic-canvas.js", authenticated=False)
        self.assertEqual(canvas_status, 200)
        self.assertIn(b"SimClassicCanvas", canvas_module)
        controller_status, controller_module = self.call(
            "GET", "/classic-document-controller.js", authenticated=False)
        self.assertEqual(controller_status, 200)
        self.assertIn(b"SimClassicDocumentController", controller_module)
        projects_status, projects_module = self.call(
            "GET", "/classic-projects.js", authenticated=False)
        self.assertEqual(projects_status, 200)
        self.assertIn(b"SimClassicProjects", projects_module)
        import_status, import_module = self.call(
            "GET", "/classic-import.js", authenticated=False)
        self.assertEqual(import_status, 200)
        self.assertIn(b"SimClassicImport", import_module)
        inspector_status, inspector_module = self.call(
            "GET", "/classic-inspector.js", authenticated=False)
        self.assertEqual(inspector_status, 200)
        self.assertIn(b"SimClassicInspector", inspector_module)
        scenarios_status, scenarios_module = self.call(
            "GET", "/classic-scenarios.js", authenticated=False)
        self.assertEqual(scenarios_status, 200)
        self.assertIn(b"SimClassicScenarios", scenarios_module)
        models_status, models_module = self.call(
            "GET", "/classic-models.js", authenticated=False)
        self.assertEqual(models_status, 200)
        self.assertIn(b"SimClassicModels", models_module)
        document_status, document_module = self.call(
            "GET", "/classic-document.js", authenticated=False)
        self.assertEqual(document_status, 200)
        self.assertIn(b"SimClassicDocument", document_module)
        script_status, script = self.call("GET", "/v3.js", authenticated=False)
        self.assertEqual(script_status, 200)
        self.assertIn(b"SimV3Dhcp.create", script)
        self.assertIn(b'src="/v3-dhcp.js"', page)
        module_status, module = self.call(
            "GET", "/v3-dhcp.js", authenticated=False)
        self.assertEqual(module_status, 200)
        self.assertIn(b"/api/tools/dhcp-pcap/analyze", module)
        self.assertIn(b"DHCP-PCAP", module)
        proof_status, proof_module = self.call(
            "GET", "/run-proof-label.js", authenticated=False)
        self.assertEqual(proof_status, 200)
        self.assertIn(b"CONSTRUCTION_ONLY", proof_module)
        run_status, run_module = self.call("GET", "/v3-run.js", authenticated=False)
        self.assertEqual(run_status, 200)
        self.assertIn(b"/api/runs", run_module)
        self.assertIn(b"SimRunProof.describe", run_module)
        native_status, native_module = self.call(
            "GET", "/v3-native-root.js", authenticated=False)
        self.assertEqual(native_status, 200)
        self.assertIn(b"SimV3NativeRoot", native_module)
        self.assertIn(b"native-root-icmp-probe", native_module)
        self.assertLess(page.index(b'src="/v3-native-root.js"'),
                        page.index(b'src="/v3.js"'))
        self.assertLess(page.index(b'src="/v3-run.js"'), page.index(b'src="/v3.js"'))
        self.assertLess(page.index(b'src="/v3-renderer.js"'), page.index(b'src="/v3.js"'))
        renderer_status, renderer_module = self.call(
            "GET", "/v3-renderer.js", authenticated=False)
        self.assertEqual(renderer_status, 200)
        self.assertIn(b"SimV3Renderer", renderer_module)

    def test_authentication_cors_and_real_web_assets(self):
        self.assertEqual(self.call("GET", "/api/scenarios", authenticated=False)[0], 401)
        self.assertEqual(self.call("POST", "/api/auth/check", {})[0], 200)
        self.assertEqual(self.call("POST", "/api/auth/check", {}, origin=False)[0], 403)
        status, html = self.call("GET", "/", authenticated=False)
        self.assertEqual(status, 200)
        self.assertIn(b"Sim", html)
        self.assertEqual(self.call("GET", "/app.js", authenticated=False)[0], 200)
        status, typed_script = self.call("GET", "/typed-editor.js", authenticated=False)
        self.assertEqual(status, 200)
        self.assertIn(b"openTypedEditor", typed_script)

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
        # The YadiLab legacy UI is now the public Sim root and /v3.
        # The prior v3 editor is retained at /advanced for untransplanted
        # protocols, and all old browser assets remain individually served.
        for path, snippet in (("/", b'id="topology"'),
                              ("/v3", b'id="topology"'),
                              ("/legacy", b'id="topology"'),
                              ("/advanced", b"NetworkDocument v3"),
                              ("/classic", b"WORKSPACE"),
                              ("/v3.js", b"commit("),
                              ("/v3.css", b".v3-workspace")):
            code, content = self.call("GET", path, authenticated=False)
            self.assertEqual(code, 200, path)
            self.assertIn(snippet, content)
            if path in {"/","/v3","/legacy"}:
                self.assertIn(b"Spara lagrar v3-projekt", content)
                self.assertNotIn(b"Spara skriver riktiga", content)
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
        with mock.patch.object(self.state, "_read_project_at", side_effect=ValueError("injected Load rejection")):
            status, response = self.call("POST", "/api/projects/save", payload)
        self.assertEqual(status, 400)
        self.assertIn("Load rejection", response["error"]["message"])
        self.assertEqual(self.call("GET", "/api/projects")[1]["items"], [])

    def test_schema_v2_migration_roundtrip_save_and_engine_binding(self):
        original = self.fixture()
        status, migrated = self.call("POST", "/api/projects/migrate", {"document": original})
        self.assertEqual(status, 200)
        self.assertEqual(migrated["document"]["schemaVersion"], 2)
        self.assertTrue(migrated["losslessV1Migration"])
        status, validated = self.call("POST", "/api/projects/validate", {"project": {"document": migrated["document"], "viewLayout": {}}})
        self.assertEqual(status, 200)
        self.assertEqual(validated["document"]["schemaVersion"], 2)
        status, saved = self.call("POST", "/api/projects/save", {"name": "Typed", "document": migrated["document"], "viewLayout": {}})
        self.assertEqual(status, 200)
        self.assertEqual(self.call("GET", f"/api/projects/{saved['id']}")[1]["document"]["schemaVersion"], 2)

    def test_schema_v3_migration_validation_and_persisted_reload(self):
        original = self.fixture()
        status, response = self.call("POST", "/api/projects/migrate", {"document": original, "targetVersion": 3})
        self.assertEqual(status, 200)
        self.assertEqual(response["schemaVersion"], 3)
        self.assertEqual(response["sourceSchemaVersion"], 1)
        graph = response["document"]
        self.assertEqual(len([x for x in graph["elements"] if x["kind"] == "network.device"]), len(original["modules"]))
        status, validated = self.call("POST", "/api/projects/validate", {"project": {"document": graph, "viewLayout": {}}})
        self.assertEqual(status, 200)
        self.assertEqual(validated["document"]["schemaVersion"], 3)
        self.assertFalse(validated["engineCompilable"])
        status, saved = self.call("POST", "/api/projects/save", {"name": "Graph v3", "document": graph, "viewLayout": {}})
        self.assertEqual(status, 200)
        self.assertEqual(self.call("GET", f"/api/projects/{saved['id']}")[1]["document"]["schemaVersion"], 3)
        self.assertEqual(self.call("POST", "/api/projects/migrate", {"document": graph, "targetVersion": 2})[0], 400)

    def test_duplicate_import_names_are_rejected(self):
        contents = base64.b64encode(b"id,nedType\nhost-a,inet.node.inet.StandardHost\n").decode("ascii")
        files = [{"fileName": "Devices.csv", "contentBase64": contents}] * 2
        status, result = self.call("POST", "/api/import/inspect", {"files": files})
        self.assertEqual(status, 422)
        self.assertEqual(result["error"]["code"], "DUPLICATE_FILENAME")

    def test_capability_profiles_have_one_backend_source(self):
        status, result = self.call("GET", "/api/capabilities")
        self.assertEqual(status, 200)
        self.assertEqual(result["profiles"]["inet.node.inet.StandardHost"]["gates"]["ethg"], 1)
        self.assertGreater(result["discoveredDeclarationCount"], 1000)
        models_status, models = self.call("GET", "/api/models?q=OspfRouter")
        self.assertEqual(models_status, 200)
        available = {model["type"] for model in models["items"]}
        self.assertIn("inet.node.ospfv2.OspfRouter", available)
        self.assertIn("inet.node.ospfv2.OspfRouter", result["profiles"])
        self.assertNotIn("inet.node.inet.OspfRouter", result["profiles"])

    def test_pinned_model_classification_is_authenticated_and_explains_blockers(self):
        path = "/api/models/inet.queueing.contract.IActivePacketSource"
        self.assertEqual(self.call("GET", path, authenticated=False)[0], 401)
        status, response = self.call("GET", path)
        self.assertEqual(status, 200)
        self.assertEqual(response["classification"]["status"], "BLOCKED")
        self.assertIn("ABSTRACT_INTERFACE",
                      {item["code"] for item in response["classification"]["blockers"]})
        status, models = self.call("GET", "/api/models?q=ActivePacketSource&limit=5")
        self.assertEqual(status, 200)
        source = next(item for item in models["items"]
                      if item["type"] == "inet.queueing.source.ActivePacketSource")
        self.assertEqual(source["classification"]["requiredParameters"],
                         ["packetLength", "productionInterval"])

    def test_drifted_model_is_unclassified_and_excluded_from_context_filter(self):
        item = next(row for row in self.state.inventory["declarations"]
                    if row["type"] == "inet.node.inet.StandardHost")
        with mock.patch.dict(item, sourceSha256="0" * 64):
            response = self.state.model_list(query=item["type"])
            row = next(row for row in response["items"] if row["type"] == item["type"])
            self.assertIsNone(row["classification"])
            status, response = self.call(
                "GET", "/api/models?contextStatus=SOURCE_SCHEMA_READY&limit=5")
            self.assertEqual(status, 200)
            self.assertGreater(response["total"], 0)
            filtered = self.state.model_list(query=item["type"], context_status="SOURCE_SCHEMA_READY")
            self.assertNotIn(item["type"], [row["type"] for row in filtered["items"]])
            with self.assertRaises(ValueError):
                self.state.model_detail(item["type"])
            with self.assertRaises(RuntimeError):
                self.state.model_coverage()

    def test_complete_source_model_coverage_matrix_and_generic_context_filters(self):
        self.assertEqual(self.call("GET", "/api/models/coverage", authenticated=False)[0], 401)
        status, response = self.call("GET", "/api/models/coverage")
        self.assertEqual(status, 200)
        self.assertEqual(response["coverage"]["declarationCount"], 1274)
        self.assertEqual(response["coverage"]["genericModuleInstanceReady"], 1030)
        self.assertEqual(response["coverage"]["genericConnectionChannelReady"], 13)
        self.assertEqual(response["coverage"]["byContextAndStatus"]["simulation_root"]["SOURCE_SCHEMA_READY"], 11)
        self.assertEqual(response["coverage"]["nativeExecutionStatus"],
                         "NOT_TESTED_BY_SOURCE_CLASSIFICATION")
        self.assertEqual(response["catalogueUri"], "/api/models")
        status, models = self.call(
            "GET", "/api/models?kind=module&contextStatus=SOURCE_SCHEMA_READY&limit=5")
        self.assertEqual(status, 200)
        self.assertGreater(models["total"], 0)
        self.assertTrue(all(item["kind"] == "module"
                            and item["classification"]["contextCoverage"][0]["status"]
                            == "SOURCE_SCHEMA_READY"
                            for item in models["items"]))
        status, next_page = self.call(
            "GET", "/api/models?kind=module&contextStatus=SOURCE_SCHEMA_READY&limit=5&offset=5")
        self.assertEqual(status, 200)
        self.assertEqual(next_page["offset"], 5)
        self.assertNotEqual(models["items"][0]["type"], next_page["items"][0]["type"])
        status, channels = self.call(
            "GET", "/api/models?kind=channel&contextStatus=SOURCE_SCHEMA_READY&limit=20")
        self.assertEqual(status, 200)
        self.assertEqual(channels["total"], 13)
        status, network_models = self.call(
            "GET", "/api/models?kind=network&contextStatus=SOURCE_SCHEMA_READY&limit=20")
        self.assertEqual(status, 200)
        self.assertEqual(network_models["total"], 11)
        status, root_networks = self.call(
            "GET", "/api/models?kind=network&contextStatus=NOT_IMPLEMENTED&limit=20")
        self.assertEqual(status, 200)
        self.assertEqual(root_networks["total"], 0)

    def test_capability_catalog_separates_declared_types_from_bound_protocols(self):
        status, response = self.call("GET", "/api/capabilities")
        self.assertEqual(status, 200)
        self.assertEqual(response["discoveredDeclarationCount"], 1274)
        bindings = response["typedBindingContracts"]
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0]["engineStatus"], "ENGINE_REVALIDATION_REQUIRED")
        self.assertIn("staticRoutes", bindings[0]["facts"])
        self.assertEqual(response["productModules"][0]["status"], "BINDING_IMPLEMENTED")
        declared = response["graphBindingContracts"]
        self.assertEqual(len(declared), 10)
        self.assertEqual(
            len({kind for contract in declared for kind in contract["factKinds"]}), 18
        )
        self.assertEqual(
            declared, sorted(declared, key=lambda contract: contract["id"])
        )
        self.assertTrue(all(
            contract["status"] == "REGISTERED_SOURCE_ADAPTER_NATIVE_PROOF_REQUIRED"
            for contract in declared
        ))
        self.assertTrue({
            "network.service.dhcp-client@3", "network.wlan.infrastructure@1",
        } <= {kind for contract in declared for kind in contract["factKinds"]})
        self.assertEqual(
            self.call("GET", "/api/capabilities", authenticated=False)[0], 401
        )

    def test_missing_engine_cannot_produce_a_verified_scenario(self):
        status, run = self.call("POST", "/api/runs", {"scenarioId": "direct-hosts"})
        self.assertEqual(status, 202)
        self.assertEqual(run["evaluationMode"], "REFERENCE")
        final_status = None
        for _ in range(60):
            status, state = self.call("GET", "/api/runs/" + run["id"])
            self.assertEqual(status, 200)
            if state["status"] not in {"QUEUED", "PREPARING", "RUNNING"}:
                final_status = state["status"]
                break
            time.sleep(0.05)
        self.assertIn(final_status, {"ENGINE_ERROR", "INVALID_MODEL", "NOT_OBSERVABLE"})

    def test_v2_unbound_typed_facts_validate_and_save_without_claiming_engine_support(self):
        original = self.fixture()
        status, migrated = self.call("POST", "/api/projects/migrate", {"document": original})
        self.assertEqual(status, 200)
        doc = migrated["document"]
        doc["vlans"].append({"id": "vlan-42", "vlanId": 42, "memberships": []})
        status, validation = self.call("POST", "/api/projects/validate", {
            "project": {"document": doc, "viewLayout": {}}})
        self.assertEqual(status, 200)
        self.assertFalse(validation["engineCompilable"])
        self.assertEqual(validation["engineBlocker"]["code"], "NOT_SEMANTICALLY_BOUND")
        self.assertEqual(validation["document"]["vlans"], doc["vlans"])
        status, saved = self.call("POST", "/api/projects/save", {
            "name": "Typed document-only", "document": doc, "viewLayout": {}})
        self.assertEqual(status, 200)
        status, reopened = self.call("GET", f"/api/projects/{saved['id']}")
        self.assertEqual(status, 200)
        self.assertEqual(reopened["document"]["vlans"], doc["vlans"])

    def test_v2_broken_interface_reference_is_rejected_by_real_http(self):
        _status, migrated = self.call("POST", "/api/projects/migrate", {"document": self.fixture()})
        doc = migrated["document"]
        doc["interfaces"][0]["binding"]["index"] = 100
        status, response = self.call("POST", "/api/projects/validate", {
            "project": {"document": doc, "viewLayout": {}}})
        self.assertEqual(status, 422)
        self.assertEqual(response["error"]["code"], "UNBOUND_INTERFACE")

    def test_v2_spreadsheet_import_uses_same_authenticated_api_without_false_engine_pass(self):
        _status, migrated = self.call("POST", "/api/projects/migrate", {"document": self.fixture()})
        doc = migrated["document"]
        port = next(item["id"] for item in doc["interfaces"] if item["binding"]["gate"] == "ethg")
        source = f"vlanId,interfaceId,mode\n42,{port},access\n".encode("utf-8")
        status, response = self.call("POST", "/api/import/apply", {
            "document": doc,
            "files": [{"fileName": "VLAN.csv", "contentBase64": base64.b64encode(source).decode("ascii")}],
            "mappings": [{"fileName": "VLAN.csv", "tableIndex": 0, "target": "vlans",
                          "columns": {"vlanId": 0, "interfaceId": 1, "mode": 2}}],
        })
        self.assertEqual(status, 200)
        self.assertEqual(response["document"]["vlans"][0]["vlanId"], 42)
        self.assertFalse(response["engineCompilable"])
        self.assertEqual(response["added"]["vlans"], 1)

    def test_validate_returns_same_source_sha_for_layout_only_changes(self):
        import hashlib
        from tools.typed_v3_fault_fixture import direct_link_document
        document=direct_link_document(broken=False)
        request={"project":{"document":document,"viewLayout":{}}}
        status, first=self.call("POST","/api/projects/validate",request)
        self.assertEqual(status,200)
        digest=hashlib.sha256(json.dumps(
            first["document"],sort_keys=True,ensure_ascii=False,
            separators=(",",":"),allow_nan=False
        ).encode("utf-8")).hexdigest()
        self.assertEqual(first["sourceDocumentSha256"],digest)
        status, second=self.call("POST","/api/projects/validate",{
            "project":{"document":document,"viewLayout":{"zoom":1.5}}
        })
        self.assertEqual(status,200)
        self.assertEqual(second["sourceDocumentSha256"],digest)
        modified=json.loads(json.dumps(document))
        modified["simulation"]["seed"]+=1
        self.assertEqual(modified["id"],document["id"])
        self.assertEqual(modified["revision"],document["revision"])
        status, third=self.call("POST","/api/projects/validate",{
            "project":{"document":modified,"viewLayout":{}}
        })
        self.assertEqual(status,200)
        self.assertNotEqual(third["sourceDocumentSha256"],digest)

    def test_isolated_icmp_verified_scalar_api_binds_exact_app_and_rejects_tamper(self):
        # The independent engine verifier is mocked ONLY for this HTTP contract
        # fixture. Pinned live INET CI proves actual PingApp scalar recordings.
        import hashlib
        from tools.typed_v3_fault_fixture import direct_link_document
        from sim.compiler import compile_document
        doc=direct_link_document(broken=False)
        model=compile_document(doc,self.state.inventory,record_eventlog=True)
        # Match the raw OMNeT++ .sca root instance (without NED package).
        app=model.network_type.rsplit(".",1)[-1]+\
            "."+model.module_names["host-a"]+".app[0]"
        run_id="b"*32
        folder=self.state.runs_root/run_id
        runtime=folder/"engine-evidence"/"case"
        (runtime/"results").mkdir(parents=True)
        source=runtime/"document.json"
        source.write_text(json.dumps(doc),encoding="utf-8")
        scalar=runtime/"results"/"case.sca"
        scalar.write_text(f'scalar {app} "Pings sent" 60\n'
                          f'scalar {app} "pingRxSeq:count" 55\n',encoding="utf-8")
        manifest=runtime/"manifest.json"
        digest=lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
        manifest.write_text(json.dumps({
            "rawFilesSha256":{"document.json":digest(source),
                              "results/case.sca":digest(scalar)}
        }),encoding="utf-8")
        binding={"kind":"ICMP","sourceDocumentId":doc["id"],
                 "sourceRevision":doc["revision"],"sourceDocumentSha256":"a"*64,
                 "probeSourceId":"host-a","probeSourceInterfaceId":"if-host-a-eth0",
                 "probeSourceIPv4":"192.168.42.1",
                 "probeDestinationIPv4":"192.168.42.2",
                 "kernelEventlogRequested":True}
        record={"id":run_id,"status":"ENGINE_TESTED","manifestPath":str(manifest),
                "runDirectory":str(folder),"sourceBinding":binding}
        self.state.runs[run_id]=record
        self.state._persist_run(record)
        proof={"verified":True,"status":"ENGINE_TESTED","commitSha":"test-only-mocked","manifestSha256":hashlib.sha256(manifest.read_bytes()).hexdigest()}
        # A scalar parser reopening the hashed file would be vulnerable to
        # replacement between digest verification and interpretation.
        with (mock.patch("sim.run_observations.verify_evidence",return_value=proof) as verifier,
              mock.patch("sim.verified_isolated_probe.parse_scalars",
                         side_effect=AssertionError("reopened verified scalar path"))):
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/icmp-replies",
                                       authenticated=False)[0],401)
            code,out=self.call("GET",f"/api/runs/{run_id}/icmp-replies")
            self.assertEqual(code,200)
            self.assertEqual(out["pingRequestsSent"],60)
            self.assertEqual(out["pingRepliesObserved"],55)
            self.assertEqual(out["sourceAppModule"],app)
            self.assertNotIn("arpObservations",out)
            self.assertTrue(out["somePingRepliesObserved"])
            self.assertFalse(out["packetPathVerified"])
            self.assertFalse(out["rttVerified"])
            self.assertEqual(out["sourceDocumentSha256"],"a"*64)
            self.assertEqual(verifier.call_count,1)
            code,arp=self.call("GET",f"/api/runs/{run_id}/arp-counters")
            self.assertEqual(code,200)
            self.assertEqual(arp["claim"],"REAL_INET_ARP_ENDPOINT_COUNTERS_ONLY")
            self.assertEqual(arp["source"]["status"],"NOT_OBSERVABLE")
            self.assertFalse(arp["arpSessionVerified"])
            self.assertEqual(arp["scalarSha256"],out["scalarSha256"])
            self.assertEqual(verifier.call_count,2)
            with mock.patch("sim.run_observations.verify_evidence",
                            return_value={**proof,"manifestSha256":"0"*64}):
                self.assertEqual(self.call("GET",f"/api/runs/{run_id}/icmp-replies")[0],409)
                self.assertEqual(self.call("GET",f"/api/runs/{run_id}/arp-counters")[0],409)
            scalar.write_text(scalar.read_text().replace("55","54"))
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/icmp-replies")[0],409)
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/arp-counters")[0],409)
            scalar.write_text(f'scalar {app} "Pings sent" 60\n'
                              f'scalar {app} "pingRxSeq:count" 55\n',encoding="utf-8")
            source.write_text(source.read_text().replace("110s","111s"))
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/icmp-replies")[0],409)
            record["sourceBinding"]={**binding,"kind":"LINK_FAULT"}
            self.state._persist_run(record)
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/icmp-replies")[0],409)

    def test_kernel_cable_hops_uses_archived_source_and_detects_raw_tamper(self):
        # The independent engine verifier is mocked in this *HTTP contract*
        # test only. Pinned real-engine CI tests actual INET eventlogs.
        from tools.typed_v3_fault_fixture import direct_link_document
        from sim.compiler import compile_document
        doc=direct_link_document(broken=False)
        model=compile_document(doc,self.state.inventory,record_eventlog=True)
        network=model.network_type.rsplit(".",1)[-1]
        a=model.module_names["host-a"]
        b=model.module_names["host-b"]
        log=("SB ov 1540 ev 2 rid real-test-fixture\n"+
             f"MC id 1 n {network} c omnetpp::cModule\n"+
             f"MC id 3 pid 1 n {a} c inet::NodeBase\n"+
             f"MC id 4 pid 1 n {b} c inet::NodeBase\n"+
             "GC m 3 g 11 n ethg$o i 0 o 1\n"+
             "GC m 4 g 21 n ethg$i i 0 o 0\n"+
             "CC sm 3 sg 11 dm 4 dg 21\n"+
             "E # 7 t 0.25 m 3 ce -1 msg 90\n"+
             "BS id 99 c inet::Packet n ping pe 7\n"+
             "SH sm 3 sg 11 pd 0.001 td 0.01 d 0\n"+
             "ES id 99 c inet::Packet n ping am 4 ag 21 at 0.26 pe 7\n"+
             "SE e 0 c 0 m completed\n")
        import hashlib
        run_id="a"*32
        folder=self.state.runs_root/run_id
        runtime=folder/"engine-evidence"/"case"
        (runtime/"results").mkdir(parents=True)
        source=runtime/"document.json"
        source.write_text(json.dumps(doc),encoding="utf-8")
        raw=runtime/"results"/"sim-kernel.elog"
        raw.write_text(log,encoding="utf-8")
        manifest=runtime/"manifest.json"
        manifest.write_text(json.dumps({
            "kernelEventlogRequested":True,
            "rawFilesSha256":{
                "document.json":hashlib.sha256(source.read_bytes()).hexdigest(),
                "results/sim-kernel.elog":hashlib.sha256(raw.read_bytes()).hexdigest(),
            }
        }),encoding="utf-8")
        record={"id":run_id,"status":"ENGINE_TESTED","manifestPath":str(manifest),
                "runDirectory":str(folder),
                "sourceBinding":{"kind":"LINK_FAULT","kernelEventlogRequested":True,
                    "sourceDocumentId":doc["id"],"sourceRevision":doc["revision"],
                    "sourceDocumentSha256":"a"*64}}
        self.state.runs[run_id]=record
        self.state._persist_run(record)
        proof={"verified":True,"status":"ENGINE_TESTED","commitSha":"mock-test-only","manifestSha256":hashlib.sha256(manifest.read_bytes()).hexdigest()}
        from sim.kernel_cable_hops import parse_declared_kernel_hops
        with (mock.patch("sim.run_observations.verify_evidence",return_value=proof) as verifier,
              mock.patch("sim.run_observations.parse_declared_kernel_hops",
                         wraps=parse_declared_kernel_hops) as parser):
            status,out=self.call("GET",f"/api/runs/{run_id}/cable-hops")
            self.assertIsInstance(parser.call_args.args[0],bytes)
            self.assertEqual(status,200)
            self.assertEqual(out["claim"],"ENGINE_KERNEL_SENDHOP_ON_DECLARED_CABLE_ONLY")
            self.assertEqual(out["sourceDocumentSha256"],"a"*64)
            self.assertEqual(out["matchedHops"],1)
            self.assertEqual(out["receiverModuleArrivals"],0)
            self.assertFalse(out["observations"][0]["receiverModuleArrivalObserved"])
            self.assertEqual(out["observations"][0]["relationId"],"access-cable")
            self.assertFalse(out["packetDeliveryVerified"])
            self.assertEqual(verifier.call_count,1)
            with mock.patch("sim.run_observations.verify_evidence",
                            return_value={**proof,"manifestSha256":"0"*64}):
                self.assertEqual(self.call("GET",f"/api/runs/{run_id}/cable-hops")[0],409)
            raw.write_text(log.replace("td 0.01","td 0.02"),encoding="utf-8")
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/cable-hops")[0],409)
            raw.write_text(log,encoding="utf-8")
            doc["revision"]+=1
            source.write_text(json.dumps(doc),encoding="utf-8")
            self.assertEqual(self.call("GET",f"/api/runs/{run_id}/cable-hops")[0],409)

    def test_kernel_cable_hops_requires_real_verified_run_and_valid_source(self):
        run_id = "e"*32
        folder = self.state.runs_root/run_id
        folder.mkdir()
        record={"id":run_id,"status":"ENGINE_ERROR","runDirectory":str(folder)}
        self.state.runs[run_id]=record
        self.state._persist_run(record)
        self.assertEqual(self.call("GET",f"/api/runs/{run_id}/cable-hops",
                                   authenticated=False)[0],401)
        self.assertEqual(self.call("GET",f"/api/runs/{run_id}/cable-hops")[0],409)
        self.assertEqual(self.call("GET","/api/runs/bad-id/cable-hops")[0],404)
        self.assertFalse(any(folder.rglob("*.elog")))

    def test_timeline_exposes_raw_vec_only_after_verification_and_hash_check(self):
        # The verifier is deliberately mocked here: this test is for HTTP,
        # source attestation and tamper gates, NOT a real engine success.
        run_id = "d"*32
        folder = self.state.runs_root/run_id
        evidence = folder/"engine-evidence"/"case"
        result = evidence/"results"
        result.mkdir(parents=True)
        vector = result/"test.vec"
        vector.write_text(
            "version 3\n"
            'vector 1 "net.host-a.app[0]" "pingTxSeq:vector" ETV\n'
            "1 5 0.250 1\n", encoding="utf-8")
        raw = vector.read_bytes()
        manifest = evidence/"manifest.json"
        manifest.write_text(json.dumps({
            "rawFilesSha256":{"results/test.vec":hashlib.sha256(raw).hexdigest()},
            "documentSha256":"a"*64,
        }),encoding="utf-8")
        record={"id":run_id,"status":"ENGINE_TESTED","runDirectory":str(folder),
                "manifestPath":str(manifest)}
        self.state.runs[run_id]=record
        self.state._persist_run(record)
        proof={"verified":True,"status":"ENGINE_TESTED","commitSha":"test-only","manifestSha256":hashlib.sha256(manifest.read_bytes()).hexdigest()}
        # Verified .vec bytes must be parsed without reopening the path.
        from sim.observed_timeline import observed_packet_vectors
        with (mock.patch("sim.run_observations.verify_evidence",return_value=proof) as verifier,
              mock.patch("sim.run_observations.observed_packet_vectors",
                         wraps=observed_packet_vectors) as parser):
            status,observed=self.call("GET",f"/api/runs/{run_id}/observations")
            self.assertIsInstance(parser.call_args.args[0],bytes)
            self.assertEqual(status,200)
            self.assertEqual(observed["claim"],"ENGINE_VECTOR_OBSERVATION_ONLY")
            self.assertFalse(observed["packetHopObserved"])
            self.assertFalse(observed["portToPortBinding"])
            self.assertEqual(observed["observations"][0]["engineModule"],
                             "net.host-a.app[0]")
            self.assertEqual(observed["observations"][0]["simTimeSeconds"],"0.250")
            self.assertEqual(verifier.call_count,1)
            with mock.patch("sim.run_observations.verify_evidence",
                            return_value={**proof,"manifestSha256":"0"*64}):
                self.assertEqual(self.call("GET",f"/api/runs/{run_id}/observations")[0],409)
            vector.write_text("version 3\nvector 1 n txPk:vector ETV\n1 5 0.25 1\n")
            status,_=self.call("GET",f"/api/runs/{run_id}/observations")
            self.assertEqual(status,409)
        # Without a verified engine identity it must fail even with matching bytes.
        vector.write_bytes(raw)
        with mock.patch("sim.run_observations.verify_evidence",side_effect=ValueError("not verified")):
            status,_=self.call("GET",f"/api/runs/{run_id}/observations")
            self.assertEqual(status,409)

    def test_vector_timeline_api_fails_closed_without_verified_engine_output(self):
        run_id = "c"*32
        folder = self.state.runs_root/run_id
        folder.mkdir()
        record={"id":run_id,"status":"ENGINE_ERROR","runDirectory":str(folder)}
        self.state.runs[run_id]=record
        self.state._persist_run(record)
        self.assertEqual(self.call("GET",f"/api/runs/{run_id}/observations",
                                   authenticated=False)[0],401)
        status,result=self.call("GET",f"/api/runs/{run_id}/observations")
        self.assertEqual(status,409)
        self.assertEqual(result["error"]["code"],"EVIDENCE_UNAVAILABLE")
        self.assertEqual(self.call("GET","/api/runs/not-a-run/observations")[0],404)
        self.assertFalse(any(folder.rglob("*.vec")))

    def test_isolated_link_fault_http_requires_authorization_and_preflight(self):
        from tools.typed_v3_fault_fixture import direct_link_document
        base = {"document":direct_link_document(broken=False),
                "linkId":"access-cable","downAt":"39s","restoreAt":"41s"}
        self.assertEqual(self.call("POST","/api/probes/link-fault",base,
                                   authenticated=False)[0],401)
        self.assertEqual(self.call("POST","/api/probes/link-fault",base,
                                   origin=False)[0],403)
        self.assertEqual(self.call("POST","/api/probes/link-fault",
                                   {**base,"linkId":"nonexistent"})[0],422)
        self.assertEqual(self.call("POST","/api/probes/link-fault",
                                   {**base,"restoreAt":"38s"})[0],422)
        self.assertEqual(self.state.list_runs(),[])
        status,run=self.call("POST","/api/probes/link-fault",base)
        self.assertEqual(status,202)
        self.assertEqual(run["sourceDocumentId"],base["document"]["id"])
        self.assertEqual(run["linkId"],base["linkId"])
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
        self.assertEqual(len(catalog["items"]), 10)
        self.assertEqual({item["status"] for item in catalog["items"]}, {"ENGINE_REVALIDATION_REQUIRED"})
        self.assertIn("historiska", catalog["statusNote"].lower())


    def test_v2_unbound_network_facts_refused_before_any_run_is_enqueued(self):
        _status, migrated = self.call("POST", "/api/projects/migrate", {"document": self.fixture()})
        doc = migrated["document"]
        doc["vlans"].append({"id": "vlan-42", "vlanId": 42, "memberships": []})
        before = len(self.state.runs)
        status, response = self.call("POST", "/api/runs", {"document": doc})
        self.assertEqual(status, 422)
        self.assertEqual(response["error"]["code"], "NOT_SEMANTICALLY_BOUND")
        self.assertEqual(len(self.state.runs), before)
        self.assertFalse(any(self.state.runs_root.iterdir()))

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

    def test_student_repair_with_changed_device_ids_refuses_bad_catalogue_rubric(self):
        doc = self.fixture()
        reference_device = doc["modules"][0]["id"]
        doc["modules"][0]["id"] = "student-renamed-device"
        for link in doc["links"]:
            for name in ("source", "destination"):
                if link[name]["moduleId"] == reference_device:
                    link[name]["moduleId"] = "student-renamed-device"
        for setting in doc["settings"]:
            if setting.get("moduleId") == reference_device:
                setting["moduleId"] = "student-renamed-device"
            value = setting.get("value", {})
            if isinstance(value, dict) and isinstance(value.get("value"), str):
                value["value"] = value["value"].replace(
                    "{{module:" + reference_device + "}}", "{{module:student-renamed-device}}"
                )
        status, response = self.call("POST", "/api/runs", {
            "scenarioId": "direct-hosts", "document": doc
        })
        self.assertEqual(status, 422)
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


if __name__ == "__main__":
    unittest.main()
