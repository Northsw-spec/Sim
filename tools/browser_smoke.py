#!/usr/bin/env python3
"""Real browser acceptance of the single approved YadiLab/NetworkDocument v3 UI.

The engine is deliberately unavailable in this source-only suite. It proves
topology import, explicit approval, graphical rendering, persistence and
single-workbench routing, NOT native packet delivery or advanced feature parity.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import Error as PlaywrightError, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.app import AppState, SimHTTPServer
from tools.browser_selection import detect_supported_browsers
from tools.documentation_source_fixture import workbook_bytes
from tools.browser_protocol_matrix import exercise_active_protocol_editors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", choices=("auto", "chrome", "chromium", "firefox"), default="auto")
    args = parser.parse_args()
    evidence = Path(os.environ.get("SIM_BROWSER_EVIDENCE", "work/browser-e2e"))
    evidence.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        access_key = "browser-" + "x" * 48
        state = AppState(root / "unavailable-engine", root / "data",
                         access_key, "browser-test-csrf")
        server = SimHTTPServer(("127.0.0.1", 0), state)
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        page_errors: list[str] = []
        try:
            with sync_playwright() as playwright:
                candidates = detect_supported_browsers(
                    args.browser, packaged={
                        "chromium": playwright.chromium.executable_path,
                        "firefox": playwright.firefox.executable_path,
                    },
                )
                browser, browser_name = None, None
                errors = []
                for item in candidates:
                    options = {"executable_path": item.executable, "headless": True}
                    if item.engine == "chromium":
                        options["args"] = ["--no-sandbox"]
                    try:
                        browser = getattr(playwright, item.engine).launch(**options)
                        browser_name = item.name
                        break
                    except PlaywrightError as error:
                        errors.append(str(error).splitlines()[0])
                if browser is None:
                    raise RuntimeError("BLOCKED_ENVIRONMENT: no launchable supported browser; "
                                       + "; ".join(errors))
                try:
                    page = browser.new_page(viewport={"width": 1600, "height": 1000},
                                            device_scale_factor=1)
                    page.add_init_script("""(() => {
                      const gate={holdNext:false,waiting:false,release:null};
                      window.__simApplyGate=gate;
                      const realFetch=window.fetch.bind(window);
                      window.fetch=async (...args)=>{
                        const response=await realFetch(...args);
                        const url=typeof args[0]==="string"?args[0]:args[0]?.url||"";
                        if(gate.holdNext&&url.includes("/api/import/apply")){
                          gate.holdNext=false;
                          gate.waiting=true;
                          document.documentElement.dataset.simApplyGate="waiting";
                          await new Promise(resolve=>{
                            gate.release=()=>{
                              gate.waiting=false;
                              document.documentElement.dataset.simApplyGate="released";
                              resolve();
                            };
                          });
                        }
                        return response;
                      };
                    })();""")
                    page.on("pageerror", lambda error: page_errors.append(str(error)))
                    page.on("dialog", lambda dialog: dialog.accept())
                    response = page.goto(origin + "/", wait_until="domcontentloaded")
                    assert response.status == 200
                    expect(page.locator("#topology")).to_be_visible(timeout=15000)
                    assert page.locator("#graph").count() == 0, "Retired v3 editor is still active"
                    expect(page.locator("#local-api-auth-dialog")).to_be_visible(timeout=12000)
                    page.locator("#local-api-access-key").fill(access_key)
                    page.locator("#local-api-auth-submit").click()
                    expect(page.locator("#local-api-auth-dialog")).to_be_hidden(timeout=12000)
                    inspector_summary = page.locator(
                        '.right-panel .dropdown-card > summary:text-is("Inspektör / egenskaper")')
                    inspector_card = inspector_summary.locator("xpath=..")
                    inspector_summary.click()
                    expect(inspector_card).to_have_js_property("open", True, timeout=12000)
                    expect(page.locator("#count-nodes")).to_have_text("0", timeout=12000)
                    expect(page.locator("#inspector")).to_contain_text(
                        "Övriga registrerade protokollfakta (1)", timeout=12000)

                    # Exercise the schema-driven protocol editor through its full
                    # source-validation path. OSPFv2 area facts are intentionally
                    # ownerless, so this also protects the project-level inspector
                    # from silently dropping ownerless protocol configuration.
                    protocol_editor = page.locator("#inspector details").filter(
                        has_text="Övriga registrerade protokollfakta (1)")
                    protocol_editor.locator("summary").click()
                    protocol_editor.locator(
                        'select[aria-label="Aktivt protokollfaktum"]'
                    ).select_option("network.routing.ospfv2.area@1")
                    with page.expect_response("**/api/projects/validate", timeout=20000) as added_protocol:
                        protocol_editor.get_by_role(
                            "button", name="Lägg till aktivt faktum").click()
                    assert added_protocol.value.status == 200, added_protocol.value.text()
                    added_document = added_protocol.value.json()["document"]
                    assert added_document["facts"] == [{
                        "id": added_document["facts"][0]["id"],
                        "kind": "network.routing.ospfv2.area",
                        "kindVersion": 1,
                        "data": {"areaId": "192.0.2.1", "ranges": ["192.0.2.0/24"]},
                        "references": [],
                    }]
                    expect(protocol_editor).to_have_js_property("open", False, timeout=12000)
                    expect(page.locator("#inspector")).to_contain_text(
                        "network.routing.ospfv2.area@1", timeout=12000)

                    protocol_editor = page.locator("#inspector details").filter(
                        has_text="Övriga registrerade protokollfakta (1)")
                    protocol_editor.locator("summary").click()
                    fact_editor = page.locator("#inspector fieldset").filter(
                        has_text="network.routing.ospfv2.area@1")
                    fact_editor.locator("textarea").nth(0).fill(json.dumps({
                        "areaId": "192.0.2.2", "ranges": ["198.51.100.0/24"]
                    }))
                    with page.expect_response("**/api/projects/validate", timeout=20000) as edited_protocol:
                        fact_editor.get_by_role(
                            "button", name="Spara network.routing.ospfv2.area").click()
                    assert edited_protocol.value.status == 200, edited_protocol.value.text()
                    edited_document = edited_protocol.value.json()["document"]
                    assert edited_document["facts"][0]["data"] == {
                        "areaId": "192.0.2.2", "ranges": ["198.51.100.0/24"]
                    }
                    expect(protocol_editor).to_have_js_property("open", False, timeout=12000)

                    protocol_editor = page.locator("#inspector details").filter(
                        has_text="Övriga registrerade protokollfakta (1)")
                    protocol_editor.locator("summary").click()
                    fact_editor = page.locator("#inspector fieldset").filter(
                        has_text="network.routing.ospfv2.area@1")
                    with page.expect_response("**/api/projects/validate", timeout=20000) as removed_protocol:
                        fact_editor.get_by_role(
                            "button", name="Ta bort network.routing.ospfv2.area").click()
                    assert removed_protocol.value.status == 200, removed_protocol.value.text()
                    assert removed_protocol.value.json()["document"]["facts"] == []
                    fact_editor.wait_for(state="detached", timeout=12000)

                    # Exercise stale-response guards with real import API responses.
                    # The browser delays only delivery to the UI after the product
                    # has already produced the candidate; no API output is fabricated.
                    source = workbook_bytes(report_wrapper=False)
                    page.locator("#preview-dialog").evaluate("(dialog)=>dialog.showModal()")
                    page.locator("#preview-file").set_input_files({
                        "name": "preview-source-a.xlsx",
                        "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "buffer": source,
                    })
                    expect(page.locator("#preview-documentation-build")).to_be_enabled(timeout=20000)
                    page.evaluate("window.__simApplyGate.holdNext=true")
                    page.locator("#preview-documentation-build").click()
                    expect(page.locator("html")).to_have_attribute(
                        "data-sim-apply-gate", "waiting", timeout=30000)
                    with page.expect_response("**/api/import/inspect", timeout=20000) as broken_preview:
                        page.locator("#preview-file").set_input_files({
                            "name": "preview-source-b.xlsx",
                            "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                            "buffer": b"not a workbook",
                        })
                    assert broken_preview.value.status >= 400
                    page.evaluate("window.__simApplyGate.release()")
                    expect(page.locator("#sim-engine-info")).to_contain_text(
                        "Källgranskning avvisad:", timeout=12000)
                    page.locator("#preview-dialog").evaluate(
                        "(dialog)=>new Promise(resolve=>{"
                        "dialog.addEventListener('close',()=>resolve(true),{once:true});"
                        "dialog.close();})")

                    # Two complete but differently prefixed source profiles are ambiguous.
                    # Waiting for the replacement's actual inspection response also drains
                    # the prior released apply callback without relying on networkidle; the
                    # authenticated UI keeps a periodic session request in flight.
                    page.locator("#preview-dialog").evaluate("(dialog)=>dialog.showModal()")
                    with page.expect_response("**/api/import/inspect", timeout=20000) as both_profiles:
                        page.locator("#preview-file").set_input_files({
                            "name": "ambiguous-source.xlsx",
                            "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                            "buffer": workbook_bytes(report_wrapper=False,both_profiles=True),
                        })
                    assert both_profiles.value.status == 200
                    expect(page.locator("#preview-documentation-build")).to_be_disabled(timeout=12000)
                    expect(page.locator("#preview-result")).to_contain_text(
                        "Flera kompletta dokumentationsprofiler", timeout=12000)
                    assert page.locator("#preview-documentation-approve").count() == 0, (
                        "A delayed candidate from a replaced preview file remained approvable")
                    page.locator("#preview-dialog").evaluate(
                        "(dialog)=>new Promise(resolve=>{"
                        "dialog.addEventListener('close',()=>resolve(true),{once:true});"
                        "dialog.close();})")

                    # MappingView must also discard an apply response when the
                    # selected source changes while the request is in flight.
                    page.locator("#external-import").click()
                    expect(page.locator("#external-dialog")).to_be_visible(timeout=12000)
                    page.locator("#external-files").set_input_files({
                        "name": "elements-a.csv", "mimeType": "text/csv",
                        "buffer": b"id,kind,properties\nsource-a,network.device,{}\n",
                    })
                    page.locator("#external-inspect-files").click()
                    expect(page.locator("#external-add-view")).to_be_enabled(timeout=12000)
                    page.locator("#external-add-view").click()
                    view = page.locator(".sim-mapping-view").first
                    assert view.locator('select[data-map="sourceIdentity"]').count() == 0, (
                        "The UI offered sourceIdentity although the v3 import API rejects it")
                    expect(page.locator("#external-plan-button")).to_be_enabled(timeout=12000)
                    page.evaluate("window.__simApplyGate.holdNext=true")
                    page.locator("#external-plan-button").click()
                    expect(page.locator("html")).to_have_attribute(
                        "data-sim-apply-gate", "waiting", timeout=30000)
                    page.locator("#external-files").set_input_files({
                        "name": "elements-b.csv", "mimeType": "text/csv",
                        "buffer": b"id,kind,properties\nsource-b,network.device,{}\n",
                    })
                    expect(page.locator("#external-candidate-button")).to_be_disabled(timeout=12000)
                    page.evaluate("window.__simApplyGate.release()")
                    with page.expect_response("**/api/import/inspect", timeout=20000) as replacement_mapping:
                        page.locator("#external-inspect-files").click()
                    assert replacement_mapping.value.status == 200
                    expect(page.locator("#external-add-view")).to_be_enabled(timeout=12000)
                    assert page.locator("#external-candidate-button").is_disabled(), (
                        "A delayed MappingView candidate survived source selection")
                    node_count=page.locator("#count-nodes").text_content()
                    page.screenshot(path=str(evidence / "mapping-source-switch.png"),
                                    full_page=True)
                    assert node_count is not None and node_count.strip() == "0", (
                        "Source selection mutated the untouched workbench node count: "
                        + repr(node_count))
                    page.locator("#external-dialog").evaluate("(dialog)=>dialog.close()")

                    # Inspect and explicitly approve the same six-table source schema
                    # used by the approved 47-node fictional municipal documentation.
                    source = workbook_bytes(report_wrapper=False)
                    page.locator("#external-import").click()
                    expect(page.locator("#external-dialog")).to_be_visible()
                    page.locator("#external-files").set_input_files({
                        "name": "documented-graph-v3.xlsx",
                        "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "buffer": source,
                    })
                    expect(page.locator("#external-inspect-files")).to_be_enabled(timeout=12000)
                    page.locator("#external-inspect-files").click()
                    expect(page.locator("#external-documentation-build")).to_be_enabled(timeout=20000)
                    page.locator("#external-documentation-build").click()
                    expect(page.locator("#external-documentation-approve")).to_be_enabled(timeout=30000)
                    expect(page.locator("#external-documentation-result")).to_contain_text(
                        "47 noder", timeout=20000)
                    page.locator("#external-documentation-approve").click()
                    expect(page.locator("#external-dialog")).to_be_hidden(timeout=20000)
                    expect(page.locator("#count-nodes")).to_have_text("47", timeout=20000)
                    expect(page.locator("#count-links")).to_have_text("46", timeout=20000)
                    expect(page.locator("#count-zones")).to_have_text("15", timeout=20000)
                    assert page.locator("#topology [data-node-id]").count() >= 47, (
                        "Approved YadiLab canvas omitted imported source nodes")
                    page.screenshot(path=str(evidence / "approved-yadilab-v3.png"),
                                    full_page=True)
                    # The 46 explicitly documented relations are NOT INET cables.
                    with page.expect_response("**/api/projects/save", timeout=20000) as saved:
                        page.locator("#save-project").click()
                    assert saved.value.status == 200, saved.value.json()
                    project = saved.value.json()
                    assert project["document"]["schemaVersion"] == 3
                    assert len(project["document"]["elements"]) == 47
                    assert len(project["document"]["relations"]) == 46
                    assert not project["document"]["facts"]
                    assert all(link["kind"] == "documentation.connection"
                               for link in project["document"]["relations"])
                    assert project["document"]["provenance"]["imports"]
                    project_id = project["id"]
                    page.locator("#new-project").click()
                    expect(page.locator("#count-nodes")).to_have_text("0", timeout=15000)
                    # Project selector belongs to a collapsed, accessible YadiLab panel.
                    page.locator(".left-panel details").nth(1).locator("summary").click()
                    expect(page.locator("#saved-projects")).to_be_visible(timeout=12000)
                    page.locator("#saved-projects").select_option(project_id)
                    page.locator("#open-project").click()
                    expect(page.locator("#count-nodes")).to_have_text("47", timeout=15000)
                    expect(page.locator("#count-links")).to_have_text("46", timeout=15000)
                    # DHCP-PCAP remains available inside the sole approved workbench.
                    page.locator("#dhcp-pcap-open").click()
                    expect(page.locator("#dhcp-pcap-file")).to_be_visible(timeout=12000)
                    page.locator("#dhcp-pcap-close").click()
                    # The former form editor's unique native-root and live-run
                    # tools must now be accessible inside this same canvas.
                    page.locator("#native-root-open").click()
                    expect(page.locator("#native-root-dialog")).to_be_visible(timeout=12000)
                    expect(page.locator("#native-root-type")).to_be_visible(timeout=12000)
                    page.locator("#native-root-close").click()
                    page.locator("#native-run-open").click()
                    expect(page.locator("#native-run-panel")).to_be_visible(timeout=12000)
                    expect(page.locator("#native-run-start")).to_be_enabled(timeout=12000)
                    expect(page.locator("#native-run-interactive")).to_be_visible(timeout=12000)
                    # No duplicate v3 form page or fallback emulator.
                    for retired in ("/v3.js", "/v3.css", "/v3-run.js",
                                    "/v3-native-root.js", "/v3-renderer.js"):
                        assert page.request.get(origin + retired).status == 404, retired
                    protocol_matrix = exercise_active_protocol_editors(
                        page, origin, access_key, "browser-test-csrf")
                    assert not page_errors, page_errors
                    print(json.dumps({
                        "browserUi": "PASS",
                        "browser": browser_name, "browserVersion": browser.version,
                        "stalePreviewResponseRejected": "PASS",
                        "staleMappingViewResponseRejected": "PASS",
                        "ambiguousSourceProfileRejected": "PASS",
                        "unsupportedSourceIdentityMappingHidden": "PASS",
                        "approvedYadiLabWorkbench": "PASS",
                        "schemaDrivenProtocolCreateEditDelete": "PASS",
                        "v3SourceDocumentationImport": "PASS",
                        "renderedNodes": 47, "documentedLinks": 46, "zones": 15,
                        "v3SaveOpen": "PASS",
                        "dhcpPcapSameWorkbench": "PASS",
                        "nativeRootAndLiveRunSameWorkbench": "PASS",
                        "protocolEditorMatrix": protocol_matrix,
                        "retiredFormEditorAssets": "NOT_SERVED",
                        "pageErrors": page_errors,
                    }, indent=2))
                finally:
                    browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
