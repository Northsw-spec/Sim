#!/usr/bin/env python3
"""Real Chrome/Chromium/Firefox end-to-end smoke for the local Sim UI.

This does not simulate network behavior. It tests browser/API interactions with
a deliberately unavailable engine and rejects any fabricated successful run.
Run with: python tools/browser_smoke.py --browser auto
Requires Playwright for Python and any supported installed browser.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import tarfile
import zipfile
import os
import sys
import statistics
import tempfile
import threading
import time
from pathlib import Path

from playwright.sync_api import Error as PlaywrightError, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.app import AppState, SimHTTPServer
from tools.browser_selection import detect_supported_browsers


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", choices=("auto", "chrome", "chromium", "firefox"),
                        default="auto", help="auto selects a launchable installed browser")
    args = parser.parse_args(argv)
    screenshot_dir = Path(os.environ.get("SIM_BROWSER_EVIDENCE", "work/browser-e2e"))
    screenshot_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        state = AppState(root / "unavailable-engine", root / "data", "browser-test-key", "browser-test-csrf")
        server = SimHTTPServer(("127.0.0.1", 0), state)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{server.server_port}"
        page_errors: list[str] = []
        try:
            with sync_playwright() as playwright:
                available = detect_supported_browsers(
                    args.browser,
                    packaged={"chromium": playwright.chromium.executable_path,
                              "firefox": playwright.firefox.executable_path},
                )
                browser = None
                browser_name = None
                launch_errors = []
                for candidate in available:
                    engine = getattr(playwright, candidate.engine)
                    options = {"executable_path": candidate.executable, "headless": True}
                    if candidate.engine == "chromium":
                        options["args"] = ["--no-sandbox"]
                    try:
                        browser = engine.launch(**options)
                    except PlaywrightError as error:
                        launch_errors.append(f"{candidate.name}: {str(error).splitlines()[0]}")
                        continue
                    browser_name = candidate.name
                    break
                if browser is None:
                    raise RuntimeError(
                        "BLOCKED_ENVIRONMENT: no launchable Chrome, Chromium or Firefox; "
                        + ("; ".join(launch_errors) if launch_errors
                           else "none of the supported browser executables was found")
                    )
                try:
                    # Native v3 visual projection must show EVERY authored
                    # generated compound, module, gate and relation. This is
                    # the actual Chromium DOM, not a Python-only drawing test.
                    from tools.typed_v3_compound_fixture import (
                        cross_pod_document, cross_pod_physical_document,
                    )
                    v3page = browser.new_page(viewport={"width": 1440, "height": 900})
                    v3page.on("pageerror", lambda error: page_errors.append(str(error)))
                    # The editor correctly asks before discarding an unsaved
                    # network. Playwright otherwise dismisses confirm() by
                    # default, meaning the import never even starts.
                    v3page.on("dialog", lambda dialog: dialog.accept())
                    v3page.goto(origin + "/", wait_until="domcontentloaded", timeout=20000)
                    expect(v3page.locator("#auth-dialog")).to_be_visible(timeout=12000)
                    v3page.locator("#access-key").fill("browser-test-key")
                    v3page.locator("#unlock").click()
                    expect(v3page.locator("#auth-dialog")).to_be_hidden(timeout=12000)
                    expect(v3page.locator("#status")).to_contain_text("Autentiserad", timeout=12000)
                    # Native INET network roots must be selectable and editable
                    # through the actual v3 UI without losing typed root data.
                    v3page.locator("#edit-native-root").click()
                    expect(v3page.locator("#editor-dialog")).to_be_visible(timeout=12000)
                    v3page.locator("#field-native-root-type").select_option(
                        "inet.networks.ethernet.LinearNetwork")
                    v3page.locator("#field-native-root-parameters").fill(
                        '{"hasGlobalArp":false}')
                    v3page.locator("#field-native-root-module-parameters").fill(
                        '{"client":{"numApps":0}}')
                    v3page.locator("#confirm-edit").click()
                    expect(v3page.locator("#editor-dialog")).to_be_hidden(timeout=12000)
                    expect(v3page.locator("#native-root-status")).to_contain_text(
                        "inet.networks.ethernet.LinearNetwork", timeout=12000)
                    expect(v3page.locator("#new-device")).to_be_disabled()
                    expect(v3page.locator("#graph-coverage")).to_contain_text(
                        "Den interna NED-topologin ägs av INET", timeout=12000)
                    expect(v3page.locator("#graph text")).to_contain_text(
                        "Native INET root", timeout=12000)
                    v3page.locator("#seed").fill("19")
                    v3page.locator("#apply-simulation").click()
                    expect(v3page.locator("#status")).to_contain_text(
                        "Validerad v3-ändring", timeout=12000)
                    expect(v3page.locator("#native-root-status")).to_contain_text(
                        "inet.networks.ethernet.LinearNetwork", timeout=12000)
                    v3page.locator("#edit-native-root").click()
                    expect(v3page.locator("#editor-dialog")).to_be_visible(timeout=12000)
                    persisted = json.loads(v3page.locator(
                        "#field-native-root-module-parameters").input_value())
                    if persisted != {"client": {"numApps": 0}}:
                        raise AssertionError("native root child parameters lost on seed edit")
                    # Exercise the actual editor's typed native PingApp roundtrip.
                    v3page.locator("#field-native-root-module-parameters").fill("{}")
                    # An invalid ping count must be rejected by the actual
                    # server model, and the editor must remain open to repair.
                    v3page.locator("#field-native-root-icmp-probe").fill(
                        '{"source":"client","destination":"server","count":0}')
                    v3page.locator("#confirm-edit").click()
                    expect(v3page.locator("#editor-dialog")).to_be_visible(timeout=12000)
                    expect(v3page.locator("#editor-error")).to_contain_text(
                        "INVALID_NATIVE_ICMP_PROBE", timeout=12000)
                    v3page.locator("#field-native-root-icmp-probe").fill(
                        '{"source":"client","destination":"server","count":3}')
                    v3page.locator("#confirm-edit").click()
                    expect(v3page.locator("#editor-dialog")).to_be_hidden(timeout=12000)
                    v3page.locator("#edit-native-root").click()
                    expect(v3page.locator("#editor-dialog")).to_be_visible(timeout=12000)
                    probe = json.loads(v3page.locator(
                        "#field-native-root-icmp-probe").input_value())
                    if probe != {"source": "client", "destination": "server", "count": 3}:
                        raise AssertionError("native ICMP probe lost on editor roundtrip")
                    # Both host PingApps must survive the same real UI save/read
                    # cycle, while the legacy single-probe authority is cleared.
                    v3page.locator("#field-native-root-icmp-probe").fill("{}")
                    v3page.locator("#field-native-root-icmp-probes").fill(
                        '[{"source":"client","destination":"server","count":3},'
                        '{"source":"server","destination":"client","count":3}]')
                    v3page.locator("#confirm-edit").click()
                    expect(v3page.locator("#editor-dialog")).to_be_hidden(timeout=12000)
                    v3page.locator("#edit-native-root").click()
                    expect(v3page.locator("#editor-dialog")).to_be_visible(timeout=12000)
                    multi = json.loads(v3page.locator(
                        "#field-native-root-icmp-probes").input_value())
                    if multi != [
                        {"source": "client", "destination": "server", "count": 3},
                        {"source": "server", "destination": "client", "count": 3},
                    ]:
                        raise AssertionError("two concurrent native PingApps lost on editor roundtrip")
                    v3page.locator("#field-native-root-type").select_option("")
                    v3page.locator("#confirm-edit").click()
                    expect(v3page.locator("#editor-dialog")).to_be_hidden(timeout=12000)
                    expect(v3page.locator("#native-root-status")).to_contain_text(
                        "Genererad NED-nätverksrot", timeout=12000)
                    expect(v3page.locator("#new-device")).to_be_enabled()
                    for label, document in (
                        ("directed-compound", cross_pod_document()),
                        ("physical-compound", cross_pod_physical_document(mixed=True)),
                    ):
                        v3page.locator("#import-file").set_input_files({
                            "name": label + ".sim", "mimeType": "application/json",
                            "buffer": json.dumps(document, sort_keys=True).encode("utf-8"),
                        })
                        expect(v3page.locator("#status")).to_contain_text(
                            "Projektfil validerad", timeout=12000,
                        )
                        expected_nodes = {
                            item["id"] for item in document["elements"]
                            if item["kind"] in {"network.group", "network.device", "network.module"}
                        }
                        expected_ports = {
                            item["id"] for item in document["elements"]
                            if item["kind"] in {"network.gate", "network.interface"}
                        }
                        expected_relations = {item["id"] for item in document["relations"]}
                        # Import is asynchronous; on the next fixture the
                        # previous success status can remain visible until
                        # validation completes. Wait for the NEW source graph,
                        # not for an unchanged notification from the last one.
                        expect(v3page.locator("#graph [data-node-id]")).to_have_count(
                            len(expected_nodes), timeout=12000)
                        expect(v3page.locator("#graph circle[data-port-id]")).to_have_count(
                            len(expected_ports), timeout=12000)
                        expect(v3page.locator("#graph [data-relation-id]")).to_have_count(
                            len(expected_relations), timeout=12000)
                        actual_nodes = set(v3page.locator(
                            "#graph [data-node-id]").evaluate_all(
                            "(items) => items.map(e => e.dataset.nodeId)"))
                        actual_ports = set(v3page.locator(
                            "#graph circle[data-port-id]").evaluate_all(
                            "(items) => items.map(e => e.dataset.portId)"))
                        actual_relations = set(v3page.locator(
                            "#graph [data-relation-id]").evaluate_all(
                            "(items) => items.map(e => e.dataset.relationId)"))
                        if (actual_nodes != expected_nodes or actual_ports != expected_ports
                                or actual_relations != expected_relations):
                            raise AssertionError(
                                "v3 graph hides or invents executable source resources: " +
                                json.dumps({
                                    "nodes":sorted(actual_nodes ^ expected_nodes),
                                    "ports":sorted(actual_ports ^ expected_ports),
                                    "relations":sorted(actual_relations ^ expected_relations),
                                }, ensure_ascii=False))
                        expect(v3page.locator("#graph-coverage")).to_contain_text(
                            str(len(expected_relations))+"/"+str(len(expected_relations))+
                            " relationer ritade",
                        )
                        v3page.screenshot(path=str(
                            screenshot_dir / ("v3-"+label+"-1440x900.png")),
                            full_page=True)
                    v3page.close()

                    # Native v3 graph workbench: real browser -> authenticated API,
                    # direct graph edits, validation, save/open, no fake engine pass.
                    graph_page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
                    graph_page.on("pageerror", lambda error: page_errors.append(str(error)))
                    graph_page.add_init_script(
                        "sessionStorage.setItem('sim-local-access-key', 'browser-test-key')")
                    graph_page.goto(origin + "/", wait_until="domcontentloaded", timeout=20000)
                    expect(graph_page.locator("#status")).to_contain_text(
                        "v3-dokument giltigt", timeout=12000)
                    for device_id in ("v3-host-a", "v3-host-b"):
                        graph_page.locator("#new-device").click()
                        graph_page.locator("#field-id").fill(device_id)
                        graph_page.locator("#confirm-edit").click()
                        expect(graph_page.locator("#editor-dialog")).to_be_hidden(timeout=12000)
                    expect(graph_page.locator("#elements-list .v3-record")).to_have_count(4)
                    # A presentation-only rename must never rebuild the SVG
                    # or detach unchanged source cards on a large graph.
                    # Node identity is a stronger check than equal HTML.
                    graph_page.evaluate("""() => {
                        window.__v3CardBefore =
                          document.querySelector("#elements-list .v3-record");
                        window.__v3NodeBefore =
                          document.querySelector("#graph g[data-node-id]");
                        if (!window.__v3CardBefore || !window.__v3NodeBefore)
                            throw new Error("v3 graph or source list is missing");
                    }""")
                    graph_page.locator("#project-name").fill("Native v3 arbetsyta")
                    graph_page.locator("#project-name").press("Tab")
                    expect(graph_page.locator("#project-title")).to_contain_text(
                        "Native v3 arbetsyta", timeout=12000)
                    if not graph_page.evaluate("""() =>
                        document.querySelector("#elements-list .v3-record") ===
                          window.__v3CardBefore &&
                        document.querySelector("#graph g[data-node-id]") ===
                          window.__v3NodeBefore
                    """):
                        raise AssertionError(
                            "presentation-only update rebuilt unchanged v3 SVG or source cards")
                    graph_page.locator("#new-link").click()
                    graph_page.locator("#confirm-edit").click()
                    expect(graph_page.locator("#editor-dialog")).to_be_hidden(timeout=12000)
                    expect(graph_page.locator("#relations-list .v3-record")).to_have_count(1)
                    # The open dialog lists BOTH migrated legacy projects
                    # and the newly saved native-v3 project. Its first option
                    # is not a stable identity; a prior smoke used the
                    # default selection and sometimes reopened the legacy
                    # project. Capture the actual saved ID from the real API
                    # response and explicitly select that exact project.
                    with graph_page.expect_response("**/api/projects/save", timeout=12000) as saved_response:
                        graph_page.locator("#save").click()
                    saved_project_id = saved_response.value.json().get("id")
                    if not isinstance(saved_project_id, str) or not saved_project_id:
                        raise AssertionError("native v3 save returned no stable project ID")
                    expect(graph_page.locator("#status")).to_contain_text("Sparat atomiskt",timeout=12000)
                    graph_page.locator("#open").click()
                    expect(graph_page.locator("#projects-dialog")).to_be_visible(timeout=12000)
                    graph_page.locator("#projects").select_option(value=saved_project_id, timeout=12000)
                    graph_page.locator("#confirm-open").click()
                    expect(graph_page.locator("#status")).to_contain_text("V3-projekt öppnat",timeout=12000)
                    # Hold the HTTP response only AFTER the server commits.
                    # Editing the title during the request must leave it dirty,
                    # and the subsequent save must update the original project.
                    save_race = graph_page.evaluate("""async () => {
                        const realFetch=window.fetch;
                        let announce, release;
                        const started=new Promise(resolve=>announce=resolve);
                        const status=document.getElementById("status");
                        try {
                            window.fetch=(...args)=>{
                                if(String(args[0])==="/api/projects/save"){
                                    return realFetch(...args).then(response=>new Promise(resolve=>{
                                        release=()=>resolve(response); announce();
                                    }));
                                }
                                return realFetch(...args);
                            };
                            document.getElementById("save").click();
                            await started;
                            const title=document.getElementById("project-name");
                            title.value="Ändrat medan servern sparade";
                            title.dispatchEvent(new Event("change",{bubbles:true}));
                            release();
                            for(let n=0;n<200;n++){
                                if(status.textContent.includes("senare ändringar finns kvar som osparade"))break;
                                await new Promise(resolve=>setTimeout(resolve,20));
                            }
                            if(!status.textContent.includes("senare ändringar finns kvar som osparade"))
                                throw Error("in-flight title edit was marked saved or discarded");
                            if(!document.getElementById("project-title").textContent.includes("osparad") ||
                               title.value!=="Ändrat medan servern sparade")
                                throw Error("later local title was not preserved dirty");
                            return "PASS";
                        } finally {
                            release?.();
                            window.fetch=realFetch;
                        }
                    }""")
                    if save_race!="PASS":
                        raise AssertionError("in-flight v3 save discarded a title edit")
                    graph_page.locator("#save").click()
                    expect(graph_page.locator("#status")).to_contain_text("Sparat atomiskt",timeout=12000)
                    if state.load_project(saved_project_id)["name"] != "Ändrat medan servern sparade":
                        raise AssertionError("v3 re-save failed to persist the latest title")
                    # Verify actual persisted content, not only a transient
                    # toast. A legacy migration must never satisfy this test.
                    expect(graph_page.locator("#elements-list .v3-record")).to_have_count(4)
                    expect(graph_page.locator("#relations-list .v3-record")).to_have_count(1)
                    graph_page.locator("#new-fact").click()
                    graph_page.locator("#field-kind").select_option("network.ipv4.address@1")
                    graph_page.locator("#field-owner").select_option(
                        graph_page.locator("#elements-list .v3-record strong").nth(1).inner_text())
                    graph_page.locator("#field-data").fill(
                        '{"address":"192.0.2.15","prefixLength":24}')
                    graph_page.locator("#confirm-edit").click()
                    expect(graph_page.locator("#editor-dialog")).to_be_hidden(timeout=12000)
                    expect(graph_page.locator("#facts-list .v3-record")).to_have_count(1)
                    expect(graph_page.locator("#readiness")).to_contain_text("motorblockerat")
                    expect(graph_page.locator("#run")).to_be_disabled()
                    # Explicit v3 CSV import: inspect -> map -> review ->
                    # apply. No protocol inference and no conversion to v2.
                    graph_page.locator("#table-import").click()
                    graph_page.locator("#table-files").set_input_files({
                        "name": "facts.csv", "mimeType": "text/csv",
                        "buffer": b"id,kind,kindVersion,data,references\n"
                                  b"bgp-csv,network.routing.bgp,1,{},[]\n",
                    })
                    graph_page.locator("#table-inspect").click()
                    expect(graph_page.locator("#table-mapping")).to_be_visible(timeout=12000)
                    graph_page.locator("#table-target").select_option("facts")
                    for field, column in (
                        ("id", "0"), ("kind", "1"), ("kindVersion", "2"),
                        ("data", "3"), ("references", "4"),
                    ):
                        graph_page.locator("#table-map-" + field).select_option(column)
                    graph_page.locator("#table-preview").click()
                    expect(graph_page.locator("#table-receipt")).to_contain_text(
                        '"previewOnly": true', timeout=12000)
                    expect(graph_page.locator("#facts-list .v3-record")).to_have_count(1)
                    # A real successful validation arriving after dialog
                    # cancellation cannot commit the now discarded candidate.
                    graph_page.evaluate("""async () => {
                        const realFetch=window.fetch;
                        let announce,release;
                        const started=new Promise(resolve=>announce=resolve);
                        try{
                            window.fetch=(...args)=>{
                                const response=realFetch(...args);
                                if(String(args[0])!=="/api/projects/validate")return response;
                                return response.then(value=>new Promise(resolve=>{
                                    release=()=>resolve(value);
                                    announce();
                                }));
                            };
                            document.querySelector("#table-apply").click();
                            await started;
                            document.querySelector("#table-dialog").close();
                            release();
                        }finally{window.fetch=realFetch;}
                    }""")
                    expect(graph_page.locator("#table-error")).to_contain_text(
                        "Förhandsgranskningen är inaktuell")
                    expect(graph_page.locator("#facts-list .v3-record")).to_have_count(1)
                    graph_page.locator("#table-import").click()
                    graph_page.locator("#table-files").set_input_files({
                        "name": "facts.csv", "mimeType": "text/csv",
                        "buffer": b"id,kind,kindVersion,data,references\n"
                                  b"bgp-csv,network.routing.bgp,1,{},[]\n",
                    })
                    graph_page.locator("#table-inspect").click()
                    expect(graph_page.locator("#table-mapping")).to_be_visible(timeout=12000)
                    graph_page.locator("#table-target").select_option("facts")
                    for field, column in (
                        ("id", "0"), ("kind", "1"), ("kindVersion", "2"),
                        ("data", "3"), ("references", "4"),
                    ):
                        graph_page.locator("#table-map-" + field).select_option(column)
                    graph_page.locator("#table-preview").click()
                    expect(graph_page.locator("#table-receipt")).to_contain_text(
                        '"previewOnly": true', timeout=12000)
                    graph_page.locator("#table-apply").click()
                    expect(graph_page.locator("#table-dialog")).to_be_hidden(timeout=12000)
                    expect(graph_page.locator("#facts-list .v3-record")).to_have_count(2)
                    expect(graph_page.locator("#run")).to_be_disabled()
                    expect(graph_page.locator("#status")).to_contain_text(
                        "Källtroget v3-importkvitto",timeout=12000)
                    # A previously started real file inspection is no longer
                    # authorized to populate the dialog after it is closed.
                    graph_page.locator("#table-import").click()
                    graph_page.locator("#table-files").set_input_files({
                        "name": "stale-inspect.csv", "mimeType": "text/csv",
                        "buffer": b"id,kind,kindVersion,data,references\n"
                                  b"stale,network.routing.bgp,1,{},[]\n",
                    })
                    stale_inspect = graph_page.evaluate("""async () => {
                        const realFetch=window.fetch;
                        let announce,release;
                        const started=new Promise(resolve=>announce=resolve);
                        try{
                            window.fetch=(...args)=>{
                                if(String(args[0])==="/api/import/inspect"){
                                    return realFetch(...args).then(response=>new Promise(resolve=>{
                                        release=()=>resolve(response); announce();
                                    }));
                                }
                                return realFetch(...args);
                            };
                            document.getElementById("table-inspect").click();
                            await started;
                            document.getElementById("table-close").click();
                            release();
                            for(let n=0;n<40;n++)await new Promise(resolve=>setTimeout(resolve,20));
                            const dialog=document.getElementById("table-dialog");
                            if(dialog.open||!document.getElementById("table-mapping").hidden||
                               document.getElementById("table-receipt").textContent)
                                throw Error("closed import dialog accepted obsolete inspection");
                            return "PASS";
                        }finally{
                            release?.();window.fetch=realFetch;
                        }
                    }""")
                    if stale_inspect!="PASS":
                        raise AssertionError("obsolete v3 import inspection was accepted")
                    graph_page.screenshot(path=str(screenshot_dir / "v3-native-workbench.png"))
                    # Two-tab adversarial conflict: another real browser tab
                    # saves a presentation-only change while the v3 editor has
                    # two unsaved network facts. Its source revision stays at
                    # one; the stale editor must NOT overwrite its newer layout.
                    persisted_before = state.load_project(saved_project_id)
                    base_view = persisted_before["viewLayout"]
                    peer_layout = json.loads(json.dumps(base_view))
                    peer_layout.setdefault("positions", {})["v3-host-a"] = {
                        "x": 321, "y": 123,
                    }
                    peer_layout["layoutRevision"] = base_view.get("layoutRevision", 0)
                    peer_payload = {
                        "projectId": saved_project_id,
                        "baseDocumentRevision": persisted_before["document"]["revision"],
                        "baseLayoutRevision": base_view.get("layoutRevision", 0),
                        "viewLayout": peer_layout,
                    }
                    peer_tab = browser.new_page(
                        viewport={"width": 900, "height": 700})
                    peer_tab.on("pageerror", lambda error: page_errors.append(str(error)))
                    peer_tab.add_init_script(
                        "sessionStorage.setItem('sim-local-access-key', 'browser-test-key')")
                    try:
                        peer_tab.goto(origin + "/",
                                      wait_until="domcontentloaded", timeout=20000)
                        expect(peer_tab.locator("#status")).to_contain_text(
                            "v3-dokument giltigt", timeout=12000)
                        peer_result = peer_tab.evaluate(
                            """async (payload) => {
                                const res = await fetch('/api/projects/layout', {
                                  method:'POST',
                                  headers: {
                                    'Content-Type':'application/json',
                                    'X-Sim-Access-Key':sessionStorage.getItem('sim-local-access-key'),
                                    'X-Sim-CSRF':document.body.dataset.csrfToken
                                  },
                                  body:JSON.stringify(payload)
                                });
                                return {status:res.status, body:await res.json()};
                            }""", peer_payload)
                        if peer_result["status"] != 200:
                            raise AssertionError(
                                "second-tab layout update failed: " + str(peer_result))
                    finally:
                        peer_tab.close()
                    expect(graph_page.locator("#facts-list .v3-record")).to_have_count(2)
                    with graph_page.expect_response(
                            "**/api/projects/save", timeout=12000) as stale_save:
                        graph_page.locator("#save").click()
                    if stale_save.value.status != 409:
                        raise AssertionError(
                            "stale v3 editor overwrote newer second-tab layout: "
                            + str(stale_save.value.status))
                    expect(graph_page.locator("#status")).to_contain_text(
                        "Sparning avvisad:", timeout=12000)
                    expect(graph_page.locator("#facts-list .v3-record")).to_have_count(2)
                    persisted_after = state.load_project(saved_project_id)
                    if (persisted_after["document"] != persisted_before["document"]
                            or persisted_after["viewLayout"]["positions"].get("v3-host-a")
                               != {"x": 321.0, "y": 123.0}
                            or persisted_after["viewLayout"].get("layoutRevision", 0)
                               != base_view.get("layoutRevision", 0) + 1):
                        raise AssertionError(
                            "conflict overwrote source or failed to preserve peer layout")
                    # A queued old project list must not reopen an obsolete
                    # modal after a new v3 document has been validated.
                    stale_list = graph_page.evaluate("""async () => {
                        const previousFetch = window.fetch;
                        const previousConfirm = window.confirm;
                        let opened, release;
                        const started = new Promise(resolve => opened = resolve);
                        const status = document.getElementById("status");
                        try {
                            window.confirm = () => true;
                            window.fetch = (...args) => {
                                if (String(args[0]) === "/api/projects") {
                                    opened();
                                    return new Promise(resolve => {
                                        release = () => resolve(previousFetch(...args));
                                    });
                                }
                                return previousFetch(...args);
                            };
                            document.getElementById("open").click();
                            await started;
                            document.getElementById("new").click();
                            for (let n = 0; n < 180; n++) {
                                if (status.textContent.includes("Ny v3-graf skapad.")) break;
                                await new Promise(resolve => setTimeout(resolve, 25));
                            }
                            if (!status.textContent.includes("Ny v3-graf skapad."))
                                throw Error("new document was not committed");
                            release();
                            for (let n = 0; n < 180; n++) {
                                await new Promise(resolve => setTimeout(resolve, 25));
                                if (document.getElementById("projects-dialog").open)
                                    throw Error("stale project list reopened over a newer document");
                            }
                            return "PASS";
                        } finally {
                            release?.();
                            window.fetch = previousFetch;
                            window.confirm = previousConfirm;
                        }
                    }""")
                    if stale_list != "PASS":
                        raise AssertionError("stale v3 project list was accepted")
                    graph_page.close()

                    # Progressive source-list rendering with a real persisted
                    # NetworkDocument v3: bounded initial cards, explicit
                    # access to all rows, and full source-backed SVG coverage.
                    large_document = {
                        "schemaVersion": 3, "id": "network-v3-pagination",
                        "revision": 0, "elements": [
                            {"id": "ui-list-" + str(i).zfill(3),
                             "kind": "network.group", "properties": {}}
                            for i in range(175)
                        ],
                        "relations": [], "facts": [],
                        "simulation": {"simTimeLimit": "10s", "seed": 1},
                        "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
                    }
                    large_project = state.save_project({
                        "name": "175 explicit source groups",
                        "document": large_document,
                        "viewLayout": {"positions": {}, "zoom": 1},
                    })
                    large_page = browser.new_page(
                        viewport={"width": 1440, "height": 900}, device_scale_factor=1)
                    large_page.on("pageerror", lambda error: page_errors.append(str(error)))
                    large_page.add_init_script(
                        "sessionStorage.setItem('sim-local-access-key', 'browser-test-key')")
                    v3_175_profile = None
                    try:
                        large_page.goto(origin + "/",
                                        wait_until="domcontentloaded", timeout=20000)
                        expect(large_page.locator("#status")).to_contain_text(
                            "v3-dokument giltigt", timeout=12000)
                        # New workbenches start dirty. Accept the product's
                        # normal unsaved-changes confirmation explicitly;
                        # never disable or bypass it for this test.
                        large_page.once("dialog", lambda dialog: dialog.accept())
                        v3_open_started = time.perf_counter()
                        large_page.locator("#open").click()
                        expect(large_page.locator("#projects-dialog")).to_be_visible(timeout=12000)
                        large_page.locator("#projects").select_option(
                            value=large_project["id"], timeout=12000)
                        large_page.locator("#confirm-open").click()
                        expect(large_page.locator("#status")).to_contain_text(
                            "V3-projekt öppnat", timeout=12000)
                        expect(large_page.locator("#elements-list .v3-record")).to_have_count(160)
                        expect(large_page.locator("#elements-list .v3-show-more")).to_have_count(1)
                        expect(large_page.locator("#graph g[data-node-id]")).to_have_count(175)
                        dom_profile = large_page.evaluate("""() => ({
                            renderedSourceCards:document.querySelectorAll(
                              "#elements-list .v3-record").length,
                            renderedGraphObjects:document.querySelectorAll(
                              "#graph g[data-node-id]").length,
                            svgDomElements:document.querySelector("#graph").querySelectorAll("*").length,
                            totalDomElements:document.querySelectorAll("*").length,
                        })""")
                        v3_175_profile = {
                            "documentObjects": 175,
                            **dom_profile,
                            "openToInitialRenderMs": round(
                                (time.perf_counter() - v3_open_started) * 1000, 2),
                        }
                        large_page.locator("#elements-list .v3-show-more").click()
                        expect(large_page.locator("#elements-list .v3-record")).to_have_count(175)
                        expect(large_page.locator("#elements-list .v3-show-more")).to_have_count(0)
                        large_page.evaluate("""() => {
                            window.__renderedSourceCard =
                              document.querySelector("#elements-list .v3-record");
                            window.__renderedGroup =
                              document.querySelector("#graph g[data-node-id]");
                        }""")
                        large_page.locator("#project-name").fill("Presentation-only edit")
                        large_page.locator("#project-name").press("Tab")
                        if not large_page.evaluate("""() =>
                            document.querySelector("#elements-list .v3-record") ===
                              window.__renderedSourceCard &&
                            document.querySelector("#graph g[data-node-id]") ===
                              window.__renderedGroup
                        """):
                            raise AssertionError("175-node source rendering rebuilt unchanged DOM")
                        # More than 256 authored graph nodes must not create
                        # unbounded SVG by default. Explicit expansion must
                        # reveal ALL source groups without changing the source.
                        paged_document = {
                            **large_document,
                            "id": "network-v3-svg-pages-300",
                            "elements": [
                                {"id": "paged-group-" + str(i).zfill(3),
                                 "kind": "network.group", "properties": {}}
                                for i in range(300)
                            ],
                            "relations": [
                                {"id": "paged-relation-" + str(i).zfill(3),
                                 "kind": "network.documentation-link",
                                 "sourceId": "paged-group-000",
                                 "targetId": "paged-group-001",
                                 "properties": {}}
                                for i in range(700)
                            ],
                        }
                        paged_project = state.save_project({
                            "name": "300 explicit SVG groups",
                            "document": paged_document,
                            "viewLayout": {"positions": {}, "zoom": 1},
                        })
                        large_page.once("dialog", lambda dialog: dialog.accept())
                        large_page.locator("#open").click()
                        expect(large_page.locator("#projects-dialog")).to_be_visible(timeout=12000)
                        large_page.locator("#projects").select_option(
                            value=paged_project["id"], timeout=12000)
                        large_page.locator("#confirm-open").click()
                        expect(large_page.locator("#status")).to_contain_text(
                            "V3-projekt öppnat", timeout=12000)
                        expect(large_page.locator("#graph g[data-node-id]")).to_have_count(
                            256, timeout=12000)
                        expect(large_page.locator("#graph [data-relation-id]")).to_have_count(
                            512, timeout=12000)
                        expect(large_page.locator("#graph-load-more")).to_be_visible()
                        expect(large_page.locator("#graph-coverage")).to_contain_text(
                            "256/300 noder/grupper ritade")
                        large_page.locator("#graph-load-more").click()
                        expect(large_page.locator("#graph g[data-node-id]")).to_have_count(
                            300, timeout=12000)
                        expect(large_page.locator("#graph [data-relation-id]")).to_have_count(
                            700, timeout=12000)
                        expect(large_page.locator("#graph-load-more")).to_be_hidden()
                        expect(large_page.locator("#graph-coverage")).to_contain_text(
                            "300/300 noder/grupper ritade")
                    finally:
                        large_page.close()

                    if page_errors:
                        raise AssertionError("uncaught JavaScript errors: " + "\n".join(page_errors))
                    print(json.dumps({
                        "browserUi": "PASS",
                        "browser": browser_name,
                        "browserVersion": browser.version,
                        "canonicalV3Workbench": "PASS",
                        "v3GraphSourceIntegrity": "PASS",
                        "v3SaveOpen": "PASS",
                        "v3ConcurrentAndStaleResponses": "PASS",
                        "v3Progressive175Profile": v3_175_profile,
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
