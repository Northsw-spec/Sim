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
                    page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
                    page.on("pageerror", lambda error: page_errors.append(str(error)))
                    page.goto(origin + "/classic", wait_until="domcontentloaded", timeout=20000)
                    expect(page.locator("#access-dialog")).to_be_visible()
                    page.locator("#access-key").fill("browser-test-key")
                    page.locator("#unlock-app").click()
                    expect(page.locator("#access-dialog")).to_be_hidden(timeout=12000)
                    expect(page.locator("#capability-count")).to_contain_text("upptäckta", timeout=12000)
                    page.locator("#browse-models").click()
                    expect(page.locator("#models-dialog")).to_be_visible()
                    expect(page.locator("#model-coverage")).to_contain_text("1 274", timeout=12000)
                    expect(page.locator("#model-coverage")).to_contain_text("1 030", timeout=12000)
                    expect(page.locator("#model-coverage")).to_contain_text("13 kopplingskanaler", timeout=12000)
                    expect(page.locator("#model-pagination")).to_contain_text("1–100", timeout=12000)
                    page.locator("#model-next").click()
                    expect(page.locator("#model-pagination")).to_contain_text("101–200", timeout=12000)
                    page.locator("#model-prev").click()
                    page.locator("#model-kind-filter").select_option("moduleinterface")
                    page.locator("#model-context-filter").select_option("TYPE_CONSTRAINT_ONLY")
                    page.locator("#model-search").fill("IActivePacketSource")
                    model_row = page.locator("#model-results .model-row").filter(
                        has_text="inet.queueing.contract.IActivePacketSource")
                    expect(model_row).to_be_visible(timeout=12000)
                    model_row.get_by_role("button", name="Visa kontrakt").click()
                    expect(model_row.locator(".model-detail")).to_contain_text(
                        "ABSTRACT_INTERFACE", timeout=12000)
                    page.locator("#model-kind-filter").select_option("simple")
                    page.locator("#model-context-filter").select_option("SOURCE_SCHEMA_READY")
                    page.locator("#model-search").fill("UdpBasicApp")
                    generic_row = page.locator("#model-results .model-row").filter(
                        has_text="inet.applications.udpapp.UdpBasicApp")
                    expect(generic_row).to_be_visible(timeout=12000)
                    expect(generic_row).to_contain_text("SOURCE_SCHEMA_READY")
                    page.locator("#model-kind-filter").select_option("channel")
                    page.locator("#model-search").fill("ThruputMeteringChannel")
                    channel_row = page.locator("#model-results .model-row").filter(
                        has_text="inet.common.misc.ThruputMeteringChannel")
                    expect(channel_row).to_be_visible(timeout=12000)
                    channel_row.get_by_role("button", name="Visa kontrakt").click()
                    expect(channel_row.locator(".model-detail")).to_contain_text(
                        '"genericChannelEligible": true', timeout=12000)
                    expect(channel_row.locator(".model-detail")).to_contain_text(
                        '"unit": "bps"', timeout=12000)
                    page.locator("#model-kind-filter").select_option("network")
                    page.locator("#model-context-filter").select_option("SOURCE_SCHEMA_READY")
                    page.locator("#model-search").fill("LinearNetwork")
                    network_row = page.locator("#model-results .model-row").filter(
                        has_text="inet.networks.ethernet.LinearNetwork")
                    expect(network_row).to_be_visible(timeout=12000)
                    network_row.get_by_role("button", name="Visa kontrakt").click()
                    expect(network_row.locator(".model-detail")).to_contain_text(
                        '"genericInstantiationEligible": true', timeout=12000)
                    expect(network_row.locator(".model-detail")).to_contain_text(
                        '"context": "simulation_root"', timeout=12000)
                    expect(network_row.locator(".model-detail")).to_contain_text(
                        '"status": "SOURCE_SCHEMA_READY"', timeout=12000)
                    page.locator('#models-dialog [data-close="models-dialog"]').click()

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
                    v3page.goto(origin + "/advanced", wait_until="domcontentloaded", timeout=20000)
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

                    # Real original YadiLab legacy UI, rebound to Sim v3. This
                    # browser test imports the user's 100-host/2-switch case,
                    # checks exact source identity, a real Web Worker ELK
                    # result, orthogonal paths and native context-menu IP.
                    exact_fixture=ROOT/"tests/fixtures/ui/Sim_100_hostar_2_switchar_ICMP(1).json"
                    original_bytes=exact_fixture.read_bytes()
                    if hashlib.sha256(original_bytes).hexdigest()!=(
                        "b4e2a7878e778664c805d2ced11b3c590a8e3d513f16133f357461068662cb89"
                    ):
                        raise AssertionError("original 100-host input SHA-256 differs from signed plan")
                    large=json.loads(original_bytes)
                    legacy = browser.new_page(viewport={"width": 1440, "height": 900})
                    legacy.on("pageerror", lambda error: page_errors.append(str(error)))
                    legacy.add_init_script(
                        "sessionStorage.setItem('sim-local-access-key', 'browser-test-key')")
                    legacy.on("dialog", lambda dialog: dialog.accept())
                    legacy.goto(origin + "/v3", wait_until="domcontentloaded", timeout=25000)
                    # '/' is now the same YadiLab legacy UI, not Sim's former
                    # two-panel entry screen. Preserve separate /classic and
                    # /advanced compatibility routes for regression fixtures.
                    root_html=legacy.request.get(origin).text()
                    if 'id="topology"' not in root_html or 'id="layout-preview"' not in root_html:
                        raise AssertionError("Sim default page did not switch to legacy UI")
                    expect(legacy.locator("#topology")).to_be_visible(timeout=12000)
                    expect(legacy.locator("#count-nodes")).to_have_text("0", timeout=12000)
                    legacy.locator("#import-file").set_input_files({
                        "name": "Sim_100_hostar_2_switchar_ICMP(1).json",
                        "mimeType": "application/json",
                        "buffer": original_bytes,
                    })
                    expect(legacy.locator("#count-nodes")).to_have_text("103", timeout=20000)
                    expect(legacy.locator("#count-links")).to_have_text("101", timeout=20000)
                    expect(legacy.locator("#topology [data-node-id]")).to_have_count(
                        103, timeout=20000)
                    expect(legacy.locator("#topology .port-dot[data-port-id]")).to_have_count(
                        202, timeout=20000)
                    expect(legacy.locator("#topology path.network-edge")).to_have_count(
                        101, timeout=20000)
                    # Explicitly test the real worker; a grid fallback is NOT
                    # accepted as a passing automatic ELK layout.
                    expect(legacy.locator("#save-indicator")).to_contain_text(
                        "Automatisk ELK-layout tillämpad", timeout=90000)
                    orthogonal = legacy.locator(
                        "#topology path.network-edge").evaluate_all(
                        """(paths) => paths.every(path => {
                          const parts = path.getAttribute('d').match(/[-+]?[0-9]*\\.?[0-9]+/g);
                          if (!parts || parts.length < 4 || parts.length % 2 !== 0) return false;
                          for (let i=2;i<parts.length;i+=2)
                            if (+parts[i] !== +parts[i-2] && +parts[i+1] !== +parts[i-1])
                              return false;
                          return true;
                        })""")
                    if not orthogonal:
                        raise AssertionError("real legacy ELK produced non-orthogonal cable")
                    # Exercise ONLY the source-faithful visual converter and
                    # original YadiLab packet marker. The missing engine in
                    # browser smoke still cannot manufacture any packet outcome.
                    marker_check=legacy.evaluate("""async (documentSource) => {
                      const {kernelFramesFromEvidence}=await import(
                        '/legacy/sim-kernel-replay.js');
                      const {TopologyCanvas}=await import('/legacy/canvas.js');
                      const relation=documentSource.relations.find(r=>
                        r.id==='core-switch-a-switch-b');
                      const drawn=[{id:relation.id,enabled:true,
                        a:{port:relation.sourceId},b:{port:relation.targetId}}];
                      const observed=(from,to)=>[{
                        relationId:relation.id,sourcePortId:from,targetPortId:to,
                        eventNumber:7
                      }];
                      const forward=kernelFramesFromEvidence(documentSource,drawn,
                        observed(relation.sourceId,relation.targetId));
                      const backward=kernelFramesFromEvidence(documentSource,drawn,
                        observed(relation.targetId,relation.sourceId));
                      let refused=false;
                      try{kernelFramesFromEvidence(documentSource,drawn,
                        observed('unknown-invented-interface',relation.targetId));}
                      catch(_){refused=true;}
                      const svg=document.querySelector('#topology');
                      const fake={svg,playback:null,
                        stopJourney:TopologyCanvas.prototype.stopJourney};
                      TopologyCanvas.prototype.playJourney.call(fake,forward,{});
                      await new Promise(resolve=>requestAnimationFrame(()=>
                        requestAnimationFrame(resolve)));
                      const marker=svg.querySelector('.packet-marker');
                      const early=marker?[+marker.getAttribute('cx'),
                        +marker.getAttribute('cy')]:null;
                      await new Promise(resolve=>setTimeout(resolve,180));
                      const later=marker?[+marker.getAttribute('cx'),
                        +marker.getAttribute('cy')]:null;
                      fake.stopJourney();
                      return {forward:forward[0].reverse,
                        backward:backward[0].reverse,refused,
                        moved:!!early&&!!later&&(
                          Math.abs(early[0]-later[0])+
                          Math.abs(early[1]-later[1])>1),
                        removed:!svg.querySelector('.packet-marker')};
                    }""",large)
                    if (marker_check!={"forward":False,"backward":True,
                                     "refused":True,"moved":True,"removed":True}):
                        raise AssertionError("real legacy packet marker failed source-port direction or motion: "+
                                             str(marker_check))
                    # This is an isolated UI-contract check with synthetic
                    # evidence supplied by a test-local stub, NEVER an engine
                    # proof. It must not bypass the real no-engine checks below.
                    cable_scope_check=legacy.evaluate("""async (sourceDocument) => {
                      const {attachSimKernelReplay}=await import(
                        '/legacy/sim-kernel-replay.js');
                      const cable=sourceDocument.relations.find(
                        r=>r.kind==='network.physical-link');
                      if(!cable)throw Error('missing source physical cable');
                      const sourceSha='a'.repeat(64),runId='c'.repeat(32);
                      const evidence={
                        runId,status:'ENGINE_TESTED',
                        sourceDocumentId:sourceDocument.id,
                        sourceRevision:sourceDocument.revision,
                        sourceDocumentSha256:sourceSha,
                        manifestSha256:'b'.repeat(64),
                        claim:'ENGINE_KERNEL_SENDHOP_ON_DECLARED_CABLE_ONLY',
                        packetDeliveryVerified:false,
                        icmpSuccessVerified:false,
                        messageClassIsProtocolProof:false,
                        simulationEndedInLog:true,
                        matchedHops:405,truncatedForDisplay:true,
                        receiverModuleArrivals:20,
                        receiverModuleArrivalsScope:'displayedObservationsOnly',
                        observations:Array.from({length:400},(_,i)=>({
                          relationId:cable.id,
                          sourcePortId:cable.sourceId,
                          targetPortId:cable.targetId,
                          eventNumber:i+1,simTimeSeconds:'0.25',
                          messageId:i+99,messageClass:'inet::Packet',
                          messageName:'synthetic-ui-only',
                          channelDiscarded:false,eventlogLine:i+10,
                          receiverModuleArrivalObserved:i<20,
                          ...(i<20?{
                            receiverEventNumber:i+500,
                            receiverModuleId:4,receiverGateId:21,
                            receiverTimeSeconds:'0.26'
                          }:{})
                        }))
                      };
                      let response=evidence;
                      const replay=attachSimKernelReplay({
                        api:async()=>response,
                        getDocument:()=>sourceDocument,
                        getEpoch:()=>0,getSourceSha:()=>sourceSha,
                        getView:()=>({links:[]}),
                        highlight:()=>{},highlightPath:()=>{},
                        playMarker:()=>{},stopMarker:()=>{}
                      });
                      const panels=[...document.querySelectorAll(
                        '#verified-kernel-hops')];
                      const panel=panels.at(-1);
                      const load=()=>replay.load(runId,'ENGINE_TESTED',
                        sourceDocument.id,sourceDocument.revision,sourceSha);
                      const checks={valid:false,badScope:false,
                        badCount:false,badTruncation:false,
                        wrongVisibleCount:false};
                      try{
                        await load();
                        const summary=panel.querySelector(
                          '#verified-kernel-hops-summary')?.textContent||'';
                        checks.valid=!panel.hidden&&
                          summary.includes('hela loggen): 405')&&
                          summary.includes('bland de 400 visade: 20')&&
                          summary.includes('Skärmvisningen begränsad');
                        const negatives=[
                          ['badScope',{receiverModuleArrivalsScope:'wholeLog'}],
                          ['badCount',{receiverModuleArrivals:21}],
                          ['badTruncation',{truncatedForDisplay:false}],
                          ['wrongVisibleCount',{observations:evidence.observations.slice(0,399)}]
                        ];
                        for(const [name,mutation] of negatives){
                          replay.reset();
                          response={...evidence,...mutation};
                          try{await load();}catch(_){checks[name]=panel.hidden;}
                        }
                      }finally{replay.reset();panel.remove();}
                      return checks;
                    }""",large)
                    if cable_scope_check!={
                        "valid":True,"badScope":True,"badCount":True,
                        "badTruncation":True,"wrongVisibleCount":True
                    }:
                        raise AssertionError(
                            "kernel UI misrepresented bounded native cable evidence: "+
                            str(cable_scope_check))

                    legacy.locator(
                        "#topology [data-node-id='host-000']").dispatch_event(
                        "contextmenu", {"button": 2, "clientX": 260, "clientY": 240})
                    expect(legacy.locator("#canvas-context-menu")).to_be_visible()
                    expect(legacy.locator("#canvas-context-menu")).to_contain_text(
                        "10.77.0.1")
                    legacy.screenshot(path=str(
                        screenshot_dir / "legacy-sim-100-host-elk-1440x900.png"),
                        full_page=True)

                    # Save the exact 100-host layout and check persisted,
                    # port-bound ELK bend paths; a fresh user session must not
                    # silently replace them with a grid or diagonals.
                    legacy.locator("#save-project").click()
                    expect(legacy.locator("#save-indicator")).to_contain_text(
                        "Sparat atomiskt",timeout=12000)
                    stored_projects=legacy.request.get(origin+"/api/projects",headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()["items"]
                    large_project=next((x for x in stored_projects
                        if x["name"]=="Sim_100_hostar_2_switchar_ICMP(1)"),None)
                    if large_project is None:
                        raise AssertionError("100-host layout was not saved")
                    stored_large=legacy.request.get(
                        origin+"/api/projects/"+large_project["id"],headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()
                    routes=stored_large["viewLayout"].get("routes",{})
                    if len(routes)!=101:
                        raise AssertionError(f"saved ELK routes not complete: {len(routes)}")
                    core=routes["core-switch-a-switch-b"]
                    if (core["sourcePortId"]!="switch-a-ethg-050"
                        or core["targetPortId"]!="switch-b-ethg-050"
                        or core["documentId"]!=stored_large["document"]["id"]):
                        raise AssertionError("cached ELK core relation lost source port identity")
                    if stored_large["viewLayout"].get("layoutRevision",0)<1:
                        raise AssertionError("layout revision was not recorded")
                    legacy_viewbox=legacy.locator("#topology").get_attribute("viewBox")
                    legacy.locator("#toggle-dropdowns").click()
                    if not legacy.locator("#saved-projects").is_visible():
                        legacy.locator("#toggle-dropdowns").click()
                    expect(legacy.locator("#saved-projects")).to_be_visible(timeout=12000)
                    legacy.locator("#saved-projects").select_option(large_project["id"])
                    legacy.locator("#open-project").click()
                    expect(legacy.locator("#topology")).to_have_attribute(
                        "viewBox",legacy_viewbox,timeout=12000)
                    expect(legacy.locator("#topology path.network-edge")).to_have_count(
                        101,timeout=12000)
                    legacy.locator("#toggle-dropdowns").click()

                    # Mandatory 100-host real-pointer matrix: move FIVE
                    # distinct hosts and a 51-port switch, verifying EVERY
                    # declared port center and orthogonal cable after each.
                    moved={}
                    def live_node_box(locator, node_id):
                        # Each locator query resolves against the current
                        # SVG. A redraw between the visibility assertion
                        # and bounding_box() may briefly return None.
                        # Retry only that transient absence, on browser
                        # animation frames; a persistent missing/zero-sized
                        # hit target is still a hard failure.
                        for attempt in range(16):
                            expect(locator).to_be_visible(timeout=10000)
                            box=locator.bounding_box()
                            if box and box["width"]>0 and box["height"]>0:
                                return box
                            legacy.evaluate(
                                "() => new Promise(resolve => requestAnimationFrame(resolve))")
                        raise AssertionError(
                            f"100-host SVG node never acquired a hit target: {node_id}")
                    for node_id in ("host-000","host-023","host-049",
                                    "host-050","host-099","switch-a"):
                        legacy.locator("#zoom-fit").click()
                        node=legacy.locator(
                            f"#topology [data-node-id='{node_id}']")
                        # Fit is a full-topology *overview*. For 100 hosts,
                        # CSS hit targets can legitimately be subpixel at
                        # ~6 % zoom. Playwright's to_be_visible allows those
                        # targets, but a real human cannot reliably drag them.
                        # Use actual mouse-wheel input anchored at this node;
                        # never bypass the UI with a forced DOM transform.
                        rect=live_node_box(node,node_id)
                        for zoom_step in range(34):
                            if rect["width"]>=8 and rect["height"]>=8:
                                break
                            cx=rect["x"]+rect["width"]/2
                            cy=rect["y"]+rect["height"]/2
                            initial_view=legacy.locator("#topology").get_attribute("viewBox")
                            legacy.mouse.move(cx,cy)
                            legacy.mouse.wheel(0,-120)
                            if zoom_step==0:
                                expect(legacy.locator("#topology")).not_to_have_attribute(
                                    "viewBox",initial_view,timeout=4000)
                            rect=live_node_box(node,node_id)
                        if rect["width"]<8 or rect["height"]<8:
                            raise AssertionError(
                                f"unusable 100-host drag hit target after wheel zoom: "
                                f"{node_id}: {rect}")
                        x,y=rect["x"]+rect["width"]/2,rect["y"]+rect["height"]/2
                        original=node.get_attribute("transform")
                        legacy.mouse.move(x,y)
                        legacy.mouse.down(button="left")
                        legacy.mouse.move(x+26,y+16,steps=6)
                        legacy.mouse.up(button="left")
                        expect(node).not_to_have_attribute(
                            "transform",original,timeout=12000)
                        moved[node_id]=node.get_attribute("transform")
                        geometry=legacy.locator(
                            "#topology path.network-edge").evaluate_all(
                            """paths => {
                              const nodes = new Map([...document.querySelectorAll(
                                '#topology g[data-node-id]')].map(n => [n.dataset.nodeId,n]));
                              const at = (nodeId,portId) => {
                                const node=nodes.get(nodeId);
                                if(!node)return null;
                                const circle=[...node.querySelectorAll('circle.port-dot')]
                                  .find(p=>p.dataset.portId===portId);
                                if(!circle)return null;
                                const transform=node.getAttribute('transform')||'';
                                if(!transform.startsWith('translate('))return null;
                                const pos=transform.slice(10,-1).split(' ').map(Number);
                                return [pos[0]+Number(circle.getAttribute('cx')),
                                        pos[1]+Number(circle.getAttribute('cy'))];
                              };
                              if(paths.length!==101)return 'wrong link count '+paths.length;
                              for(const path of paths){
                                const id=path.dataset.linkId;
                                const coords=(path.getAttribute('d')||'')
                                  .replaceAll('M','').replaceAll('L','')
                                  .trim().split(' ').filter(Boolean).map(Number);
                                if(coords.length<4||coords.length%2||
                                   coords.some(n=>!Number.isFinite(n)))
                                  return id+' invalid SVG path';
                                const from=at(path.dataset.fromNode,path.dataset.fromPort);
                                const to=at(path.dataset.toNode,path.dataset.toPort);
                                if(!from||!to)return id+' missing exact endpoint';
                                if(Math.abs(coords[0]-from[0])>0.001||
                                   Math.abs(coords[1]-from[1])>0.001||
                                   Math.abs(coords.at(-2)-to[0])>0.001||
                                   Math.abs(coords.at(-1)-to[1])>0.001)
                                  return id+' cable left its declared port center';
                                for(let i=2;i<coords.length;i+=2)
                                  if(coords[i]!==coords[i-2]&&coords[i+1]!==coords[i-1])
                                    return id+' diagonal cable segment';
                              }
                              return 'PASS';
                            }""")
                        if geometry!="PASS":
                            raise AssertionError(
                                f"100-host geometry after {node_id} drag: {geometry}")

                    legacy.locator("#save-project").click()
                    expect(legacy.locator("#save-indicator")).to_contain_text(
                        "nätverksrevision oförändrad",timeout=12000)
                    after_drag=legacy.request.get(
                        origin+"/api/projects/"+large_project["id"],headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()
                    if after_drag["document"]!=stored_large["document"]:
                        raise AssertionError("100-host drag mutated original Sim network facts")
                    if not all(name in after_drag["viewLayout"]["positions"]
                               for name in moved):
                        raise AssertionError("100-host moved layout positions not all stored")
                    if not legacy.locator("#saved-projects").is_visible():
                        legacy.locator("#toggle-dropdowns").click()
                    expect(legacy.locator("#saved-projects")).to_be_visible(timeout=12000)
                    legacy.locator("#saved-projects").select_option(large_project["id"])
                    legacy.locator("#open-project").click()
                    for name,position in moved.items():
                        expect(legacy.locator(
                            f"#topology [data-node-id='{name}']")).to_have_attribute(
                                "transform",position,timeout=12000)
                    legacy.screenshot(path=str(
                        screenshot_dir / "legacy-sim-six-drags-100-hosts.png"),
                        full_page=True)

                    # Two original legacy spreadsheet export buttons must
                    # produce real valid binary Office documentation of the
                    # currently canonical Sim v3 graph, with NO layouts or
                    # fabricated engine claims.
                    for extension in ("xlsx","ods"):
                        with legacy.expect_download(timeout=16000) as exported_download:
                            legacy.locator("#export-"+extension).click()
                        download=exported_download.value
                        if download.suggested_filename!="network-documentation."+extension:
                            raise AssertionError("incorrect network document filename")
                        with zipfile.ZipFile(Path(download.path())) as workbook:
                            if workbook.testzip() is not None:
                                raise AssertionError("corrupt source-only workbook")
                            member=("xl/workbook.xml" if extension=="xlsx" else "content.xml")
                            contents=workbook.read(member)
                            if b"Devices" not in contents or b"Interfaces" not in contents:
                                raise AssertionError("spreadsheet lost source network entities")

                    # Actual legacy probe panel: reject incorrect user-entered
                    # From address; then submit a real Sim v3 ICMP run through
                    # the authenticated API, never a fake legacy probe engine.
                    legacy.locator("#probe-toggle").click()
                    expect(legacy.locator("#probe-panel")).to_be_visible(timeout=12000)
                    capture_control=legacy.locator("#probe-capture-pcap")
                    expect(capture_control).to_have_count(1)
                    expect(capture_control).not_to_be_checked()
                    capture_control.check()
                    expect(capture_control).to_be_checked()
                    capture_control.uncheck()
                    legacy.locator("#probe-source").select_option("host-000-ethg-000")
                    expect(legacy.locator("#probe-from-ip")).to_have_value("10.77.0.1")
                    legacy.locator("#probe-from-ip").fill("10.77.0.200")
                    legacy.locator("#probe-destination").fill("10.77.0.100")
                    legacy.locator("#probe-send").click()
                    expect(legacy.locator("#sim-engine-info")).to_contain_text(
                        "From · IPv4 måste motsvara exakt", timeout=12000)
                    legacy.locator("#probe-from-ip").fill("10.77.0.1")
                    legacy.locator("#probe-send").click()
                    expect(legacy.locator("#probe-status")).to_contain_text(
                        "INET",timeout=12000)
                    # In this browser smoke the compiled engine is DELIBERATELY
                    # absent. The job must never claim a successful packet run.
                    probe_runs=legacy.request.get(origin+"/api/runs",headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()["items"]
                    if not probe_runs:
                        raise AssertionError("legacy probe did not reach Sim's real run API")
                    if any(item["status"] in {
                        "SCENARIO_VERIFIED","CUSTOM_ASSERTIONS_PASSED","ENGINE_TESTED"
                    } for item in probe_runs):
                        raise AssertionError("probe claimed a successful run with no engine")
                    legacy.locator("#run-archive-refresh").click()
                    expect(legacy.locator("#run-archive-list")).to_contain_text(
                        probe_runs[0]["id"],timeout=12000)
                    expect(legacy.locator("#run-archive")).to_contain_text(
                        "inte ett nytt motorbevis",timeout=12000)
                    expect(legacy.locator("#probe-replay")).to_be_disabled()
                    if legacy.locator("#observed-timeline").count():
                        raise AssertionError("missing INET engine generated a replay timeline")
                    terminal=probe_runs[0]["id"]
                    response=legacy.request.get(
                        origin+"/api/runs/"+terminal+"/observations",headers={
                            "X-Sim-Access-Key":"browser-test-key"
                        })
                    if response.status!=409:
                        raise AssertionError(
                            "missing engine was allowed to expose verified vector observations")
                    kernel=legacy.request.get(
                        origin+"/api/runs/"+terminal+"/cable-hops",headers={
                            "X-Sim-Access-Key":"browser-test-key"
                        })
                    if kernel.status!=409:
                        raise AssertionError("no-engine probe fabricated kernel cable hops")
                    reply=legacy.request.get(
                        origin+"/api/runs/"+terminal+"/icmp-replies",headers={
                            "X-Sim-Access-Key":"browser-test-key"
                        })
                    if reply.status!=409:
                        raise AssertionError("no-engine probe fabricated PingApp ICMP replies")
                    if legacy.locator("#verified-ping-replies").count():
                        raise AssertionError("no-engine UI fabricated ICMP replies")
                    arp=legacy.request.get(
                        origin+"/api/runs/"+terminal+"/arp-counters",headers={
                            "X-Sim-Access-Key":"browser-test-key"
                        })
                    if arp.status!=409:
                        raise AssertionError("missing engine fabricated native ARP counters")
                    if legacy.locator("#verified-arp-counters").count():
                        raise AssertionError("no-engine UI fabricated ARP observations")
                    pcap=legacy.request.get(
                        origin+"/api/runs/"+terminal+"/ethernet-pcap",headers={
                            "X-Sim-Access-Key":"browser-test-key"
                        })
                    if pcap.status!=409:
                        raise AssertionError("missing engine fabricated native Ethernet frames")
                    if legacy.locator("#verified-pcap-evidence").count():
                        raise AssertionError("no-engine UI fabricated native PCAP packets")
                    if legacy.locator("#verified-kernel-hops").is_visible():
                        raise AssertionError("no-engine probe displayed cable animation")

                    # Original YadiLab table-preview button must invoke
                    # Sim's REAL source-aware CSV/XLSX/ODS inspector. A
                    # preview must never alter network facts.
                    csv_data=(b'id,kind,properties\n'
                              b'ui-imported-zone,network.group,{}\n'
                              b'ui-excluded-zone,network.group,{}\n')
                    legacy.locator("#preview-tables").click()
                    expect(legacy.locator("#preview-dialog")).to_be_visible(timeout=12000)
                    legacy.locator("#preview-file").set_input_files({
                        "name":"legacy-import.csv","mimeType":"text/csv","buffer":csv_data
                    })
                    expect(legacy.locator("#preview-result")).to_contain_text(
                        "ui-imported-zone",timeout=12000)
                    expect(legacy.locator("#count-zones")).to_have_text("0")
                    legacy.locator("#preview-close").click()
                    legacy.locator("#external-import").click()
                    expect(legacy.locator("#external-dialog")).to_be_visible(timeout=12000)
                    legacy.locator("#external-files").set_input_files({
                        "name":"legacy-import.csv","mimeType":"text/csv","buffer":csv_data
                    })
                    legacy.locator("#external-inspect-files").click()
                    expect(legacy.locator("#external-sources")).to_contain_text(
                        "ui-imported-zone",timeout=12000)
                    legacy.locator("#external-add-view").click()
                    expect(legacy.locator(".sim-mapping-view")).to_have_count(1)
                    # Mapping profiles contain ONLY rules; user must explicitly
                    # rebind each view to an inspected source table.
                    with legacy.expect_download(timeout=12000) as profile_download:
                        legacy.locator("#external-profile-export").click()
                    profile_bytes=Path(profile_download.value.path()).read_bytes()
                    profile=json.loads(profile_bytes)
                    if (profile.get("kind")!="sim.v3.mapping-profile"
                        or profile.get("schemaVersion")!=1
                        or len(profile.get("mappings",[]))!=1
                        or "fileName" in json.dumps(profile)
                        or "contentBase64" in json.dumps(profile)):
                        raise AssertionError("exported mapping profile included original bytes or sources")
                    legacy.locator(".sim-mapping-view button").first.click()
                    expect(legacy.locator(".sim-mapping-view")).to_have_count(0)
                    legacy.locator("#external-profile-file").set_input_files({
                        "name":"mapping-profile.json","mimeType":"application/json",
                        "buffer":profile_bytes
                    })
                    expect(legacy.locator("#external-profile-status")).to_contain_text(
                        "Profil läst",timeout=12000)
                    expect(legacy.locator("#external-profile-confirm")).to_be_disabled()
                    legacy.locator("#external-profile-bindings select").select_option("0")
                    legacy.locator("#external-profile-confirm").click()
                    expect(legacy.locator(".sim-mapping-view")).to_have_count(1)
                    # Explicitly exclude the second source record by the real
                    # CSV row number. The backend must keep the original file
                    # hash and record EXCLUDED_BY_USER in the receipt.
                    legacy.locator("#external-decision-editor input").fill("3")
                    legacy.locator("#external-decision-editor button").click()
                    expect(legacy.locator("#external-decision-list")).to_contain_text(
                        "originalrad 3",timeout=12000)
                    legacy.locator("#external-plan-button").click()
                    expect(legacy.locator("#external-plan-result")).to_contain_text(
                        "Kandidat granskningsbar",timeout=12000)
                    expect(legacy.locator("#external-plan-result")).to_contain_text(
                        "EXCLUDED_BY_USER",timeout=12000)
                    expect(legacy.locator("#count-zones")).to_have_text("0")
                    legacy.locator("#external-candidate-button").click()
                    legacy.locator("#external-warning").check()
                    legacy.locator("#external-apply").click()
                    expect(legacy.locator("#external-dialog")).to_be_hidden(timeout=12000)
                    expect(legacy.locator("#count-zones")).to_have_text("1",timeout=12000)
                    if legacy.locator("#zone-list").inner_text().find("ui-excluded-zone")>=0:
                        raise AssertionError("excluded source row was added to the graph")
                    expect(legacy.locator("#count-nodes")).to_have_text("103")
                    expect(legacy.locator("#count-links")).to_have_text("101")
                    # Reopen the original import dialog to download a separate
                    # immutable source bundle, then validate each source by the
                    # server's SHA-256 inspector against persisted provenance.
                    legacy.locator("#external-import").click()
                    expect(legacy.locator("#external-bundle-export")).to_be_enabled()
                    with legacy.expect_download(timeout=12000) as source_download:
                        legacy.locator("#external-bundle-export").click()
                    source_bytes=Path(source_download.value.path()).read_bytes()
                    source_bundle=json.loads(source_bytes)
                    if (source_bundle.get("kind")!="sim.v3.source-bundle"
                        or len(source_bundle.get("originals",[]))!=1
                        or source_bundle["originals"][0]["fileName"]!="legacy-import.csv"
                        or source_bundle["originals"][0]["sizeBytes"]!=len(csv_data)):
                        raise AssertionError("source bundle did not preserve original CSV bytes")
                    legacy.locator("#external-reattach-files").set_input_files({
                        "name":"legacy-import.csv","mimeType":"text/csv","buffer":csv_data
                    })
                    expect(legacy.locator("#external-verification")).to_contain_text(
                        "VERIFIERAT:",timeout=12000)
                    legacy.locator("#external-bundle-file").set_input_files({
                        "name":"originals.json","mimeType":"application/json",
                        "buffer":source_bytes
                    })
                    expect(legacy.locator("#external-verification")).to_contain_text(
                        "VERIFIERAT KÄLLPAKET:",timeout=12000)
                    legacy.locator("#external-close").click()

                    # Follow the full human workflow on a small validated
                    # network: import -> ELK -> actual pointer drag -> save ->
                    # reload. Only the view layout may change, not INET facts.
                    from tools.typed_v3_ppp_fixture import ppp_direct_document
                    small = ppp_direct_document()
                    legacy.locator("#import-file").set_input_files({
                        "name": "ppp-direct.sim", "mimeType": "application/json",
                        "buffer": json.dumps(small, sort_keys=True).encode("utf-8"),
                    })
                    expect(legacy.locator("#count-nodes")).to_have_text("3", timeout=16000)
                    expect(legacy.locator("#topology path.network-edge")).to_have_count(
                        1, timeout=16000)
                    expect(legacy.locator("#save-indicator")).to_contain_text(
                        "Automatisk ELK-layout tillämpad", timeout=30000)
                    # The transplanted inspector must perform real, validated
                    # source edits, not merely display the legacy fields.
                    # Saved panel states differ between workflows: open only
                    # when the actual relevant control is not visible.
                    if not legacy.locator("#route-source").is_visible():
                        legacy.locator("#toggle-dropdowns").click()
                    expect(legacy.locator("#route-source")).to_be_visible(timeout=12000)
                    legacy.locator("#route-source").select_option("host-a")
                    legacy.locator("#route-destination-ip").fill("10.77.2.2")
                    legacy.locator("#run-route-lookup").click()
                    expect(legacy.locator("#route-result")).to_contain_text(
                        "SOURCE_DOCUMENTATION_ONLY",timeout=12000)
                    expect(legacy.locator("#route-result")).to_contain_text(
                        "10.77.2.0/24",timeout=12000)
                    # Select from the same real inventory dropdown that
                    # users use when a large SVG node is partially obscured.
                    legacy.locator("#node-list [data-item-id='host-a']").click()
                    expect(legacy.locator("#inspector")).to_contain_text(
                        "Lägg till IPv4-adress",timeout=12000)
                    edit_ip=legacy.locator("#inspector label").filter(
                        has_text="IPv4/CIDR").locator("input").first
                    expect(edit_ip).to_have_value("10.77.2.1/24")
                    edit_ip.fill("10.77.2.10/24")
                    legacy.locator("#inspector button").filter(
                        has_text="Spara IPv4/CIDR").first.click()
                    expect(legacy.locator("#inspector")).to_contain_text(
                        "10.77.2.10/24",timeout=12000)
                    # Preserve the selected source element across a validated
                    # edit, then undo the change before the save/open hash check.
                    edit_ip=legacy.locator("#inspector label").filter(
                        has_text="IPv4/CIDR").locator("input").first
                    edit_ip.fill("10.77.2.1/24")
                    legacy.locator("#inspector button").filter(
                        has_text="Spara IPv4/CIDR").first.click()
                    expect(legacy.locator("#inspector")).to_contain_text(
                        "10.77.2.1/24",timeout=12000)
                    legacy.locator("#inspector button").filter(
                        has_text="Stäng port administrativt").first.click()
                    expect(legacy.locator("#inspector")).to_contain_text(
                        "admin: down",timeout=12000)
                    legacy.locator("#inspector button").filter(
                        has_text="Aktivera port administrativt").first.click()
                    expect(legacy.locator("#inspector")).to_contain_text(
                        "admin: up",timeout=12000)
                    # PPP is not silently treated as an Ethernet VLAN port.
                    expect(legacy.locator("#inspector")).to_contain_text(
                        "Ingen VLAN-konfiguration läggs till på PPP",timeout=12000)
                    legacy.locator("#toggle-dropdowns").click()
                    host = legacy.locator("#topology [data-node-id='host-a']")
                    old_transform = host.get_attribute("transform")
                    rect = host.bounding_box()
                    if not rect or rect["width"] < 5 or rect["height"] < 5:
                        raise AssertionError("legacy node drag has no usable hit rectangle")
                    cx,cy=rect["x"]+rect["width"]/2,rect["y"]+rect["height"]/2
                    legacy.mouse.move(cx,cy)
                    legacy.mouse.down(button="left")
                    legacy.mouse.move(cx+48,cy+32,steps=6)
                    legacy.mouse.up(button="left")
                    expect(host).not_to_have_attribute(
                        "transform", old_transform, timeout=12000)
                    edge=legacy.locator("#topology path.network-edge")
                    segments=edge.get_attribute("d")
                    if not segments or " L " not in segments or " C " in segments:
                        raise AssertionError("drag stopped drawing orthogonal paths")
                    moved_transform=host.get_attribute("transform")
                    legacy.locator("#save-project").click()
                    expect(legacy.locator("#save-indicator")).to_contain_text(
                        "Sparat atomiskt",timeout=12000)
                    # Inspect actual persistent, validated Sim v3 project.
                    projects=legacy.request.get(origin+"/api/projects",headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()["items"]
                    saved=next((x for x in projects if x["name"]=="ppp-direct"),None)
                    if saved is None:
                        # Uploaded name is stripped from the filename and may
                        # be re-sanitized by save (source identity remains).
                        saved=next((x for x in projects if "ppp-direct" in x["name"]),None)
                    if saved is None:raise AssertionError("legacy UI did not persist its project")
                    record=legacy.request.get(origin+"/api/projects/"+saved["id"],headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()
                    if (record["document"]["elements"]!=small["elements"]
                        or record["document"]["relations"]!=small["relations"]
                        or record["document"]["facts"]!=small["facts"]):
                        raise AssertionError("view-only mouse drag mutated INET network facts")
                    if "host-a" not in record["viewLayout"]["positions"]:
                        raise AssertionError("manual visual position was not persisted")
                    # Legacy deliberately keeps lower project panels
                    # collapsed; open them using the actual UI control.
                    legacy.locator("#toggle-dropdowns").click()
                    expect(legacy.locator("#saved-projects")).to_be_visible(timeout=12000)
                    if not legacy.locator("#saved-projects").is_visible():
                        legacy.locator("#toggle-dropdowns").click()
                    expect(legacy.locator("#saved-projects")).to_be_visible(timeout=12000)
                    legacy.locator("#saved-projects").select_option(saved["id"])
                    legacy.locator("#open-project").click()
                    expect(legacy.locator("#topology [data-node-id='host-a']")).to_have_attribute(
                        "transform", moved_transform,timeout=12000)
                    legacy.screenshot(path=str(
                        screenshot_dir / "legacy-sim-drag-orthogonal-save-open.png"),
                        full_page=True)
                    # A second view-only edit on a SAVED project must use the
                    # dedicated layout endpoint and preserve document revision.
                    previous_document_revision=record["document"]["revision"]
                    host=legacy.locator("#topology [data-node-id='host-a']")
                    rect=host.bounding_box()
                    if not rect:
                        raise AssertionError("saved host has no SVG hit target")
                    cx,cy=rect["x"]+rect["width"]/2,rect["y"]+rect["height"]/2
                    legacy.mouse.move(cx,cy)
                    legacy.mouse.down(button="left")
                    legacy.mouse.move(cx+28,cy+18,steps=6)
                    legacy.mouse.up(button="left")
                    legacy.locator("#save-project").click()
                    expect(legacy.locator("#save-indicator")).to_contain_text(
                        "nätverksrevision oförändrad",timeout=12000)
                    after_layout=legacy.request.get(
                        origin+"/api/projects/"+saved["id"],headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()
                    if after_layout["document"]["revision"]!=previous_document_revision:
                        raise AssertionError("layout-only save changed network revision")
                    if after_layout["viewLayout"].get("layoutRevision",0)<1:
                        raise AssertionError("layout-only save lost layout revision")
                    if (after_layout["document"]["elements"]!=small["elements"]
                        or after_layout["document"]["relations"]!=small["relations"]
                        or after_layout["document"]["facts"]!=small["facts"]):
                        raise AssertionError("layout-only save mutated network facts")
                    # An explicitly Ethernet-bound v3 topology exercises
                    # the same legacy inspector's VLAN source membership and
                    # true v3 policy editor. No PPP or fake engine VLAN is used.
                    from tools.typed_v3_vlan_fixture import typed_vlan_document
                    native_vlan=typed_vlan_document()
                    legacy.locator("#import-file").set_input_files({
                        "name":"typed-v3-vlan-inspector.sim",
                        "mimeType":"application/json",
                        "buffer":json.dumps(native_vlan,sort_keys=True).encode("utf-8"),
                    })
                    expect(legacy.locator("#count-nodes")).to_have_text(
                        str(len([e for e in native_vlan["elements"]
                                 if e["kind"]=="network.device"])),timeout=16000)
                    # Do not race a new editor action against the imported
                    # document's independent, asynchronous initial ELK pass.
                    expect(legacy.locator("#save-indicator")).to_contain_text(
                        "Automatisk ELK-layout tillämpad",timeout=30000)
                    if not legacy.locator("#node-list").is_visible():
                        legacy.locator("#toggle-dropdowns").click()
                    legacy.locator("#node-list [data-item-id='host-a']").click()
                    expect(legacy.locator("#inspector")).to_contain_text(
                        "network.layer2.vlan.policy@1",timeout=12000)
                    member=legacy.locator("#inspector fieldset").first
                    expect(member).to_contain_text(
                        "KÄLLFAKTA, inte INET-policy",timeout=12000)
                    member.locator('input[type="number"]').fill("42")
                    member.locator("select").select_option("member.access")
                    member.locator("button").filter(
                        has_text="Lägg till VLAN-medlemskap").click()
                    try:
                        expect(legacy.locator("#inspector")).to_contain_text(
                            "42 [member.access]",timeout=12000)
                    except AssertionError as error:
                        raise AssertionError(
                            "VLAN membership rejected; source validator/UI: "+
                            legacy.locator("#sim-engine-info").inner_text()
                        ) from error
                    legacy.locator("#inspector button").filter(
                        has_text="Ta bort VLAN 42 member.access").first.click()
                    expect(legacy.locator("#inspector")).not_to_contain_text(
                        "42 [member.access]",timeout=12000)
                    # Invalid policy JSON is rejected without changing facts.
                    legacy.locator("#inspector textarea").first.fill("{bad-json")
                    legacy.locator("#inspector button").filter(
                        has_text="Spara VLAN-policy inboundFilter").first.click()
                    expect(legacy.locator("#sim-engine-info")).to_contain_text(
                        "Ange strikt JSON",timeout=12000)
                    # Dedicated real-INET link-fault lab, deliberately run
                    # without an engine in Chromium smoke; no fake recovery.
                    from tools.typed_v3_fault_fixture import direct_link_document
                    fault_source=direct_link_document(broken=False)
                    legacy.locator("#import-file").set_input_files({
                        "name":"timed-real-inet-fault.sim",
                        "mimeType":"application/json",
                        "buffer":json.dumps(fault_source,sort_keys=True).encode("utf-8"),
                    })
                    expect(legacy.locator("#count-nodes")).to_have_text(
                        str(len([e for e in fault_source["elements"]
                                 if e["kind"]=="network.device"])),timeout=16000)
                    expect(legacy.locator("#save-indicator")).to_contain_text(
                        "Automatisk ELK-layout tillämpad",timeout=30000)
                    if not legacy.locator("#fault-run-link").is_visible():
                        legacy.locator("#probe-toggle").click()
                    expect(legacy.locator("#fault-run-link")).to_be_visible(timeout=12000)
                    legacy.locator("#fault-run-link").select_option("access-cable")
                    legacy.locator("#fault-run-down").fill("39s")
                    legacy.locator("#fault-run-restore").fill("41s")
                    legacy.locator("#fault-run-submit").click()
                    expect(legacy.locator("#fault-run-status")).to_contain_text(
                        "INET-felprov",timeout=12000)
                    fault_runs=legacy.request.get(origin+"/api/runs",headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()["items"]
                    if not fault_runs:
                        raise AssertionError("link fault never reached real INET run manager")
                    if any(item["status"] in {
                        "SCENARIO_VERIFIED","CUSTOM_ASSERTIONS_PASSED","ENGINE_TESTED"
                    } for item in fault_runs):
                        raise AssertionError("missing engine reported a verified cable result")
                    if "Återhämtning verifierad" in legacy.locator(
                            "#fault-run-status").inner_text():
                        raise AssertionError("link fault UI invented engine recovery")
                    # All training incident texts and rubrics come from the
                    # pinned real server catalogue, not a local Python simulator.
                    legacy.locator("#training-refresh").click()
                    expect(legacy.locator("#training-scenario option")).to_have_count(
                        10,timeout=12000)
                    legacy.locator("#training-scenario").select_option("direct-hosts")
                    expect(legacy.locator("#training-description")).to_contain_text(
                        "Två värdar på samma Ethernet-länk",timeout=12000)
                    expect(legacy.locator("#training-assess")).to_be_disabled()
                    legacy.locator("#training-load").click()
                    expected=legacy.request.get(
                        origin+"/api/scenarios/direct-hosts/document",headers={
                            "X-Sim-Access-Key":"browser-test-key"
                        }).json()["document"]
                    expected_count=(len(expected["modules"])
                        if expected["schemaVersion"]==1 else
                        len([e for e in expected["elements"]
                             if e["kind"]=="network.device"]))
                    expect(legacy.locator("#count-nodes")).to_have_text(
                        str(expected_count),timeout=18000)
                    expect(legacy.locator("#training-run-status")).to_contain_text(
                        "verifierad v3-graf",timeout=12000)
                    expect(legacy.locator("#training-assess")).to_be_disabled()
                    legacy.locator("#training-run-reference").click()
                    expect(legacy.locator("#training-run-status")).to_contain_text(
                        "INET-körning:",timeout=12000)
                    history=legacy.request.get(origin+"/api/runs",headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()["items"]
                    if not any(item.get("scenarioId")=="direct-hosts" and
                               item.get("evaluationMode")=="REFERENCE"
                               for item in history):
                        raise AssertionError(
                            "training UI did not submit the real catalogue-bound INET reference")
                    if any(item["status"] in {
                        "SCENARIO_VERIFIED","CUSTOM_ASSERTIONS_PASSED","ENGINE_TESTED"
                    } for item in history):
                        raise AssertionError("missing engine reported a verified training result")
                    legacy.close()

                    # Spreadsheet/documentation UI regression: users who
                    # choose the original "Extern dokumentation" dialog must
                    # get the SAME explicit candidate/approval path as table
                    # preview. Do not require advanced MappingView controls.
                    # Test both entrypoints, including replacing an inspected
                    # source and never enabling a stale approval.
                    from tools.documentation_source_fixture import workbook_bytes
                    source_bytes=workbook_bytes(report_wrapper=True,hub_topology=True,
                        unmapped_column=True)
                    source_ui=browser.new_page(viewport={"width": 1440, "height": 900})
                    source_ui.on("pageerror",lambda error:page_errors.append(str(error)))
                    source_ui.add_init_script(
                        "sessionStorage.setItem('sim-local-access-key', 'browser-test-key')")
                    source_ui.on("dialog",lambda dialog:dialog.accept())
                    source_ui.goto(origin+"/v3",wait_until="domcontentloaded",timeout=20000)
                    expect(source_ui.locator("#topology")).to_be_visible(timeout=12000)
                    expect(source_ui.locator("#count-nodes")).to_have_text("0",timeout=12000)
                    source_ui.locator("#preview-tables").click()
                    source_ui.locator("#preview-file").set_input_files({
                        "name":"consultant-report.xlsx",
                        "mimeType":"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "buffer":source_bytes
                    })
                    expect(source_ui.locator("#preview-documentation-build")).to_be_disabled(timeout=12000)
                    # The 16 report sheets and one unknown field are not
                    # silently dropped. Each needs an explicit exclusion.
                    preview_exclusions=source_ui.locator(
                        "#preview-documentation-decisions input[data-documentation-exclusion='table']")
                    preview_column_exclusions=source_ui.locator(
                        "#preview-documentation-decisions input[data-documentation-exclusion='column']")
                    if preview_exclusions.count()!=16:
                        raise AssertionError("documentation preview did not expose every wrapper sheet")
                    if preview_column_exclusions.count()!=1:
                        raise AssertionError("documentation preview did not expose the unmapped column")
                    for checkbox in preview_exclusions.all():checkbox.check()
                    expect(source_ui.locator("#preview-documentation-build")).to_be_disabled()
                    preview_column_exclusions.first.check()
                    expect(source_ui.locator("#preview-documentation-build")).to_be_enabled(timeout=12000)
                    source_ui.locator("#preview-documentation-build").click()
                    expect(source_ui.locator("#preview-import-result")).to_contain_text(
                        "47 noder, 46 dokumenterade samband och 15 zoner",timeout=15000)
                    expect(source_ui.locator("#preview-import-result")).to_contain_text(
                        "Exkluderade blad: Report 00")
                    expect(source_ui.locator("#preview-import-result")).to_contain_text(
                        "Exkluderade kolumner: SRC Nodes · analystNote")
                    expect(source_ui.locator("#preview-documentation-approve")).to_be_enabled(timeout=12000)
                    # Preview candidate is NOT applied here. Open the dialog
                    # the user actually used in the screenshot and approve
                    # only after inspecting its source file explicitly.
                    source_ui.locator("#preview-close").click()
                    source_ui.locator("#external-import").click()
                    expect(source_ui.locator("#external-dialog")).to_be_visible(timeout=12000)
                    expect(source_ui.locator("#external-documentation-approve")).to_be_disabled()
                    source_ui.locator("#external-files").set_input_files({
                        "name":"consultant-report.xlsx",
                        "mimeType":"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "buffer":source_bytes
                    })
                    source_ui.locator("#external-inspect-files").click()
                    expect(source_ui.locator("#external-documentation-status")).to_contain_text(
                        "Komplett XLSX-källprofil",timeout=10000)
                    external_exclusions=source_ui.locator(
                        "#external-documentation-decisions input[data-documentation-exclusion='table']")
                    external_column_exclusions=source_ui.locator(
                        "#external-documentation-decisions input[data-documentation-exclusion='column']")
                    if external_exclusions.count()!=16:
                        raise AssertionError("external import did not expose every wrapper sheet")
                    if external_column_exclusions.count()!=1:
                        raise AssertionError("external import did not expose the unmapped column")
                    for checkbox in external_exclusions.all():checkbox.check()
                    expect(source_ui.locator("#external-documentation-build")).to_be_disabled()
                    external_column_exclusions.first.check()
                    expect(source_ui.locator("#external-documentation-build")).to_be_enabled(timeout=12000)
                    expect(source_ui.locator("#external-apply")).to_be_disabled()
                    source_ui.locator("#external-documentation-build").click()
                    expect(source_ui.locator("#external-documentation-result")).to_contain_text(
                        "47 noder, 46 dokumenterade samband och 15 zoner",timeout=15000)
                    expect(source_ui.locator("#external-documentation-result")).to_contain_text(
                        "Exkluderade blad: Report 00")
                    expect(source_ui.locator("#external-documentation-result")).to_contain_text(
                        "Exkluderade kolumner: SRC Nodes · analystNote")
                    expect(source_ui.locator("#external-documentation-approve")).to_be_enabled(timeout=12000)
                    # A different newly-selected file invalidates the first
                    # candidate before any document can be overwritten.
                    source_ui.locator("#external-files").set_input_files({
                        "name":"different-document.csv",
                        "mimeType":"text/csv",
                        "buffer":b'id,kind,properties\\nnot-a-network,network.group,{}\\n'
                    })
                    expect(source_ui.locator("#external-documentation-approve")).to_be_disabled()
                    source_ui.locator("#external-files").set_input_files({
                        "name":"consultant-report.xlsx",
                        "mimeType":"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "buffer":source_bytes
                    })
                    source_ui.locator("#external-inspect-files").click()
                    expect(source_ui.locator("#external-documentation-status")).to_contain_text(
                        "Komplett XLSX-källprofil",timeout=10000)
                    external_exclusions=source_ui.locator(
                        "#external-documentation-decisions input[data-documentation-exclusion='table']")
                    external_column_exclusions=source_ui.locator(
                        "#external-documentation-decisions input[data-documentation-exclusion='column']")
                    if external_exclusions.count()!=16:
                        raise AssertionError("re-inspection lost explicit wrapper decisions")
                    if external_column_exclusions.count()!=1:
                        raise AssertionError("re-inspection lost the unmapped column decision")
                    for checkbox in external_exclusions.all():checkbox.check()
                    expect(source_ui.locator("#external-documentation-build")).to_be_disabled()
                    external_column_exclusions.first.check()
                    expect(source_ui.locator("#external-documentation-build")).to_be_enabled(timeout=12000)
                    source_ui.locator("#external-documentation-build").click()
                    expect(source_ui.locator("#external-documentation-approve")).to_be_enabled(timeout=15000)
                    source_ui.locator("#external-documentation-approve").click()
                    expect(source_ui.locator("#external-dialog")).to_be_hidden(timeout=12000)
                    expect(source_ui.locator("#topology [data-node-id]")).to_have_count(47)
                    expect(source_ui.locator("#topology [data-link-id]")).to_have_count(46)
                    expect(source_ui.locator("#topology [data-zone-id]")).to_have_count(15)
                    expect(source_ui.locator(".workspace")).to_have_class(
                        "workspace documentation-overview-mode")
                    # The source documentation cannot send real PingApp traffic
                    # without verified INET ports. The separate *visible*
                    # documentation probe must offer node-pair graph checks
                    # while never invoking a simulated traffic endpoint.
                    sent_engine_probes=[]
                    source_ui.on("request", lambda request:
                        sent_engine_probes.append(request.url) if
                        "/api/probes/" in request.url else None)
                    source_ui.locator("#documentation-probe-open").click()
                    expect(source_ui.locator("#probe-panel")).to_be_visible(timeout=5000)
                    expect(source_ui.locator("#documentation-probe-panel")).to_be_visible(timeout=5000)
                    expect(source_ui.locator("#probe-send")).to_be_hidden()
                    expect(source_ui.locator("#documentation-probe-source option")).to_have_count(47)
                    expect(source_ui.locator("#documentation-probe-target option")).to_have_count(47)
                    source_ui.locator("#documentation-probe-source").select_option("node000")
                    source_ui.locator("#documentation-probe-target").select_option("node001")
                    source_ui.locator("#documentation-probe-send").click()
                    expect(source_ui.locator("#documentation-probe-result")).to_contain_text(
                        "DOKUMENTATIONSPROBE – INGA PAKET SKICKADE",timeout=5000)
                    expect(source_ui.locator("#documentation-probe-result")).to_contain_text(
                        "Källgraf: DEKLARERAD KEDJA FINNS (1 samband)")
                    expect(source_ui.locator("#documentation-probe-result")).to_contain_text(
                        "Källrelationer (ID): link000")
                    expect(source_ui.locator("#documentation-probe-result")).to_contain_text(
                        "ICMP-paket skickade: 0 · Verklig INET-körning: NEJ")
                    expect(source_ui.locator(
                        "#topology path.documentation-edge.highlight")).to_have_count(1)
                    source_ui.locator("#documentation-probe-target").select_option("node046")
                    expect(source_ui.locator(
                        "#topology path.documentation-edge.highlight")).to_have_count(0)
                    source_ui.locator("#documentation-probe-send").click()
                    expect(source_ui.locator("#documentation-probe-result")).to_contain_text(
                        "DEKLARERAD KEDJA FINNS (2 samband)")
                    expect(source_ui.locator(
                        "#topology path.documentation-edge.highlight")).to_have_count(2)
                    # Explicit visual walkthrough, never a fake packet or
                    # motor timeline. Real Chromium should step link-by-link,
                    # announce source IDs and stop/cancel without mutations.
                    # A screenshot can take longer than one animation frame.
                    # Observe both DOM transitions before clicking Play.
                    source_ui.locator("#documentation-walk-status").evaluate("""status => {
                        const trace = [];
                        const count = selector => document.querySelectorAll(selector).length;
                        const observer = new MutationObserver(() => {
                            if (!status.textContent.startsWith("ILLUSTRATION – steg ")) return;
                            trace.push({
                                status: status.textContent,
                                active: count("#topology path.documentation-edge.documentation-walk-active"),
                                waiting: count("#topology path.documentation-edge.documentation-walk-waiting"),
                                completed: count("#topology path.documentation-edge.documentation-walk-completed"),
                                markers: count("#topology .packet-marker"),
                                playDisabled: document.getElementById("documentation-walk-play").disabled,
                                stopDisabled: document.getElementById("documentation-walk-stop").disabled,
                            });
                        });
                        observer.observe(status, {childList: true});
                        window.simSmokeWalkTrace = {trace, observer};
                    }""")
                    source_ui.locator("#documentation-walk-play").click()
                    expect(source_ui.locator("#documentation-walk-status")).to_contain_text(
                        "Källvägen genomgången",timeout=6000)
                    trace = source_ui.evaluate("""() => {
                        const {trace, observer} = window.simSmokeWalkTrace;
                        observer.disconnect();
                        delete window.simSmokeWalkTrace;
                        return trace;
                    }""")
                    assert len(trace) == 2, trace
                    for index, frame in enumerate(trace, 1):
                        assert f"ILLUSTRATION – steg {index} av 2" in frame["status"], trace
                        assert frame["active"] == 1 and frame["waiting"] == 2 - index, trace
                        assert frame["completed"] == index - 1 and frame["markers"] == 0, trace
                        assert frame["playDisabled"] and not frame["stopDisabled"], trace
                    source_ui.screenshot(path=str(screenshot_dir / "legacy-documentation-walk-complete.png"))
                    expect(source_ui.locator("#documentation-walk-play")).to_be_enabled()
                    expect(source_ui.locator("#documentation-walk-stop")).to_be_disabled()
                    expect(source_ui.locator(
                        "#topology .documentation-walk-active")).to_have_count(0)
                    source_ui.locator("#documentation-walk-play").click()
                    expect(source_ui.locator("#documentation-walk-status")).to_contain_text(
                        "ILLUSTRATION – steg 1 av 2",timeout=5000)
                    source_ui.locator("#documentation-walk-stop").click()
                    expect(source_ui.locator("#documentation-walk-status")).to_contain_text(
                        "Illustrationen avbruten",timeout=5000)
                    expect(source_ui.locator(
                        "#topology .documentation-walk-active")).to_have_count(0)
                    expect(source_ui.locator(
                        "#topology path.documentation-edge.highlight")).to_have_count(2)
                    if source_ui.locator("#topology .packet-marker").count():
                        raise AssertionError("documentation walkthrough created fake ICMP packets")
                    source_ui.locator("#documentation-probe-clear").click()
                    expect(source_ui.locator(
                        "#topology path.documentation-edge.highlight")).to_have_count(0)
                    expect(source_ui.locator("#documentation-probe-result")).to_contain_text(
                        "Ingen aktuell dokumentationsprobe")
                    if sent_engine_probes:
                        raise AssertionError("documentation-only probe hit the REAL engine API: "+
                            str(sent_engine_probes))
                    if source_ui.locator("#topology circle.documentation-port").count()!=92:
                        raise AssertionError("documentation connectors lost distinct UI-only identity")
                    junctions=source_ui.evaluate(r"""() => {
                      const wires=[...document.querySelectorAll('#topology path.documentation-edge')];
                      const ports=[...document.querySelectorAll('#topology circle.documentation-port')];
                      const sockets=[...document.querySelectorAll('#topology circle.documentation-junction-socket')];
                      const leads=[...document.querySelectorAll('#topology line.documentation-junction-lead')];
                      const byLink=new Map(wires.map(wire=>[wire.dataset.linkId,wire]));
                      const key=el=>JSON.stringify([el.dataset.documentationLinkId,
                        el.dataset.junctionNode,el.dataset.junctionPort]);
                      const portKeys=new Set(ports.map(key)),socketKeys=new Set(sockets.map(key)),
                        leadKeys=new Set(leads.map(key));
                      const errors=[];
                      for(const item of [...ports,...sockets,...leads]){
                        const wire=byLink.get(item.dataset.documentationLinkId);
                        const isEnd=wire&&(
                          wire.dataset.fromNode===item.dataset.junctionNode&&
                          wire.dataset.fromPort===item.dataset.junctionPort ||
                          wire.dataset.toNode===item.dataset.junctionNode&&
                          wire.dataset.toPort===item.dataset.junctionPort);
                        if(!isEnd)errors.push('false junction '+key(item));
                      }
                      for(const lead of leads){
                        const id=key(lead);
                        const dot=ports.find(port=>key(port)===id);
                        const socket=sockets.find(marker=>key(marker)===id);
                        if(!dot||!socket){errors.push('missing matched glyph '+id);continue;}
                        const x1=+lead.getAttribute('x1'),y1=+lead.getAttribute('y1');
                        const x2=+lead.getAttribute('x2'),y2=+lead.getAttribute('y2');
                        if(x1!==+dot.getAttribute('cx')||y1!==+dot.getAttribute('cy')||
                          x2!==+socket.getAttribute('cx')||y2!==+socket.getAttribute('cy')||
                          !((Math.abs(x1-x2)===11&&y1===y2)||
                            (Math.abs(y1-y2)===11&&x1===x2)))
                          errors.push('junction not perpendicular or detached '+id);
                      }
                      return {wires:wires.length,ports:ports.length,sockets:sockets.length,
                        leads:leads.length,uniquePorts:portKeys.size,uniqueSockets:socketKeys.size,
                        uniqueLeads:leadKeys.size,errors};
                    }""")
                    if junctions!={"wires":46,"ports":92,"sockets":92,"leads":92,
                                  "uniquePorts":92,"uniqueSockets":92,"uniqueLeads":92,
                                  "errors":[]}:
                        raise AssertionError("false source endpoint/junction UI: "+str(junctions))
                    # Hover must reveal only the exact declared wire and its
                    # two attachment glyphs. Merely passing near a node does
                    # not create a third source endpoint.
                    source_ui.locator('#topology path[data-link-hit="link000"]').dispatch_event(
                        "pointerenter")
                    hover=source_ui.evaluate(r"""() => ({
                      links:[...document.querySelectorAll(
                        '#topology path.documentation-edge.documentation-hover-active')]
                        .map(w=>w.dataset.linkId),
                      activeDots:document.querySelectorAll(
                        '#topology circle.documentation-port.documentation-hover-active').length,
                      mutedDots:document.querySelectorAll(
                        '#topology circle.documentation-port.documentation-hover-muted').length,
                      activeSockets:document.querySelectorAll(
                        '#topology circle.documentation-junction-socket.documentation-hover-active').length
                    })""")
                    if hover!={"links":["link000"],"activeDots":2,
                               "mutedDots":90,"activeSockets":2}:
                        raise AssertionError("hover created a false documentation junction: "+str(hover))
                    source_ui.locator('#topology path[data-link-hit="link000"]').dispatch_event(
                        "pointerleave")
                    if source_ui.locator("#topology .documentation-hover-muted").count():
                        raise AssertionError("documentation link hover was not cleared after pointerleave")
                    checks=source_ui.evaluate(r"""() => {
                      const nodes=[...document.querySelectorAll('#topology [data-node-id]')]
                        .map(n=>({id:n.dataset.nodeId,
                          x:Number(n.getAttribute('transform').match(/translate\(([-0-9.]+) /)[1])}));
                      const zones=[...document.querySelectorAll('#topology rect[data-zone-id]')];
                      const links=[...document.querySelectorAll('#topology path.documentation-edge')];
                      return {uniqueNodes:new Set(nodes.map(x=>x.id)).size,
                        zoneCount:zones.length,linkCount:links.length,
                        noForeignNodes:nodes.every(x=>/^node[0-9]{3}$/.test(x.id)),
                        hasDottedLinks:links.every(x=>x.classList.contains('documentation-edge'))};
                    }""")
                    if checks != {"uniqueNodes":47,"zoneCount":15,"linkCount":46,
                                  "noForeignNodes":True,"hasDottedLinks":True}:
                        raise AssertionError("documentation source-only topology identity mismatch: "+str(checks))
                    zone_check=source_ui.evaluate(r"""() => {
                      const rectangles=[...document.querySelectorAll('#topology rect[data-zone-id]')]
                        .map(rect=>({id:rect.dataset.zoneId,x:+rect.getAttribute('x'),
                          y:+rect.getAttribute('y'),w:+rect.getAttribute('width'),
                          h:+rect.getAttribute('height')}));
                      const crossings=[];
                      for(let i=0;i<rectangles.length;i++)for(let j=i+1;j<rectangles.length;j++){
                        const a=rectangles[i],b=rectangles[j];
                        if(a.x<b.x+b.w&&b.x<a.x+a.w&&a.y<b.y+b.h&&b.y<a.y+a.h)
                          crossings.push([a.id,b.id]);
                      }
                      const root=rectangles.find(rect=>rect.id==='zone00');
                      const minX=Math.min(...rectangles.map(x=>x.x));
                      const maxX=Math.max(...rectangles.map(x=>x.x+x.w));
                      const mid=(minX+maxX)/2;
                      const paths=[...document.querySelectorAll('#topology path.documentation-edge')];
                      const validRoutes=paths.every(p=>{
                        const pts=p.getAttribute('d').match(/-?\d+(?:\.\d+)?/g)?.map(Number)||[];
                        if(pts.length<4||pts.length%2) return false;
                        for(let i=2;i<pts.length;i+=2)
                          if(pts[i]!==pts[i-2]&&pts[i+1]!==pts[i-1])return false;
                        return true;
                      });
                      return {nonoverlap:crossings.length===0,
                        centerRoot:!!root&&Math.abs(root.x+root.w/2-mid)<(maxX-minX)/4,
                        validRoutes,paths:paths.length};
                    }""")
                    if zone_check!={"nonoverlap":True,"centerRoot":True,
                                   "validRoutes":True,"paths":46}:
                        raise AssertionError("adaptive documentation layout rejected: "+str(zone_check))
                    source_ui.locator("#layout-preview").click()
                    expect(source_ui.locator("#layout-status")).to_contain_text(
                        "Zonindelad källöversikt",timeout=5000)
                    source_ui.locator("#layout-cancel").click()
                    source_ui.locator("#documentation-search").fill("node000")
                    expect(source_ui.locator("#documentation-filter-count")).to_contain_text(
                        "1 av 47 noder",timeout=5000)
                    source_ui.locator("#documentation-reset").click()
                    source_ui.screenshot(path=str(
                        screenshot_dir/"legacy-source-documentation-47-nodes-15-zones.png"),full_page=True)
                    source_ui.locator("#save-project").click()
                    expect(source_ui.locator("#save-indicator")).to_contain_text(
                        "Sparat",timeout=12000)
                    saved_source=source_ui.request.get(origin+"/api/projects",headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()["items"]
                    match=next((x for x in saved_source if x["name"]==
                        "Documented fictional training network"),None)
                    if not match:raise AssertionError("source-only document was not saved")
                    item=source_ui.request.get(origin+"/api/projects/"+match["id"],headers={
                        "X-Sim-Access-Key":"browser-test-key"
                    }).json()
                    if (len(item["document"]["relations"])!=46 or
                        any(r["kind"]!="documentation.connection"
                            for r in item["document"]["relations"])):
                        raise AssertionError("non-executable source identity changed after Save")
                    # Documented links must follow each user-dragged node across
                    # responsive SVG resizes and survive a real layout-only Save
                    # and Open. The saved source network must remain unchanged.
                    original_source=item["document"]
                    def document_routes():
                        return source_ui.evaluate(r"""() => {
                          const nodes=new Map([...document.querySelectorAll(
                            '#topology g[data-node-id]')].map(n=>[n.dataset.nodeId,n]));
                          const dots=new Map([...document.querySelectorAll(
                            '#topology circle.documentation-port')].map(p=>[
                              JSON.stringify([p.dataset.portNode,p.dataset.portId]),p]));
                          const lines=[...document.querySelectorAll(
                            '#topology path.documentation-edge')];
                          const errors=[];
                          for(const line of lines){
                            const v=(line.getAttribute('d').match(/-?\d+(?:\.\d+)?/g)||[])
                              .map(Number);
                            if(v.length<4||v.length%2){errors.push('route '+line.dataset.linkId);continue;}
                            for(let i=2;i<v.length;i+=2)
                              if(v[i]!==v[i-2]&&v[i+1]!==v[i-1])
                                errors.push('diagonal '+line.dataset.linkId);
                            for(const [id,pid,x,y] of [
                              [line.dataset.fromNode,line.dataset.fromPort,v[0],v[1]],
                              [line.dataset.toNode,line.dataset.toPort,v.at(-2),v.at(-1)]]){
                              const node=nodes.get(id),dot=dots.get(JSON.stringify([id,pid]));
                              if(!node||!dot){errors.push('missing '+id+'/'+pid);continue;}
                              const match=node.getAttribute('transform')
                                .match(/translate\(([-.0-9]+) ([-.0-9]+)\)/);
                              if(!match){errors.push('invalid transform '+id);continue;}
                              const ax=Number(match[1])+Number(dot.getAttribute('cx'));
                              const ay=Number(match[2])+Number(dot.getAttribute('cy'));
                              if(Math.abs(x-ax)>.011||Math.abs(y-ay)>.011)
                                errors.push('detached '+line.dataset.linkId+' at '+id);
                            }
                          }
                          return {count:lines.length,errors,
                            position:nodes.get('node000').getAttribute('transform')};
                        }""")
                    def assert_moving_links(phase):
                        result=document_routes()
                        if result["count"]!=46 or result["errors"]:
                            raise AssertionError(f"source link detachment during {phase}: {result}")
                        return result["position"]
                    before_move=assert_moving_links("initial saved view")
                    core=source_ui.locator(
                        '#topology g[data-node-id="node000"] rect.node-box')
                    rect=core.bounding_box()
                    if not rect or rect["width"]<5:
                        raise AssertionError("documented hub not draggable in real Chromium")
                    x=rect["x"]+rect["width"]/2
                    y=rect["y"]+rect["height"]/2
                    original_notice=source_ui.locator("#save-indicator").inner_text()
                    def status_geometry():
                        return source_ui.evaluate("""() => ({
                          height:document.querySelector('.subbar').getBoundingClientRect().height,
                          svgTop:document.querySelector('#topology').getBoundingClientRect().top
                        })""")
                    original_status_geometry=status_geometry()
                    source_ui.mouse.move(x,y)
                    source_ui.mouse.down()
                    source_ui.mouse.up()
                    if (assert_moving_links("click-only")!=before_move or
                        source_ui.locator("#save-indicator").inner_text()!=original_notice):
                        raise AssertionError("click-only falsely registered a node move")
                    source_ui.mouse.move(x,y)
                    source_ui.mouse.down()
                    # Move only within the still-unobstructed central area.
                    # At fit-to-window scale, +42/+28px can place this hub
                    # *under* node045, so the subsequent mouse gesture hits
                    # node045 instead of the hub. That tests z-order overlap,
                    # not a responsive SVG drag.
                    source_ui.mouse.move(x+20,y+12,steps=6)
                    source_ui.mouse.up()
                    after_move=assert_moving_links("first drag")
                    if status_geometry()!=original_status_geometry:
                        raise AssertionError("status-bar reflow shifted the SVG during node drag")
                    if source_ui.locator("#save-indicator").inner_text()!="Placering ändrad – ej sparad":
                        raise AssertionError("node drag did not preserve the unsaved indicator")
                    if after_move==before_move:
                        raise AssertionError("actual pointer drag did not move node000")
                    source_ui.set_viewport_size({"width":1000,"height":1000})
                    core=source_ui.locator(
                        '#topology g[data-node-id="node000"] rect.node-box')
                    rect=core.bounding_box()
                    if not rect:raise AssertionError("hub vanished after viewport resize")
                    x=rect["x"]+rect["width"]/2
                    y=rect["y"]+rect["height"]/2
                    target=source_ui.evaluate("""([x,y]) =>
                      document.elementFromPoint(x,y)?.closest('[data-node-id]')?.dataset.nodeId
                    """,[x,y])
                    if target!="node000":
                        raise AssertionError(
                            "second drag target is occluded by "+str(target)+
                            "; cannot test resize-picking on an overlapped node")
                    status_after_resize=status_geometry()
                    scale=source_ui.evaluate(
                        "() => document.querySelector('#topology').getScreenCTM().a")
                    if not 0.01<scale<20:
                        raise AssertionError("SVG CTM is not a valid rendering scale")
                    source_ui.mouse.move(x,y)
                    source_ui.mouse.down()
                    source_ui.mouse.move(x+36,y+24,steps=5)
                    source_ui.mouse.up()
                    resized_move=assert_moving_links("drag after viewport resize")
                    if status_geometry()!=status_after_resize:
                        raise AssertionError("status bar changed height during resized node drag")
                    source_ui.mouse.move(2,2)
                    if source_ui.locator("#topology .documentation-hover-muted").count():
                        raise AssertionError("stale hover lens remained after node drag/resize")
                    if resized_move==after_move:
                        raise AssertionError("resized SVG prevented dragging")
                    # The true SVG matrix must govern both world-axis deltas.
                    import re as _drag_re
                    def position_pair(transform):
                        found=_drag_re.fullmatch(r"translate\((-?\d+) (-?\d+)\)",transform)
                        if not found:raise AssertionError("missing numeric node transform")
                        return tuple(int(v) for v in found.groups())
                    prev=position_pair(after_move)
                    current=position_pair(resized_move)
                    if abs((current[0]-prev[0])-36/scale)>2 or \
                       abs((current[1]-prev[1])-24/scale)>2:
                        raise AssertionError("resized SVG pointer movement used a wrong axis scale")
                    source_ui.locator("#save-project").click()
                    expect(source_ui.locator("#save-indicator")).to_contain_text(
                        "Sparat",timeout=12000)
                    modified=source_ui.request.get(
                        origin+"/api/projects/"+match["id"],headers={
                            "X-Sim-Access-Key":"browser-test-key"}).json()
                    if modified["document"]!=original_source:
                        raise AssertionError("layout-only node drag changed the canonical source")
                    stored_position=modified["viewLayout"]["positions"]["node000"]
                    if (stored_position["x"],stored_position["y"])!=current:
                        raise AssertionError("drag position missing from saved viewLayout")
                    # Restore the editor, then expand the original Legacy panel.
                    source_ui.set_viewport_size({"width":1440,"height":900})
                    source_ui.locator("#documentation-toggle-edit").click()
                    source_ui.locator("#saved-projects").evaluate(
                        "el => el.closest('details').open = true")
                    source_ui.locator("#saved-projects").select_option(match["id"])
                    source_ui.locator("#open-project").click()
                    expect(source_ui.locator("#topology path.documentation-edge")).to_have_count(46)
                    if assert_moving_links("reopened view")!=resized_move:
                        raise AssertionError("reopen lost the saved node placement")
                    source_ui.close()

                    for node_id in ("host-a", "host-b"):
                        page.locator("#add-device").click()
                        expect(page.locator("#device-dialog")).to_be_visible()
                        page.locator("#device-id").fill(node_id)
                        page.locator("#confirm-add-device").click()
                        expect(page.locator("#device-dialog")).to_be_hidden(timeout=12000)
                    expect(page.locator("#device-list .object-row")).to_have_count(2)

                    page.locator("#connect-devices").click()
                    expect(page.locator("#link-dialog")).to_be_visible()
                    page.locator("#confirm-add-link").click()
                    expect(page.locator("#link-dialog")).to_be_hidden(timeout=12000)
                    expect(page.locator("#link-list .object-row")).to_have_count(1)

                    page.locator("#save-project").click()
                    expect(page.locator("#save-status")).to_have_text("Sparat lokalt", timeout=12000)
                    # Multiple editor contexts create several real saved
                    # projects in the same API store. The first <option>
                    # is NOT necessarily this v1 project's identity; it
                    # can be an incompatible source-only v3 document.
                    # Never silently open the default list row.
                    saved_v1_id = page.evaluate("() => state.projectId")
                    if not isinstance(saved_v1_id, str) or not saved_v1_id:
                        raise AssertionError("saved v1 project lacks its canonical backend ID")
                    page.locator("#open-project").click()
                    expect(page.locator("#open-dialog")).to_be_visible()
                    page.locator("#saved-projects").select_option(saved_v1_id)
                    page.locator("#confirm-open-project").click()
                    expect(page.locator("#open-dialog")).to_be_hidden(timeout=12000)
                    if page.evaluate("() => state.projectId") != saved_v1_id:
                        raise AssertionError("project open selected a different stored network")
                    expect(page.locator("#device-list .object-row")).to_have_count(2)

                    page.screenshot(path=str(screenshot_dir / "topology-1440x900.png"), full_page=True)
                    page.set_viewport_size({"width": 800, "height": 800})
                    page.screenshot(path=str(screenshot_dir / "topology-800x800.png"), full_page=True)

                    page.locator("#scenario-list .scenario-row").first.click()
                    expect(page.locator("#scenario-dialog")).to_be_visible()
                    page.locator("#scenario-load").click()
                    expect(page.locator("#scenario-dialog")).to_be_hidden(timeout=12000)
                    expect(page.locator("#device-list .object-row")).to_have_count(3)

                    # Intentional negative control: no engine binaries are installed.
                    # The UI must report an error, never a successful scenario.
                    page.locator("#run-current").click()
                    expect(page.locator("#run-detail")).to_be_visible(timeout=20000)
                    run = page.locator("#run-detail").inner_text()
                    if "SCENARIO_VERIFIED" in run or "CUSTOM_ASSERTIONS_PASSED" in run:
                        raise AssertionError("an absent engine was falsely reported as successful")
                    if "ENGINE_ERROR" not in run and "NOT_OBSERVABLE" not in run:
                        raise AssertionError(f"unavailable engine was not classified explicitly: {run[:300]}")
                    unavailable_status = next(status for status in ("ENGINE_ERROR", "NOT_OBSERVABLE") if status in run)
                    page.screenshot(path=str(screenshot_dir / "engine-unavailable.png"), full_page=True)
                    page.locator("#diagnosis-notes").fill("Misstänkt nätverksfel; motorn saknas i testmiljön.")
                    page.locator("#intervention-notes").fill("Ingen reparation verifierades.")
                    with page.expect_download(timeout=12000) as report_download:
                        page.locator("#export-incident-report").click()
                    incident = json.loads(Path(report_download.value.path()).read_text(encoding="utf-8"))
                    if not incident["evidence"] or incident["evidence"][-1]["status"] == "SCENARIO_VERIFIED":
                        raise AssertionError("incident export falsely reported a successful engine scenario")
                    if incident["studentNotes"]["provenance"] != "UNVERIFIED_STUDENT_NOTES":
                        raise AssertionError("student text was misclassified as engine evidence")
                    # Confirm the existing failed run is retained in the local archive;
                    # never auto-delete evidence as a side effect of exercise loading.
                    page.locator("#run-history-open").click()
                    expect(page.locator("#run-history-dialog")).to_be_visible(timeout=12000)
                    expect(page.locator("#run-history-list")).to_contain_text(
                        unavailable_status, timeout=12000)
                    # The prior real legacy probe and this classic scenario
                    # share the SAME persistent Sim run store, intentionally.
                    # Both must remain available, never silently overwritten.
                    if page.locator("#run-history-list .typed-record").count() < 2:
                        raise AssertionError("shared run history lost the legacy probe")
                    with page.expect_download(timeout=12000) as archive_download:
                        page.locator("#run-history-list .typed-record button").filter(
                            has_text="Hämta råbevis").first.click()
                    with tarfile.open(Path(archive_download.value.path()), mode="r:gz") as raw_archive:
                        paths = raw_archive.getnames()
                        if not any(path.endswith("/run.json") for path in paths):
                            raise AssertionError("raw evidence export omitted the run provenance")
                        if any(path.startswith("/") or ".." in path.split("/") for path in paths):
                            raise AssertionError("raw evidence export contains an unsafe archive path")
                    page.locator("#run-history-dialog .dialog-close").click()

                    # Migrate the current workspace to v2 and make a native typed
                    # VLAN change without pretending the engine can simulate it.
                    page.once("dialog", lambda dialog: dialog.accept())
                    page.locator("#migrate-v2").click()
                    try:
                        expect(page.locator("#typed-dialog")).to_be_visible(timeout=12000)
                    except AssertionError:
                        print("V2 migration diagnostics:", json.dumps({
                            "toast": page.locator("#toast").inner_text(),
                            "schema": page.evaluate("() => state.document.schemaVersion"),
                            "errors": page_errors,
                            "typedDialog": page.locator("#typed-dialog").count(),
                        }, ensure_ascii=False), flush=True)
                        page.screenshot(path=str(screenshot_dir / "typed-migration-failure.png"), full_page=True)
                        raise
                    expect(page.locator("#typed-editor-open")).to_be_visible()
                    page.locator("#typed-kind").select_option("vlans")
                    page.locator("#typed-field-vlanId").fill("42")
                    page.locator("#typed-add-fact").click()
                    expect(page.locator("#typed-entries .typed-record")).to_have_count(1, timeout=12000)
                    expect(page.locator("#typed-binding-status")).to_contain_text("DOKUMENT-ONLY")
                    page.screenshot(path=str(screenshot_dir / "typed-v2-vlan.png"), full_page=True)
                    page.locator("#typed-dialog .dialog-close").click()

                    with page.expect_download(timeout=12000) as v2_export:
                        page.locator("#export-project").click()
                    original_v2 = json.loads(Path(v2_export.value.path()).read_text(encoding="utf-8"))
                    if original_v2["document"]["schemaVersion"] != 2 or original_v2["document"]["vlans"][0]["vlanId"] != 42:
                        raise AssertionError("typed VLAN was not included in the exported authoritative v2 document")
                    if original_v2["document"]["inetOverrides"]["settings"] is None:
                        raise AssertionError("migration discarded original expert INET settings")
                    page.locator("#save-project").click()
                    expect(page.locator("#save-status")).to_have_text("Sparat lokalt", timeout=12000)
                    saved_v2_id = page.evaluate("() => state.projectId")
                    page.locator("#open-project").click()
                    page.locator("#saved-projects").select_option(saved_v2_id)
                    page.locator("#confirm-open-project").click()
                    expect(page.locator("#open-dialog")).to_be_hidden(timeout=12000)
                    page.locator("#typed-editor-open").click()
                    expect(page.locator("#typed-entries .typed-record")).to_have_count(1)
                    expect(page.locator("#typed-binding-status")).to_contain_text("DOKUMENT-ONLY")
                    page.locator("#typed-dialog .dialog-close").click()
                    page.locator("#run-current").click()
                    expect(page.locator("#toast")).to_contain_text("Endast dokument:", timeout=12000)

                    # Graphical ports are real interface records, not decorative dots.
                    expect(page.locator("circle[data-interface-id]")).to_have_count(2)
                    first_port = original_v2["document"]["interfaces"][0]["id"]
                    second_port = original_v2["document"]["interfaces"][1]["id"]
                    page.locator("circle[data-interface-id]").first.click()
                    try:
                        expect(page.locator("#typed-dialog")).to_be_visible(timeout=3000)
                    except AssertionError:
                        diagnostic = page.evaluate("""() => {
                            const circle = document.querySelector("circle[data-interface-id]");
                            const box = circle.getBoundingClientRect();
                            const x = box.left + box.width / 2, y = box.top + box.height / 2;
                            const under = document.elementFromPoint(x,y);
                            return {
                                selected: state.selected, dialogOpen: document.querySelector("#typed-dialog").open,
                                circleOuter: circle.outerHTML.slice(0,600),
                                targetAtCenter: under?.outerHTML?.slice(0,600),
                                targetDataset: under?.dataset?.interfaceId,
                                circleHit: under === circle,
                                events: {pointerEvent: typeof PointerEvent},
                                popupCount: [...document.querySelectorAll("dialog[open]")].map(x=>x.id),
                            };
                        }""")
                        print("PHYSICAL PORT DEBUG", json.dumps(diagnostic,ensure_ascii=False), "PAGE ERRORS", page_errors,flush=True)
                        raise
                    self_selected_port = page.locator("#typed-field-interfaceId").input_value()
                    if self_selected_port != first_port:
                        raise AssertionError("visual interface icon did not bind to its stable typed interface ID")
                    page.locator("#typed-dialog .dialog-close").click()

                    # Import another VLAN from a real uploaded CSV with explicit
                    # column mapping and a reviewed, non-mutating preview.
                    second_source = ("vlanId,interfaceId,mode\n43," + second_port + ",access\n").encode("utf-8")
                    page.locator("#import-inventory").click()
                    expect(page.locator("#import-dialog")).to_be_visible()
                    page.locator("#import-files").set_input_files({
                        "name": "VLAN.csv", "mimeType": "text/csv", "buffer": second_source,
                    })
                    page.locator("#inspect-import").click()
                    import_target=page.locator("#import-mappings .import-target")
                    expect(import_target).to_have_value("",timeout=12000)
                    import_target.select_option("vlans")
                    for name, value in (("vlanId", "0"), ("interfaceId", "1"), ("mode", "2")):
                        field=page.locator("#import-mappings .mapping-select[data-field='" + name + "']")
                        field.select_option(value)
                        if field.input_value() != value:
                            raise AssertionError("manual source mapping was not retained for " + name)
                    page.locator("#apply-import").click()
                    expect(page.locator("#import-candidate-preview")).to_be_visible(timeout=12000)
                    expect(page.locator("#apply-import")).to_contain_text("Tillämpa 1 poster")
                    page.screenshot(path=str(screenshot_dir / "typed-v2-import-preview.png"), full_page=True)
                    page.locator("#apply-import").click()
                    expect(page.locator("#import-dialog")).to_be_hidden(timeout=12000)
                    page.locator("#typed-editor-open").click()
                    expect(page.locator("#typed-entries .typed-record")).to_have_count(2)
                    page.locator("#typed-dialog .dialog-close").click()
                    # Re-opening an existing project must retain its
                    # independently saved layout revision across typed
                    # editor and import-validation state changes.
                    observed_base = page.evaluate(
                        "() => ({projectId:state.projectId, "
                        "baseRevision:state.baseRevision, "
                        "baseLayoutRevision:state.baseLayoutRevision, "
                        "viewRevision:state.viewLayout.layoutRevision ?? null})")
                    on_disk = page.request.get(
                        origin + "/api/projects/" + observed_base["projectId"],
                        headers={"X-Sim-Access-Key":"browser-test-key"}).json()
                    expected_base = on_disk["viewLayout"].get("layoutRevision", 0)
                    if observed_base["baseLayoutRevision"] != expected_base:
                        raise AssertionError(
                            "browser lost persisted layout base after import: "
                            + str(observed_base) + " vs " + str(expected_base))
                    page.locator("#save-project").click()
                    try:
                        expect(page.locator("#save-status")).to_have_text(
                            "Sparat lokalt", timeout=12000)
                    except AssertionError:
                        print("IMPORT RESAVE DIAGNOSTICS",
                              json.dumps({"client":observed_base,
                                          "savedLayoutRevision":expected_base,
                                          "toast":page.locator("#toast").inner_text(),
                                          "saveStatus":page.locator("#save-status").inner_text()},
                                         ensure_ascii=False),flush=True)
                        raise
                    with page.expect_download(timeout=12000) as imported_export:
                        page.locator("#export-project").click()
                    after_import = json.loads(Path(imported_export.value.path()).read_text(encoding="utf-8"))
                    if {entry["vlanId"] for entry in after_import["document"]["vlans"]} != {42, 43}:
                        raise AssertionError("v2 tabular import lost existing or newly imported VLANs")
                    imported_receipt = after_import["document"]["provenance"]["imports"][-1]
                    if imported_receipt["sourceFiles"][0]["fileName"] != "VLAN.csv":
                        raise AssertionError("source filename was not retained in the v2 import receipt")
                    if imported_receipt["objects"][0]["sourceCells"]["vlanId"] != "VLAN.csv:R2C1":
                        raise AssertionError("source cell reference was not retained in the v2 import receipt")
                    # Adversarial asynchronous conflict: the server's validation
                    # response must not overwrite a newer document revision.
                    conflict = page.evaluate("""async () => {
                        const originalFetch = window.fetch;
                        const originalDocument = state.document;
                        let announce, release;
                        const intercepted = new Promise(resolve => announce = resolve);
                        const gate = new Promise(resolve => release = resolve);
                        window.fetch = (...args) => {
                            if (String(args[0]).includes("/api/projects/validate")) {
                                announce();
                                return gate.then(() => originalFetch(...args));
                            }
                            return originalFetch(...args);
                        };
                        let response;
                        try {
                            const pending = applyV2Mutation(doc => {
                                doc.vlans.push({id:"in-flight-superseded",vlanId:99,memberships:[]});
                            }).then(() => ({success:true}), error => ({error:error.message}));
                            await intercepted;
                            const newer = structuredClone(state.document);
                            newer.provenance = {...(newer.provenance || {}), asyncConflictMarker:true};
                            state.document = newer;
                            release();
                            response = await pending;
                            if (!response.error || !response.error.includes("valideringen"))
                                throw new Error("older async validation was accepted: " + JSON.stringify(response));
                            if (state.document !== newer || !state.document.provenance.asyncConflictMarker)
                                throw new Error("newer workspace content was overwritten");
                        } finally {
                            release?.();
                            window.fetch = originalFetch;
                            state.document = originalDocument;
                            renderAll();
                        }
                        return response;
                    }""")
                    if not conflict.get("error"):
                        raise AssertionError("frontend optimistic document conflict detection was skipped")

                    # Presentation-only drag/zoom during validation should survive
                    # while the validated network document itself is committed.
                    layout = page.evaluate("""async () => {
                        const originalFetch = window.fetch;
                        const originalDocument = state.document;
                        const originalLayout = structuredClone(state.viewLayout);
                        let announce, release;
                        const intercepted = new Promise(resolve => announce = resolve);
                        const gate = new Promise(resolve => release = resolve);
                        window.fetch = (...args) => {
                            if (String(args[0]).includes("/api/projects/validate")) {
                                announce();
                                return gate.then(() => originalFetch(...args));
                            }
                            return originalFetch(...args);
                        };
                        try {
                            const pending = applyV2Mutation(doc => {
                                doc.vlans.push({id:"in-flight-layout",vlanId:100,memberships:[]});
                            }).then(() => ({success:true}), error => ({error:error.message}));
                            await intercepted;
                            state.viewLayout.positions["host-a"] = {x:250,y:170};
                            release();
                            const result = await pending;
                            if (!result.success) throw new Error("valid edit failed: " + JSON.stringify(result));
                            const actual = state.viewLayout.positions["host-a"];
                            if (!actual || actual.x !== 250 || actual.y !== 170)
                                throw new Error("newer presentation-only position was lost");
                            return actual;
                        } finally {
                            release?.();
                            window.fetch = originalFetch;
                            state.document = originalDocument;
                            state.viewLayout = originalLayout;
                            renderAll();
                        }
                    }""")
                    if layout != {"x": 250, "y": 170}:
                        raise AssertionError("new layout coordinates were not preserved")
                    # A late run poll must not restore evidence for a newer
                    # network snapshot, even without changing workspaceEpoch.
                    stale_run = page.evaluate("""async () => {
                        const originalFetch = window.fetch;
                        const originalDocument = state.document;
                        const originalRun = state.currentRun;
                        const originalContext = state.runContext;
                        const originalSource = state.runDocumentSource;
                        let announce, release;
                        const intercepted = new Promise(resolve => announce = resolve);
                        const gate = new Promise(resolve => release = resolve);
                        try {
                            const history = await api("/api/runs");
                            if (!history.items.length) throw new Error("missing run for stale poll regression");
                            const run = history.items[0];
                            state.currentRun = { ...run };
                            state.runDocumentSource = state.document;
                            const context = {
                                runId: run.id, workspaceEpoch: state.workspaceEpoch,
                                documentFingerprint: JSON.stringify(state.document),
                            };
                            state.runContext = context;
                            window.fetch = (...args) => {
                                if (String(args[0]) === "/api/runs/" + run.id) {
                                    announce();
                                    return gate.then(() => originalFetch(...args));
                                }
                                return originalFetch(...args);
                            };
                            const pending = pollRun(run.id, context);
                            await intercepted;
                            state.document = structuredClone(state.document);
                            state.document.provenance = {
                                ...(state.document.provenance || {}), delayedRunPollProbe: true,
                            };
                            renderAll();
                            release();
                            await pending;
                            if (state.currentRun !== null || state.runContext !== null)
                                throw new Error("stale run response reattached to a newer document");
                            return "PASS";
                        } finally {
                            release?.();
                            window.fetch = originalFetch;
                            clearTimeout(state.runPollTimer);
                            state.document = originalDocument;
                            state.currentRun = originalRun;
                            state.runContext = originalContext;
                            state.runDocumentSource = originalSource;
                            renderAll();
                        }
                    }""")
                    if stale_run != "PASS":
                        raise AssertionError("stale run poll was accepted")
                    # Measure the real v2 canvas renderer at several graph sizes.
                    # Selection and dragging must retain node identity at every size.
                    canvas_scale_profiles = page.evaluate("""() => {
                        const profiles = [];
                        for (const size of [50, 175, 200, 500, 1000]) {
                          for (let pass = 0; pass < 4; pass++) {
                            const previous = state.document;
                            const layout = structuredClone(state.viewLayout);
                            const selected = state.selected;
                            const t0 = performance.now();
                            try {
                                const candidate = structuredClone(previous);
                                if (candidate.schemaVersion !== 2) throw new Error("expected v2 canvas");
                                const additional = size - candidate.devices.length;
                                if (additional < 1) throw new Error("base fixture exceeds profile size");
                                for (let i = 0; i < additional; i++) {
                                    const id = "canvas-stress-" + size + "-" + i;
                                    candidate.devices.push({id, binding:{
                                        engine:"inet", nedType:"inet.node.inet.StandardHost",
                                        gateSizes:{}, parameters:{},
                                    }});
                                }
                                state.document = candidate;
                                renderAll();
                                const count = state.canvasNodeElements.size;
                                if (count < size) throw new Error(size + "-node canvas was truncated");
                                const id = "canvas-stress-" + size + "-" + (additional - 1);
                                const before = state.canvasNodeElements.get(id);
                                selectItem("module", id);
                                if (state.canvasNodeElements.get(id) !== before)
                                    throw new Error(size + "-node selection rebuilt the canvas");
                                state.viewLayout.positions[id] = {x: 777, y: 440};
                                updateDraggedDevicePosition(id);
                                if (state.canvasNodeElements.get(id) !== before ||
                                    before.getAttribute("transform") !== "translate(777 440)")
                                    throw new Error(size + "-node drag rebuilt or failed to move the node");
                                const elapsedMs = performance.now() - t0;
                                const svg = document.querySelector("#topology");
                                const bounds = svg.getBoundingClientRect();
                                const visibleNodeElements = [...state.canvasNodeElements.values()]
                                    .filter(node => {
                                        const box = node.getBoundingClientRect();
                                        return box.width > 0 && box.height > 0 &&
                                            box.right > bounds.left && box.left < bounds.right &&
                                            box.bottom > bounds.top && box.top < bounds.bottom;
                                    }).length;
                                if (pass > 0) profiles.push({size, sample:pass,
                                    documentObjects:candidate.devices.length,
                                    renderedObjects:count, visibleNodeElements,
                                    svgDomElements:svg.querySelectorAll("*").length,
                                    totalDomElements:document.querySelectorAll("*").length,
                                    renderSelectDragMs:Math.round(elapsedMs * 100) / 100});
                            } finally {
                                state.document = previous;
                                state.viewLayout = layout;
                                state.selected = selected;
                                renderAll();
                            }
                          }
                        }
                        return profiles;
                    }""")
                    canvas_scale_summary = []
                    for size in (50, 175, 200, 500, 1000):
                        samples = [row for row in canvas_scale_profiles
                                   if row["size"] == size]
                        if (len(samples) != 3 or
                                any(row["renderedObjects"] != size for row in samples)):
                            raise AssertionError(
                                f"canvas profile did not render {size} objects in three samples")
                        times = [row["renderSelectDragMs"] for row in samples]
                        canvas_scale_summary.append({
                            "documentObjects": size,
                            "renderedObjects": size,
                            "visibleNodeElements": samples[-1]["visibleNodeElements"],
                            "svgDomElements": samples[-1]["svgDomElements"],
                            "totalDomElements": samples[-1]["totalDomElements"],
                            "samplesMs": times,
                            "medianMs": round(statistics.median(times), 2),
                            "minMs": min(times), "maxMs": max(times),
                        })

                    # Native v3 graph workbench: real browser -> authenticated API,
                    # direct graph edits, validation, save/open, no fake engine pass.
                    graph_page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
                    graph_page.on("pageerror", lambda error: page_errors.append(str(error)))
                    graph_page.add_init_script(
                        "sessionStorage.setItem('sim-local-access-key', 'browser-test-key')")
                    graph_page.goto(origin + "/advanced", wait_until="domcontentloaded", timeout=20000)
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
                        peer_tab.goto(origin + "/advanced",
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
                        large_page.goto(origin + "/advanced",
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
                    print(json.dumps({"browserUi": "PASS", "browser": browser_name,
                                      "browserVersion": browser.version, "topologyEdit": "PASS", "projectSaveOpen": "PASS",
                                      "scenarioWorkspace": "PASS", "missingEngineRejected": "PASS",
                                      "rawEvidenceDownload": "PASS",
                                      "v2TypedVlanPersistence": "PASS", "v2UnboundEngineRejected": "PASS",
                                      "v2TypedImport": "PASS", "v2PhysicalPorts": "PASS",
                                      "staleAsyncResponseRejected": "PASS", "concurrentLayoutPreserved": "PASS",
                                      "v3SecondTabStaleSaveRejected": "PASS", "v3Progressive175Records": "PASS",
                                      "staleRunResponseRejected": "PASS", "twoHundredNodeCanvas": "PASS",
                                      "legacyCanvasScaleProfile": canvas_scale_summary,
                                      "v3Progressive175Profile": v3_175_profile,
                                      "pageErrors": page_errors}, indent=2))
                finally:
                    browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
