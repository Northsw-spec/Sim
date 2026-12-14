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
                    expect(page.locator("#count-nodes")).to_have_text("0", timeout=12000)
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
                    assert not page_errors, page_errors
                    print(json.dumps({
                        "browserUi": "PASS",
                        "browser": browser_name, "browserVersion": browser.version,
                        "approvedYadiLabWorkbench": "PASS",
                        "v3SourceDocumentationImport": "PASS",
                        "renderedNodes": 47, "documentedLinks": 46, "zones": 15,
                        "v3SaveOpen": "PASS",
                        "dhcpPcapSameWorkbench": "PASS",
                        "nativeRootAndLiveRunSameWorkbench": "PASS",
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
