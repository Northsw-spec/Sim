#!/usr/bin/env python3
"""Real Google Chrome end-to-end smoke for the local Sim UI.

This does not simulate network behavior. It tests browser/API interactions with
a deliberately unavailable engine and rejects any fabricated successful run.
Run with: python tools/browser_smoke.py
Requires Playwright for Python and system Google Chrome.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.app import AppState, SimHTTPServer


def main() -> int:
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
                browser = playwright.chromium.launch(channel="chrome", headless=True, args=["--no-sandbox"])
                try:
                    page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
                    page.on("pageerror", lambda error: page_errors.append(str(error)))
                    page.goto(origin, wait_until="domcontentloaded", timeout=20000)
                    expect(page.locator("#access-dialog")).to_be_visible()
                    page.locator("#access-key").fill("browser-test-key")
                    page.locator("#unlock-app").click()
                    expect(page.locator("#access-dialog")).to_be_hidden(timeout=12000)
                    expect(page.locator("#capability-count")).to_contain_text("upptäckta", timeout=12000)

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
                    page.locator("#open-project").click()
                    expect(page.locator("#open-dialog")).to_be_visible()
                    page.locator("#confirm-open-project").click()
                    expect(page.locator("#open-dialog")).to_be_hidden(timeout=12000)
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
                    if page_errors:
                        raise AssertionError("uncaught JavaScript errors: " + "\n".join(page_errors))
                    print(json.dumps({"chromeUi": "PASS", "topologyEdit": "PASS", "projectSaveOpen": "PASS",
                                      "scenarioWorkspace": "PASS", "missingEngineRejected": "PASS",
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
