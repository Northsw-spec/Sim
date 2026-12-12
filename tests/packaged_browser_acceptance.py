#!/usr/bin/env python3
"""Exercise the extracted Linux product end to end with Chromium and pinned INET."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def startup(process: subprocess.Popen, log: Path) -> tuple[str, str]:
    deadline = time.monotonic() + 90
    while process.poll() is None and time.monotonic() < deadline:
        output = log.read_text(encoding="utf-8", errors="replace")
        origin = re.search(r"^Sim local URL: (http://127\.0\.0\.1:[0-9]+)$", output, re.M)
        access_key = re.search(r"^Sim temporary access key: (\S+)$", output, re.M)
        if origin and access_key and "Sim engine available: True" in output:
            return origin[1], access_key[1]
        time.sleep(0.25)
    output = log.read_text(encoding="utf-8", errors="replace")
    safe_log = re.sub(r"^Sim temporary access key: .*", "Sim temporary access key: [redacted]", output, flags=re.M)
    raise RuntimeError("The package did not start with the pinned engine:\n" + safe_log[-4000:])


def browser_flow(page, origin: str, access_key: str, output: Path) -> tuple[str, str]:
    page.goto(origin + "/advanced", wait_until="domcontentloaded")
    expect(page.locator("#auth-dialog")).to_be_visible()
    page.locator("#access-key").fill("incorrect")
    page.locator("#unlock").click()
    expect(page.locator("#auth-dialog")).to_be_visible()
    expect(page.locator("#auth-error")).not_to_be_empty()
    page.locator("#access-key").fill(access_key)
    page.locator("#unlock").click()
    expect(page.locator("#auth-dialog")).to_be_hidden()
    expect(page.locator("#status")).to_contain_text("Autentiserad")

    def submit_editor() -> None:
        page.locator("#confirm-edit").click()
        expect(page.locator("#editor-dialog")).to_be_hidden()

    def fact(kind, identity, owner, data, references=()):
        page.locator("#new-fact").click()
        page.locator("#field-kind").select_option(kind)
        page.locator("#field-id").fill(identity)
        page.locator("#field-owner").select_option(owner)
        page.locator("#field-data").fill(json.dumps(data))
        page.locator("#field-references").fill(json.dumps(references))

    for identity, model in (
        ("host-a", "inet.node.inet.StandardHost"),
        ("host-b", "inet.node.inet.StandardHost"),
        ("config", "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"),
    ):
        page.locator("#new-device").click()
        page.locator("#field-id").fill(identity)
        page.locator("#field-type").select_option(model)
        submit_editor()

    page.locator("#new-link").click()
    page.locator("#field-id").fill("direct-ethernet")
    page.locator("#field-source").select_option("port-host-a-ethg-0")
    page.locator("#field-target").select_option("port-host-b-ethg-0")
    submit_editor()

    fact("network.ipv4.address@1", "ip-a", "port-host-a-ethg-0",
         {"address": "invalid", "prefixLength": 24})
    page.locator("#confirm-edit").click()
    expect(page.locator("#editor-error")).to_contain_text("INVALID_FACT_VALUE")
    expect(page.locator("#facts-list .v3-record")).to_have_count(0)
    page.locator("#field-data").fill('{"address":"192.0.2.1","prefixLength":24}')
    submit_editor()
    fact("network.ipv4.address@1", "ip-b", "port-host-b-ethg-0",
         {"address": "192.0.2.2", "prefixLength": 24})
    submit_editor()
    fact("network.traffic.icmp@2", "icmp", "host-a",
         {"destinationAddress": "192.0.2.2", "startTime": "1s", "stopTime": "5s"},
         [{"role": "destination", "targetId": "host-b"}])
    submit_editor()

    page.locator("#project-name").fill("P1 Ethernet och ICMP")
    page.locator("#project-name").press("Tab")
    with page.expect_response("**/api/projects/save") as saved:
        page.locator("#save").click()
    assert saved.value.ok
    project_id = saved.value.json()["id"]
    expect(page.locator("#status")).to_contain_text("Sparat atomiskt")

    def reopen() -> None:
        page.locator("#open").click()
        page.locator("#projects").select_option(project_id)
        page.locator("#confirm-open").click()
        expect(page.locator("#status")).to_contain_text("V3-projekt öppnat")

    reopen()
    expect(page.locator("#elements-list .v3-record")).to_have_count(5)
    expect(page.locator("#relations-list .v3-record")).to_have_count(1)
    expect(page.locator("#facts-list .v3-record")).to_have_count(3)
    expect(page.locator("#run")).to_be_enabled()

    with page.expect_response("**/api/runs") as accepted:
        page.locator("#run").click()
    assert accepted.value.status == 202
    run_id = accepted.value.json()["id"]
    expect(page.locator("#run-status")).to_contain_text("CONSTRUCTION_ONLY", timeout=90_000)
    expect(page.locator("#run-status")).to_contain_text(run_id)
    expect(page.locator("#run-status")).to_contain_text("ENGINE_TESTED")

    observation_url = f"**/api/runs/{run_id}/observations"
    with page.expect_response(observation_url, timeout=30_000) as observation:
        page.locator("#run-observe").click()
    assert observation.value.ok, observation.value.json()
    receipt = observation.value.json()
    assert receipt["runId"] == run_id and receipt["matchingSamples"] > 0
    assert receipt["packetDeliveryVerifiedByTimeline"] is False
    expect(page.locator("#run-observations")).to_contain_text(receipt["manifestSha256"])
    expect(page.locator("#run-observations")).to_contain_text(receipt["observations"][0]["signal"])
    (output / "browser-observations.json").write_text(json.dumps(receipt, indent=2) + "\n")
    page.screenshot(path=str(output / "packaged-advanced.png"), full_page=True)

    with page.expect_download(timeout=30_000) as evidence:
        page.locator("#run-export").click()
    evidence.value.save_as(output / "browser-run-evidence.tar.gz")

    page.once("dialog", lambda dialog: dialog.accept("network.routing.bgp@1"))
    fact("other", "unsupported", "", {})
    submit_editor()
    expect(page.locator("#readiness")).to_contain_text("motorblockerat")
    expect(page.locator("#run")).to_be_disabled()
    expect(page.locator("#run-observations")).to_be_hidden()
    expect(page.locator("#run-export")).to_be_hidden()
    page.once("dialog", lambda dialog: dialog.accept())
    reopen()
    expect(page.locator("#facts-list .v3-record")).to_have_count(3)
    expect(page.locator("#run")).to_be_enabled()
    return run_id, receipt["manifestSha256"]


def replay(distribution: Path, engine: Path, output: Path, commit: str,
           run_id: str, manifest_hash: str) -> None:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        with tarfile.open(output / "browser-run-evidence.tar.gz") as archive:
            archive.extractall(root, filter="data")
        run = root / "sim-evidence" / run_id
        manifests = list(run.glob("engine-evidence/*/manifest.json"))
        assert len(manifests) == 1, manifests
        manifest = manifests[0]
        assert hashlib.sha256(manifest.read_bytes()).hexdigest() == manifest_hash
        evidence = json.loads(manifest.read_bytes())
        assert evidence["status"] == "ENGINE_TESTED"
        assert evidence["provenanceMode"] == "VERIFIED_LINUX_BUNDLE"
        assert evidence["commitSha"] == commit
        result = subprocess.run(
            [sys.executable, str(distribution / "tools/verify_evidence.py"), str(manifest),
             "--inventory", str(distribution / "capabilities/inet-4.7.0.json"),
             "--engine-root", str(engine)],
            text=True, capture_output=True, timeout=45,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        assert result.returncode == 0, result.stderr or result.stdout
        verified = json.loads(result.stdout)
        assert verified["verified"] is True and verified["commitSha"] == commit
        assert verified["manifestSha256"] == manifest_hash
        (output / "browser-independent-replay.json").write_text(result.stdout)
        # Match the generated NED name for the authored source device.
        host_module = "m_" + hashlib.sha256(b"host-a").hexdigest()[:12]
        replies = [entry for entry in evidence["scalars"]
                   if entry["name"] == "pingRxSeq:count"
                   and entry["module"].endswith(f".{host_module}.app[0]")]
        assert len(replies) == 1 and int(replies[0]["rawValue"]) > 0, replies


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distribution", required=True, type=Path)
    parser.add_argument("--engine-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    distribution, engine, output = (path.resolve() for path in
                                    (args.distribution, args.engine_root, args.output))
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        scratch = Path(temporary)
        log = scratch / "launcher.log"
        with log.open("wb") as stream:
            process = subprocess.Popen(
                [str(distribution / "Sim")], stdout=stream, stderr=subprocess.STDOUT,
                env={**os.environ, "SIM_ENGINE_ROOT": str(engine),
                     "SIM_DATA_DIR": str(scratch / "data")},
            )
        try:
            origin, key = startup(process, log)
            chromium = shutil.which("chromium") or shutil.which("chromium-browser")
            if chromium is None:
                raise RuntimeError("Chromium is required for packaged browser acceptance.")
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path=chromium)
                try:
                    page = browser.new_page(viewport={"width": 1440, "height": 1000})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    run_id, manifest_hash = browser_flow(page, origin, key, output)
                    assert not errors, errors
                    print(f"Chromium {browser.version} completed the packaged /advanced flow.")
                finally:
                    browser.close()
            replay(distribution, engine, output, args.commit, run_id, manifest_hash)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=15)


if __name__ == "__main__":
    main()
