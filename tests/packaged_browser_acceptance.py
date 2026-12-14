#!/usr/bin/env python3
"""Exercise the extracted Linux product end to end with Chromium and pinned INET."""
from __future__ import annotations

import argparse
import csv
import html
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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


def submit_editor(page) -> None:
    page.locator("#confirm-edit").click()
    expect(page.locator("#editor-dialog")).to_be_hidden()


def edit_fact(page, kind, identity, owner, data, references=()):
    page.locator("#new-fact").click()
    page.locator("#field-kind").select_option(kind)
    page.locator("#field-id").fill(identity)
    page.locator("#field-owner").select_option(owner)
    page.locator("#field-data").fill(json.dumps(data))
    page.locator("#field-references").fill(json.dumps(references))


def _column_name(index: int) -> str:
    result = ""
    while index >= 0:
        result = chr(index % 26 + 65) + result
        index = index // 26 - 1
    return result


def _xlsx(tables: list[tuple[str, list[list[str]]]]) -> bytes:
    workbook_sheets, relationships, files = [], [], {}
    for index, (name, rows) in enumerate(tables, 1):
        workbook_sheets.append(
            f'<sheet name="{html.escape(name)}" sheetId="{index}" r:id="rId{index}"/>'
        )
        relationships.append(
            f'<Relationship Id="rId{index}" Target="worksheets/sheet{index}.xml"/>'
        )
        xml_rows = []
        for row_number, row in enumerate(rows, 1):
            cells = []
            for col_index, value in enumerate(row):
                reference = f"{_column_name(col_index)}{row_number}"
                cells.append(
                    f'<c r="{reference}" t="inlineStr"><is><t>{html.escape(str(value))}'
                    f'</t></is></c>'
                )
            xml_rows.append(f'<row r="{row_number}">{"".join(cells)}</row>')
        files[f"xl/worksheets/sheet{index}.xml"] = (
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData>{"".join(xml_rows)}</sheetData></worksheet>'
        ).encode()
    files["xl/workbook.xml"] = (
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets>{"".join(workbook_sheets)}</sheets></workbook>'
    ).encode()
    files["xl/_rels/workbook.xml.rels"] = (
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'{"".join(relationships)}</Relationships>'
    ).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, value in files.items():
            archive.writestr(name, value)
    return output.getvalue()


def _ods(table_name: str, rows: list[list[str]]) -> bytes:
    xml_rows = []
    for row in rows:
        cells = "".join(
            '<table:table-cell office:value-type="string"><text:p>'
            + escape(str(value)) + '</text:p></table:table-cell>' for value in row
        )
        xml_rows.append(f'<table:table-row>{cells}</table:table-row>')
    content = (
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        '<office:body><office:spreadsheet>'
        f'<table:table table:name="{escape(table_name)}">{"".join(xml_rows)}</table:table>'
        '</office:spreadsheet></office:body></office:document-content>'
    )
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("content.xml", content)
    return output.getvalue()


def _write_tabular_sources(directory: Path, *, reachable: bool) -> tuple[dict, dict]:
    from tools.typed_v3_icmp_fixture import typed_traffic_document

    directory.mkdir(parents=True, exist_ok=True)
    source, _legacy = typed_traffic_document()
    if not reachable:
        source["facts"] = [fact for fact in source["facts"]
                           if fact["id"] != "router-a-right-net"]
    elements_headers = ["id", "kind", "properties", "parentId"]
    elements_rows = [[item.get(name, "") if name not in {"properties", "sourceIdentity"}
                      else json.dumps(item[name], ensure_ascii=False)
                      for name in elements_headers] for item in source["elements"]]
    csv_buffer = io.StringIO(newline="")
    writer = csv.writer(csv_buffer)
    writer.writerow(elements_headers)
    writer.writerows(elements_rows)

    relation_headers = ["id", "kind", "sourceId", "targetId", "properties", "analystComment"]
    relation_rows = [[
        *(json.dumps(item[name], ensure_ascii=False) if name == "properties"
          else item.get(name, "") for name in relation_headers[:-1]),
        "Review-only source note",
    ] for item in source["relations"]]
    workbook = _xlsx([
        ("Links", [relation_headers, *relation_rows]),
        ("Notes", [["comment"], ["keep this in the original workbook"]]),
    ])

    fact_headers = ["id", "kind", "kindVersion", "ownerId", "data", "references"]
    fact_rows = [[
        json.dumps(item[name], ensure_ascii=False) if name in {"data", "references"}
        else item.get(name, "") for name in fact_headers
    ] for item in source["facts"]]
    files = {
        "elements.csv": csv_buffer.getvalue().encode("utf-8"),
        "relations.xlsx": workbook,
        "facts.ods": _ods("Facts", [fact_headers, *fact_rows]),
    }
    for name, raw in files.items():
        (directory / name).write_bytes(raw)
    return source, files


def _import_table(page, files: list[Path], source_value: str, target: str,
                  field_columns: dict[str, int]) -> dict:
    page.locator("#table-import").click()
    page.locator("#table-files").set_input_files([str(path) for path in files])
    page.locator("#table-inspect").click()
    expect(page.locator("#table-mapping")).to_be_visible(timeout=20_000)
    page.locator("#table-source").select_option(source_value)
    page.locator("#table-target").select_option(target)
    for field, column in field_columns.items():
        page.locator(f"#table-map-{field}").select_option(str(column))
    for checkbox in page.locator("#table-source-decisions input[data-exclude-table]").all():
        checkbox.check()
    for checkbox in page.locator("#table-source-decisions input[data-exclude-column]").all():
        checkbox.check()
    page.locator("#table-preview").click()
    expect(page.locator("#table-receipt")).to_contain_text('"previewOnly": true', timeout=30_000)
    receipt = json.loads(page.locator("#table-receipt").inner_text())
    assert receipt["sourceFiles"] and receipt["sourceFiles"][0]["sha256"]
    assert len(receipt["excludedTables"]) == 3, receipt
    if target == "relations":
        assert receipt["excludedColumns"][0]["header"] == "analystComment"
    page.locator("#table-apply").click()
    expect(page.locator("#table-dialog")).to_be_hidden()
    return receipt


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

    for identity, model in (
        ("host-a", "inet.node.inet.StandardHost"),
        ("host-b", "inet.node.inet.StandardHost"),
        ("config", "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"),
    ):
        page.locator("#new-device").click()
        page.locator("#field-id").fill(identity)
        page.locator("#field-type").select_option(model)
        submit_editor(page)

    page.locator("#new-link").click()
    page.locator("#field-id").fill("direct-ethernet")
    page.locator("#field-source").select_option("port-host-a-ethg-0")
    page.locator("#field-target").select_option("port-host-b-ethg-0")
    submit_editor(page)

    edit_fact(page, "network.ipv4.address@1", "ip-a", "port-host-a-ethg-0",
         {"address": "invalid", "prefixLength": 24})
    page.locator("#confirm-edit").click()
    expect(page.locator("#editor-error")).to_contain_text("INVALID_FACT_VALUE")
    expect(page.locator("#facts-list .v3-record")).to_have_count(0)
    page.locator("#field-data").fill('{"address":"192.0.2.1","prefixLength":24}')
    submit_editor(page)
    edit_fact(page, "network.ipv4.address@1", "ip-b", "port-host-b-ethg-0",
         {"address": "192.0.2.2", "prefixLength": 24})
    submit_editor(page)
    edit_fact(page, "network.traffic.icmp@2", "icmp", "host-a",
         {"destinationAddress": "192.0.2.2", "startTime": "1s", "stopTime": "5s"},
         [{"role": "destination", "targetId": "host-b"}])
    submit_editor(page)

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
    edit_fact(page, "other", "unsupported", "", {})
    submit_editor(page)
    expect(page.locator("#readiness")).to_contain_text("motorblockerat")
    expect(page.locator("#run")).to_be_disabled()
    expect(page.locator("#run-observations")).to_be_hidden()
    expect(page.locator("#run-export")).to_be_hidden()
    page.once("dialog", lambda dialog: dialog.accept())
    reopen()
    expect(page.locator("#facts-list .v3-record")).to_have_count(3)
    expect(page.locator("#run")).to_be_enabled()
    return run_id, receipt["manifestSha256"]


def migrated_flow(page, origin: str, access_key: str, data: Path,
                  fixture: Path, output: Path) -> list[tuple[str, str]]:
    """Import an on-disk v1 project, fault its saves, then run two saved copies."""
    fixture_data = json.loads(fixture.read_bytes())
    # Exercise the documented v2 project path as well. This v2 input is the
    # actual product migration of the checked-in v1 fixture, not a separately
    # synthesized network model.
    from sim.semantic import migrate_v1_to_v2
    repo = Path(__file__).resolve().parents[1]
    inventory = json.loads((repo / "capabilities/inet-4.7.0.json").read_bytes())
    legacy_v2 = migrate_v1_to_v2(fixture_data, inventory)
    v2_path = output / "legacy-v2-project.sim"
    expected_layout = {"positions": {
        "host-a": {"x": 55, "y": 99}, "host-b": {"x": 415, "y": 132},
        "ip-config": {"x": 226, "y": 292},
    }, "zoom": 1.4}
    v2_path.write_text(json.dumps({
        "schemaVersion": 1, "name": "Derived v2 migration source",
        "document": legacy_v2, "viewLayout": expected_layout,
    }, indent=2) + "\n", encoding="utf-8")
    with page.expect_response("**/api/projects/migrate") as migration_v2:
        page.locator("#import-file").set_input_files(v2_path)
    assert migration_v2.value.ok, migration_v2.value.json()
    migrated_v2 = migration_v2.value.json()["document"]
    assert migrated_v2["schemaVersion"] == 3 and migrated_v2["id"] == fixture_data["id"]
    with page.expect_download() as v2_export:
        page.locator("#export").click()
    v2_import_path = output / "legacy-v2-imported-v3.sim"
    v2_export.value.save_as(v2_import_path)
    v2_import = json.loads(v2_import_path.read_bytes())
    assert v2_import["document"]["id"] == fixture_data["id"]
    assert v2_import["document"]["schemaVersion"] == 3
    assert v2_import["viewLayout"] == {
        "positions": {"host-a": {"x": 55, "y": 99},
                      "host-b": {"x": 415, "y": 132},
                      "ip-config": {"x": 226, "y": 292}},
        "zoom": 1.4,
    }
    with page.expect_response("**/api/projects/save") as saved_v2:
        page.locator("#save").click()
    assert saved_v2.value.ok, saved_v2.value.json()
    v2_project_id = saved_v2.value.json()["id"]
    with page.expect_response(f"**/api/projects/{v2_project_id}") as opened_v2:
        page.locator("#open").click()
        page.locator("#projects").select_option(v2_project_id)
        page.locator("#confirm-open").click()
    assert opened_v2.value.ok, opened_v2.value.json()
    assert opened_v2.value.json()["document"]["relations"] == migrated_v2["relations"]
    assert opened_v2.value.json()["viewLayout"] == saved_v2.value.json()["viewLayout"]

    wrapped_path = output / "legacy-v1-project.sim"
    wrapped_path.write_text(json.dumps({
        "schemaVersion": 1, "name": "Legacy source identity and layout",
        "document": fixture_data,
        "viewLayout": {"positions": {
            "host-a": {"x": 31, "y": 44},
            "host-b": {"x": 401, "y": 88},
            "ip-config": {"x": 208, "y": 250},
        }, "zoom": 1.25},
    }, indent=2) + "\n", encoding="utf-8")
    with page.expect_response("**/api/projects/migrate") as migration:
        page.locator("#import-file").set_input_files(wrapped_path)
    assert migration.value.ok, migration.value.json()
    migrated = migration.value.json()["document"]
    assert migrated["schemaVersion"] == 3 and migrated["id"] == fixture_data["id"]
    assert {relation["id"] for relation in migrated["relations"]} == {
        link["id"] for link in fixture_data["links"]
    }
    expect(page.locator("#status")).to_contain_text("Projektfil validerad och importerad som v3")
    expect(page.locator("#readiness")).to_contain_text("motorblockerat")
    expect(page.locator("#run")).to_be_disabled()
    expect(page.locator("#elements-list .v3-record")).to_have_count(len(migrated["elements"]))

    # A corrupt project file is rejected without replacing the open document,
    # its identity, or its imported layout.
    corrupt = output / "corrupt-project.sim"
    corrupt.write_text('{"document": [broken}', encoding="utf-8")
    page.once("dialog", lambda dialog: dialog.accept())
    page.locator("#import-file").set_input_files(corrupt)
    expect(page.locator("#status")).to_contain_text("Import avvisad:")
    assert page.locator("#elements-list .v3-record").count() == len(migrated["elements"])
    with page.expect_download() as exported:
        page.locator("#export").click()
    export_path = output / "legacy-import-after-corrupt.sim"
    exported.value.save_as(export_path)
    unchanged = json.loads(export_path.read_bytes())
    assert unchanged["document"]["id"] == fixture_data["id"]
    assert unchanged["viewLayout"] == {
        "positions": {"host-a": {"x": 31, "y": 44},
                      "host-b": {"x": 401, "y": 88},
                      "ip-config": {"x": 208, "y": 250}},
        "zoom": 1.25,
    }

    # Legacy XML remains reviewable until the user supplies typed source.
    # Preserve the migrated cable and ports while explicitly authoring
    # the fixture's original addressing and workload through the editor.
    page.locator("#edit-overrides").click()
    page.locator("#field-overrides").fill('{"settings":[],"status":"NO_OVERRIDES"}')
    submit_editor(page)
    for host, address in (("host-a", "10.0.0.1"), ("host-b", "10.0.0.2")):
        (port,) = [item["id"] for item in migrated["elements"]
                  if item["kind"] == "network.interface" and item["parentId"] == host]
        edit_fact(page, "network.ipv4.address@1", f"address-{host}", port,
                  {"address": address, "prefixLength": 24})
        submit_editor(page)
    edit_fact(page, "network.traffic.icmp@2", "migration-ping", "host-a",
              {"destinationAddress": "10.0.0.2", "startTime": "0.2s", "stopTime": "1.5s"},
              [{"role": "destination", "targetId": "host-b"}])
    submit_editor(page)
    expect(page.locator("#run")).to_be_enabled()

    with page.expect_response("**/api/projects/save") as saved:
        page.locator("#save").click()
    assert saved.value.ok, saved.value.json()
    project_id = saved.value.json()["id"]
    expect(page.locator("#status")).to_contain_text("Sparat atomiskt")

    project_directory = data / "projects"
    original = project_directory / f"{project_id}.json"
    committed_bytes = original.read_bytes()
    parked = project_directory.with_name("parked-projects")
    project_directory.rename(parked)
    project_directory.write_text("test storage obstruction")
    try:
        page.locator("#project-name").fill("Migrerad efter lagringsfel")
        page.locator("#project-name").press("Tab")
        with page.expect_response("**/api/projects/save") as failed:
            page.locator("#save").click()
        assert failed.value.status == 503 and failed.value.json()["error"]["code"] == "LOCAL_IO_ERROR"
        assert (parked / original.name).read_bytes() == committed_bytes
    finally:
        project_directory.unlink()
        parked.rename(project_directory)

    with page.expect_response("**/api/projects/save") as retried:
        page.locator("#save").click()
    assert retried.value.ok and retried.value.json()["id"] == project_id
    expect(page.locator("#status")).to_contain_text("Sparat atomiskt")
    with page.expect_response(f"**/api/projects/{project_id}") as opened:
        page.locator("#open").click()
        page.locator("#projects").select_option(project_id)
        page.locator("#confirm-open").click()
    expect(page.locator("#status")).to_contain_text("V3-projekt öppnat")
    assert opened.value.ok
    project = opened.value.json()
    assert project["name"] == "Migrerad efter lagringsfel"
    assert project["document"]["id"] == migrated["id"]
    assert project["document"]["relations"] == migrated["relations"]

    # Both requests enter the real threaded service with the same persisted
    # source. Each must own a separate journal, evidence root and receipt.
    admitted = page.evaluate("""async ({document, key}) => {
        const headers = {"Content-Type": "application/json", "X-Sim-Access-Key": key,
                         "X-Sim-CSRF": window.document.body.dataset.csrfToken};
        return Promise.all([0, 1].map(async () => {
            const response = await fetch("/api/runs", {method:"POST", headers,
                body: JSON.stringify({document})});
            return [response.status, await response.json()];
        }));
    }""", {"document": project["document"], "key": access_key})
    assert [code for code, _ in admitted] == [202, 202], admitted
    ids = [record["id"] for _, record in admitted]
    assert len(set(ids)) == 2

    auth = {"X-Sim-Access-Key": access_key}
    active_statuses = {"QUEUED", "PREPARING", "RUNNING"}
    active = page.request.get(f"{origin}/api/runs", headers=auth)
    assert active.ok
    assert {run["id"] for run in active.json()["items"] if run["status"] in active_statuses} == set(ids)
    receipts = []
    for index, run_id in enumerate(ids, 1):
        run_url = f"{origin}/api/runs/{run_id}"
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            response = page.request.get(run_url, headers=auth)
            assert response.ok
            summary = response.json()
            if summary["status"] not in active_statuses:
                break
            time.sleep(0.25)
        if summary["status"] not in active_statuses and summary["status"] != "ENGINE_TESTED":
            # Preserve the real engine log before the launcher's temporary
            # application data is removed on a failed packaged-browser test.
            proof = page.request.get(run_url + "/evidence", headers=auth)
            if proof.ok:
                (output / f"migrated-failed-{run_id}.tar.gz").write_bytes(proof.body())
        assert summary["id"] == run_id and summary["status"] == "ENGINE_TESTED", summary
        observation = page.request.get(run_url + "/observations", headers=auth)
        assert observation.ok, observation.json()
        observation = observation.json()
        assert observation["runId"] == run_id and observation["matchingSamples"] > 0
        archive = page.request.get(run_url + "/evidence", headers=auth)
        assert archive.ok
        run_output = output / f"migrated-concurrent-{index}"
        run_output.mkdir()
        (run_output / "browser-run-evidence.tar.gz").write_bytes(archive.body())
        (run_output / "browser-observations.json").write_text(json.dumps(observation, indent=2) + "\n")
        receipts.append((run_id, observation["manifestSha256"]))
    assert len({digest for _, digest in receipts}) == 2
    return receipts


def portless_documentation_flow(browser, page, origin: str, access_key: str, output: Path) -> None:
    from tools.documentation_source_fixture import workbook_bytes

    raw = workbook_bytes(report_wrapper=False, portless_pair=True)
    (output / "portless-source.xlsx").write_bytes(raw)
    legacy = browser.new_page(viewport={"width": 1440, "height": 1000})
    try:
        legacy.add_init_script(
            f"sessionStorage.setItem('sim-local-access-key', {json.dumps(access_key)})"
        )
        legacy.goto(origin + "/v3", wait_until="domcontentloaded")
        expect(legacy.locator("#count-nodes")).to_have_text("0")
        def preview():
            legacy.locator("#preview-tables").click()
            legacy.locator("#preview-file").set_input_files({
                "name": "portless-source.xlsx",
                "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "buffer": raw,
            })
            expect(legacy.locator("#preview-documentation-build")).to_be_enabled()
            legacy.locator("#preview-documentation-build").click()
            expect(legacy.locator("#preview-documentation-approve")).to_be_enabled()
            expect(legacy.locator("#count-nodes")).to_have_text("0")

        preview()
        legacy.evaluate("""async () => {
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
                document.querySelector("#preview-documentation-approve").click();
                await started;
                const dialog=document.querySelector("#preview-dialog");
                const closed=new Promise(resolve=>dialog.addEventListener("close",resolve,{once:true}));
                dialog.close();
                await closed;
                dialog.showModal();
                release();
            }finally{window.fetch=realFetch;}
        }""")
        expect(legacy.locator("#preview-documentation-approve")).to_be_enabled()
        expect(legacy.locator("#count-nodes")).to_have_text("0")
        legacy.locator("#preview-close").click()
        preview()
        legacy.locator("#preview-documentation-approve").click()
        expect(legacy.locator("#topology [data-node-id]")).to_have_count(2)
        expect(legacy.locator("#topology path.documentation-edge")).to_have_count(1)
        with legacy.expect_response("**/api/projects/save") as saved:
            legacy.locator("#save-project").click()
        assert saved.value.ok, saved.value.json()
        project = saved.value.json()
    finally:
        legacy.close()
    page.once("dialog", lambda dialog: dialog.accept())
    with page.expect_response(f"**/api/projects/{project['id']}") as opened:
        page.locator("#open").click()
        page.locator("#projects").select_option(project["id"])
        page.locator("#confirm-open").click()
    assert opened.value.ok, opened.value.json()
    reopened = opened.value.json()
    assert reopened["document"] == project["document"]
    assert reopened["viewLayout"] == project["viewLayout"]
    document = reopened["document"]
    assert {node["id"] for node in document["elements"]} == {"Router-A", "Switch-B"}
    assert all("binding" not in node["properties"] for node in document["elements"])
    assert document["facts"] == []
    relation, = document["relations"]
    assert relation["kind"] == "documentation.connection"
    receipt, = document["provenance"]["imports"]
    assert receipt["sourceFiles"][0]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert receipt["sourceFiles"][0]["fileName"] == "portless-source.xlsx"
    assert all(item["sourceCells"] for item in receipt["objects"])
    expect(page.locator("#run")).to_be_disabled()
    expect(page.locator("#run-live")).to_be_disabled()
    (output / "portless-reopened-project.json").write_text(json.dumps(reopened, indent=2))


def imported_icmp_expectations(reachable: bool) -> dict:
    # Reviewed source profile: host-a sends at 1, 2, ..., 6 seconds.
    # Omitting router-a's only route to host-b prevents all six deliveries.
    rows = [
        ("host-a", "app[0]", "Pings sent", 6),
        ("host-a", "app[0]", "pingTxSeq:count", 6),
        ("host-a", "app[0]", "pingRxSeq:count", 6 if reachable else 0),
        ("host-a", "app[0]", "ping loss rate (%)", 0 if reachable else 100),
        ("host-b", "ipv4.arp", "arpReplySent:count", 1 if reachable else 0),
    ]
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": node, "moduleSuffix": path, "scalar": scalar,
         "operator": "=", "value": value}
        for node, path, scalar, value in rows
    ]}


def tabular_import_flow(page, origin: str, access_key: str, output: Path,
                        *, reachable: bool) -> tuple[str, str]:
    """Import CSV/XLSX/ODS rows, retain decisions, save/open, run, and export."""
    expectations = imported_icmp_expectations(reachable)
    (output / "reviewed-expectations.json").write_text(json.dumps(expectations, indent=2))
    source, raw_files = _write_tabular_sources(output / "source-files", reachable=reachable)
    files = [output / "source-files" / name for name in ("elements.csv", "relations.xlsx", "facts.ods")]
    source_hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
    (output / "source-sha256.json").write_text(json.dumps({
        "capturedAtUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sha256": source_hashes,
    }, indent=2) + "\n", encoding="utf-8")

    page.locator("#new").click()
    expect(page.locator("#status")).to_contain_text("Ny v3-graf skapad")
    with page.expect_download() as initial_export:
        page.locator("#export").click()
    initial_path = output / "tabular-empty-target.sim"
    initial_export.value.save_as(initial_path)
    destination_id = json.loads(initial_path.read_bytes())["document"]["id"]

    receipts = []
    receipts.append(_import_table(page, files, "0:0", "elements", {
        "id": 0, "kind": 1, "properties": 2, "parentId": 3,
    }))
    receipts.append(_import_table(page, files, "1:0", "relations", {
        "id": 0, "kind": 1, "sourceId": 2, "targetId": 3, "properties": 4,
    }))
    receipts.append(_import_table(page, files, "2:0", "facts", {
        "id": 0, "kind": 1, "kindVersion": 2, "ownerId": 3, "data": 4,
        "references": 5,
    }))
    assert len(raw_files) == 3

    # Document level execution inputs are retained from the reviewed source
    # NetworkDocument; the import never synthesizes facts or routes.
    page.locator("#time-limit").fill(source["simulation"]["simTimeLimit"])
    page.locator("#seed").fill(str(source["simulation"]["seed"]))
    page.locator("#apply-simulation").click()
    page.locator("#edit-overrides").click()
    page.locator("#field-overrides").fill(json.dumps(source["inetOverrides"]))
    submit_editor(page)
    page.locator("#arrange").click()
    expect(page.locator("#readiness")).to_contain_text("kan kompilera")
    expect(page.locator("#run")).to_be_enabled()

    with page.expect_download() as imported_export:
        page.locator("#export").click()
    imported_path = output / "tabular-import-before-save.sim"
    imported_export.value.save_as(imported_path)
    imported = json.loads(imported_path.read_bytes())
    document = imported["document"]
    assert document["id"] == destination_id

    def semantic_projection(value: dict) -> dict:
        result = {key: value[key] for key in ("simulation", "inetOverrides")}
        for collection in ("elements", "relations", "facts"):
            result[collection] = [
                {key: field for key, field in record.items() if key != "sourceIdentity"}
                for record in value[collection]
            ]
        return result

    assert semantic_projection(document) == semantic_projection(source)
    assert [len(document[key]) for key in ("elements", "relations", "facts")] == [
        len(source[key]) for key in ("elements", "relations", "facts")
    ]
    assert len(document["provenance"]["imports"]) == 3
    assert all(len(receipt["sourceFiles"]) == 3
               for receipt in document["provenance"]["imports"])
    assert all(receipt["excludedTables"] for receipt in document["provenance"]["imports"])
    assert all(receipt["excludedColumns"] for receipt in document["provenance"]["imports"]
               if any(item["target"] == "relations" for item in receipt["objects"]))

    page.locator("#project-name").fill("P1 tabulär import till motor")
    page.locator("#project-name").press("Tab")
    with page.expect_response("**/api/projects/save") as saved:
        page.locator("#save").click()
    assert saved.value.ok, saved.value.json()
    project_id = saved.value.json()["id"]
    saved_project = saved.value.json()
    assert saved_project["document"]["id"] == destination_id
    assert saved_project["viewLayout"]["positions"]
    project_imports = saved_project["document"]["provenance"]["imports"]
    assert len(project_imports) == 3
    for imported_receipt, target_name in zip(project_imports, ("elements", "relations", "facts")):
        mapped = imported_receipt["objects"]
        assert [item["objectId"] for item in mapped] == [item["id"] for item in source[target_name]]
        assert all(item["sourceCells"]["id"] for item in mapped)
        for item in imported_receipt["sourceFiles"]:
            assert source_hashes[item["fileName"]] == item["sha256"]
    assert any(item["table"] == "Notes" and item["decision"] == "EXCLUDED_BY_USER"
               for receipt in project_imports for item in receipt["excludedTables"])
    assert any(item["header"] == "analystComment" and item["decision"] == "EXCLUDED_BY_USER"
               for receipt in project_imports for item in receipt["excludedColumns"])

    with page.expect_response(f"**/api/projects/{project_id}") as opened:
        page.locator("#open").click()
        page.locator("#projects").select_option(project_id)
        page.locator("#confirm-open").click()
    assert opened.value.ok, opened.value.json()
    reopened = opened.value.json()
    assert reopened["document"] == saved_project["document"]
    assert semantic_projection(reopened["document"]) == semantic_projection(source)
    assert reopened["viewLayout"] == saved_project["viewLayout"]
    expect(page.locator("#run")).to_be_enabled()

    # Supply the preauthored rubric to the existing custom-run API while
    # exercising the real Run button and checking its reopened document.
    def with_expectations(route):
        request = route.request.post_data_json
        assert request["document"] == reopened["document"]
        route.continue_(post_data=json.dumps({**request, "expectations": expectations}))

    page.route("**/api/runs", with_expectations, times=1)
    with page.expect_response("**/api/runs") as accepted:
        page.locator("#run").click()
    assert accepted.value.status == 202, accepted.value.json()
    run_id = accepted.value.json()["id"]
    expect(page.locator("#run-status")).to_contain_text("CUSTOM_ASSERTIONS_PASSED", timeout=90_000)
    expect(page.locator("#run-status")).to_contain_text(run_id)
    with page.expect_response(f"**/api/runs/{run_id}/observations", timeout=30_000) as observation:
        page.locator("#run-observe").click()
    assert observation.value.ok, observation.value.json()
    evidence_receipt = observation.value.json()
    assert evidence_receipt["runId"] == run_id
    if reachable:
        assert evidence_receipt["matchingSamples"] > 0
    (output / "browser-observations.json").write_text(
        json.dumps(evidence_receipt, indent=2) + "\n", encoding="utf-8")
    with page.expect_download(timeout=30_000) as download:
        page.locator("#run-export").click()
    primary_archive = output / "browser-run-evidence.tar.gz"
    download.value.save_as(primary_archive)

    def archive_members(raw: bytes) -> dict[str, bytes]:
        with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
            return {member.name: archive.extractfile(member).read()
                    for member in archive.getmembers() if member.isfile()}

    def fetch_archive(_index: int) -> bytes:
        request = urllib.request.Request(
            f"{origin}/api/runs/{run_id}/evidence",
            headers={"X-Sim-Access-Key": access_key},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            assert response.status == 200
            return response.read()

    with ThreadPoolExecutor(max_workers=2) as pool:
        repeated_archives = list(pool.map(fetch_archive, range(2)))
    primary_files = archive_members(primary_archive.read_bytes())
    primary_manifest_paths = [name for name in primary_files if name.endswith("/manifest.json")]
    assert len(primary_manifest_paths) == 1
    primary_manifest = primary_files[primary_manifest_paths[0]]
    assert hashlib.sha256(primary_manifest).hexdigest() == evidence_receipt["manifestSha256"]
    for index, raw in enumerate(repeated_archives, 1):
        (output / f"repeated-evidence-export-{index}.tar.gz").write_bytes(raw)
        repeated_files = archive_members(raw)
        assert {name: hashlib.sha256(value).hexdigest()
                for name, value in repeated_files.items()} == {
                    name: hashlib.sha256(value).hexdigest()
                    for name, value in primary_files.items()
                }
    (output / "acceptance-receipt.json").write_text(json.dumps({
        "capturedAtUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "projectId": project_id, "documentId": destination_id, "runId": run_id,
        "manifestSha256": evidence_receipt["manifestSha256"],
        "sourceFileSha256": source_hashes,
        "reopenedDocument": reopened["document"],
        "simultaneousRepeatedExports": 2,
        "importReceipts": receipts,
    }, indent=2) + "\n", encoding="utf-8")
    return run_id, evidence_receipt["manifestSha256"]


def live_browser_flow(page, output: Path) -> tuple[str, str]:
    output.mkdir()
    with page.expect_response("**/api/runs", timeout=30_000) as response:
        page.locator("#run-live").click()
    assert response.value.status == 202
    run_id = response.value.json()["id"]
    live_status = page.locator("#live-status")
    expect(live_status).to_contain_text("PAUSED", timeout=90_000)
    expect(live_status).to_contain_text("0 händelser")
    details = page.locator("#live-details")
    expect(details).to_contain_text("OBSERVED")
    expect(details).to_contain_text("CONFIGURED")
    page.locator("#live-node").select_option("host-a")
    expect(details).to_contain_text("192.0.2.1 / 255.255.255.0")
    page.locator("#live-node").select_option("host-b")
    expect(details).to_contain_text("192.0.2.2 / 255.255.255.0")
    expect(details).to_contain_text("192.0.2.0/24 via")
    expect(page.locator('[data-live-command="pause"]')).to_be_disabled()
    page.locator('[data-live-command="step"]').click()
    expect(live_status).to_contain_text("1 händelser")
    page.locator('[data-live-command="inspect"]').click()
    expect(live_status).to_contain_text("· inspect")
    expect(live_status).to_contain_text("1 händelser")
    expect(details).to_contain_text("Sekvens 2 · händelse 1")
    expect(page.locator("#live-node")).to_have_value("host-b")
    page.screenshot(path=str(output / "paused-step.png"))
    page.locator('[data-live-command="resume"]').click()
    expect(live_status).to_contain_text("COMPLETED", timeout=90_000)
    expect(page.locator("#run-status")).to_contain_text("ENGINE_TESTED")
    with page.expect_download(timeout=30_000) as download:
        page.locator("#run-export").click()
    archive_path = output / "browser-run-evidence.tar.gz"
    download.value.save_as(archive_path)
    with tarfile.open(archive_path) as archive:
        manifest_name, = (name for name in archive.getnames()
                          if name.endswith("/manifest.json"))
        raw = archive.extractfile(manifest_name).read()
    assert json.loads(raw)["liveControl"]["runId"] == run_id
    return run_id, hashlib.sha256(raw).hexdigest()


def verify_imported_ipv4_dump(root: Path, evidence: dict, reachable: bool) -> None:
    relative = "actual-config.xml"
    raw = (root / relative).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == evidence["rawFilesSha256"][relative]
    config = ElementTree.fromstring(raw)
    ned, = root.rglob("*.ned")
    network = ned.stem
    modules = {"host-a": "HHosta", "host-b": "HHostb"}
    for row in evidence["assertions"]:
        path = f"{network}.{modules[row['moduleId']]}.{row['moduleSuffix']}"
        matches = [scalar for scalar in evidence["scalars"]
                   if scalar["module"] == path and scalar["name"] == row["scalar"]]
        assert len(matches) == 1 and matches[0]["rawValue"] == row["actual"]
    assert len(config.findall(
        f"./interface[@hosts='{network}.HHostb'][@names='eth0'][@address='192.168.2.2']"
    )) == 1
    routes = config.findall(
        f"./route[@hosts='{network}.RRoutera'][@destination='192.168.2.0']"
    )
    if reachable:
        route, = routes
        assert (route.get("netmask"), route.get("gateway"), route.get("interface")) == (
            "255.255.255.0", "192.168.60.2", "eth1"
        )
    else:
        assert not routes


def reject_import_evidence_changes(manifest: Path, evidence: dict, verify, output: Path) -> None:
    """Exercise offline replay with real exports and recomputed file digests."""
    from sim.sca import parse_scalars

    original_manifest = manifest.read_bytes()
    scalar_name, = [name for name in evidence["rawFilesSha256"] if name.endswith(".sca")]
    scalar_path = manifest.parent / scalar_name
    raw = scalar_path.read_bytes()
    record, = [line for line in raw.splitlines(keepends=True)
               if line.startswith(b"scalar ") and b"pingRxSeq:count" in line]
    cases = {
        "missing replies": raw.replace(record, b""),
        "duplicate replies": raw.replace(record, record * 2),
        "wrong source module": raw.replace(record, record.replace(b".HHosta.", b".HHostb.")),
        "changed scalar": raw.replace(record, record.rstrip().rsplit(None, 1)[0] + b" 0\n"),
    }
    rejected = {}
    try:
        for case, changed in cases.items():
            assert changed != raw
            scalar_path.write_bytes(changed)
            altered = {**evidence, "scalars": parse_scalars(scalar_path), "rawFilesSha256": {
                **evidence["rawFilesSha256"], scalar_name: hashlib.sha256(changed).hexdigest(),
            }}
            manifest.write_text(json.dumps(altered))
            result = verify()
            assert result.returncode != 0, case
            assert "hash does not match" not in result.stderr, result.stderr
            rejected[case] = result.stderr.strip()
        scalar_path.write_bytes(raw)
        for case, altered in {
            "wrong revision": {**evidence, "documentRevision": evidence["documentRevision"] + 1},
            "forged status": {**evidence, "status": "CUSTOM_ASSERTIONS_FAILED",
                              "runStatus": "CUSTOM_ASSERTIONS_FAILED"},
            "wrong expectations digest": {**evidence, "expectationsSha256": "0" * 64},
        }.items():
            manifest.write_text(json.dumps(altered))
            result = verify()
            assert result.returncode != 0, case
            rejected[case] = result.stderr.strip()
    finally:
        scalar_path.write_bytes(raw)
        manifest.write_bytes(original_manifest)
    (output / "rejected-replay-mutations.json").write_text(json.dumps(rejected, indent=2))


def replay(distribution: Path, engine: Path, output: Path, commit: str,
           run_id: str, manifest_hash: str, *, migrated: bool = False,
           reachable: bool | None = None) -> None:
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
        assert evidence["status"] == (
            "ENGINE_TESTED" if reachable is None else "CUSTOM_ASSERTIONS_PASSED"
        )
        assert evidence["provenanceMode"] == "VERIFIED_LINUX_BUNDLE"
        assert evidence["commitSha"] == commit
        command = [
            sys.executable, str(distribution / "tools/verify_evidence.py"), str(manifest),
            "--inventory", str(distribution / "capabilities/inet-4.7.0.json"),
            "--engine-root", str(engine),
        ]

        def verify():
            return subprocess.run(command, text=True, capture_output=True, timeout=45,
                                  env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})

        result = verify()
        assert result.returncode == 0, result.stderr or result.stdout
        verified = json.loads(result.stdout)
        assert verified["verified"] is True and verified["commitSha"] == commit
        assert verified["manifestSha256"] == manifest_hash
        (output / "browser-independent-replay.json").write_text(result.stdout)
        # Match the generated NED name for the authored source device.
        source = json.loads((manifest.parent / "source-document.json").read_bytes())
        assert source["schemaVersion"] == 3
        if reachable is not None:
            receipt = json.loads((output / "acceptance-receipt.json").read_bytes())
            assert receipt["runId"] == run_id and receipt["manifestSha256"] == manifest_hash
            assert source == receipt["reopenedDocument"]
            for imported in source["provenance"]["imports"]:
                for entry in imported["sourceFiles"]:
                    name = entry["fileName"]
                    assert name in {"elements.csv", "relations.xlsx", "facts.ods"}
                    assert hashlib.sha256((output / "source-files" / name).read_bytes()).hexdigest() == (
                        receipt["sourceFileSha256"][name]
                    ) == entry["sha256"]
            assert evidence["documentRevision"] == source["revision"]
            expectations = imported_icmp_expectations(reachable)
            assert json.loads((manifest.parent / "expectations.json").read_bytes()) == expectations
            assert verified["expectationCount"] == len(expectations["assertions"])
            assert len(evidence["assertions"]) == verified["expectationCount"]
            assert all(row["passed"] and row["matches"] == 1 for row in evidence["assertions"])
            assert sum(fact["id"] == "probe-1" and fact["ownerId"] == "host-a"
                       and fact["data"]["destinationAddress"] == "192.168.2.2"
                       and fact["references"] == [{"role": "destination", "targetId": "host-b"}]
                       for fact in source["facts"]) == 1
            verify_imported_ipv4_dump(manifest.parent, evidence, reachable)
            if reachable:
                reject_import_evidence_changes(manifest, evidence, verify, output)
            return
        host = next(item for item in source["elements"]
                    if item["kind"] == "network.device" and item["id"] == "host-a")
        binding = host["properties"]["binding"]
        host_module = binding.get("nedName") or (
            "m_" + hashlib.sha256(b"host-a").hexdigest()[:12]
        )
        if migrated:
            assert source["id"] == "g2-direct-hosts"
            assert {relation["id"] for relation in source["relations"]} == {"host-link"}
        replies = [entry for entry in evidence["scalars"]
                   if entry["name"] == "pingRxSeq:count"
                   and (migrated or entry["module"].endswith(f".{host_module}.app[0]"))]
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
                    live_output = output / "live"
                    live = live_browser_flow(page, live_output)
                    tabular_output = output / "tabular-import"
                    tabular_output.mkdir(exist_ok=True)
                    tabular = tabular_import_flow(page, origin, key, tabular_output, reachable=True)
                    unreachable_output = output / "tabular-import-unreachable"
                    unreachable_output.mkdir()
                    unreachable = tabular_import_flow(page, origin, key, unreachable_output, reachable=False)
                    migrated = migrated_flow(page, origin, key, scratch / "data",
                                             distribution / "tests/fixtures/g2/direct-hosts.json", output)
                    portless_documentation_flow(browser, page, origin, key, output)
                    assert not errors, errors
                    print(f"Chromium {browser.version} completed the packaged /advanced flow.")
                finally:
                    browser.close()
            replay(distribution, engine, output, args.commit, run_id, manifest_hash)
            replay(distribution, engine, live_output, args.commit, live[0], live[1])
            replay(distribution, engine, tabular_output, args.commit, *tabular, reachable=True)
            replay(distribution, engine, unreachable_output, args.commit, *unreachable, reachable=False)
            for index, (migrated_id, migrated_hash) in enumerate(migrated, 1):
                replay(distribution, engine, output / f"migrated-concurrent-{index}",
                       args.commit, migrated_id, migrated_hash, migrated=True)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=15)
            (output / "launcher.log").write_bytes(log.read_bytes())


if __name__ == "__main__":
    main()
