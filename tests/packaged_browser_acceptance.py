#!/usr/bin/env python3
"""Exercise the extracted Linux product end to end with Chromium and pinned INET."""
from __future__ import annotations

import argparse
import base64
import csv
import html
from decimal import Decimal
import hashlib
import io
import json
import os
import posixpath
import re
import shlex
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


def _write_zip_member(archive: zipfile.ZipFile, name: str, data: bytes,
                     compression: int) -> None:
    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = compression
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    archive.writestr(info, data)


def _xlsx(tables: list[tuple[str, list[list[str]]]]) -> bytes:
    workbook_sheets, relationships, files = [], [], {}
    for index, (name, rows) in enumerate(tables, 1):
        workbook_sheets.append(
            f'<sheet name="{html.escape(name)}" sheetId="{index}" r:id="rId{index}"/>'
        )
        relationships.append(
            '<Relationship '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Id="rId{index}" Target="worksheets/sheet{index}.xml"/>'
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
    files["[Content_Types].xml"] = (
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" '
        'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        + "".join(
            f'<Override PartName="/xl/worksheets/sheet{index}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            for index in range(1, len(tables) + 1)
        )
        + '</Types>'
    ).encode()
    files["_rels/.rels"] = (
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        '</Relationships>'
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
            _write_zip_member(archive, name, value, zipfile.ZIP_DEFLATED)
    return output.getvalue()


def _ods(table_name: str, rows: list[list[str]]) -> bytes:
    return _ods_tables([(table_name, rows)])


def _ods_tables(tables: list[tuple[str, list[list[str]]]]) -> bytes:
    xml_tables = []
    for table_name, rows in tables:
        xml_rows = []
        for row in rows:
            cells = "".join(
                '<table:table-cell office:value-type="string"><text:p>'
                + escape(str(value)) + '</text:p></table:table-cell>' for value in row
            )
            xml_rows.append(f'<table:table-row>{cells}</table:table-row>')
        xml_tables.append(
            f'<table:table table:name="{escape(table_name)}">'
            f'{"".join(xml_rows)}</table:table>'
        )
    content = (
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" '
        'office:version="1.3">'
        '<office:body><office:spreadsheet>'
        f'{"".join(xml_tables)}'
        '</office:spreadsheet></office:body></office:document-content>'
    )
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        # ODF requires the media-type marker to be the first, uncompressed
        # package member. Include a manifest so this is a real spreadsheet
        # package, not merely a ZIP containing a parser-readable content.xml.
        _write_zip_member(
            archive, "mimetype",
            b"application/vnd.oasis.opendocument.spreadsheet",
            zipfile.ZIP_STORED,
        )
        _write_zip_member(
            archive,
            "META-INF/manifest.xml",
            ('<manifest:manifest '
            'xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" '
            'manifest:version="1.3">'
            '<manifest:file-entry manifest:full-path="/" manifest:version="1.3" '
            'manifest:media-type="application/vnd.oasis.opendocument.spreadsheet"/>'
            '<manifest:file-entry manifest:full-path="content.xml" '
            'manifest:media-type="text/xml"/>'
            '</manifest:manifest>').encode(),
            zipfile.ZIP_STORED,
        )
        _write_zip_member(archive, "content.xml", content.encode(), zipfile.ZIP_STORED)
    return output.getvalue()


def _write_tabular_sources(
    directory: Path, *, reachable: bool, profile: str = "mixed",
    topology: str = "routed-ethernet",
) -> tuple[dict, dict]:
    """Write authored v3 rows in one or more real supported table formats."""
    from tools.typed_v3_icmp_fixture import typed_traffic_document

    directory.mkdir(parents=True, exist_ok=True)
    if topology == "routed-ethernet":
        source = typed_traffic_document()
        if not reachable:
            source["facts"] = [fact for fact in source["facts"]
                               if fact["id"] != "router-a-right-net"]
    elif topology == "ethernet-ppp":
        from tools.typed_v3_ppp_fixture import ethernet_ppp_document
        source = ethernet_ppp_document(missing_route=not reachable)
        next(fact for fact in source["facts"] if fact["id"] == "test-ping")["id"] = "probe-1"
        configurator = next(
            item for item in source["elements"]
            if item.get("properties", {}).get("binding", {}).get("nedType", "")
            .endswith("Ipv4NetworkConfigurator")
        )
        configurator["properties"]["binding"]["parameters"]["dumpRoutes"] = True
    elif topology == "ppp-direct":
        from tools.typed_v3_ppp_fixture import ppp_direct_document
        source = ppp_direct_document()
        next(fact for fact in source["facts"] if fact["id"] == "test-ping")["id"] = "probe-1"
        if not reachable:
            # Keep both PPP gates connected so INET can execute a real
            # negative behavior case. Move the addressed destination to a
            # separate /24 and update the explicit ICMP target to match it.
            # No physical topology is invented or removed.
            host_b_address = next(fact for fact in source["facts"]
                                  if fact["id"] == "ip-host-b")
            host_b_address["data"]["address"] = "10.77.3.2"
            next(fact for fact in source["facts"] if fact["id"] == "probe-1")[
                "data"]["destinationAddress"] = "10.77.3.2"
    else:
        raise ValueError("unsupported MappingView topology profile")

    if topology in {"routed-ethernet", "ethernet-ppp"}:
        # Explicit native instrumentation observes actual INET route changes;
        # neither the importer nor the fixture infers or creates a cable.
        source["elements"].append({
            "id": "routing-recorder", "kind": "network.module",
            "properties": {"binding": {
                "engine": "inet",
                "nedType": "inet.networklayer.ipv4.RoutingTableRecorder",
                "gateSizes": {}, "parameters": {},
            }},
        })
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
    tables = {
        "elements": (elements_headers, elements_rows),
        "relations": (relation_headers, relation_rows),
        "facts": (fact_headers, fact_rows),
    }
    notes = ("Notes", [["comment"], ["keep this in the original workbook"]])

    def csv_bytes(headers: list[str], rows: list[list[str]]) -> bytes:
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(headers)
        writer.writerows(rows)
        return buffer.getvalue().encode("utf-8")

    if profile == "mixed":
        files = {
            "elements.csv": csv_buffer.getvalue().encode("utf-8"),
            "relations.xlsx": workbook,
            "facts.ods": _ods("Facts", [fact_headers, *fact_rows]),
        }
    elif profile == "csv":
        files = {
            "elements.csv": csv_bytes(*tables["elements"]),
            "relations.csv": csv_bytes(*tables["relations"]),
            "facts.csv": csv_bytes(*tables["facts"]),
            "Notes.csv": csv_bytes(["Notes"], [["keep this source note"]]),
        }
    elif profile == "xlsx":
        files = {"network.xlsx": _xlsx([
            ("Elements", [elements_headers, *elements_rows]),
            ("Links", [relation_headers, *relation_rows]),
            ("Facts", [fact_headers, *fact_rows]), notes,
        ])}
    elif profile == "ods":
        files = {"network.ods": _ods_tables([
            ("Elements", [elements_headers, *elements_rows]),
            ("Links", [relation_headers, *relation_rows]),
            ("Facts", [fact_headers, *fact_rows]), notes,
        ])}
    elif profile == "mixed-reversed":
        files = {
            "elements.xlsx": _xlsx([
                ("Elements", [elements_headers, *elements_rows]), notes,
            ]),
            "relations.ods": _ods("Links", [relation_headers, *relation_rows]),
            "facts.csv": csv_bytes(*tables["facts"]),
        }
    else:
        raise ValueError("unsupported MappingView format profile")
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



def product_request(page, origin: str, access_key: str, method: str,
                    path: str, payload: dict | None = None):
    """Call the extracted packaged product, not any in-memory test bypass."""
    headers = {"X-Sim-Access-Key": access_key,
               "X-Sim-CSRF": page.locator("body").get_attribute("data-csrf-token"),
               "Origin": origin, "Content-Type": "application/json"}
    options = dict(method=method, headers=headers, timeout=30000)
    if payload is not None:
        options["data"] = payload
    response = page.request.fetch(origin + path, **options)
    if not response.ok:
        raise AssertionError(f"product {method} {path} returned {response.status}: "
                             + response.text()[:400])
    return response, (response.json()
                      if "json" in response.headers.get("content-type", "") else response.body())


def await_product_run(page, origin, access_key, run_id, desired, timeout=150):
    until = time.monotonic() + timeout
    last = None
    while time.monotonic() < until:
        _, last = product_request(page, origin, access_key, "GET", "/api/runs/" + run_id)
        if last["status"] in desired:
            return last
        if last["status"] in {"ENGINE_ERROR", "INVALID_MODEL", "RUNNER_FAILED",
                              "CUSTOM_ASSERTIONS_FAILED", "NOT_OBSERVABLE",
                              "CANCELLED", "INTERRUPTED"}:
            raise AssertionError(f"real packaged native run failed: {last}")
        time.sleep(0.15)
    raise AssertionError(f"native run timed out: {last}")


def retrieve_native_evidence(page, origin, access_key, run_id, output):
    _, observed = product_request(page, origin, access_key, "GET",
                                  "/api/runs/" + run_id + "/observations")
    assert observed["runId"] == run_id and observed["manifestSha256"]
    response, raw = product_request(page, origin, access_key, "GET",
                                    "/api/runs/" + run_id + "/evidence")
    assert response.status == 200 and isinstance(raw, bytes) and raw[:2] == b"\x1f\x8b"
    (output / "browser-run-evidence.tar.gz").write_bytes(raw)
    (output / "browser-observations.json").write_text(
        json.dumps(observed, indent=2) + "\n", encoding="utf-8")
    return observed



def _independent_xlsx_tables(raw: bytes) -> dict[str, list[list[str]]]:
    """Read the small source fixture without using Sim's spreadsheet importer."""
    with zipfile.ZipFile(BytesIO(raw)) as archive:
        members = set(archive.namelist())
        workbook = ElementTree.fromstring(archive.read("xl/workbook.xml"))
        rel_root = ElementTree.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
        rels = {node.attrib["Id"]: node.attrib["Target"]
                for node in rel_root.findall("{*}Relationship")}
        shared = []
        if "xl/sharedStrings.xml" in members:
            root = ElementTree.fromstring(archive.read("xl/sharedStrings.xml"))
            shared = ["".join(node.text or "" for node in item.findall(".//{*}t"))
                      for item in root.findall("{*}si")]
        result = {}
        for sheet in workbook.findall(".//{*}sheet"):
            name = sheet.attrib["name"]
            target = rels[sheet.attrib["{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"]]
            member = posixpath.normpath(posixpath.join("xl", target))
            if member.startswith("../") or not member.startswith("xl/worksheets/"):
                raise AssertionError("source fixture points outside its worksheet directory")
            root = ElementTree.fromstring(archive.read(member))
            rows = []
            for row in root.findall(".//{*}row"):
                cells = {}
                for cell in row.findall("{*}c"):
                    if cell.find("{*}f") is not None:
                        raise AssertionError("source fixture unexpectedly contains a formula")
                    reference = cell.attrib["r"]
                    match = re.fullmatch(r"([A-Z]+)[0-9]+", reference)
                    if match is None:
                        raise AssertionError("source fixture has an invalid cell reference")
                    column = 0
                    for letter in match.group(1):
                        column = column * 26 + ord(letter) - ord("A") + 1
                    column -= 1
                    kind = cell.attrib.get("t")
                    if kind == "inlineStr":
                        value = "".join(node.text or "" for node in cell.findall(".//{*}t"))
                    elif kind == "s":
                        value = shared[int(cell.findtext("{*}v") or "0")]
                    else:
                        value = cell.findtext("{*}v") or ""
                    cells[column] = value
                width = max(cells, default=-1) + 1
                rows.append([cells.get(column, "") for column in range(width)])
            result[name] = rows
        return result


def _documentation_semantic_oracle(raw: bytes) -> dict:
    """Independent expected source projection and cell provenance for the fixture."""
    tables = _independent_xlsx_tables(raw)

    def table_rows(name: str):
        rows = tables[name]
        headers = rows[0]
        for row_number, values in enumerate(rows[1:], 2):
            yield row_number, headers, {
                header: values[index] if index < len(values) else ""
                for index, header in enumerate(headers)
            }

    def source_cells(table: str, headers: list[str], row_number: int) -> dict[str, str]:
        def column_name(index: int) -> str:
            result = ""
            while index >= 0:
                result = chr(index % 26 + 65) + result
                index = index // 26 - 1
            return result
        return {header: table + "!" + column_name(index) + str(row_number)
                for index, header in enumerate(headers)}

    objects = []
    zones = []
    for row_number, headers, values in table_rows("Zones"):
        identity = values["zoneId"]
        zones.append({"id": identity, "label": values["displayName"],
                      "kind": values["kind"],
                      "subnet": values.get("Illustrative Subnet", "")})
        objects.append({"target": "documentation.zone", "objectId": identity,
                        "fileName": "documented-graph-v3.xlsx", "table": "Zones",
                        "sourceRow": row_number,
                        "sourceCells": source_cells("Zones", headers, row_number)})

    ranks = {}
    for row_number, headers, values in table_rows("Layout"):
        identity = values["nodeId"]
        ranks[identity] = int(values["rank"])
        objects.append({"target": "documentation.layout", "objectId": identity,
                        "fileName": "documented-graph-v3.xlsx", "table": "Layout",
                        "sourceRow": row_number,
                        "sourceCells": source_cells("Layout", headers, row_number)})

    interfaces_by_node = {}
    for row_number, headers, values in table_rows("Interfaces"):
        owner, identity = values["nodeId"], values["interfaceId"]
        prefix = values["prefix"]
        interfaces_by_node.setdefault(owner, []).append({
            "id": identity, "name": values["name"], "ipv4": values["IPv4"],
            "prefix": int(prefix) if prefix else None,
        })
        objects.append({"target": "documentation.interface",
                        "objectId": owner + ":" + identity,
                        "fileName": "documented-graph-v3.xlsx", "table": "Interfaces",
                        "sourceRow": row_number,
                        "sourceCells": source_cells("Interfaces", headers, row_number)})

    elements = []
    for row_number, headers, values in table_rows("Nodes"):
        identity = values["nodeId"]
        elements.append({"id": identity, "kind": "network.device", "properties": {
            "label": values["displayName"], "documentedType": values["type"],
            "documentation": {
                "scope": "DOCUMENTATION_ONLY", "zoneId": values["zoneId"],
                "rank": ranks.get(identity), "department": values.get("Department", ""),
                "area": values.get("Floor / Area", ""),
                "function": values.get("Function", ""),
                "interfaces": interfaces_by_node.get(identity, []),
            },
        }})
        objects.append({"target": "elements", "objectId": identity,
                        "fileName": "documented-graph-v3.xlsx", "table": "Nodes",
                        "sourceRow": row_number,
                        "sourceCells": source_cells("Nodes", headers, row_number)})

    relations = []
    for row_number, headers, values in table_rows("Links"):
        identity = values["linkId"]
        relations.append({"id": identity, "kind": "documentation.connection",
                          "sourceId": values["nodeA"], "targetId": values["nodeB"],
                          "properties": {
                              "sourceKind": values["kind"],
                              "medium": values.get("Medium", ""),
                              "note": values.get("Training Note", ""),
                              "portIdentity": "NOT_DOCUMENTED",
                              "scope": "DOCUMENTATION_ONLY",
                          }})
        objects.append({"target": "documentation.connection", "objectId": identity,
                        "fileName": "documented-graph-v3.xlsx", "table": "Links",
                        "sourceRow": row_number,
                        "sourceCells": source_cells("Links", headers, row_number)})

    metadata = list(table_rows("Metadata"))
    if len(metadata) != 1:
        raise AssertionError("source fixture must contain one metadata row")
    row_number, headers, values = metadata[0]
    objects.append({"target": "documentation.metadata",
                    "objectId": values["scenarioId"],
                    "fileName": "documented-graph-v3.xlsx", "table": "Metadata",
                    "sourceRow": row_number,
                    "sourceCells": source_cells("Metadata", headers, row_number)})
    overview = {
        "scope": "DOCUMENTATION_ONLY", "title": values["title"],
        "notice": values["notice"], "sourceScenarioId": values["scenarioId"],
        "zones": zones,
        "identityClaim": "SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE",
    }
    # Import receipts are ordered by the product's documented table traversal.
    order = {"documentation.zone": 0, "documentation.layout": 1,
             "elements": 2, "documentation.interface": 3,
             "documentation.connection": 4, "documentation.metadata": 5}
    objects.sort(key=lambda item: (
        order[item["target"]], item["sourceRow"]))
    return {"elements": elements, "relations": relations, "facts": [],
            "documentationOverview": overview, "objects": objects}


def _assert_documentation_projection(document: dict, raw: bytes) -> None:
    expected = _documentation_semantic_oracle(raw)
    assert document["schemaVersion"] == 3
    assert document["elements"] == expected["elements"]
    assert document["relations"] == expected["relations"]
    assert document["facts"] == []
    assert document["provenance"]["documentationOverview"] == expected["documentationOverview"]
    imports = document["provenance"]["imports"]
    assert len(imports) == 1, imports
    receipt = imports[0]
    assert receipt["mode"] == "source-documented-graph-v3"
    assert receipt["excludedTables"] == [] and receipt["excludedColumns"] == []
    assert receipt["objects"] == expected["objects"]
    assert receipt["sourceFiles"] == [{
        "fileName": "documented-graph-v3.xlsx",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sizeBytes": len(raw),
    }]
    assert all(
        relation["kind"] == "documentation.connection" and
        relation["properties"]["portIdentity"] == "NOT_DOCUMENTED" and
        relation["properties"]["scope"] == "DOCUMENTATION_ONLY"
        for relation in document["relations"]
    )


def browser_flow(page, origin: str, access_key: str, output: Path) -> tuple[str, str]:
    """Actual packaged YadiLab UI, then separately a real v3 native product run."""
    from tools.documentation_source_fixture import workbook_bytes
    from tools.typed_v3_icmp_fixture import typed_traffic_document

    # The approved YadiLab workbench asks before discarding unsaved v3 edits.
    # Playwright otherwise dismisses confirmation dialogs automatically.
    page.on("dialog", lambda dialog: dialog.accept())
    response = page.goto(origin + "/", wait_until="domcontentloaded")
    assert response.status == 200
    expect(page.locator("#local-api-auth-dialog")).to_be_visible(timeout=12000)
    startup_validation_routes = []

    def hold_startup_empty_validation(route) -> None:
        request = route.request
        if (request.url.rstrip("/").endswith("/api/projects/validate")
                and request.method == "POST"):
            try:
                payload = request.post_data_json
            except (TypeError, ValueError):
                payload = None
            project = payload.get("project") if isinstance(payload, dict) else None
            document = project.get("document") if isinstance(project, dict) else None
            if (isinstance(document, dict)
                    and isinstance(document.get("id"), str)
                    and document["id"].startswith("sim-")
                    and document.get("revision") == 0
                    and not document.get("elements")
                    and not document.get("relations")
                    and not document.get("facts")):
                # This is a one-shot race injection. Leave later empty
                # workspace validations (for example after page.reload())
                # alone so they can populate the saved-project list.
                if not startup_validation_routes:
                    startup_validation_routes.append(route)
                    return
        route.continue_()

    def is_startup_empty_validation(request) -> bool:
        if (request.url.rstrip("/").endswith("/api/projects/validate")
                and request.method == "POST"):
            try:
                payload = request.post_data_json
            except (TypeError, ValueError):
                return False
            project = payload.get("project") if isinstance(payload, dict) else None
            document = project.get("document") if isinstance(project, dict) else None
            return (isinstance(document, dict)
                    and isinstance(document.get("id"), str)
                    and document["id"].startswith("sim-")
                    and document.get("revision") == 0
                    and not document.get("elements")
                    and not document.get("relations")
                    and not document.get("facts"))
        return False

    # Hold the default workspace's empty validation while the user selects an
    # import. The UI must serialize that replacement behind initialization,
    # then show the imported document once startup completes.
    page.route("**/api/projects/validate", hold_startup_empty_validation)
    page.locator("#local-api-access-key").fill("wrong-key")
    page.locator("#local-api-auth-submit").click()
    expect(page.locator("#local-api-auth-dialog")).to_be_visible(timeout=12000)
    page.locator("#local-api-access-key").fill(access_key)
    with page.expect_request(is_startup_empty_validation, timeout=30000):
        page.locator("#local-api-auth-submit").click()
    expect(page.locator("#local-api-auth-dialog")).to_be_hidden(timeout=12000)
    expect(page.locator("#topology")).to_be_visible(timeout=12000)
    assert page.locator("#graph").count() == 0, "retired second editor remains"

    # Training lives in the collapsible probe panel.
    page.locator("#probe-toggle").click()
    expect(page.locator("#probe-panel")).to_be_visible(timeout=12000)

    # Optional catalogue hints stay collapsed until the learner requests them.
    page.locator("#training-refresh").click()
    expect(page.locator('#training-scenario option[value="dns-wrong-a-record"]')).to_have_count(
        1, timeout=12000)
    page.locator("#training-scenario").select_option("dns-wrong-a-record")
    hints = page.locator("#training-description details.training-hints")
    expect(hints).to_have_count(1)
    assert hints.get_attribute("open") is None
    expect(hints.locator("li")).to_have_count(3)
    hints.locator("summary").click()
    expect(hints.locator("li").first).to_be_visible()

    # A formerly accepted v3 root document used an unversioned ICMP field.
    # Import converts it to the typed adapter-owned shape before server
    # validation; the original file stays intact and is not saved in place.
    legacy_root_document = {
        "schemaVersion": 3, "id": "legacy-native-root-v3", "revision": 4,
        "elements": [], "relations": [], "facts": [],
        "simulation": {"simTimeLimit": "4s", "seed": 17, "nativeRoot": {
            "nedType": "inet.networks.ethernet.LinearNetwork",
            "modelContract": "inet-ast-4.7.0", "parameters": {},
            "icmpProbe": {"source": "client", "destination": "server", "count": 3},
        }},
        "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
    }
    legacy_root_path = output / "legacy-native-root-v3.sim"
    legacy_root_bytes = json.dumps(
        {"document": legacy_root_document, "viewLayout": {"positions": {}, "zoom": 1}},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    legacy_root_path.write_bytes(legacy_root_bytes)
    (output / "legacy-native-root-v3-source-sha256.txt").write_text(
        hashlib.sha256(legacy_root_bytes).hexdigest() + "\n", encoding="ascii")
    def is_legacy_validation_response(response) -> bool:
        if (response.url.rstrip("/").endswith("/api/projects/validate")
                and response.request.method == "POST"):
            try:
                body = response.request.post_data_json
            except (TypeError, ValueError):
                return False
            return (isinstance(body, dict)
                    and isinstance(body.get("project"), dict)
                    and isinstance(body["project"].get("document"), dict)
                    and body["project"]["document"].get("id") ==
                    "legacy-native-root-v3")
        return False

    # Startup can still have an unrelated validation request in flight after
    # the canvas is visible. Correlate on the exact imported source identity;
    # the first endpoint response is not evidence that this import completed.
    page.locator("#import-file").set_input_files(str(legacy_root_path))
    assert len(startup_validation_routes) == 1
    with page.expect_response(is_legacy_validation_response,
                              timeout=30000) as legacy_validation:
        startup_validation_routes[0].continue_()
    assert legacy_validation.value.status == 200
    validated_import = legacy_validation.value.json()
    assert validated_import["document"]["id"] == legacy_root_document["id"]
    assert validated_import["document"]["revision"] == legacy_root_document["revision"]
    expected_validated_hash = hashlib.sha256(json.dumps(
        validated_import["document"], sort_keys=True, ensure_ascii=False,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")).hexdigest()
    assert validated_import["sourceDocumentSha256"] == expected_validated_hash
    assert legacy_root_path.read_bytes() == legacy_root_bytes
    converted_root = validated_import["document"]["simulation"]["nativeRoot"]
    assert converted_root["applications"] == [{
        "id": "legacy-native-icmp-1", "kind": "network.traffic.icmp",
        "kindVersion": 2, "modulePath": "client",
        "data": {"destinationModule": "server", "count": 3},
    }]
    assert "icmpProbe" not in converted_root and "icmpProbes" not in converted_root
    expect(page.locator("#breadcrumb")).to_have_text("legacy-native-root-v3", timeout=12000)
    page.locator("#native-root-open").click()
    expect(page.locator("#native-root-dialog")).to_be_visible(timeout=12000)
    assert json.loads(page.locator("#native-root-applications").input_value()) == \
        converted_root["applications"]
    page.locator("#native-root-close").click()
    expect(page.locator("#native-root-dialog")).to_be_hidden(timeout=12000)

    # Seed and open an existing executable project so cancelling the
    # documentation preview must preserve both the current canvas and bytes.
    existing = typed_traffic_document()
    _, sentinel = product_request(page, origin, access_key, "POST", "/api/projects/save", {
        "name": "cancel-preservation-sentinel", "document": existing,
        "viewLayout": {"positions": {}, "zoom": 1},
    })
    # The seed uses the product's authenticated Save API. Reload the packaged
    # UI so its normal project-list initialization observes that saved record.
    page.reload(wait_until="domcontentloaded")
    expect(page.locator("#local-api-auth-dialog")).to_be_hidden(timeout=12000)
    expect(page.locator(
        f"#saved-projects option[value='{sentinel['id']}']"
    )).to_have_count(1, timeout=12000)
    assert len(startup_validation_routes) == 1, \
        "only the startup request selected for race injection may be held"
    page.locator(".left-panel details").nth(1).locator("summary").click()
    expect(page.locator("#saved-projects")).to_be_visible(timeout=12000)
    page.locator("#saved-projects").select_option(sentinel["id"])
    page.locator("#open-project").click()
    expected_node_count = sum(
        element["kind"] == "network.device" for element in existing["elements"]
    )
    expect(page.locator("#count-nodes")).to_have_text(
        str(expected_node_count), timeout=20000)
    before_counts = {
        # textContent preserves counters inside collapsed panels; innerText
        # reports an empty string when those elements are not rendered.
        selector: (page.locator(selector).text_content() or "").strip()
        for selector in ("#count-nodes", "#count-links", "#count-zones")
    }

    def live_topology_snapshot():
        return page.locator("#topology").evaluate("""svg => ({
          nodes: Array.from(svg.querySelectorAll('[data-node-id]'))
            .map(node => [node.dataset.nodeId, node.getAttribute('transform')])
            .sort((a, b) => a[0].localeCompare(b[0])),
          links: Array.from(svg.querySelectorAll('path.network-edge'))
            .map(link => [link.dataset.linkId, link.dataset.fromNode,
              link.dataset.fromPort, link.dataset.toNode, link.dataset.toPort,
              link.getAttribute('d')])
            .sort((a, b) => a[0].localeCompare(b[0])),
          zones: Array.from(svg.querySelectorAll('[data-zone-id]'))
            .map(zone => zone.dataset.zoneId).sort(),
        })""")

    before_graph = live_topology_snapshot()
    before_selected_project = page.locator("#saved-projects").input_value()

    # Explicit, source-only user approved documentation import: this graph
    # MUST NOT be passed off as an executable Ethernet network.
    documentation_source = {
        "name": "documented-graph-v3.xlsx",
        "mimeType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "buffer": workbook_bytes(report_wrapper=False),
    }

    # Hold delivery of the authentic product response to the UI, then cross a
    # dialog close/reopen boundary. The old candidate must be discarded.
    page.evaluate("""() => {
      const originalFetch = window.fetch.bind(window);
      let releaseApply;
      window.__simPreviewOriginalFetch = window.fetch;
      window.__simPreviewApplyParsed = false;
      window.__simReleasePreviewApply = () => releaseApply?.();
      window.fetch = async (input, init = {}) => {
        const response = await originalFetch(input, init);
        const path = typeof input === "string" ? input : input.url;
        if (path.endsWith("/api/import/apply") && init.method === "POST") {
          console.info("SIM_PREVIEW_APPLY_HELD");
          await new Promise(resolve => { releaseApply = resolve; });
          const originalJson = response.json.bind(response);
          response.json = async (...args) => {
            const data = await originalJson(...args);
            window.__simPreviewApplyParsed = true;
            console.info("SIM_PREVIEW_APPLY_PARSED");
            return data;
          };
        }
        return response;
      };
    }""")
    page.locator("#preview-tables").click()
    page.evaluate("""() => {
      document.querySelector("#preview-dialog").addEventListener(
        "close", () => console.info("SIM_PREVIEW_DIALOG_CLOSED"), { once: true });
    }""")
    page.locator("#preview-file").set_input_files(documentation_source)
    expect(page.locator("#preview-documentation-build")).to_be_enabled(timeout=20000)
    with page.expect_console_message(
            predicate=lambda message: message.text == "SIM_PREVIEW_APPLY_HELD",
            timeout=30000):
        page.locator("#preview-documentation-build").click()
    with page.expect_console_message(
            predicate=lambda message: message.text == "SIM_PREVIEW_DIALOG_CLOSED",
            timeout=5000):
        page.locator("#preview-close").click()
    expect(page.locator("#preview-dialog")).to_be_hidden(timeout=12000)
    page.locator("#preview-tables").click()
    with page.expect_console_message(
            predicate=lambda message: message.text == "SIM_PREVIEW_APPLY_PARSED",
            timeout=30000):
        page.evaluate("window.__simReleasePreviewApply()")
    page.evaluate("""() => new Promise(resolve =>
      requestAnimationFrame(() => requestAnimationFrame(resolve)))""")
    expect(page.locator("#preview-documentation-approve")).to_have_count(0)
    page.evaluate("""() => {
      window.fetch = window.__simPreviewOriginalFetch;
      delete window.__simPreviewOriginalFetch;
      delete window.__simReleasePreviewApply;
      delete window.__simPreviewApplyParsed;
    }""")
    page.locator("#preview-close").click()
    expect(page.locator("#preview-dialog")).to_be_hidden(timeout=12000)

    page.locator("#external-import").click()
    page.locator("#external-files").set_input_files(documentation_source)
    expect(page.locator("#external-inspect-files")).to_be_enabled(timeout=12000)
    page.locator("#external-inspect-files").click()
    expect(page.locator("#external-documentation-build")).to_be_enabled(timeout=20000)
    page.locator("#external-documentation-build").click()
    expect(page.locator("#external-documentation-approve")).to_be_enabled(timeout=30000)
    # Closing the dialog before approval cancels this preview candidate and
    # leaves the live project untouched. Reimport below exercises a fresh
    # source selection and the normal approval path after cancellation.
    page.locator("#external-close").click()
    expect(page.locator("#external-dialog")).to_be_hidden(timeout=12000)
    for selector, count in before_counts.items():
        expect(page.locator(selector)).to_have_text(count)
    assert live_topology_snapshot() == before_graph, (
        "cancelling documentation import changed the live topology")
    expect(page.locator("#saved-projects")).to_have_value(before_selected_project)
    _, preserved = product_request(page, origin, access_key, "GET",
                                   "/api/projects/" + sentinel["id"])
    assert preserved["document"] == sentinel["document"]
    assert preserved["viewLayout"] == sentinel["viewLayout"]
    page.locator("#external-import").click()
    expect(page.locator("#external-documentation-approve")).to_be_disabled()
    page.locator("#external-files").set_input_files([])
    page.locator("#external-files").set_input_files(documentation_source)
    expect(page.locator("#external-inspect-files")).to_be_enabled(timeout=12000)
    page.locator("#external-inspect-files").click()
    expect(page.locator("#external-documentation-build")).to_be_enabled(timeout=20000)
    with page.expect_response("**/api/import/apply", timeout=30000) as doc_candidate_response:
        page.locator("#external-documentation-build").click()
    doc_candidate = doc_candidate_response.value.json()
    assert doc_candidate["documentationOnly"] is True
    assert doc_candidate["engineCompilable"] is False
    assert doc_candidate["added"] == {"elements": 47, "relations": 46, "facts": 0}
    assert doc_candidate["zoneCount"] == 15
    expect(page.locator("#external-documentation-approve")).to_be_enabled(timeout=30000)
    page.locator("#external-documentation-approve").click()
    expect(page.locator("#external-dialog")).to_be_hidden(timeout=20000)
    expect(page.locator("#count-nodes")).to_have_text("47", timeout=20000)
    expect(page.locator("#count-links")).to_have_text("46", timeout=20000)
    expect(page.locator("#count-zones")).to_have_text("15", timeout=20000)
    assert page.locator("#topology [data-node-id]").count() >= 47
    page.screenshot(path=str(output / "packaged-approved-yadilab.png"), full_page=True)
    with page.expect_response("**/api/projects/save", timeout=20000) as saved_response:
        page.locator("#save-project").click()
    assert saved_response.value.status == 200
    saved = saved_response.value.json()
    assert saved["document"]["schemaVersion"] == 3
    assert len(saved["document"]["elements"]) == 47
    assert len(saved["document"]["relations"]) == 46
    assert all(r["kind"] == "documentation.connection" for r in saved["document"]["relations"])
    assert not saved["document"]["facts"]
    _assert_documentation_projection(saved["document"], documentation_source["buffer"])
    page.locator("#new-project").click()
    expect(page.locator("#count-nodes")).to_have_text("0")
    saved_projects = page.locator("#saved-projects")
    if not saved_projects.is_visible():
        page.locator(".left-panel details").nth(1).locator("summary").click()
    expect(saved_projects).to_be_visible(timeout=12000)
    saved_projects.select_option(saved["id"])
    page.locator("#open-project").click()
    expect(page.locator("#count-nodes")).to_have_text("47", timeout=12000)
    _, persisted_documentation = product_request(
        page, origin, access_key, "GET", "/api/projects/" + saved["id"])
    assert persisted_documentation["document"] == saved["document"]
    _assert_documentation_projection(
        persisted_documentation["document"], documentation_source["buffer"])

    # A *distinct authored executable v3 source*, not the documentation graph,
    # goes through the real packaged AppState -> EngineIR -> compiled INET runner.
    executable = typed_traffic_document()
    accepted_response, accepted = product_request(
        page, origin, access_key, "POST", "/api/runs", {"document": executable})
    assert accepted_response.status == 202
    run_id = accepted["id"]
    finished = await_product_run(page, origin, access_key, run_id, {"ENGINE_TESTED"})
    assert finished["evaluationMode"] == "CUSTOM_RUN"
    observed = retrieve_native_evidence(page, origin, access_key, run_id, output)
    assert observed["matchingSamples"] > 0
    return run_id, observed["manifestSha256"]


def imported_icmp_expectations(
    reachable: bool, topology: str = "routed-ethernet",
) -> dict:
    if topology in {"ethernet-ppp", "ppp-direct"}:
        rows = [
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "Pings sent", "operator": ">=", "value": 1},
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "pingTxSeq:count", "operator": ">=", "value": 1},
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "pingRxSeq:count", "operator": ">" if reachable else "=",
             "value": 0},
            {"moduleId": "host-a", "moduleSuffix": "app[0]",
             "scalar": "ping loss rate (%)", "operator": "=",
             "value": 0 if reachable else 100},
        ]
        if topology in {"ethernet-ppp", "ppp-direct"} and not reachable:
            rows.append({
                "moduleId": "host-a", "moduleSuffix": "ipv4.ip",
                "scalar": "packetDropNoRouteFound:count", "operator": ">",
                "value": 0,
            })
        return {"schemaVersion": 1, "assertions": rows}
    if topology != "routed-ethernet":
        raise ValueError("unsupported independent ICMP topology oracle")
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


def imported_icmp_destination(reachable: bool, topology: str) -> str:
    if topology == "ppp-direct":
        return "10.77.2.2" if reachable else "10.77.3.2"
    return {
        "routed-ethernet": "192.168.2.2",
        "ethernet-ppp": "10.77.2.2",
    }[topology]


def tabular_import_flow(page, origin: str, access_key: str, output: Path,
                        *, reachable: bool) -> tuple[str, str]:
    """Backend API regression for reviewed v3 tabular source; UI parity is separate."""
    output.mkdir(parents=True, exist_ok=True)
    expected = imported_icmp_expectations(reachable)
    (output / "reviewed-expectations.json").write_text(
        json.dumps(expected, indent=2), encoding="utf-8")
    source, raw_files = _write_tabular_sources(output / "source-files",
                                               reachable=reachable)
    hashes = {name: hashlib.sha256(value).hexdigest() for name, value in raw_files.items()}
    (output / "source-sha256.json").write_text(
        json.dumps({"sha256": hashes}, indent=2) + "\n", encoding="utf-8")
    uploads = [{"fileName": name,
                "contentBase64": base64.b64encode(raw).decode("ascii")}
               for name, raw in raw_files.items()]
    _, inspection = product_request(page, origin, access_key, "POST",
                                    "/api/import/inspect", {"files": uploads})
    inspected = {item["fileName"]: item for item in inspection["files"]}
    assert set(inspected) == set(raw_files)

    # The initial candidate is an EMPTY canonical v3 source with its own
    # identity. All elements, links and facts must originate in the reviewed
    # source cells; no NED/INI defaults or physical links are manufactured.
    document = {
        "schemaVersion": 3, "id": "package-v3-import-" +
             ("reachable" if reachable else "unreachable"),
        "revision": 0, "elements": [], "relations": [], "facts": [],
        "simulation": {"simTimeLimit": "10s", "seed": 1},
        "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
    }
    receipts = []
    names = ("elements.csv", "relations.xlsx", "facts.ods")
    targets = ("elements", "relations", "facts")
    fields = {
        "elements": ("id", "kind", "properties", "parentId"),
        "relations": ("id", "kind", "sourceId", "targetId", "properties"),
        "facts": ("id", "kind", "kindVersion", "ownerId", "data", "references"),
    }
    for target, selected in zip(targets, names):
        chosen = inspected[selected]["tables"][0]
        headers = chosen["headers"]
        assert all(field in headers for field in fields[target]), (target, headers)
        mapping = {"fileName": selected, "tableIndex": 0,
                   "target": target,
                   "columns": {f: headers.index(f) for f in fields[target]}}
        table_decisions = [
            {"fileName": name, "tableIndex": index, "action": "exclude"}
            for name in names
            for index in range(len(inspected[name]["tables"]))
            if (name, index) != (selected, 0)
        ]
        column_decisions = [
            {"fileName": selected, "tableIndex": 0, "columnIndex": index,
             "action": "exclude"}
            for index, name in enumerate(headers)
            if name not in fields[target]
        ]
        payload = {"document": document, "files": uploads,
                   "mappings": [mapping], "tableDecisions": table_decisions,
                   "columnDecisions": column_decisions}
        _, result = product_request(page, origin, access_key, "POST",
                                    "/api/import/apply", payload)
        receipt = result["receipt"]
        assert len(receipt["excludedTables"]) == 3, receipt
        if target == "relations":
            assert len(receipt["excludedColumns"]) == 1
            assert receipt["excludedColumns"][0]["header"] == "analystComment"
        assert len(receipt["sourceFiles"]) == 3
        receipts.append(receipt)
        document = result["document"]

    # Explicitly copy authored execution settings from the source fixture:
    # these were never present in the three tabular inputs.
    document["simulation"] = source["simulation"]
    document["inetOverrides"] = source["inetOverrides"]
    if "migrationMetadata" in source:
        raise AssertionError("source import must not propagate historical migration metadata")
    _, valid = product_request(page, origin, access_key, "POST",
                               "/api/projects/validate",
                               {"project": {"document": document, "viewLayout": {}}})
    document = valid["document"]
    assert {item["id"] for item in document["elements"]} == {
        item["id"] for item in source["elements"]
    }
    assert {item["id"] for item in document["relations"]} == {
        item["id"] for item in source["relations"]
    }
    assert {item["id"] for item in document["facts"]} == {
        item["id"] for item in source["facts"]
    }
    _, saved = product_request(page, origin, access_key, "POST",
                               "/api/projects/save",
                               {"name": "P1 v3 tabulär native import",
                                "document": document, "viewLayout": {}})
    project_id = saved["id"]
    _, reopened = product_request(page, origin, access_key, "GET",
                                  "/api/projects/" + project_id)
    assert reopened["document"] == saved["document"]
    assert len(reopened["document"]["provenance"]["imports"]) == 3
    expected_raw = {
        "elements": source["elements"], "relations": source["relations"],
        "facts": source["facts"],
    }
    for target in targets:
        def omit_origin(items):
            return [{key: value for key, value in item.items()
                     if key != "sourceIdentity"} for item in items]
        assert omit_origin(reopened["document"][target]) == omit_origin(expected_raw[target])
    request = {"document": reopened["document"], "expectations": expected}
    accepted_response, accepted = product_request(
        page, origin, access_key, "POST", "/api/runs", request)
    assert accepted_response.status == 202
    run_id = accepted["id"]
    finished = await_product_run(page, origin, access_key, run_id,
                                 {"CUSTOM_ASSERTIONS_PASSED"})
    assert finished["evaluationMode"] == "CUSTOM_RUN"
    observed = retrieve_native_evidence(page, origin, access_key, run_id, output)
    assert observed["manifestSha256"] and observed["runId"] == run_id

    # Collect two independently fetched archives and compare every raw
    # member digest. No fabricated report can satisfy the verifier.
    def fetch_archive(_):
        # Playwright's synchronous request context is not cross-thread safe.
        # Use independent authenticated HTTP clients for concurrent exports.
        request = urllib.request.Request(
            origin + "/api/runs/" + run_id + "/evidence",
            headers={"X-Sim-Access-Key": access_key}, method="GET")
        with urllib.request.urlopen(request, timeout=40) as response:
            assert response.status == 200
            return response.read()
    with ThreadPoolExecutor(max_workers=2) as pool:
        repeated = list(pool.map(fetch_archive, range(2)))
    def digests(raw):
        with tarfile.open(fileobj=BytesIO(raw), mode="r:gz") as archive:
            return {member.name: hashlib.sha256(archive.extractfile(member).read()).hexdigest()
                    for member in archive.getmembers() if member.isfile()}
    primary = (output / "browser-run-evidence.tar.gz").read_bytes()
    for i, raw in enumerate(repeated, 1):
        (output / f"repeated-evidence-export-{i}.tar.gz").write_bytes(raw)
        assert digests(raw) == digests(primary)
    (output / "acceptance-receipt.json").write_text(json.dumps({
        "projectId": project_id, "documentId": document["id"],
        "runId": run_id, "manifestSha256": observed["manifestSha256"],
        "sourceFileSha256": hashes,
        "reopenedDocument": reopened["document"],
        "simultaneousRepeatedExports": 2,
        "importReceipts": receipts,
    }, indent=2) + "\n", encoding="utf-8")
    return run_id, observed["manifestSha256"]



def _mapping_view_specs(profile: str) -> list[dict]:
    fields = {
        # Preserve interface ownership through an explicit MappingView. The
        # importer treats parentId as optional, so rely on neither a default
        # nor an incidental column auto-selection for executable topology.
        "elements": ("id", "kind", "properties", "parentId"),
        "relations": ("id", "kind", "sourceId", "targetId", "properties"),
        "facts": ("id", "kind", "kindVersion", "ownerId", "data", "references"),
    }
    source = {
        "mixed": (
            ("elements", "elements.csv", "elements.csv", 0),
            ("relations", "relations.xlsx", "Links", 0),
            ("facts", "facts.ods", "Facts", 0),
        ),
        "csv": (
            ("elements", "elements.csv", "elements.csv", 0),
            ("relations", "relations.csv", "relations.csv", 0),
            ("facts", "facts.csv", "facts.csv", 0),
        ),
        "xlsx": (
            ("elements", "network.xlsx", "Elements", 0),
            ("relations", "network.xlsx", "Links", 1),
            ("facts", "network.xlsx", "Facts", 2),
        ),
        "ods": (
            ("elements", "network.ods", "Elements", 0),
            ("relations", "network.ods", "Links", 1),
            ("facts", "network.ods", "Facts", 2),
        ),
        "mixed-reversed": (
            ("elements", "elements.xlsx", "Elements", 0),
            ("relations", "relations.ods", "Links", 0),
            ("facts", "facts.csv", "facts.csv", 0),
        ),
    }
    if profile not in source:
        raise ValueError("unsupported MappingView format profile")
    return [
        {"target": target, "fileName": filename, "tableName": table_name,
         "tableIndex": table_index, "fields": fields[target]}
        for target, filename, table_name, table_index in source[profile]
    ]


def mapping_view_import_flow(page, origin: str, access_key: str, output: Path,
                             *, reachable: bool, profile: str = "mixed",
                             topology: str = "routed-ethernet") -> tuple[str, str]:
    """Full packaged YadiLab MappingView -> Save/Open -> native run -> raw export."""
    output.mkdir(parents=True, exist_ok=True)
    source, raw_files = _write_tabular_sources(output / "source-files",
                                               reachable=reachable, profile=profile,
                                               topology=topology)
    paths = [output / "source-files" / name for name in raw_files]
    hashes = {name: hashlib.sha256(raw).hexdigest()
              for name, raw in raw_files.items()}
    oracle = imported_icmp_expectations(reachable, topology)
    (output / "independent-raw-expectations.json").write_text(
        json.dumps(oracle, indent=2) + "\n", encoding="utf-8")
    (output / "source-sha256.json").write_text(
        json.dumps({"sha256": hashes}, indent=2) + "\n", encoding="utf-8")

    page.locator("#new-project").click()
    expect(page.locator("#count-nodes")).to_have_text("0", timeout=20000)

    def inspect_sources():
        if not page.locator("#external-dialog").is_visible():
            page.locator("#external-import").click()
        page.locator("#external-files").set_input_files([str(path) for path in paths])
        expect(page.locator("#external-inspect-files")).to_be_enabled(timeout=12000)
        page.locator("#external-inspect-files").click()
        expect(page.locator("#external-add-view")).to_be_enabled(timeout=30000)
        expect(page.locator("#external-coverage-list")).to_contain_text(
            "Notes", timeout=30000)

    def configure_views():
        selections = []
        for spec in _mapping_view_specs(profile):
            page.locator("#external-add-view").click()
            box = page.locator(".sim-mapping-view").last
            selects = box.locator("select")
            source_select = selects.nth(0)
            options = source_select.locator("option").all()
            selected_value = None
            wanted = spec["fileName"] + " · " + spec["tableName"]
            for option in options:
                if option.inner_text().strip() == wanted:
                    selected_value = option.get_attribute("value")
                    break
            assert selected_value is not None, (wanted, [
                option.inner_text().strip() for option in options])
            source_select.select_option(selected_value)
            selects.nth(1).select_option(spec["target"])
            for field in spec["fields"]:
                expect(box.locator('select[data-map="' + field + '"]')).not_to_have_value(
                    "", timeout=10000)
            mapped_columns = set()
            for selector in box.locator("select[data-map]").all():
                value = selector.input_value()
                if value.isdigit():
                    mapped_columns.add(int(value))
            selections.append({
                "target": spec["target"], "fileName": spec["fileName"],
                "tableIndex": spec["tableIndex"],
                "mappedColumns": mapped_columns,
            })
        return selections

    def review_coverage_and_build(selections):
        plan_button = page.locator("#external-plan-button")
        expect(plan_button).to_be_disabled()
        first = selections[0]
        mapped_table_exclusion = page.locator(
            '#external-coverage-list input[data-exclude-table]'
            '[data-file-name="' + first["fileName"] + '"]'
            '[data-table-index="' + str(first["tableIndex"]) + '"]')
        mapped_table_exclusion.check()
        expect(plan_button).to_be_disabled()
        mapped_table_exclusion.uncheck()
        first_column = min(first["mappedColumns"])
        mapped_column_exclusion = page.locator(
            '#external-coverage-list input[data-exclude-column]'
            '[data-file-name="' + first["fileName"] + '"]'
            '[data-table-index="' + str(first["tableIndex"]) + '"]'
            '[data-column-index="' + str(first_column) + '"]')
        mapped_column_exclusion.check()
        expect(plan_button).to_be_disabled()
        mapped_column_exclusion.uncheck()
        expect(plan_button).to_be_disabled()

        selected_tables = {
            (item["fileName"], item["tableIndex"]): item
            for item in selections
        }
        for checkbox in page.locator(
                '#external-coverage-list input[data-exclude-table]').all():
            key = (checkbox.get_attribute("data-file-name"),
                   int(checkbox.get_attribute("data-table-index")))
            if key not in selected_tables:
                checkbox.check()
        for checkbox in page.locator(
                '#external-coverage-list input[data-exclude-column]').all():
            key = (checkbox.get_attribute("data-file-name"),
                   int(checkbox.get_attribute("data-table-index")))
            column_index = int(checkbox.get_attribute("data-column-index"))
            selected = selected_tables.get(key)
            if selected and column_index not in selected["mappedColumns"]:
                checkbox.check()
        expect(plan_button).to_be_enabled()
        with page.expect_response(
                lambda response: response.url.endswith("/api/import/apply")
                and response.request.method == "POST", timeout=30000) as response:
            plan_button.click()
        result = response.value
        assert result.status == 200, result.text()[:400]
        candidate = result.json()
        receipt = candidate["receipt"]
        assert candidate["engineCompilable"] is True, candidate
        assert len(receipt["sourceFiles"]) == len(raw_files), receipt
        excluded_table, = receipt["excludedTables"]
        assert excluded_table["table"].lower().startswith("notes")
        assert excluded_table["decision"] == "EXCLUDED_BY_USER"
        excluded_column, = receipt["excludedColumns"]
        assert excluded_column["header"] == "analystComment"
        assert excluded_column["decision"] == "EXCLUDED_BY_USER"
        plan_text = page.locator("#external-plan-result").inner_text()
        assert "excludedTables" in plan_text and "excludedColumns" in plan_text
        assert "analystComment" in plan_text and "Notes" in plan_text
        expect(page.locator("#external-candidate-button")).to_be_enabled()
        return candidate

    inspect_sources()
    first_selections = configure_views()
    first_candidate = review_coverage_and_build(first_selections)
    assert first_candidate["document"]["facts"]
    # A close/reopen boundary discards the candidate and every old table binding.
    page.locator("#external-close").click()
    expect(page.locator("#external-dialog")).to_be_hidden(timeout=12000)
    page.locator("#external-import").click()
    expect(page.locator("#external-candidate-button")).to_be_disabled()
    expect(page.locator("#external-views .sim-mapping-view")).to_have_count(0)
    expect(page.locator("#external-coverage-list input")).to_have_count(0)
    expect(page.locator("#external-plan-button")).to_be_disabled()
    inspect_sources()
    selections = configure_views()
    candidate = review_coverage_and_build(selections)
    receipt = candidate["receipt"]

    page.locator("#external-candidate-button").click()
    page.locator("#external-warning").check()
    page.locator("#external-apply").click()
    expect(page.locator("#external-dialog")).to_be_hidden(timeout=20000)
    candidate_document = candidate["document"]
    def without_source_identity(items):
        return [{key: value for key, value in item.items()
                 if key != "sourceIdentity"} for item in items]
    for target in ("elements", "relations", "facts"):
        assert without_source_identity(candidate_document[target]) == source[target]
    assert candidate_document["schemaVersion"] == 3
    assert len(candidate_document["provenance"]["imports"]) == 1
    assert candidate_document["provenance"]["imports"][0] == receipt

    with page.expect_response("**/api/projects/save", timeout=20000) as saved_response:
        page.locator("#save-project").click()
    assert saved_response.value.status == 200
    saved = saved_response.value.json()
    project_id = saved["id"]
    saved_projects = page.locator("#saved-projects")
    expect(saved_projects.locator(f'option[value="{project_id}"]')).to_have_count(
        1, timeout=20000)
    page.locator("#new-project").click()
    expect(page.locator("#count-nodes")).to_have_text("0", timeout=20000)
    if not saved_projects.is_visible():
        page.locator(".left-panel details").nth(1).locator("summary").click()
    saved_projects.select_option(project_id)
    page.locator("#open-project").click()
    expect(page.locator("#save-indicator")).to_contain_text(
        "Sparat v3-projekt öppnat.", timeout=20000)
    _, reopened = product_request(page, origin, access_key, "GET",
                                  "/api/projects/" + project_id)
    document = reopened["document"]
    assert document == saved["document"]
    assert document["schemaVersion"] == 3
    assert len(document["provenance"]["imports"]) == 1
    assert document["provenance"]["imports"][0] == receipt
    for target in ("elements", "relations", "facts"):
        assert document[target] == saved["document"][target]
        assert without_source_identity(document[target]) == source[target]
    for entry in receipt["sourceFiles"]:
        assert hashes[entry["fileName"]] == entry["sha256"]
        assert hashlib.sha256(
            (output / "source-files" / entry["fileName"]).read_bytes()
        ).hexdigest() == entry["sha256"]

    if not page.locator("#native-run-panel").is_visible():
        page.locator("#native-run-open").click()
    expect(page.locator("#native-run-panel")).to_be_visible(timeout=12000)
    expectations_input = page.locator("#native-run-expectations")
    expect(expectations_input).to_be_visible(timeout=10000)
    expectations_input.fill(json.dumps(oracle, sort_keys=True))
    with page.expect_response(
            lambda response: response.url.rstrip("/").endswith("/api/runs")
            and response.request.method == "POST", timeout=30000) as run_response:
        page.locator("#native-run-start").click()
    accepted = run_response.value.json()
    assert run_response.value.status == 202 and accepted["status"] == "QUEUED", accepted
    completed = await_product_run(
        page, origin, access_key, accepted["id"],
        {"CUSTOM_ASSERTIONS_PASSED"}, timeout=180)
    expect(page.locator("#native-run-observations")).to_be_enabled(timeout=20000)
    detail = json.loads(page.locator("#native-run-detail").inner_text())
    assert detail["id"] == accepted["id"] and detail["status"] == "CUSTOM_ASSERTIONS_PASSED", detail
    assert completed["status"] == detail["status"], (completed, detail)
    expect(page.locator("#native-run-evidence")).to_be_enabled()
    page.locator("#native-run-observations").click()
    expect(page.locator("#native-run-observed")).to_contain_text(
        "manifestSha256", timeout=30000)
    observations = json.loads(page.locator("#native-run-observed").inner_text())
    assert observations["runId"] == accepted["id"]
    assert re.fullmatch(r"[a-f0-9]{64}", observations["manifestSha256"])
    with page.expect_download(timeout=30000) as download_info:
        page.locator("#native-run-evidence").click()
    assert download_info.value.suggested_filename == (
        "sim-native-evidence-" + accepted["id"] + ".tar.gz")
    download_info.value.save_as(str(output / "browser-run-evidence.tar.gz"))
    with tarfile.open(output / "browser-run-evidence.tar.gz", "r:gz") as archive:
        manifest_members = [member for member in archive.getmembers()
                            if member.isfile() and member.name.endswith("/manifest.json")]
        assert len(manifest_members) == 1, [member.name for member in manifest_members]
        manifest_raw = archive.extractfile(manifest_members[0]).read()
        manifest_hash = hashlib.sha256(manifest_raw).hexdigest()
        assert manifest_hash == observations["manifestSha256"]
    (output / "browser-observations.json").write_text(
        json.dumps(observations, indent=2) + "\n", encoding="utf-8")
    (output / "acceptance-receipt.json").write_text(json.dumps({
        "projectId": project_id, "documentId": document["id"],
        "runId": accepted["id"], "manifestSha256": manifest_hash,
        "formatProfile": profile, "topology": topology,
        "sourceFileSha256": hashes, "reopenedDocument": document,
        "importReceipt": receipt, "expectations": oracle,
        "expectedAssertionCount": len(oracle["assertions"]),
        "reachable": reachable,
        "nativePath": "YadiLab MappingView, Save/Open, native workbench UI",
    }, indent=2) + "\n", encoding="utf-8")
    # A new document must clear the prior run's explicit behavior rubric.
    expectations_input.fill(json.dumps(oracle, sort_keys=True))
    # browser_flow installs the sole dialog handler for this page; a second
    # accept() handler would race it and emit a Playwright callback error.
    page.locator("#new-project").click()
    expect(expectations_input).to_have_value("", timeout=12000)
    expect(page.locator("#count-nodes")).to_have_text("0", timeout=12000)
    return accepted["id"], manifest_hash


def live_browser_flow(page, origin: str, access_key: str,
                      output: Path) -> tuple[str, str]:
    """Real native pause/step/inspect/resume through authenticated product API."""
    from tools.typed_v3_icmp_fixture import typed_traffic_document

    output.mkdir(parents=True, exist_ok=True)
    document = typed_traffic_document()
    accepted_response, accepted = product_request(page, origin, access_key,
        "POST", "/api/runs", {"document": document, "interactive": True})
    assert accepted_response.status == 202
    run_id, token = accepted["id"], accepted["controlToken"]
    deadline = time.monotonic() + 95
    while time.monotonic() < deadline:
        _, snapshot = product_request(page, origin, access_key, "GET",
                                      "/api/runs/" + run_id + "/live")
        if snapshot["state"] == "PAUSED" and not snapshot["pending"]:
            break
        if snapshot["state"] in {"FAILED", "CANCELLED"}:
            raise AssertionError(f"native live control not available: {snapshot}")
        time.sleep(0.15)
    else:
        raise AssertionError("real live native run did not pause before first event")
    assert snapshot["networkInspection"] in {"OBSERVED", "UNSUPPORTED"}
    assert "step" in snapshot["commands"], snapshot
    for verb in ("step", "inspect"):
        sequence = snapshot["observation"]["sequence"]
        _, receipt = product_request(page, origin, access_key, "POST",
            "/api/runs/" + run_id + "/live",
            {"command": verb, "sequence": sequence, "controlToken": token})
        assert receipt["acceptedSequence"] == sequence + 1
        until = time.monotonic() + 40
        while time.monotonic() < until:
            _, snapshot = product_request(page, origin, access_key, "GET",
                                          "/api/runs/" + run_id + "/live")
            if snapshot["state"] == "PAUSED" and not snapshot["pending"] and (
                    snapshot["observation"]["sequence"] == sequence + 1):
                break
            time.sleep(0.12)
        else:
            raise AssertionError(f"native {verb} was not observed: {snapshot}")
    assert "resume" in snapshot["commands"]
    _, receipt = product_request(page, origin, access_key, "POST",
        "/api/runs/" + run_id + "/live",
        {"command": "resume", "sequence": snapshot["observation"]["sequence"],
         "controlToken": token})
    assert receipt["acceptedSequence"] >= 3
    await_product_run(page, origin, access_key, run_id, {"ENGINE_TESTED"})
    observed = retrieve_native_evidence(page, origin, access_key, run_id, output)
    return run_id, observed["manifestSha256"]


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
            "wrong run ID": {**evidence, "runId": (
                "0" * 32 if evidence.get("runId") != "0" * 32 else "1" * 32)},
        }.items():
            manifest.write_text(json.dumps(altered))
            result = verify()
            assert result.returncode != 0, case
            rejected[case] = result.stderr.strip()
    finally:
        scalar_path.write_bytes(raw)
        manifest.write_bytes(original_manifest)
    (output / "rejected-replay-mutations.json").write_text(json.dumps(rejected, indent=2))


def _assert_mapping_view_ipv4_config(root: Path, evidence: dict,
                                         reachable: bool) -> None:
    """Check the exact INET XML config embedded in the engine's raw INI."""
    relative = "omnetpp.ini"
    raw = (root / relative).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == evidence["rawFilesSha256"][relative]
    lines = raw.decode("utf-8", errors="strict").splitlines()
    settings = [line.partition("=")[2].strip() for line in lines
                if line.partition("=")[0].strip() == "*.cfgConfigurator.config"]
    assert len(settings) == 1, settings
    match = re.fullmatch(r'xml\("(<config>.*</config>)"\)', settings[0], re.DOTALL)
    assert match, settings[0]
    config_xml = match.group(1).replace(chr(92) + '"', '"')
    config = ElementTree.fromstring(config_xml)
    addresses = config.findall(
        "./interface[@hosts='HHostb'][@names='eth0'][@address='192.168.2.2']"
        "[@netmask='255.255.255.0']"
    )
    assert len(addresses) == 1, addresses
    routes = config.findall(
        "./route[@hosts='RRoutera'][@destination='192.168.2.0']"
    )
    if reachable:
        route, = routes
        assert (route.get("netmask"), route.get("gateway"), route.get("interface")) == (
            "255.255.255.0", "192.168.60.2", "eth1"
        )
    else:
        assert not routes, routes


def _assert_imported_ipv4_route_snapshot(root: Path, evidence: dict,
                                           source: dict, reachable: bool,
                                           topology: str = "routed-ethernet") -> dict:
    """Verify actual INET route-table rows and preserve its change-event log."""
    route_profiles = {
        "routed-ethernet": {
            "ownerId": "router-a", "configuratorId": "configurator",
            "destination": "192.168.2.0", "prefix": "192.168.2.0/24",
            "netmask": "255.255.255.0", "nextHop": "192.168.60.2",
            "outgoingInterface": "eth1",
        },
        "ethernet-ppp": {
            "ownerId": "host-a", "configuratorId": "ip-config",
            "destination": "10.77.2.0", "prefix": "10.77.2.0/24",
            "netmask": "255.255.255.0", "nextHop": "10.77.1.1",
            "outgoingInterface": "eth0",
        },
    }
    spec = route_profiles[topology]
    recorder, = [item for item in source["elements"]
                 if item.get("id") == "routing-recorder"]
    assert recorder["kind"] == "network.module"
    assert recorder["properties"]["binding"]["nedType"] == (
        "inet.networklayer.ipv4.RoutingTableRecorder")
    owner, = [item for item in source["elements"]
              if item.get("id") == spec["ownerId"]
              and item.get("kind") == "network.device"]
    owner_binding = owner["properties"]["binding"]
    owner_module = owner_binding.get("nedName") or (
        "m_" + hashlib.sha256(spec["ownerId"].encode()).hexdigest()[:12]
    )
    configurator, = [item for item in source["elements"]
                     if item.get("id") == spec["configuratorId"]]
    assert configurator["properties"]["binding"]["parameters"]["dumpRoutes"] is True
    route_names = [name for name in evidence["rawFilesSha256"] if name.endswith(".rt")]
    assert len(route_names) == 1, route_names
    route_name, = route_names
    route_raw = (root / route_name).read_bytes()
    route_digest = hashlib.sha256(route_raw).hexdigest()
    assert route_digest == evidence["rawFilesSha256"][route_name]

    ned_names = [name for name in evidence["rawFilesSha256"] if name.endswith(".ned")]
    assert len(ned_names) == 1, ned_names
    ned_name, = ned_names
    ned_raw = (root / ned_name).read_bytes()
    assert hashlib.sha256(ned_raw).hexdigest() == evidence["nedSha256"]
    assert b"inet.networklayer.ipv4.RoutingTableRecorder" in ned_raw

    ini_raw = (root / "omnetpp.ini").read_bytes()
    assert hashlib.sha256(ini_raw).hexdigest() == evidence["iniSha256"]
    assert b"cmdenv-express-mode = false" in ini_raw

    log_raw = (root / "run.log").read_bytes()
    log_digest = hashlib.sha256(log_raw).hexdigest()
    assert log_digest == evidence["rawFilesSha256"]["run.log"]
    log_lines = log_raw.decode("utf-8", errors="strict").splitlines()
    assert any("Printing routes of" in line for line in log_lines), (
        "INET did not emit its configured route-table snapshot")

    # INET 4.7.0's Ipv4NetworkConfigurator::dumpRoutes() calls the real
    # IIpv4RoutingTable::printRoutingTable() after configuration and before
    # event processing. The Node heading is the table-owning network module.
    route_sections: dict[str, list[str]] = {}
    current_owner = None
    for line in log_lines:
        node = re.search(r"\bNode\s+([^\s]+)", line)
        if node:
            current_owner = node.group(1)
            route_sections[current_owner] = []
        elif current_owner is not None:
            route_sections[current_owner].append(line)
    owner_paths = [owner for owner in route_sections
                   if owner.endswith("." + owner_module)]
    assert len(owner_paths) == 1, owner_paths
    owner_path, = owner_paths
    owner_lines = route_sections[owner_path]
    assert any("-- Routing table --" in line for line in owner_lines), owner_lines

    installed_routes = []
    for line_number, line in enumerate(owner_lines, 1):
        fields = line.split()
        for index, token in enumerate(fields):
            if token != spec["destination"]:
                continue
            assert len(fields) >= index + 6, (line_number, line)
            netmask, next_hop, outgoing, interface_address, metric = fields[index + 1:index + 6]
            assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", netmask), line
            assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", next_hop), line
            assert re.fullmatch(r"[A-Za-z0-9_.:-]+", outgoing), line
            assert re.fullmatch(r"\([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\)", interface_address), line
            assert metric.isdigit(), line
            installed_routes.append({
                "destination": token, "netmask": netmask, "prefixLength": 24,
                "nextHop": next_hop, "outgoingInterface": outgoing,
                "interfaceAddress": interface_address[1:-1],
                "metric": int(metric), "tableLine": line_number,
            })

    expected_route = {
        "destination": spec["destination"], "netmask": spec["netmask"],
        "prefixLength": 24, "nextHop": spec["nextHop"],
        "outgoingInterface": spec["outgoingInterface"],
    }
    if reachable:
        assert len(installed_routes) == 1, installed_routes
        assert {key: installed_routes[0][key] for key in expected_route} == expected_route, (
            owner_path, installed_routes)
    else:
        assert not installed_routes, installed_routes

    # RoutingTableRecorder is a change log, not an initial-state snapshot: its
    # INITSTAGE_NETWORK_LAYER hook runs after static routing initialization.
    # Keep any target-route change events as raw evidence but do not infer the
    # configured route's initial state from the absence of a +R record.
    route_events = []
    for line_number, line in enumerate(route_raw.decode("utf-8", errors="strict").splitlines(), 1):
        fields = line.split()
        if len(fields) < 8 or fields[0] not in {"+R", "-R", "*R"}:
            continue
        if (not fields[3].endswith("." + owner_module)
                or fields[5] != spec["prefix"]):
            continue
        route_events.append({
            "timeSeconds": str(Decimal(fields[2].removesuffix("s"))),
            "operation": fields[0], "ownerPath": fields[3],
            "destinationPrefix": fields[5], "nextHop": fields[6],
            "outgoingInterface": fields[7], "line": line_number,
        })

    return {
        "schemaVersion": 1, "runId": evidence["runId"],
        "commitSha": evidence["commitSha"],
        "documentRevision": evidence["documentRevision"],
        "topology": topology,
        "snapshotSource": "INET Ipv4NetworkConfigurator.dumpRoutes / IIpv4RoutingTable.printRoutingTable",
        "snapshotStage": "post-configuration, pre-simulation event processing",
        "snapshotOwnerPath": owner_path, "runLogSha256": log_digest,
        "installedRoute": installed_routes[0] if installed_routes else None,
        "expectedRoutePresent": reachable,
        "routeChangeLog": {
            "path": route_name, "sha256": route_digest,
            "targetRouteEvents": route_events,
            "semantics": "native change events only; not an initial-state snapshot",
        },
    }


def _assert_independent_imported_icmp(root: Path, evidence: dict, source: dict,
                                      reachable: bool,
                                      topology: str = "routed-ethernet") -> None:
    """Check manifest-bound raw native scalars against the independent behavior oracle."""
    scalar_relatives = [name for name in evidence["rawFilesSha256"]
                        if name.endswith(".sca")]
    ned_relatives = [name for name in evidence["rawFilesSha256"]
                     if name.endswith(".ned")]
    assert len(scalar_relatives) == 1, scalar_relatives
    assert len(ned_relatives) == 1, ned_relatives
    scalar_relative, = scalar_relatives
    ned_relative, = ned_relatives
    scalar_path = root / scalar_relative
    scalar_raw = scalar_path.read_bytes()
    assert hashlib.sha256(scalar_raw).hexdigest() == evidence["rawFilesSha256"][scalar_relative]
    ned_raw = (root / ned_relative).read_bytes()
    assert hashlib.sha256(ned_raw).hexdigest() == evidence["rawFilesSha256"][ned_relative]
    network_name = Path(ned_relative).stem
    modules = {}
    for identity in ("host-a", "host-b"):
        element, = [item for item in source["elements"]
                    if item.get("id") == identity and item.get("kind") == "network.device"]
        binding = element["properties"]["binding"]
        modules[identity] = binding.get("nedName") or (
            "m_" + hashlib.sha256(identity.encode()).hexdigest()[:12]
        )
    records = []
    for line_number, line in enumerate(
            scalar_raw.decode("utf-8", errors="strict").splitlines(), 1):
        if line.startswith("scalar "):
            fields = shlex.split(line, posix=True)
            assert len(fields) == 4, (scalar_path, line_number, line)
            records.append({"module": fields[1], "name": fields[2],
                            "value": float(fields[3])})
    for assertion in imported_icmp_expectations(reachable, topology)["assertions"]:
        module_id = assertion["moduleId"]
        expected_module = (network_name + "." + modules[module_id] + "." +
                           assertion["moduleSuffix"])
        matches = [record for record in records
                   if record["module"] == expected_module and
                   record["name"] == assertion["scalar"]]
        assert len(matches) == 1, (assertion, matches)
        actual = matches[0]["value"]
        operator = assertion["operator"]
        if operator == "=":
            passed = actual == assertion["value"]
        elif operator == ">":
            passed = actual > assertion["value"]
        elif operator == ">=":
            passed = actual >= assertion["value"]
        else:
            raise AssertionError("unsupported independent scalar operator: " + operator)
        assert passed, (assertion, matches[0])

    destination = imported_icmp_destination(reachable, topology)
    traffic = [item for item in source["facts"]
               if item.get("id") == "probe-1" and item.get("ownerId") == "host-a"]
    probe, = traffic
    assert (probe["kind"], probe["data"].get("destinationAddress"),
            probe["references"]) == (
        "network.traffic.icmp", destination,
        [{"role": "destination", "targetId": "host-b"}],
    )

    routes = [item for item in source.get("facts", [])
              if item["kind"] == "network.ipv4.static-route"]
    route_profiles = {
        "routed-ethernet": (
            "router-a-right-net", "router-a",
            {"destination": "192.168.2.0/24", "nextHop": "192.168.60.2"},
            [{"role": "outgoing-interface", "targetId": "if-router-a-eth1"}],
        ),
        "ethernet-ppp": (
            "route-host-a", "host-a",
            {"destination": "10.77.2.0/24", "nextHop": "10.77.1.1"},
            [{"role": "outgoing-interface", "targetId": "host-a-eth"}],
        ),
    }
    if topology in route_profiles:
        route_id, owner, data, references = route_profiles[topology]
        matching = [item for item in routes if item.get("id") == route_id]
        if reachable:
            route, = matching
            assert (route["kind"], route["ownerId"], route["data"],
                    route["references"]) == (
                "network.ipv4.static-route", owner, data, references,
            )
        else:
            assert not matching, matching
    elif topology == "ppp-direct":
        assert not routes, routes
        address, = [item for item in source["facts"]
                    if item.get("id") == "ip-host-b"]
        assert address["data"] == {
            "address": "10.77.2.2" if reachable else "10.77.3.2",
            "prefixLength": 24,
        }
        physical = [item for item in source["relations"]
                    if item.get("id") == "ppp-cable"]
        assert len(physical) == 1, physical
    else:
        raise AssertionError("unsupported imported native topology: " + topology)


def _assert_mapping_view_pair(positive_output: Path, negative_output: Path) -> None:
    """Require each negative import to differ by its one authored control."""
    positive = json.loads((positive_output / "acceptance-receipt.json").read_bytes())
    negative = json.loads((negative_output / "acceptance-receipt.json").read_bytes())
    assert positive["reachable"] is True and negative["reachable"] is False
    assert positive["formatProfile"] == negative["formatProfile"]
    assert positive["topology"] == negative["topology"]
    profile, topology = positive["formatProfile"], positive["topology"]
    positive_doc = positive["reopenedDocument"]
    negative_doc = negative["reopenedDocument"]
    invariant_fields = ["elements", "relations", "simulation", "inetOverrides"]
    for field in invariant_fields:
        assert positive_doc[field] == negative_doc[field], field
    if topology == "routed-ethernet":
        route_id = "router-a-right-net"
        route, = [fact for fact in positive_doc["facts"] if fact.get("id") == route_id]
        assert route["data"] == {
            "destination": "192.168.2.0/24", "nextHop": "192.168.60.2"
        }
        assert route["references"] == [
            {"role": "outgoing-interface", "targetId": "if-router-a-eth1"}
        ]
        assert [fact for fact in positive_doc["facts"]
                if fact.get("id") != route_id] == negative_doc["facts"]
        changed_target = "facts"
    elif topology == "ethernet-ppp":
        route_id = "route-host-a"
        route, = [fact for fact in positive_doc["facts"] if fact.get("id") == route_id]
        assert (route["data"], route["references"]) == (
            {"destination": "10.77.2.0/24", "nextHop": "10.77.1.1"},
            [{"role": "outgoing-interface", "targetId": "host-a-eth"}],
        )
        assert [fact for fact in positive_doc["facts"]
                if fact.get("id") != route_id] == negative_doc["facts"]
        changed_target = "facts"
    elif topology == "ppp-direct":
        positive_address, = [item for item in positive_doc["facts"]
                             if item.get("id") == "ip-host-b"]
        negative_address, = [item for item in negative_doc["facts"]
                             if item.get("id") == "ip-host-b"]
        assert positive_address["data"] == {
            "address": "10.77.2.2", "prefixLength": 24,
        }
        assert negative_address["data"] == {
            "address": "10.77.3.2", "prefixLength": 24,
        }
        assert {k: v for k, v in positive_address.items() if k != "data"} == {
            k: v for k, v in negative_address.items() if k != "data"
        }
        assert [item for item in positive_doc["facts"]
                if item.get("id") not in {"ip-host-b", "probe-1"}] == [
                    item for item in negative_doc["facts"]
                    if item.get("id") not in {"ip-host-b", "probe-1"}
                ]
        positive_probe, = [item for item in positive_doc["facts"]
                           if item.get("id") == "probe-1"]
        negative_probe, = [item for item in negative_doc["facts"]
                           if item.get("id") == "probe-1"]
        assert positive_probe["data"]["destinationAddress"] == "10.77.2.2"
        assert negative_probe["data"]["destinationAddress"] == "10.77.3.2"
        assert {k: v for k, v in positive_probe["data"].items()
                if k != "destinationAddress"} == {
                    k: v for k, v in negative_probe["data"].items()
                    if k != "destinationAddress"
                }
        assert {k: v for k, v in positive_probe.items() if k != "data"} == {
            k: v for k, v in negative_probe.items() if k != "data"
        }
        cable, = [item for item in positive_doc["relations"]
                  if item.get("id") == "ppp-cable"]
        assert cable["kind"] == "network.physical-link"
        changed_target = "facts"
    else:
        raise AssertionError("unsupported imported native topology: " + topology)

    positive_files = positive["sourceFileSha256"]
    negative_files = negative["sourceFileSha256"]
    assert positive_files.keys() == negative_files.keys()
    changed_files = [name for name in positive_files
                     if positive_files[name] != negative_files[name]]
    source_name = next(spec["fileName"] for spec in _mapping_view_specs(profile)
                       if spec["target"] == changed_target)
    assert changed_files == [source_name], changed_files
    for name in positive_files:
        positive_raw = (positive_output / "source-files" / name).read_bytes()
        negative_raw = (negative_output / "source-files" / name).read_bytes()
        assert hashlib.sha256(positive_raw).hexdigest() == positive_files[name]
        assert hashlib.sha256(negative_raw).hexdigest() == negative_files[name]


def replay(distribution: Path, engine: Path, output: Path, commit: str,
           run_id: str, manifest_hash: str, *, reachable: bool | None = None,
           mapping_view: bool = False) -> None:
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
            "--run-id", run_id,
        ]

        def verify():
            return subprocess.run(command, text=True, capture_output=True, timeout=45,
                                  env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})

        result = verify()
        assert result.returncode == 0, result.stderr or result.stdout
        verified = json.loads(result.stdout)
        assert verified["verified"] is True and verified["commitSha"] == commit
        assert verified["manifestSha256"] == manifest_hash
        assert evidence.get("runId") == run_id == verified.get("runId")
        (output / "browser-independent-replay.json").write_text(result.stdout)
        # Match the generated NED name for the authored source device.
        source = json.loads((manifest.parent / "source-document.json").read_bytes())
        assert source["schemaVersion"] == 3
        if mapping_view:
            receipt = json.loads((output / "acceptance-receipt.json").read_bytes())
            assert reachable is not None and receipt["reachable"] is reachable
            assert receipt["runId"] == run_id and receipt["manifestSha256"] == manifest_hash
            profile = receipt["formatProfile"]
            topology = receipt["topology"]
            assert source == receipt["reopenedDocument"]
            assert source["provenance"]["imports"] == [receipt["importReceipt"]]
            assert evidence["documentRevision"] == source["revision"]
            expectations = imported_icmp_expectations(reachable, topology)
            archived_expectations = json.loads(
                (manifest.parent / "expectations.json").read_bytes())
            assert archived_expectations == receipt["expectations"] == expectations
            assert evidence["expectationsSha256"] == hashlib.sha256(
                (manifest.parent / "expectations.json").read_bytes()).hexdigest()
            assert verified["expectationCount"] == len(expectations["assertions"])
            assert len(evidence["assertions"]) == len(expectations["assertions"])
            assert all(item.get("passed") is True and item.get("matches") == 1
                       for item in evidence["assertions"])
            assert json.loads((output / "independent-raw-expectations.json").read_bytes()) == expectations
            for entry in receipt["importReceipt"]["sourceFiles"]:
                name = entry["fileName"]
                assert name in receipt["sourceFileSha256"]
                assert hashlib.sha256((output / "source-files" / name).read_bytes()).hexdigest() == (
                    receipt["sourceFileSha256"][name]
                ) == entry["sha256"]
            destination = imported_icmp_destination(reachable, topology)
            traffic = [fact for fact in source["facts"]
                       if fact.get("id") == "probe-1"
                       and fact.get("ownerId") == "host-a"
                       and fact.get("data", {}).get("destinationAddress") == destination]
            assert len(traffic) == 1, traffic
            _assert_independent_imported_icmp(
                manifest.parent, evidence, source, reachable, topology,
            )
            if topology == "routed-ethernet":
                _assert_mapping_view_ipv4_config(manifest.parent, evidence, reachable)
            if topology in {"routed-ethernet", "ethernet-ppp"}:
                route_replay = _assert_imported_ipv4_route_snapshot(
                    manifest.parent, evidence, source, reachable, topology,
                )
                (output / "native-route-table-replay.json").write_text(
                    json.dumps(route_replay, indent=2) + "\n", encoding="utf-8")
            return
        if reachable is not None:
            route_replay = _assert_imported_ipv4_route_snapshot(
                manifest.parent, evidence, source, reachable)
            (output / "native-route-table-replay.json").write_text(
                json.dumps(route_replay, indent=2) + "\n", encoding="utf-8")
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
        replies = [entry for entry in evidence["scalars"]
                   if entry["name"] == "pingRxSeq:count"
                   and entry["module"].endswith(f".{host_module}.app[0]")]
        assert len(replies) == 1 and int(replies[0]["rawValue"]) > 0, replies


def _preserve_failed_native_runs(data_root: Path, output: Path) -> None:
    """Keep raw engine runs when the acceptance process exits on a failure."""
    source = data_root / "runs"
    if not source.is_dir():
        return
    destination = output / "native-runs-on-failure"
    destination.mkdir(parents=True, exist_ok=True)
    for run in sorted(source.iterdir(), key=lambda item: item.name):
        if run.is_symlink() or not run.is_dir():
            continue
        shutil.copytree(run, destination / run.name)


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
                    live = live_browser_flow(page, origin, key, live_output)
                    tabular_output = output / "tabular-import"
                    tabular_output.mkdir(exist_ok=True)
                    tabular = tabular_import_flow(page, origin, key, tabular_output, reachable=True)
                    unreachable_output = output / "tabular-import-unreachable"
                    unreachable_output.mkdir()
                    unreachable = tabular_import_flow(page, origin, key, unreachable_output, reachable=False)
                    mapping_profiles = {
                        "mixed": ("mapping-view-import",
                                  "mapping-view-import-unreachable",
                                  "routed-ethernet"),
                        "csv": ("mapping-view-csv",
                                "mapping-view-csv-unreachable",
                                "routed-ethernet"),
                        "xlsx": ("mapping-view-xlsx",
                                 "mapping-view-xlsx-unreachable",
                                 "ethernet-ppp"),
                        "ods": ("mapping-view-ods",
                                "mapping-view-ods-unreachable",
                                "ppp-direct"),
                        "mixed-reversed": ("mapping-view-mixed-reversed",
                                           "mapping-view-mixed-reversed-unreachable",
                                           "routed-ethernet"),
                    }
                    mapping_runs = {}
                    for profile, (positive_name, negative_name, topology) in mapping_profiles.items():
                        positive_output = output / positive_name
                        negative_output = output / negative_name
                        positive_run = mapping_view_import_flow(
                            page, origin, key, positive_output, reachable=True,
                            profile=profile, topology=topology,
                        )
                        negative_run = mapping_view_import_flow(
                            page, origin, key, negative_output, reachable=False,
                            profile=profile, topology=topology,
                        )
                        mapping_runs[profile] = (
                            positive_output, positive_run,
                            negative_output, negative_run,
                        )
                    assert not errors, errors
                    print(f"Chromium {browser.version} completed the canonical v3 package.")
                finally:
                    browser.close()
            replay(distribution, engine, output, args.commit, run_id, manifest_hash)
            replay(distribution, engine, live_output, args.commit, live[0], live[1])
            replay(distribution, engine, tabular_output, args.commit, *tabular, reachable=True)
            replay(distribution, engine, unreachable_output, args.commit, *unreachable, reachable=False)
            for profile, (positive_output, positive_run,
                          negative_output, negative_run) in mapping_runs.items():
                replay(distribution, engine, positive_output, args.commit,
                       *positive_run, reachable=True, mapping_view=True)
                replay(distribution, engine, negative_output, args.commit,
                       *negative_run, reachable=False, mapping_view=True)
                _assert_mapping_view_pair(positive_output, negative_output)
        except BaseException:
            _preserve_failed_native_runs(scratch / "data", output)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=15)
            launcher_log = log.read_text(encoding="utf-8", errors="replace")
            launcher_log = re.sub(
                r"^Sim temporary access key: .*?$",
                "Sim temporary access key: [redacted]",
                launcher_log, flags=re.MULTILINE,
            )
            (output / "launcher.log").write_text(
                launcher_log, encoding="utf-8",
            )


if __name__ == "__main__":
    main()
