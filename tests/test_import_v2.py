"""Adversarial tabular v2 import tests: no guessing, partial mutation or fake engine claims."""
from __future__ import annotations

import base64
import copy
import io
import json
import unittest
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

from sim.domain import DocumentError
from sim.import_service import apply_import
from sim.importers import ImportError as DocumentImportError
from sim.semantic import migrate_v1_to_v2

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def upload(name: str, content: str | bytes) -> dict[str, str]:
    raw = content.encode("utf-8") if isinstance(content, str) else content
    return {"fileName": name, "contentBase64": base64.b64encode(raw).decode("ascii")}


def spreadsheet_upload(name: str, rows: list[list[str]]) -> dict[str, str]:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        if name.endswith(".xlsx"):
            relationship_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
            main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
            row_xml = []
            for row_number, values in enumerate(rows, start=1):
                cells = "".join(
                    f'<c r="{chr(65 + column)}{row_number}" t="inlineStr"><is><t>{escape(value)}</t></is></c>'
                    for column, value in enumerate(values)
                )
                row_xml.append(f'<row r="{row_number}">{cells}</row>')
            archive.writestr(
                "xl/workbook.xml",
                f'<workbook xmlns="{main_ns}" xmlns:r="{relationship_ns}"><sheets><sheet name="Links" sheetId="1" r:id="rId1"/></sheets></workbook>',
            )
            archive.writestr(
                "xl/_rels/workbook.xml.rels",
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>',
            )
            archive.writestr(
                "xl/worksheets/sheet1.xml",
                f'<worksheet xmlns="{main_ns}"><sheetData>{"".join(row_xml)}</sheetData></worksheet>',
            )
        elif name.endswith(".ods"):
            row_xml = []
            for values in rows:
                cells = "".join(
                    f'<table:table-cell office:value-type="string"><text:p>{escape(value)}</text:p></table:table-cell>'
                    for value in values
                )
                row_xml.append(f"<table:table-row>{cells}</table:table-row>")
            archive.writestr(
                "content.xml",
                '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
                'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
                'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
                f'<office:body><office:spreadsheet><table:table table:name="Links">{"".join(row_xml)}'
                "</table:table></office:spreadsheet></office:body></office:document-content>",
            )
        else:
            raise ValueError(f"unsupported spreadsheet fixture: {name}")
    return upload(name, raw.getvalue())


def mapping(name: str, target: str, names: list[str]) -> dict:
    return {"fileName": name, "tableIndex": 0, "target": target,
            "columns": {field: index for index, field in enumerate(names)}}


def new_document() -> dict:
    fixture = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
    return migrate_v1_to_v2(fixture, INVENTORY)


class V2ImportTests(unittest.TestCase):
    def test_v1_import_rejects_channel_parameters_without_channel_type(self):
        legacy = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        legacy["links"] = []
        csv_text = (
            "id,sourceModuleId,sourceGate,sourceIndex,destinationModuleId,destinationGate,destinationIndex,channelParameters\n"
            'link-new,host-a,ethg,0,host-b,ethg,0,"{""delay"":""1ms""}"\n'
        )
        with self.assertRaisesRegex(DocumentError, "MISSING_CHANNEL_TYPE"):
            apply_import({
                "document": legacy,
                "files": [upload("Links.csv", csv_text)],
                "mappings": [mapping("Links.csv", "links", [
                    "id", "sourceModuleId", "sourceGate", "sourceIndex",
                    "destinationModuleId", "destinationGate", "destinationIndex", "channelParameters",
                ])],
            }, INVENTORY)

    def test_v2_import_rejects_channel_parameters_without_channel_type(self):
        doc = new_document()
        doc["links"] = []
        csv_text = (
            "id,sourceModuleId,sourceGate,sourceIndex,destinationModuleId,destinationGate,destinationIndex,channelParameters\n"
            'link-new,host-a,ethg,0,host-b,ethg,0,"{""delay"":""1ms""}"\n'
        )
        with self.assertRaisesRegex(DocumentError, "MISSING_CHANNEL_TYPE"):
            apply_import({
                "document": doc,
                "files": [upload("Links.csv", csv_text)],
                "mappings": [mapping("Links.csv", "links", [
                    "id", "sourceModuleId", "sourceGate", "sourceIndex",
                    "destinationModuleId", "destinationGate", "destinationIndex", "channelParameters",
                ])],
            }, INVENTORY)

    def test_v1_and_v2_import_preserve_complete_channel_configuration(self):
        csv_text = (
            "id,sourceModuleId,sourceGate,sourceIndex,destinationModuleId,destinationGate,destinationIndex,channelType,channelParameters\n"
            'link-new,host-a,ethg,0,host-b,ethg,0,inet.node.ethernet.Eth100M,"{""delay"":""1ms""}"\n'
        )
        plan = mapping("Links.csv", "links", [
            "id", "sourceModuleId", "sourceGate", "sourceIndex",
            "destinationModuleId", "destinationGate", "destinationIndex", "channelType", "channelParameters",
        ])

        legacy = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        legacy["links"] = []
        v1_result = apply_import({"document": legacy, "files": [upload("Links.csv", csv_text)], "mappings": [plan]}, INVENTORY)
        v1_link = next(item for item in v1_result["document"]["links"] if item["id"] == "link-new")
        self.assertEqual(v1_link["channelType"], "inet.node.ethernet.Eth100M")
        self.assertEqual(v1_link["channelParameters"], {"delay": "1ms"})
        self.assertFalse(v1_result["engineCompilable"])
        self.assertEqual(
            v1_result["engineBlocker"]["code"], "UNVERIFIED_CHANNEL_PARAMETER",
        )

        typed = new_document()
        typed["links"] = []
        v2_result = apply_import({"document": typed, "files": [upload("Links.csv", csv_text)], "mappings": [plan]}, INVENTORY)
        v2_link = next(item for item in v2_result["document"]["links"] if item["id"] == "link-new")
        self.assertEqual(v2_link["binding"]["channelType"], "inet.node.ethernet.Eth100M")
        self.assertEqual(v2_link["binding"]["channelParameters"], {"delay": "1ms"})
        self.assertFalse(v2_result["engineCompilable"])
        # This migrated v2 fixture already has untyped legacy configurator
        # XML, which is intentionally an earlier independent engine blocker.
        # The imported channel value is still preserved without claiming run.
        self.assertEqual(
            v2_result["engineBlocker"]["code"], "NOT_SEMANTICALLY_BOUND",
        )

    def test_clean_v2_import_finds_channel_blocker_without_legacy_xml(self):
        from sim.semantic import engine_binding_readiness

        typed = new_document()
        typed["links"] = []
        # This source-only v2 case deliberately removes the unrelated
        # legacy configurator XML blocker, so the exact new channel
        # parameter policy is the first execution failure.
        typed["inetOverrides"]["settings"] = [
            setting for setting in typed["inetOverrides"]["settings"]
            if not (setting["scope"] == "module"
                    and setting["path"] == "config")
        ]
        self.assertTrue(
            engine_binding_readiness(typed, INVENTORY)["engineCompilable"],
        )
        csv_text = (
            "id,sourceModuleId,sourceGate,sourceIndex,"
            "destinationModuleId,destinationGate,destinationIndex,"
            "channelType,channelParameters\n"
            'link-new,host-a,ethg,0,host-b,ethg,0,'
            'inet.node.ethernet.Eth100M,"{""delay"":""1ms""}"\n'
        )
        result = apply_import({
            "document": typed,
            "files": [upload("Links.csv", csv_text)],
            "mappings": [mapping("Links.csv", "links", [
                "id", "sourceModuleId", "sourceGate", "sourceIndex",
                "destinationModuleId", "destinationGate", "destinationIndex",
                "channelType", "channelParameters",
            ])],
        }, INVENTORY)
        self.assertFalse(result["engineCompilable"])
        self.assertEqual(
            result["engineBlocker"]["code"], "UNVERIFIED_CHANNEL_PARAMETER",
        )
        link = next(item for item in result["document"]["links"]
                    if item["id"] == "link-new")
        self.assertEqual(link["binding"]["channelParameters"],
                         {"delay": "1ms"})

    def test_xlsx_and_ods_import_reject_incomplete_and_preserve_complete_channels(self):
        headers = [
            "id", "sourceModuleId", "sourceGate", "sourceIndex",
            "destinationModuleId", "destinationGate", "destinationIndex",
            "channelType", "channelParameters",
        ]
        incomplete = ["link-new", "host-a", "ethg", "0", "host-b", "ethg", "0", "", '{"delay":"1ms"}']
        complete = [
            "link-new", "host-a", "ethg", "0", "host-b", "ethg", "0",
            "inet.node.ethernet.Eth100M", '{"delay":"1ms"}',
        ]
        fields = headers

        for extension in ("xlsx", "ods"):
            file_name = f"Links.{extension}"
            plan = mapping(file_name, "links", fields)
            for schema_version in (1, 2):
                base = (
                    json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
                    if schema_version == 1 else new_document()
                )
                base["links"] = []

                with self.subTest(format=extension, schema=schema_version, case="incomplete"):
                    with self.assertRaisesRegex(DocumentError, "MISSING_CHANNEL_TYPE"):
                        apply_import({
                            "document": base,
                            "files": [spreadsheet_upload(file_name, [headers, incomplete])],
                            "mappings": [plan],
                        }, INVENTORY)

                with self.subTest(format=extension, schema=schema_version, case="complete"):
                    result = apply_import({
                        "document": base,
                        "files": [spreadsheet_upload(file_name, [headers, complete])],
                        "mappings": [plan],
                    }, INVENTORY)
                    link = next(item for item in result["document"]["links"] if item["id"] == "link-new")
                    if schema_version == 1:
                        self.assertEqual(link["channelType"], complete[7])
                        self.assertEqual(link["channelParameters"], {"delay": "1ms"})
                    else:
                        self.assertEqual(link["binding"]["channelType"], complete[7])
                        self.assertEqual(link["binding"]["channelParameters"], {"delay": "1ms"})
                    self.assertFalse(result["engineCompilable"])
                    self.assertEqual(
                        result["engineBlocker"]["code"],
                        ("UNVERIFIED_CHANNEL_PARAMETER" if schema_version == 1
                         else "NOT_SEMANTICALLY_BOUND"),
                    )

    def test_explicit_vlan_rows_are_grouped_without_erasing_previous_semantics(self):
        original = new_document()
        ports = [entry["id"] for entry in original["interfaces"] if entry["binding"]["gate"] == "ethg"]
        text = f"vlanId,interfaceId,mode\n42,{ports[0]},access\n42,{ports[1]},access\n"
        result = apply_import({"document": original, "files": [upload("VLAN.csv", text)],
                               "mappings": [mapping("VLAN.csv", "vlans", ["vlanId", "interfaceId", "mode"])]}, INVENTORY)
        self.assertEqual(len(result["document"]["vlans"]), 1)
        self.assertEqual(len(result["document"]["vlans"][0]["memberships"]), 2)
        self.assertEqual(result["added"]["vlans"], 2)
        self.assertFalse(result["engineCompilable"])
        self.assertEqual(result["engineBlocker"]["code"], "NOT_SEMANTICALLY_BOUND")
        self.assertEqual(original["vlans"], [])
        receipt = result["receipt"]["objects"][1]
        self.assertEqual(receipt["sourceCells"]["vlanId"], "VLAN.csv:R3C1")
        self.assertEqual(len(result["document"]["provenance"]["imports"]), 1)

    def test_invalid_port_import_is_rejected_without_mutating_document(self):
        original = new_document()
        snapshot = copy.deepcopy(original)
        text = "vlanId,interfaceId,mode\n20,missing-port,access\n"
        with self.assertRaisesRegex(DocumentError, "INVALID_VLAN"):
            apply_import({"document": original, "files": [upload("VLAN.csv", text)],
                          "mappings": [mapping("VLAN.csv", "vlans", ["vlanId", "interfaceId", "mode"])]}, INVENTORY)
        self.assertEqual(original, snapshot)

    def test_v2_devices_and_explicit_links_import_with_real_port_references(self):
        original = new_document()
        devices = ('id,nedType,gateSizes,parameters\n'
                   'extra-a,inet.node.inet.StandardHost,"{""ethg"":1}",{}\n'
                   'extra-b,inet.node.inet.StandardHost,"{""ethg"":1}",{}\n')
        cables = ('id,sourceModuleId,sourceGate,sourceIndex,destinationModuleId,destinationGate,destinationIndex,channelType\n'
                  'cable-new,extra-a,ethg,0,extra-b,ethg,0,inet.node.ethernet.Eth100M\n')
        result = apply_import({
            "document": original,
            "files": [upload("Devices.csv", devices), upload("Links.csv", cables)],
            "mappings": [
                mapping("Devices.csv", "devices", ["id", "nedType", "gateSizes", "parameters"]),
                mapping("Links.csv", "links", ["id", "sourceModuleId", "sourceGate", "sourceIndex",
                                              "destinationModuleId", "destinationGate", "destinationIndex", "channelType"]),
            ],
        }, INVENTORY)
        self.assertEqual(result["added"]["devices"], 2)
        self.assertEqual(result["added"]["links"], 1)
        self.assertEqual(len(result["document"]["devices"]), len(original["devices"]) + 2)
        cable = next(item for item in result["document"]["links"] if item["id"] == "cable-new")
        ports = {item["id"]: item for item in result["document"]["interfaces"]}
        self.assertEqual(ports[cable["sourceInterfaceId"]]["deviceId"], "extra-a")
        self.assertEqual(ports[cable["destinationInterfaceId"]]["deviceId"], "extra-b")

    def test_duplicate_upload_name_and_missing_column_are_fail_closed(self):
        doc = new_document()
        text = "vlanId,interfaceId,mode\n"
        upload_entry = upload("VLAN.csv", text)
        plan = mapping("VLAN.csv", "vlans", ["vlanId", "interfaceId", "mode"])
        with self.assertRaisesRegex(DocumentImportError, "DUPLICATE_FILENAME"):
            apply_import({"document": doc, "files": [upload_entry, upload_entry],
                          "mappings": [plan]}, INVENTORY)
        bad_plan = mapping("VLAN.csv", "vlans", ["vlanId", "interfaceId"])
        with self.assertRaisesRegex(DocumentImportError, "MISSING_MAPPING"):
            apply_import({"document": doc, "files": [upload_entry],
                          "mappings": [bad_plan]}, INVENTORY)

    def test_static_route_import_cannot_be_falsely_engine_verified(self):
        doc = new_document()
        text = "deviceId,destination,nextHop\nhost-a,203.0.113.0/24,192.0.2.1\n"
        result = apply_import({"document": doc, "files": [upload("Routes.csv", text)],
                               "mappings": [mapping("Routes.csv", "staticRoutes", ["deviceId", "destination", "nextHop"])]}, INVENTORY)
        self.assertEqual(result["added"]["staticRoutes"], 1)
        self.assertFalse(result["engineCompilable"])
        self.assertEqual(result["document"]["staticRoutes"][0]["destination"], "203.0.113.0/24")

    def test_v1_and_v2_imports_receipt_explicit_unmapped_column_exclusions(self):
        text = (
            "id,nedType,gateSizes,parameters,notes\n"
            'extra-host,inet.node.inet.StandardHost,"{}","{}",not-a-network-fact\n'
        )
        plan = mapping("Devices.csv", "devices", [
            "id", "nedType", "gateSizes", "parameters",
        ])
        v1 = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        v2 = new_document()
        for document in (v1, v2):
            snapshot = copy.deepcopy(document)
            request = {"document": document, "files": [upload("Devices.csv", text)],
                       "mappings": [plan]}
            with self.assertRaisesRegex(DocumentImportError, "UNMAPPED_SOURCE_INFORMATION"):
                apply_import(request, INVENTORY)
            self.assertEqual(document, snapshot)
            result = apply_import({**request, "columnDecisions": [{
                "fileName": "Devices.csv", "tableIndex": 0,
                "columnIndex": 4, "action": "exclude",
            }]}, INVENTORY)
            self.assertEqual(result["receipt"]["excludedColumns"][0]["header"], "notes")
            self.assertEqual(result["receipt"]["excludedColumns"][0]["decision"],
                             "EXCLUDED_BY_USER")


if __name__ == "__main__":
    unittest.main()
