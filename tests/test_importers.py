from __future__ import annotations

import io
import unittest
import zipfile

from sim.importers import ImportError, inspect_document


def archive(files: dict[str, bytes], *, compression=zipfile.ZIP_DEFLATED) -> bytes:
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", compression=compression) as result:
        for name, value in files.items():
            result.writestr(name, value)
    return target.getvalue()


def xlsx_fixture(sheet_xml: bytes) -> bytes:
    return archive({
        "xl/workbook.xml": b'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Devices" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>',
        "xl/worksheets/sheet1.xml": sheet_xml,
    })


def xlsx_sheets(count: int) -> bytes:
    relationship_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    sheet_tags = "".join(f'<sheet name="S{i}" sheetId="{i}" r:id="rId{i}"/>' for i in range(1, count + 1))
    workbook = (
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'xmlns:r="{relationship_ns}"><sheets>{sheet_tags}</sheets></workbook>'
    ).encode()
    relationships = "".join(
        f'<Relationship Id="rId{i}" Target="worksheets/sheet{i}.xml"/>'
        for i in range(1, count + 1)
    )
    rels = (
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'{relationships}</Relationships>'
    ).encode()
    files = {"xl/workbook.xml": workbook, "xl/_rels/workbook.xml.rels": rels}
    for i in range(1, count + 1):
        files[f"xl/worksheets/sheet{i}.xml"] = (
            b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            b'<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c></row></sheetData></worksheet>'
        )
    return archive(files)


def ods_sheets(count: int) -> bytes:
    tables = "".join(
        f'<table:table table:name="S{i}"><table:table-row>'
        '<table:table-cell office:value-type="string"><text:p>id</text:p></table:table-cell>'
        '</table:table-row></table:table>'
        for i in range(1, count + 1)
    )
    xml = (
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        f'<office:body><office:spreadsheet>{tables}</office:spreadsheet></office:body>'
        '</office:document-content>'
    ).encode()
    return archive({"content.xml": xml}, compression=zipfile.ZIP_STORED)


class ImportInspectionTests(unittest.TestCase):
    def test_csv_inspection_preserves_unicode_and_cell_locations(self):
        data = inspect_document("Réseau.csv", "Device,Adresse\nÉtage-02,192.0.2.4\n".encode())
        table = data["tables"][0]
        self.assertEqual(table["headers"], ["Device", "Adresse"])
        self.assertEqual(table["rows"][0]["values"], ["Étage-02", "192.0.2.4"])
        self.assertEqual(table["rows"][0]["cells"][1], "Réseau.csv:R2C2")

    def test_csv_formula_strings_remain_unexecuted(self):
        data = inspect_document("input.csv", b"Name,Formula\nnode,=HYPERLINK(\"https://example.invalid\")\n")
        row = data["tables"][0]["rows"][0]
        self.assertEqual(row["values"][1], '=HYPERLINK("https://example.invalid")')
        self.assertEqual(row["formulas"], {1: '=HYPERLINK("https://example.invalid")'})

    def test_xlsx_formula_is_not_evaluated(self):
        data = inspect_document("input.xlsx", xlsx_fixture(
            b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            b'<row r="1"><c r="A1" t="inlineStr"><is><t>Device</t></is></c><c r="B1" t="inlineStr"><is><t>Score</t></is></c></row>'
            b'<row r="2"><c r="A2" t="inlineStr"><is><t>router-01</t></is></c><c r="B2"><f>1+1</f><v>2</v></c></row>'
            b'</sheetData></worksheet>'
        ))
        table = data["tables"][0]
        self.assertEqual(table["headers"], ["Device", "Score"])
        self.assertEqual(table["rows"][0]["values"], ["router-01", None])
        self.assertEqual(table["rows"][0]["formulas"], {1: "1+1"})

    def test_ods_rows_keep_source_locations_and_do_not_evaluate_formulas(self):
        xml = b'''<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:spreadsheet><table:table table:name="Links"><table:table-row><table:table-cell office:value-type="string"><text:p>Source</text:p></table:table-cell><table:table-cell office:value-type="string"><text:p>Destination</text:p></table:table-cell></table:table-row><table:table-row><table:table-cell office:value-type="string"><text:p>sw-a</text:p></table:table-cell><table:table-cell table:formula="of:=1+1" office:value-type="float" office:value="2"/></table:table-row></table:table></office:spreadsheet></office:body></office:document-content>'''
        data = inspect_document("links.ods", archive({"content.xml": xml}, compression=zipfile.ZIP_STORED))
        table = data["tables"][0]
        self.assertEqual(table["rows"][0]["values"], ["sw-a", None])
        self.assertEqual(table["rows"][0]["formulas"], {1: "of:=1+1"})
        self.assertEqual(table["rows"][0]["cells"][0], "Links!R2C1")

    def test_archive_path_traversal_is_rejected(self):
        payload = archive({"../outside.xml": b"data", "content.xml": b"<root/>"}, compression=zipfile.ZIP_STORED)
        with self.assertRaises(ImportError) as caught:
            inspect_document("evil.ods", payload)
        self.assertEqual(caught.exception.code, "UNSAFE_ARCHIVE_PATH")

    def test_external_xml_entities_are_rejected(self):
        payload = archive({"content.xml": b'<!DOCTYPE x [<!ENTITY file SYSTEM "file:///etc/passwd">]><x>&file;</x>'}, compression=zipfile.ZIP_STORED)
        with self.assertRaises(ImportError) as caught:
            inspect_document("evil.ods", payload)
        self.assertEqual(caught.exception.code, "UNSAFE_XML")

    def test_zip_bomb_ratio_is_rejected_before_xml_read(self):
        payload = archive({"content.xml": b"A" * 100_000})
        with self.assertRaises(ImportError) as caught:
            inspect_document("large.ods", payload)
        self.assertIn(caught.exception.code, {"ARCHIVE_RATIO_LIMIT", "ARCHIVE_SIZE_LIMIT"})

    def test_nonempty_cells_beyond_header_width_are_not_silently_discarded(self):
        from sim.importers import _make_table, ImportError
        rows = [
            [{"columnIndex": 0, "rowNumber": 1, "value": "id", "location": "Sheet!A1"}],
            [{"columnIndex": 0, "rowNumber": 2, "value": "node-a", "location": "Sheet!A2"},
             {"columnIndex": 2, "rowNumber": 2, "value": "unexpected", "location": "Sheet!C2"}],
        ]
        with self.assertRaisesRegex(ImportError, "EXTRA_UNMAPPED_COLUMNS"):
            _make_table("Network", rows, "Sheet")

    def test_xlsx_sheet_count_is_exactly_bounded_without_truncation(self):
        with self.assertRaises(ImportError) as zero:
            inspect_document("empty.xlsx", xlsx_sheets(0))
        self.assertEqual(zero.exception.code, "NO_WORKSHEETS")
        self.assertEqual(len(inspect_document("one.xlsx", xlsx_sheets(1))["tables"]), 1)
        self.assertEqual(len(inspect_document("twenty.xlsx", xlsx_sheets(20))["tables"]), 20)
        self.assertEqual(len(inspect_document("consultant.xlsx", xlsx_sheets(22))["tables"]), 22)
        self.assertEqual(len(inspect_document("thirty-two.xlsx", xlsx_sheets(32))["tables"]), 32)
        with self.assertRaises(ImportError) as too_many:
            inspect_document("thirty-three.xlsx", xlsx_sheets(33))
        self.assertEqual(too_many.exception.code, "WORKSHEET_LIMIT")
        self.assertIn("33", too_many.exception.message)
        self.assertIn("32", too_many.exception.message)

    def test_ods_sheet_count_is_exactly_bounded_without_truncation(self):
        with self.assertRaises(ImportError) as zero:
            inspect_document("empty.ods", ods_sheets(0))
        self.assertEqual(zero.exception.code, "NO_WORKSHEETS")
        self.assertEqual(len(inspect_document("one.ods", ods_sheets(1))["tables"]), 1)
        self.assertEqual(len(inspect_document("twenty.ods", ods_sheets(20))["tables"]), 20)
        with self.assertRaises(ImportError) as too_many:
            inspect_document("twenty-one.ods", ods_sheets(21))
        self.assertEqual(too_many.exception.code, "WORKSHEET_LIMIT")
        self.assertIn("21", too_many.exception.message)
        self.assertIn("20", too_many.exception.message)

    def test_malformed_workbook_zip_and_xml_have_specific_errors(self):
        with self.assertRaises(ImportError) as bad_zip:
            inspect_document("broken.xlsx", b"not a zip archive")
        self.assertEqual(bad_zip.exception.code, "INVALID_ARCHIVE")
        bad_xml = archive({
            "xl/workbook.xml": b"<workbook>",
            "xl/_rels/workbook.xml.rels": b"<Relationships/>",
        })
        with self.assertRaises(ImportError) as xml_error:
            inspect_document("broken.xlsx", bad_xml)
        self.assertEqual(xml_error.exception.code, "INVALID_XML")


if __name__ == "__main__":
    unittest.main()
