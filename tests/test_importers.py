from __future__ import annotations

import io
import struct
import unittest
import zipfile
from unittest import mock

from sim.importers import ImportError, ImportExpansionBudget, decode_upload, inspect_document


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


def ods_book(tables: str) -> bytes:
    xml = (
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        f'<office:body><office:spreadsheet>{tables}</office:spreadsheet></office:body>'
        '</office:document-content>'
    ).encode()
    return archive({"content.xml": xml}, compression=zipfile.ZIP_STORED)


class ImportInspectionTests(unittest.TestCase):
    def test_upload_rejects_invalid_filename_before_using_it_as_a_key(self):
        for name in ([], {}, 1, None, "", "../input.csv", "a" * 256):
            with self.subTest(name=name), self.assertRaises(ImportError) as caught:
                decode_upload({"fileName": name, "contentBase64": "YQ=="})
            self.assertEqual(caught.exception.code, "INVALID_FILENAME")
        self.assertEqual(decode_upload({"fileName": "Réseau.csv", "contentBase64": "YQ=="}),
                         ("Réseau.csv", b"a"))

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

    def test_xlsx_shared_formula_without_text_does_not_import_cached_value(self):
        sheet = (
            b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            b'<row r="1"><c r="A1" t="inlineStr"><is><t>Device</t></is></c>'
            b'<c r="B1" t="inlineStr"><is><t>Score</t></is></c></row>'
            b'<row r="2"><c r="A2" t="inlineStr"><is><t>router-01</t></is></c>'
            b'<c r="B2"><f t="shared" si="0"/><v>17</v></c></row>'
            b'</sheetData></worksheet>'
        )
        data = inspect_document("shared.xlsx", archive({
            "xl/workbook.xml": b'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Devices" sheetId="1" r:id="rId1"/></sheets></workbook>',
            "xl/_rels/workbook.xml.rels": b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>',
            "xl/worksheets/sheet1.xml": sheet,
        }))
        row = data["tables"][0]["rows"][0]
        self.assertIsNone(row["values"][1])
        self.assertIn(1, row["formulas"])

    def test_xlsx_negative_shared_string_index_is_rejected(self):
        sheet = (
            b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            b'<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
            b'<row r="2"><c r="A2" t="s"><v>-1</v></c></row>'
            b'</sheetData></worksheet>'
        )
        files = {
            "xl/workbook.xml": b'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Devices" sheetId="1" r:id="rId1"/></sheets></workbook>',
            "xl/_rels/workbook.xml.rels": b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>',
            "xl/worksheets/sheet1.xml": sheet,
            "xl/sharedStrings.xml": b'<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Device</t></si></sst>',
        }
        with self.assertRaises(ImportError) as caught:
            inspect_document("bad-index.xlsx", archive(files))
        self.assertEqual(caught.exception.code, "INVALID_SHARED_STRING")

    def test_xlsx_malformed_cell_reference_is_rejected(self):
        with self.assertRaises(ImportError) as caught:
            inspect_document("bad-reference.xlsx", xlsx_fixture(
                b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                b'<row r="1"><c r="A0" t="inlineStr"><is><t>Device</t></is></c></row>'
                b'</sheetData></worksheet>'
            ))
        self.assertEqual(caught.exception.code, "INVALID_CELL_REFERENCE")

    def test_xlsx_boolean_values_must_use_the_xml_boolean_lexical_values(self):
        def workbook(value: bytes) -> bytes:
            return xlsx_fixture(
                b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
                b'<row r="1"><c r="A1" t="inlineStr"><is><t>enabled</t></is></c></row>'
                b'<row r="2"><c r="A2" t="b"><v>' + value + b'</v></c></row>'
                b'</sheetData></worksheet>'
            )

        for raw, expected in ((b"0", "FALSE"), (b"1", "TRUE")):
            with self.subTest(value=raw):
                table = inspect_document("boolean.xlsx", workbook(raw))["tables"][0]
                self.assertEqual(table["rows"][0]["values"], [expected])

        for raw in (b"2", b"garbage", b""):
            with self.subTest(value=raw):
                with self.assertRaises(ImportError) as caught:
                    inspect_document("boolean.xlsx", workbook(raw))
                self.assertEqual(caught.exception.code, "INVALID_BOOLEAN_CELL")

    def test_xlsx_duplicate_cell_references_are_rejected_in_headers_and_data(self):
        sheet_prefix = (
            b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
        )
        cases = {
            "header": (
                b'<row r="1"><c r="A1" t="inlineStr"><is><t>first</t></is></c>'
                b'<c r="A1" t="inlineStr"><is><t>second</t></is></c></row>'
                b'<row r="2"><c r="A2" t="inlineStr"><is><t>node</t></is></c></row>'
            ),
            "data": (
                b'<row r="1"><c r="A1" t="inlineStr"><is><t>name</t></is></c></row>'
                b'<row r="2"><c r="A2" t="inlineStr"><is><t>first</t></is></c>'
                b'<c r="A2" t="inlineStr"><is><t>second</t></is></c></row>'
            ),
        }
        for label, rows in cases.items():
            with self.subTest(location=label):
                with self.assertRaises(ImportError) as caught:
                    inspect_document(
                        "duplicate-cell.xlsx",
                        xlsx_fixture(sheet_prefix + rows + b"</sheetData></worksheet>"),
                    )
                self.assertEqual(caught.exception.code, "DUPLICATE_CELL_REFERENCE")

    def test_xlsx_duplicate_row_references_cannot_bypass_per_sheet_row_limit(self):
        sheet = (
            b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            b'<row r="1"/><row r="2"/><row r="3"/>'
            b'</sheetData></worksheet>'
        )
        with mock.patch("sim.importers.MAX_TABLE_ROWS", 2):
            with self.assertRaises(ImportError) as caught:
                inspect_document("duplicate-rows.xlsx", xlsx_fixture(sheet))
        self.assertEqual(caught.exception.code, "TABLE_ROW_LIMIT")

    def test_xlsx_duplicate_row_references_are_rejected(self):
        sheet = (
            b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            b'<row r="1"/><row r="1"/>'
            b'</sheetData></worksheet>'
        )
        with self.assertRaises(ImportError) as caught:
            inspect_document("duplicate-row-reference.xlsx", xlsx_fixture(sheet))
        self.assertEqual(caught.exception.code, "INVALID_ROW_REFERENCE")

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

    def test_dtd_and_entity_declarations_are_rejected_in_utf16_xml(self):
        xml = '<!DOCTYPE x [<!ENTITY injected "expanded">]><x>&injected;</x>'
        for encoding, bom in (("utf-16-le", b"\xff\xfe"),
                              ("utf-16-be", b"\xfe\xff")):
            with self.subTest(encoding=encoding):
                payload = archive({"content.xml": bom + xml.encode(encoding)},
                                  compression=zipfile.ZIP_STORED)
                with self.assertRaises(ImportError) as caught:
                    inspect_document("utf16.ods", payload)
                self.assertEqual(caught.exception.code, "UNSAFE_XML")

    def test_ods_repeated_rows_and_cells_check_budget_before_expansion(self):
        repeated_row = (
            '<table:table table:name="Repeated"><table:table-row '
            'table:number-rows-repeated="6"><table:table-cell '
            'office:value-type="string"><text:p>id</text:p></table:table-cell>'
            '</table:table-row></table:table>'
        )
        row_budget = ImportExpansionBudget(max_rows=5, max_cells=20)
        with mock.patch("sim.importers._ods_value",
                        side_effect=AssertionError("row repeated before budget check")):
            with self.assertRaises(ImportError) as caught:
                inspect_document("rows.ods", ods_book(repeated_row), row_budget)
        self.assertEqual(caught.exception.code, "IMPORT_ROW_LIMIT")
        self.assertEqual(row_budget.rows, 0)

        repeated_cell = (
            '<table:table table:name="Repeated"><table:table-row>'
            '<table:table-cell table:number-columns-repeated="11" '
            'office:value-type="string"><text:p>id</text:p></table:table-cell>'
            '</table:table-row></table:table>'
        )
        cell_budget = ImportExpansionBudget(max_rows=20, max_cells=10)
        with mock.patch("sim.importers._ods_value",
                        side_effect=AssertionError("cells repeated before budget check")):
            with self.assertRaises(ImportError) as caught:
                inspect_document("cells.ods", ods_book(repeated_cell), cell_budget)
        self.assertEqual(caught.exception.code, "IMPORT_CELL_LIMIT")
        self.assertEqual(cell_budget.cells, 0)

    def test_ods_expansion_budget_is_shared_across_worksheets(self):
        table = lambda name: (
            f'<table:table table:name="{name}">'
            '<table:table-row><table:table-cell office:value-type="string">'
            '<text:p>id</text:p></table:table-cell></table:table-row>'
            '<table:table-row><table:table-cell office:value-type="string">'
            '<text:p>node</text:p></table:table-cell></table:table-row>'
            '</table:table>'
        )
        budget = ImportExpansionBudget(max_rows=3, max_cells=100)
        with self.assertRaises(ImportError) as caught:
            inspect_document("sheets.ods", ods_book(table("A") + table("B")), budget)
        self.assertEqual(caught.exception.code, "IMPORT_ROW_LIMIT")
        self.assertEqual(budget.rows, 3)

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
        bad_encoding = archive({
            "content.xml": b'<?xml version="1.0" encoding="x-no-such-encoding"?><root/>',
        })
        with self.assertRaises(ImportError) as encoding_error:
            inspect_document("bad-encoding.ods", bad_encoding)
        self.assertEqual(encoding_error.exception.code, "INVALID_XML")
        bad_xml = archive({
            "xl/workbook.xml": b"<workbook>",
            "xl/_rels/workbook.xml.rels": b"<Relationships/>",
        })
        with self.assertRaises(ImportError) as xml_error:
            inspect_document("broken.xlsx", bad_xml)
        self.assertEqual(xml_error.exception.code, "INVALID_XML")

    def test_corrupt_zip_member_crc_returns_a_typed_import_error(self):
        raw = bytearray(archive(
            {"content.xml": b'<root><data>valid</data></root>'},
            compression=zipfile.ZIP_STORED,
        ))
        location = raw.find(b"valid")
        self.assertGreaterEqual(location, 0)
        raw[location] ^= 1
        with self.assertRaises(ImportError) as caught:
            inspect_document("corrupt.ods", bytes(raw))
        self.assertEqual(caught.exception.code, "INVALID_ARCHIVE")

    def test_compression_errors_return_a_typed_import_error(self):
        raw = bytearray(archive(
            {"content.xml": b'<root><data>valid</data></root>'},
            compression=zipfile.ZIP_BZIP2,
        ))
        name_length, extra_length = struct.unpack_from("<HH", raw, 26)
        data_offset = 30 + name_length + extra_length
        raw[data_offset] ^= 0xFF
        with self.assertRaises(ImportError) as caught:
            inspect_document("corrupt-compression.ods", bytes(raw))
        self.assertEqual(caught.exception.code, "INVALID_ARCHIVE")

    def test_duplicate_xlsx_relationship_ids_are_rejected(self):
        workbook = (
            b'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            b'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            b'<sheets><sheet name="Devices" sheetId="1" r:id="rId1"/>'
            b'<sheet name="Clients" sheetId="2" r:id="rId1"/></sheets></workbook>'
        )
        relationships = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Target="worksheets/sheet1.xml"/>'
            b'<Relationship Id="rId1" Target="worksheets/sheet2.xml"/>'
            b'</Relationships>'
        )
        sheet = (
            b'<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            b'<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>id</t></is></c>'
            b'</row></sheetData></worksheet>'
        )
        payload = archive({
            "xl/workbook.xml": workbook,
            "xl/_rels/workbook.xml.rels": relationships,
            "xl/worksheets/sheet1.xml": sheet,
            "xl/worksheets/sheet2.xml": sheet,
        })
        with self.assertRaises(ImportError) as caught:
            inspect_document("duplicate-relationship.xlsx", payload)
        self.assertEqual(caught.exception.code, "INVALID_WORKBOOK_RELATIONSHIP")


if __name__ == "__main__":
    unittest.main()
