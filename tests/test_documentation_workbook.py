"""Deterministic source-only XLSX/ODS export of the full 100-host lab.

These tests inspect workbook ZIP members/XML, not fabricated INET output.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import unittest
import xml.etree.ElementTree as ET
import zipfile

from sim.documentation_workbook import export_documentation
from tools.legacy_ui_100_fixture import hundred_host_document


class DocumentationWorkbookTests(unittest.TestCase):
    def setUp(self):
        self.document=hundred_host_document()

    def test_exact_100_host_source_counts_and_independent_zip_structure(self):
        for extension in ("xlsx","ods"):
            with self.subTest(format=extension):
                first=export_documentation(self.document,extension)
                self.assertEqual(first,export_documentation(self.document,extension))
                self.assertLess(len(first),16*1024*1024)
                with zipfile.ZipFile(io.BytesIO(first)) as z:
                    self.assertIsNone(z.testzip())
                    names=z.namelist()
                    if extension=="xlsx":
                        self.assertIn("[Content_Types].xml",names)
                        self.assertIn("xl/workbook.xml",names)
                        root=ET.fromstring(z.read("xl/workbook.xml"))
                        ns={"x":"http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
                        sheets=[node.attrib["name"] for node in root.findall(".//x:sheet",ns)]
                        self.assertEqual(sheets,["Document","Devices","Interfaces",
                                                 "Links","Groups","Facts"])
                        expected=(9,104,203,102,1,102)
                        for i,count in enumerate(expected,1):
                            xml=ET.fromstring(z.read(f"xl/worksheets/sheet{i}.xml"))
                            self.assertEqual(len(xml.findall(".//x:sheetData/x:row",ns)),count)
                        interface_xml=z.read("xl/worksheets/sheet3.xml")
                        self.assertIn(b"switch-a-ethg-050",interface_xml)
                        self.assertIn(b"10.77.0.1/24",interface_xml)
                        link_xml=z.read("xl/worksheets/sheet4.xml")
                        self.assertIn(b"core-switch-a-switch-b",link_xml)
                        self.assertNotIn(b"<f>",link_xml)
                    else:
                        self.assertEqual(names[0],"mimetype")
                        self.assertEqual(z.getinfo("mimetype").compress_type,
                                         zipfile.ZIP_STORED)
                        self.assertEqual(z.read("mimetype").decode("ascii"),
                                         "application/vnd.oasis.opendocument.spreadsheet")
                        content=z.read("content.xml")
                        root=ET.fromstring(content)
                        ns={"table":"urn:oasis:names:tc:opendocument:xmlns:table:1.0"}
                        tables=root.findall(".//table:table",ns)
                        self.assertEqual([x.attrib[
                            "{urn:oasis:names:tc:opendocument:xmlns:table:1.0}name"]
                            for x in tables],
                            ["Document","Devices","Interfaces","Links","Groups","Facts"])
                        self.assertEqual(
                            [len(x.findall("table:table-row",ns)) for x in tables],
                            [9,104,203,102,1,102])
                        self.assertIn(b"switch-a-ethg-050",content)
                        self.assertIn(b"10.77.0.1/24",content)
                        self.assertIn(b"core-switch-a-switch-b",content)

    def test_export_contains_source_identity_but_never_layout_coordinates(self):
        before=copy.deepcopy(self.document)
        for extension in ("xlsx","ods"):
            result=export_documentation(self.document,extension)
            self.assertEqual(self.document,before)
            canonical=json.dumps(self.document,sort_keys=True,ensure_ascii=False,
                                 separators=(",",":"),allow_nan=False).encode("utf-8")
            sha=hashlib.sha256(canonical).hexdigest().encode("ascii")
            with zipfile.ZipFile(io.BytesIO(result)) as z:
                xml=(z.read("xl/worksheets/sheet1.xml") if extension=="xlsx"
                     else z.read("content.xml"))
            self.assertIn(sha,xml)
            self.assertIn(b"SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE",xml)
            self.assertIn(b"EXCLUDED",xml)

    def test_fail_closed_unsafe_xml_and_unsupported_formats(self):
        with self.assertRaisesRegex(ValueError,"format"):
            export_documentation(self.document,"csv")
        bad_version=copy.deepcopy(self.document)
        bad_version["schemaVersion"]=3.0
        with self.assertRaisesRegex(ValueError,"canonical NetworkDocument v3"):
            export_documentation(bad_version,"xlsx")
        bad=copy.deepcopy(self.document)
        bad["id"]="bad-\x01source"
        with self.assertRaisesRegex(ValueError,"nonrepresentable"):
            export_documentation(bad,"xlsx")


if __name__=="__main__":
    unittest.main()
