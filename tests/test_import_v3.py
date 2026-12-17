"""Canonical v3 import is source-faithful, atomic and non-inferential."""
from __future__ import annotations

import base64
import csv
import io
import json
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from xml.sax.saxutils import escape

from sim.import_service import apply_import
from sim.domain import DocumentError
from sim.importers import ImportError as DocumentImportError, ImportExpansionBudget

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def graph():
    return {"schemaVersion":3,"id":"import-v3","revision":0,"elements":[],
            "relations":[],"facts":[],"simulation":{"seed":2,"simTimeLimit":"10s"},
            "inetOverrides":{"settings":[],"status":"NO_OVERRIDES"}}


def csv_file(name, columns, rows):
    stream=io.StringIO()
    writer=csv.writer(stream)
    writer.writerow(columns)
    writer.writerows(rows)
    return {"fileName":name,
            "contentBase64":base64.b64encode(stream.getvalue().encode("utf-8")).decode("ascii")}


def mapping(name,target,columns):
    return {"fileName":name,"tableIndex":0,"target":target,
            "columns":{col:index for index,col in enumerate(columns)}}


def ods_upload(tables):
    raw=io.BytesIO()
    with zipfile.ZipFile(raw,"w",compression=zipfile.ZIP_STORED) as archive:
        bodies=[]
        for name,rows in tables:
            row_xml=[]
            for row in rows:
                cells="".join(
                    '<table:table-cell office:value-type="string"><text:p>'
                    +escape(str(value))+'</text:p></table:table-cell>'
                    for value in row
                )
                row_xml.append("<table:table-row>"+cells+"</table:table-row>")
            bodies.append('<table:table table:name="'+escape(name)+'">'
                          +"".join(row_xml)+"</table:table>")
        archive.writestr("content.xml",
            '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
            'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
            'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
            '<office:body><office:spreadsheet>'+"".join(bodies)
            +"</office:spreadsheet></office:body></office:document-content>")
    return {"fileName":"review.ods",
            "contentBase64":base64.b64encode(raw.getvalue()).decode("ascii")}


class GraphImportTests(unittest.TestCase):
    def test_apply_shares_expansion_budget_across_source_files(self):
        columns = ["id", "kind", "properties"]
        files = [csv_file(name, columns, []) for name in ("one.csv", "two.csv")]
        payload = {
            "document": graph(), "files": files,
            "mappings": [mapping("one.csv", "elements", columns)],
        }
        budget = ImportExpansionBudget(max_rows=10, max_cells=8)
        with mock.patch("sim.import_v3.ImportExpansionBudget",
                        return_value=budget) as make_budget:
            with self.assertRaises(DocumentImportError) as caught:
                apply_import(payload, INV)
        self.assertEqual(caught.exception.code, "IMPORT_CELL_LIMIT")
        make_budget.assert_called_once_with()
        self.assertGreater(budget.cells, 0)

    def test_retired_documentation_import_mode_is_rejected(self):
        with self.assertRaises(DocumentImportError):
            apply_import({
                "mode": "documentation-topology-v1",
                "document": graph(), "files": [], "mappings": [],
            }, INV)

    def test_explicit_v3_graph_rows_preserve_source_provenance(self):
        item=csv_file("devices.csv",["id","kind","properties"],[
            ["host","network.device",json.dumps({"binding":{
                "engine":"inet","nedType":"inet.node.inet.StandardHost",
                "gateSizes":{},"parameters":{}}
            })],
        ])
        source=graph()
        result=apply_import({"document":source,"files":[item],
                             "mappings":[mapping("devices.csv","elements",["id","kind","properties"])]},INV)
        self.assertEqual(source["elements"],[])
        self.assertEqual(result["added"]["elements"],1)
        self.assertEqual(result["document"]["elements"][0]["id"],"host")
        self.assertEqual(result["document"]["provenance"]["imports"][0]["objects"][0]["sourceCells"]["id"],"devices.csv:R2C1")
        self.assertEqual(result["document"]["relations"],[])
        self.assertEqual(result["engineCompilable"],True)

    def test_unknown_protocol_facts_are_preserved_but_not_executed(self):
        source=graph()
        item=csv_file("facts.csv",["id","kind","kindVersion","data","references"],[
            ["bgp-1","network.routing.bgp",1,json.dumps({"asn":64512}),"[]"]
        ])
        result=apply_import({"document":source,"files":[item],
                             "mappings":[mapping("facts.csv","facts",
                                        ["id","kind","kindVersion","data","references"])]},INV)
        self.assertEqual(result["document"]["facts"][0]["kind"],"network.routing.bgp")
        self.assertFalse(result["engineCompilable"])
        self.assertEqual(result["engineBlocker"]["code"],"NOT_SEMANTICALLY_BOUND")

    def test_duplicate_identity_is_rejected_without_mutating_workspace(self):
        source=graph()
        item=csv_file("facts.csv",["id","kind","kindVersion","data","references"],[
            ["fact","network.routing.bgp",1,"{}","[]"],
            ["fact","network.routing.bgp",1,"{}","[]"]
        ])
        with self.assertRaisesRegex(DocumentError,"DUPLICATE_ID"):
            apply_import({"document":source,"files":[item],
                          "mappings":[mapping("facts.csv","facts",
                                     ["id","kind","kindVersion","data","references"])]},INV)
        self.assertEqual(source["facts"],[])

    def test_source_formula_cannot_be_executed_as_json_fact(self):
        source=graph()
        item=csv_file("facts.csv",["id","kind","kindVersion","data","references"],[
            ["formula","network.routing.bgp",1,"=2+2","[]"],
        ])
        with self.assertRaises((DocumentImportError,ValueError)):
            apply_import({"document":source,"files":[item],
                          "mappings":[mapping("facts.csv","facts",
                                     ["id","kind","kindVersion","data","references"])]},INV)


    def test_explicit_row_exclusions_are_atomic_and_retained_in_receipt(self):
        source=graph()
        incoming=csv_file("facts.csv",["id","kind","kindVersion","data","references"],[
            ["unique","network.routing.bgp",1,"{}","[]"],
            ["unique","network.routing.bgp",1,"{}","[]"],
        ])
        base={"document":source,"files":[incoming],
              "mappings":[mapping("facts.csv","facts",
                          ["id","kind","kindVersion","data","references"])]}
        candidate=apply_import({**base,"rowDecisions":[
            {"mappingIndex":0,"rowNumber":3,"action":"exclude"}]},INV)
        self.assertEqual(len(candidate["document"]["facts"]),1)
        self.assertEqual(candidate["excluded"],1)
        self.assertEqual(candidate["receipt"]["objects"][0]["sourceRow"],2)
        excluded=candidate["receipt"]["excludedRows"][0]
        self.assertEqual((excluded["sourceRow"],excluded["decision"]),
                         (3,"EXCLUDED_BY_USER"))
        self.assertEqual(source["facts"],[])
        for bad in (
            [{"mappingIndex":0,"rowNumber":4,"action":"exclude"}],
            [{"mappingIndex":0,"rowNumber":3,"action":"include"}],
            [{"mappingIndex":0,"rowNumber":True,"action":"exclude"}],
            [{"mappingIndex":0,"rowNumber":3,"action":"exclude"}]*2,
            [{"mappingIndex":1,"rowNumber":3,"action":"exclude"}],
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(
                    DocumentImportError,"INVALID_ROW_DECISION"):
                apply_import({**base,"rowDecisions":bad},INV)
            self.assertEqual(source["facts"],[])

    def test_invalid_missing_mapping_rejected(self):
        source=graph()
        item=csv_file("facts.csv",["id","kind","kindVersion","data","references"],[
            ["fact","network.routing.bgp",1,"{}","[]"],
        ])
        with self.assertRaisesRegex(DocumentImportError,"INVALID_MAPPING"):
            apply_import({"document":source,"files":[item],
                          "mappings":[mapping("facts.csv","facts",["id","kind"])]},INV)
        invalid_target = mapping("facts.csv","facts",[
            "id","kind","kindVersion","data","references"
        ])
        invalid_target["target"] = []
        with self.assertRaisesRegex(DocumentImportError,"INVALID_MAPPING"):
            apply_import({"document":source,"files":[item],
                          "mappings":[invalid_target]},INV)

    def test_unmapped_columns_require_explicit_exclusion_and_are_receipted(self):
        source=graph()
        item=csv_file("devices.csv",["id","kind","properties","notes"],[
            ["host","network.device",json.dumps({"binding":{
                "engine":"inet","nedType":"inet.node.inet.StandardHost",
                "gateSizes":{},"parameters":{}}}),"not a network fact"]
        ])
        payload={"document":source,"files":[item],
                 "mappings":[mapping("devices.csv","elements",["id","kind","properties"])]}
        before=json.loads(json.dumps(source))
        with self.assertRaisesRegex(DocumentImportError,"UNMAPPED_SOURCE_INFORMATION"):
            apply_import(payload,INV)
        self.assertEqual(source,before)
        result=apply_import({**payload,"columnDecisions":[{
            "fileName":"devices.csv","tableIndex":0,"columnIndex":3,"action":"exclude"
        }]},INV)
        excluded=result["receipt"]["excludedColumns"]
        self.assertEqual(len(excluded),1)
        self.assertEqual(excluded[0]["header"],"notes")
        self.assertEqual(excluded[0]["decision"],"EXCLUDED_BY_USER")
        self.assertEqual(excluded[0]["firstSourceCell"],"devices.csv:R2C4")

    def test_unselected_workbook_sheets_require_explicit_exclusion(self):
        source=graph()
        item=ods_upload([
            ("Devices",[["id","kind","properties"],["host","network.device",
              json.dumps({"binding":{"engine":"inet","nedType":"inet.node.inet.StandardHost",
                             "gateSizes":{},"parameters":{}}})]]),
            ("Notes",[["note"],["router name is not a port"]]),
        ])
        payload={"document":source,"files":[item],
                 "mappings":[{"fileName":"review.ods","tableIndex":0,"target":"elements",
                               "columns":{"id":0,"kind":1,"properties":2}}]}
        with self.assertRaisesRegex(DocumentImportError,"UNMAPPED_SOURCE_INFORMATION"):
            apply_import(payload,INV)
        result=apply_import({**payload,"tableDecisions":[{
            "fileName":"review.ods","tableIndex":1,"action":"exclude"
        }]},INV)
        self.assertEqual(result["receipt"]["excludedTables"][0]["table"],"Notes")
        self.assertEqual(result["receipt"]["excludedTables"][0]["decision"],"EXCLUDED_BY_USER")

    def test_import_row_budget_is_checked_before_candidate_expansion(self):
        source=graph()
        item=csv_file("elements.csv",["id","kind","properties"],[
            [f"node-{index}","network.device","{}"] for index in range(4999)
        ])
        plan=mapping("elements.csv","elements",["id","kind","properties"])
        with self.assertRaisesRegex(DocumentImportError,"IMPORT_RECORD_LIMIT"):
            apply_import({"document":source,"files":[item],
                          "mappings":[plan]*11},INV)
        self.assertEqual(source["elements"],[])

    def test_table_and_column_cannot_both_be_excluded(self):
        source=graph()
        item=ods_upload([
            ("Elements",[["id","kind","properties"],["node","network.device","{}"]]),
            ("Notes",[["note"],["keep source"]]),
        ])
        payload={"document":source,"files":[item],"mappings":[
            {"fileName":"review.ods","tableIndex":0,"target":"elements",
             "columns":{"id":0,"kind":1,"properties":2}}],
            "tableDecisions":[{"fileName":"review.ods","tableIndex":1,"action":"exclude"}],
            "columnDecisions":[{"fileName":"review.ods","tableIndex":1,
                                 "columnIndex":0,"action":"exclude"}],
        }
        with self.assertRaisesRegex(DocumentImportError,"INVALID_IMPORT_DECISION"):
            apply_import(payload,INV)


if __name__=="__main__":
    unittest.main()
