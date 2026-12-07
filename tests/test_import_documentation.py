"""Evidence-preserving, non-executable documentation topology import."""
from __future__ import annotations

import base64
import copy
import json
import unittest
from pathlib import Path

from sim.import_service import apply_import
from sim.importers import ImportError as DocumentImportError, inspect_document
from sim.domain import DocumentError, validate_document
from tools.documentation_source_fixture import workbook_bytes

ROOT=Path(__file__).resolve().parents[1]
INVENTORY=json.loads((ROOT/'capabilities/inet-4.7.0.json').read_text())


def blank():
    return {'schemaVersion':3,'id':'doc-acceptance','revision':0,
            'elements':[],'relations':[],'facts':[],
            'simulation':{'seed':1,'simTimeLimit':'10s'},
            'inetOverrides':{'settings':[],'status':'NO_OVERRIDES'}}


def payload(xlsx:bytes,source=None):
    return {'document':source if source is not None else blank(),
            'mode':'documentation-topology-v1',
            'files':[{'fileName':'consultant-training.xlsx',
                      'contentBase64':base64.b64encode(xlsx).decode('ascii')}]}

class DocumentationTopologyTests(unittest.TestCase):
    def test_22_sheet_report_and_47_node_source_are_non_executable(self):
        source=blank()
        original=copy.deepcopy(source)
        raw=workbook_bytes(report_wrapper=True)
        self.assertEqual(len(inspect_document('source.xlsx',raw)['tables']),22)
        result=apply_import(payload(raw,source),INVENTORY)
        self.assertEqual(source,original)
        self.assertEqual(result['added'],{'elements':47,'relations':46,'facts':0})
        self.assertEqual(result['zoneCount'],15)
        self.assertTrue(result['documentationOnly'])
        self.assertFalse(result['engineCompilable'])
        self.assertEqual(result['engineBlocker']['code'],'NOT_SEMANTICALLY_BOUND')
        self.assertEqual(result['receipt']['sourceFiles'][0]['fileName'],'consultant-training.xlsx')
        self.assertEqual(result['receipt']['objects'][0]['sourceCells']['nodeId'],'SRC Nodes!A2')
        d=result['document']
        self.assertEqual(len(d['provenance']['documentationOverview']['zones']),15)
        self.assertEqual([x['kind'] for x in d['relations']],['documentation.connection']*46)
        self.assertTrue(all('binding' not in x['properties'] for x in d['elements']))
        self.assertEqual(len(d['elements'][0]['properties']['documentation']['interfaces']),1)
        self.assertEqual(validate_document(d,INVENTORY),d)

    def test_six_sheet_profile_works_as_well(self):
        result=apply_import(payload(workbook_bytes(report_wrapper=False)),INVENTORY)
        self.assertEqual(result['added']['elements'],47)
        self.assertEqual(result['added']['relations'],46)
        self.assertIn('Nodes!A2',str(result['receipt']['objects'][0]))

    def test_no_invented_endpoints_duplicate_import_or_formula_evaluation(self):
        original=blank()
        for bad in [workbook_bytes(invalid_link=True),
                    workbook_bytes(report_wrapper=False,formula_cell=True)]:
            with self.subTest(bad=bad[:16]),self.assertRaises((DocumentImportError,DocumentError)):
                apply_import(payload(bad,original),INVENTORY)
            self.assertEqual(original['elements'],[])
        original['elements'].append({'id':'existing','kind':'network.device','properties':{}})
        with self.assertRaisesRegex(DocumentImportError,'empty v3 candidate'):
            apply_import(payload(workbook_bytes(),original),INVENTORY)

    def test_bounded_workbook_sheet_limit(self):
        with self.assertRaisesRegex(DocumentImportError,'WORKSHEET_LIMIT'):
            inspect_document('overflow.xlsx',workbook_bytes(worksheet_count=33))

    def test_legacy_import_path_remains_unmodified(self):
        with self.assertRaises((DocumentImportError,ValueError)):
            apply_import({'document':blank(),'files':[],
                          'mode':'documentation-topology-v1','extra':True},INVENTORY)
        with self.assertRaises((DocumentImportError,ValueError)):
            apply_import({'document':blank(),'files':[],
                          'mappings':[]},INVENTORY)

if __name__=='__main__':unittest.main()
