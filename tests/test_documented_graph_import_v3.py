"""Evidence-preserving, non-executable documentation topology import."""
from __future__ import annotations

import base64
import copy
import io
import hashlib
import json
import unittest
import zipfile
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
            'mode':'source-documented-graph-v3',
            'files':[{'fileName':'consultant-training.xlsx',
                      'contentBase64':base64.b64encode(xlsx).decode('ascii')}]}


def add_unmapped_source_information(raw:bytes)->bytes:
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        files={name:archive.read(name) for name in archive.namelist()}
    nodes=files['xl/worksheets/sheet17.xml'].decode('utf-8')
    nodes=nodes.replace('</row>','<c r="E1" t="inlineStr"><is><t>analystNote</t></is></c></row>',1)
    first_end=nodes.find('</row>')+len('</row>')
    nodes=nodes[:first_end]+nodes[first_end:].replace(
        '</row>','<c r="E2" t="inlineStr"><is><t>review-only</t></is></c></row>',1)
    files['xl/worksheets/sheet17.xml']=nodes.encode('utf-8')
    workbook=files['xl/workbook.xml'].decode('utf-8')
    workbook=workbook.replace('</sheets>','<sheet name="SRC Extras" sheetId="23" r:id="rId23"/></sheets>')
    files['xl/workbook.xml']=workbook.encode('utf-8')
    rels=files['xl/_rels/workbook.xml.rels'].decode('utf-8')
    rels=rels.replace('</Relationships>',
        '<Relationship Id="rId23" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet23.xml"/></Relationships>')
    files['xl/_rels/workbook.xml.rels']=rels.encode('utf-8')
    files['xl/worksheets/sheet23.xml']=(
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>reviewNote</t></is></c></row>'
        '<row r="2"><c r="A2" t="inlineStr"><is><t>keep in workbook</t></is></c></row>'
        '</sheetData></worksheet>').encode('utf-8')
    output=io.BytesIO()
    with zipfile.ZipFile(output,'w',compression=zipfile.ZIP_DEFLATED) as result:
        for name,value in files.items():result.writestr(name,value)
    return output.getvalue()


def duplicate_source_worksheet_name(raw:bytes)->bytes:
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        files={name:archive.read(name) for name in archive.namelist()}
    workbook=files['xl/workbook.xml'].decode('utf-8')
    workbook=workbook.replace('name="Interfaces"','name="Nodes"',1)
    files['xl/workbook.xml']=workbook.encode('utf-8')
    output=io.BytesIO()
    with zipfile.ZipFile(output,'w',compression=zipfile.ZIP_DEFLATED) as result:
        for name,value in files.items():result.writestr(name,value)
    return output.getvalue()

class DocumentationTopologyTests(unittest.TestCase):
    def test_portless_pair_stays_documentary_after_save_open(self):
        from tempfile import TemporaryDirectory
        from sim.app import AppState
        from sim.compiler import compile_document
        raw = workbook_bytes(report_wrapper=False, portless_pair=True)
        result = apply_import(payload(raw), INVENTORY)
        self.assertFalse(result["engineCompilable"])
        document = result["document"]
        with TemporaryDirectory() as root:
            state = AppState(Path(root)/"engine", Path(root)/"data", "key", "csrf")
            saved = state.save_project({"document": document})
            reopened = state.load_project(saved["id"])["document"]
            self.assertEqual(reopened["provenance"], document["provenance"])
            self.assertEqual([e["id"] for e in reopened["elements"]], ["Router-A", "Switch-B"])
            for element in reopened["elements"]:
                self.assertNotIn("binding", element["properties"])
                self.assertEqual(element["properties"]["documentation"]["interfaces"], [])
            relation, = reopened["relations"]
            self.assertEqual((relation["kind"], relation["sourceId"], relation["targetId"]),
                             ("documentation.connection", "Router-A", "Switch-B"))
            with self.assertRaises(DocumentError) as caught:
                compile_document(reopened, INVENTORY)
            self.assertEqual(caught.exception.code, "NOT_SEMANTICALLY_BOUND")
            for interactive in (False, True):
                with self.assertRaises(DocumentError) as rejected:
                    state.start_run({"document": reopened, "interactive": interactive})
                self.assertEqual(rejected.exception.code, "NOT_SEMANTICALLY_BOUND")
            self.assertFalse(state.runs)
            # A fresh application service instance is the Save/Open restart
            # boundary; documentation relations must remain non-executable.
            restarted = AppState(Path(root)/"engine", Path(root)/"data", "key-2", "csrf-2")
            after_restart = restarted.load_project(saved["id"])["document"]
            self.assertEqual(after_restart, reopened)
            self.assertEqual(after_restart["relations"][0]["kind"],
                             "documentation.connection")
            self.assertFalse(after_restart["facts"])
            with self.assertRaises(DocumentError) as restart_blocked:
                restarted.start_run({"document": after_restart})
            self.assertEqual(restart_blocked.exception.code, "NOT_SEMANTICALLY_BOUND")

    def test_promoting_portless_documentation_never_authorizes_motor_start(self):
        from tempfile import TemporaryDirectory
        from sim.app import AppState

        source = apply_import(payload(workbook_bytes(report_wrapper=False, portless_pair=True)),
                              INVENTORY)["document"]

        def promote(document):
            document["relations"][0]["kind"] = "network.physical-link"

        def partial_interface(document):
            document["elements"].append({
                "id": "partial-port", "kind": "network.interface",
                "properties": {"mediaKind": "network.ethernet", "binding": {"index": 0}},
            })

        def forge_receipt(document):
            document["provenance"]["imports"][0]["sourceFiles"][0]["sha256"] = "0" * 64

        with TemporaryDirectory() as root:
            state = AppState(Path(root)/"engine", Path(root)/"data", "key", "csrf")
            for mutate in (promote, partial_interface, forge_receipt):
                document = copy.deepcopy(source)
                mutate(document)
                for interactive in (False, True):
                    with self.subTest(case=mutate.__name__, interactive=interactive):
                        with self.assertRaises(DocumentError):
                            state.start_run({"document": document, "interactive": interactive})
            self.assertEqual(state.runs, {})

    def test_portless_import_survives_failed_publish_and_retry(self):
        import errno
        import os
        import stat
        from concurrent.futures import ThreadPoolExecutor
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from sim.app import AppState

        raw = workbook_bytes(report_wrapper=False, portless_pair=True)
        candidate = apply_import(payload(raw), INVENTORY)
        source_file, = candidate["receipt"]["sourceFiles"]
        self.assertEqual(source_file["fileName"], "consultant-training.xlsx")
        self.assertEqual(source_file["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(candidate["document"]["facts"], [])
        with TemporaryDirectory() as root:
            state = AppState(Path(root)/"engine", Path(root)/"data", "key", "csrf")
            previous = state.save_project({"document": blank()})
            project_id = previous["id"]
            path = state.projects_root / f"{project_id}.json"
            old_raw = path.read_bytes()
            update = {"projectId": project_id, "baseRevision": previous["revision"],
                      "document": candidate["document"],
                      "viewLayout": {"positions": {"Router-A": {"x": 20, "y": 30}}}}
            original_fsync, original_replace = os.fsync, os.replace
            for fail_point in ("staged-file", "published-directory"):
                published = False
                failed = False

                def track_publish(source, destination, *args, **kwargs):
                    nonlocal published
                    result = original_replace(source, destination, *args, **kwargs)
                    if source.endswith(".tmp") and destination == f"{project_id}.json":
                        published = True
                    return result

                def fail_once(fd):
                    nonlocal failed
                    is_directory = stat.S_ISDIR(os.fstat(fd).st_mode)
                    should_fail = (
                        (fail_point == "staged-file" and not is_directory)
                        or (fail_point == "published-directory" and published and is_directory)
                    )
                    if should_fail and not failed:
                        failed = True
                        raise OSError(errno.ENOSPC, "injected persistence failure")
                    return original_fsync(fd)

                with self.subTest(fsync=fail_point), \
                        patch("sim.projects.os.fsync", side_effect=fail_once), \
                        patch("sim.projects.os.replace", side_effect=track_publish):
                    with self.assertRaises(OSError):
                        state.save_project(update)
                self.assertEqual(path.read_bytes(), old_raw)
                self.assertEqual(state.load_project(project_id)["document"], previous["document"])

            with patch("sim.projects.os.replace", side_effect=OSError(errno.EIO, "replace failed")):
                with self.assertRaises(OSError):
                    state.save_project(update)
            self.assertEqual(path.read_bytes(), old_raw)

            def save():
                try:
                    return state.save_project(update)
                except RuntimeError as error:
                    self.assertIn("changed on disk", str(error))
                    return None

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: save(), range(2)))
            saved, = [result for result in results if result is not None]
            reopened = state.load_project(project_id)
            self.assertEqual(reopened["document"], saved["document"])
            self.assertEqual(reopened["viewLayout"], saved["viewLayout"])
            self.assertEqual(reopened["document"]["provenance"], candidate["document"]["provenance"])
            self.assertEqual(reopened["document"]["revision"], previous["revision"] + 1)
            committed = path.read_bytes()
            for corrupt in (b"{", json.dumps({**reopened, "id": "wrong-id"}).encode()):
                path.write_bytes(corrupt)
                with self.assertRaises((ValueError, RuntimeError)):
                    state.load_project(project_id)
            path.write_bytes(committed)
            self.assertEqual(state.load_project(project_id), reopened)

    def test_failed_rollback_is_recovered_before_project_restart_open(self):
        import errno
        import os
        import stat
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from sim.app import AppState

        candidate = apply_import(
            payload(workbook_bytes(report_wrapper=False, portless_pair=True)),
            INVENTORY,
        )["document"]
        with TemporaryDirectory() as root:
            data_root = Path(root) / "data"
            state = AppState(Path(root) / "engine", data_root, "key", "csrf")
            previous = state.save_project({"document": blank()})
            update = {"projectId": previous["id"],
                      "baseRevision": previous["revision"],
                      "document": candidate}
            original_fsync, original_replace = os.fsync, os.replace
            published = False
            fsync_failed = False

            def fail_commit_sync(fd):
                nonlocal fsync_failed
                if published and not fsync_failed and stat.S_ISDIR(os.fstat(fd).st_mode):
                    fsync_failed = True
                    raise OSError(errno.ENOSPC, "injected published-directory fsync failure")
                return original_fsync(fd)

            def fail_rollback_replace(source, destination, *args, **kwargs):
                nonlocal published
                if source == f".{previous['id']}.bak" and destination == f"{previous['id']}.json":
                    raise OSError(errno.EIO, "injected rollback replace failure")
                result = original_replace(source, destination, *args, **kwargs)
                if source.endswith(".tmp") and destination == f"{previous['id']}.json":
                    published = True
                return result

            with patch("sim.projects.os.fsync", side_effect=fail_commit_sync), \
                    patch("sim.projects.os.replace", side_effect=fail_rollback_replace):
                with self.assertRaisesRegex(RuntimeError, "previous project could not be restored"):
                    state.save_project(update)

            project_path = state.projects_root / (previous["id"] + ".json")
            self.assertTrue(json.loads(project_path.read_bytes())["document"]["elements"])
            self.assertTrue(any(name.endswith(".bak")
                                for name in os.listdir(state.projects_root)))

            restarted = AppState(Path(root) / "engine", data_root, "key-2", "csrf-2")
            reopened = restarted.load_project(previous["id"])
            self.assertEqual(reopened["document"], previous["document"])
            self.assertFalse(reopened["document"]["elements"])
            self.assertFalse(any(name.endswith(".bak")
                                 for name in os.listdir(state.projects_root)))

    def test_process_crash_after_project_replace_rolls_back_documentation_import(self):
        import os
        import subprocess
        import sys
        import time
        from tempfile import TemporaryDirectory
        from sim.app import AppState

        candidate = apply_import(
            payload(workbook_bytes(report_wrapper=False, portless_pair=True)),
            INVENTORY,
        )["document"]
        with TemporaryDirectory() as root:
            data_root = Path(root) / "data"
            state = AppState(Path(root) / "engine", data_root, "key", "csrf")
            previous = state.save_project({"document": blank()})
            request_path = Path(root) / "save-request.json"
            request_path.write_text(json.dumps({
                "projectId": previous["id"],
                "baseRevision": previous["revision"],
                "document": candidate,
            }), encoding="utf-8")
            marker = Path(root) / "published-before-fsync"
            child = r'''
import json, sys, time
from pathlib import Path
from sim.app import AppState
import sim.projects as projects
data_root, engine_root, request_path, marker, project_id = map(Path, sys.argv[1:])
request = json.loads(request_path.read_text(encoding="utf-8"))
original_replace = projects.os.replace
def stop_after_publish(source, destination, *args, **kwargs):
    result = original_replace(source, destination, *args, **kwargs)
    if source.endswith(".tmp") and destination == project_id.name + ".json":
        marker.write_text("published", encoding="ascii")
        while True:
            time.sleep(0.1)
    return result
projects.os.replace = stop_after_publish
state = AppState(engine_root, data_root, "key", "csrf")
state.save_project(request)
'''
            process = subprocess.Popen(
                [sys.executable, "-c", child, str(data_root),
                 str(Path(root) / "engine"), str(request_path),
                 str(marker), previous["id"]],
                cwd=ROOT, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 15
                while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                if not marker.exists():
                    _, stderr = process.communicate(timeout=2)
                    self.fail("child did not reach the post-replace crash point: "
                              + stderr.decode("utf-8", errors="replace"))
                process.kill()
                process.wait(timeout=5)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                if process.stderr:
                    process.stderr.close()

            # The normal project-list path runs recovery under the same
            # interprocess lock before exposing a transaction interrupted
            # after rename but before the directory fsync.
            restarted = AppState(Path(root) / "engine", data_root, "key-2", "csrf-2")
            listed = restarted.list_projects()
            self.assertEqual([item["id"] for item in listed], [previous["id"]])
            reopened = restarted.load_project(previous["id"])
            self.assertEqual(reopened["document"], previous["document"])
            self.assertFalse(reopened["document"]["elements"])
            self.assertFalse(any(name.endswith((".bak", ".tmp"))
                                 for name in os.listdir(state.projects_root)))

    def test_process_crash_after_durable_commit_keeps_documentation_import(self):
        import os
        import subprocess
        import sys
        import time
        from tempfile import TemporaryDirectory
        from sim.app import AppState

        candidate = apply_import(
            payload(workbook_bytes(report_wrapper=False, portless_pair=True)),
            INVENTORY,
        )["document"]
        with TemporaryDirectory() as root:
            data_root = Path(root) / "data"
            state = AppState(Path(root) / "engine", data_root, "key", "csrf")
            previous = state.save_project({"document": blank()})
            request_path = Path(root) / "save-request.json"
            request_path.write_text(json.dumps({
                "projectId": previous["id"],
                "baseRevision": previous["revision"],
                "document": candidate,
            }), encoding="utf-8")
            marker = Path(root) / "committed-before-journal-cleanup"
            child = r'''
import json, sys, time
from pathlib import Path
from sim.app import AppState
import sim.projects as projects
data_root, engine_root, request_path, marker, project_id = map(Path, sys.argv[1:])
request = json.loads(request_path.read_text(encoding="utf-8"))
original_unlink = projects.os.unlink
def stop_before_journal_cleanup(path, *args, **kwargs):
    if path == f".{project_id.name}.txn":
        marker.write_text("committed", encoding="ascii")
        while True:
            time.sleep(0.1)
    return original_unlink(path, *args, **kwargs)
projects.os.unlink = stop_before_journal_cleanup
state = AppState(engine_root, data_root, "key", "csrf")
state.save_project(request)
'''
            process = subprocess.Popen(
                [sys.executable, "-c", child, str(data_root),
                 str(Path(root) / "engine"), str(request_path),
                 str(marker), previous["id"]],
                cwd=ROOT, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 15
                while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                if not marker.exists():
                    _, stderr = process.communicate(timeout=2)
                    self.fail("child did not reach committed cleanup point: "
                              + stderr.decode("utf-8", errors="replace"))
                process.kill()
                process.wait(timeout=5)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                if process.stderr:
                    process.stderr.close()

            restarted = AppState(Path(root) / "engine", data_root, "key-2", "csrf-2")
            reopened = restarted.load_project(previous["id"])
            self.assertEqual(reopened["document"]["elements"], candidate["elements"])
            self.assertEqual(reopened["document"]["relations"], candidate["relations"])
            self.assertFalse(reopened["document"]["facts"])
            self.assertFalse(any(name.endswith((".bak", ".tmp", ".txn"))
                                 for name in os.listdir(state.projects_root)))

    def test_22_sheet_report_and_47_node_source_are_non_executable(self):
        source=blank()
        original=copy.deepcopy(source)
        raw=workbook_bytes(report_wrapper=True)
        self.assertEqual(len(inspect_document('source.xlsx',raw)['tables']),22)
        decisions=[{'fileName':'consultant-training.xlsx','tableIndex':i,
                    'action':'exclude'} for i in range(16)]
        result=apply_import({**payload(raw,source),'tableDecisions':decisions},INVENTORY)
        self.assertEqual(source,original)
        self.assertEqual(result['added'],{'elements':47,'relations':46,'facts':0})
        self.assertEqual(result['zoneCount'],15)
        self.assertTrue(result['documentationOnly'])
        self.assertFalse(result['engineCompilable'])
        self.assertEqual(result['engineBlocker']['code'],'NOT_SEMANTICALLY_BOUND')
        self.assertEqual(result['receipt']['sourceFiles'][0]['fileName'],'consultant-training.xlsx')
        self.assertEqual(next(item['sourceCells']['nodeId'] for item in result['receipt']['objects']
                            if item['target']=='elements' and item['objectId']=='node000'),
                         'SRC Nodes!A2')
        d=result['document']
        self.assertEqual(len(d['provenance']['documentationOverview']['zones']),15)
        self.assertEqual([x['kind'] for x in d['relations']],['documentation.connection']*46)
        self.assertTrue(all('binding' not in x['properties'] for x in d['elements']))
        self.assertEqual(len(d['elements'][0]['properties']['documentation']['interfaces']),1)
        self.assertEqual(validate_document(d,INVENTORY),d)

    def test_unknown_documentation_columns_and_sheets_need_explicit_receipt(self):
        raw=add_unmapped_source_information(workbook_bytes(report_wrapper=True))
        request=payload(raw)
        with self.assertRaisesRegex(DocumentImportError,'UNMAPPED_SOURCE_INFORMATION'):
            apply_import(request,INVENTORY)
        decisions=[{'fileName':'consultant-training.xlsx','tableIndex':i,
                    'action':'exclude'} for i in [*range(16),22]]
        result=apply_import({**request,'tableDecisions':decisions,
            'columnDecisions':[{'fileName':'consultant-training.xlsx','tableIndex':16,
                                'columnIndex':4,'action':'exclude'}]},INVENTORY)
        self.assertEqual(len(result['receipt']['excludedTables']),17)
        excluded=result['receipt']['excludedColumns'][0]
        self.assertEqual(excluded['header'],'analystNote')
        self.assertEqual(excluded['firstSourceCell'],'SRC Nodes!E2')
        self.assertEqual(excluded['decision'],'EXCLUDED_BY_USER')

    def test_six_sheet_profile_works_as_well(self):
        result=apply_import(payload(workbook_bytes(report_wrapper=False)),INVENTORY)
        self.assertEqual(result['added']['elements'],47)
        self.assertEqual(result['added']['relations'],46)
        node_receipt=next(item for item in result['receipt']['objects']
                          if item['target']=='elements' and item['objectId']=='node000')
        self.assertEqual(node_receipt['sourceCells']['nodeId'],'Nodes!A2')

    def test_two_complete_documentation_profiles_are_rejected_as_ambiguous(self):
        source=workbook_bytes(report_wrapper=False,both_profiles=True)
        with self.assertRaisesRegex(DocumentImportError,'multiple complete documentation source profiles'):
            apply_import(payload(source),INVENTORY)

    def test_documentation_receipts_bind_each_imported_value_to_its_cell(self):
        decisions=[{'fileName':'consultant-training.xlsx','tableIndex':i,
                    'action':'exclude'} for i in range(16)]
        request={**payload(workbook_bytes(report_wrapper=True)),'tableDecisions':decisions}
        result=apply_import(request,INVENTORY)
        objects=result['receipt']['objects']

        def source_cells(target, object_id):
            item=next(item for item in objects
                      if item['target']==target and item['objectId']==object_id)
            return item['sourceCells']

        for target, object_id, fields in (
            ('documentation.zone','zone00', {
                'zoneId':'SRC Zones!A2', 'displayName':'SRC Zones!B2',
                'kind':'SRC Zones!C2'}),
            ('documentation.layout','node000', {
                'nodeId':'SRC Layout!A2', 'rank':'SRC Layout!B2'}),
            ('elements','node000', {
                'nodeId':'SRC Nodes!A2', 'displayName':'SRC Nodes!B2',
                'type':'SRC Nodes!C2', 'zoneId':'SRC Nodes!D2'}),
            ('documentation.interface','node000:primary', {
                'nodeId':'SRC Interfaces!A2', 'interfaceId':'SRC Interfaces!B2',
                'name':'SRC Interfaces!C2', 'IPv4':'SRC Interfaces!D2',
                'prefix':'SRC Interfaces!E2'}),
            ('documentation.connection','link000', {
                'linkId':'SRC Links!A2', 'nodeA':'SRC Links!B2',
                'nodeB':'SRC Links!C2', 'kind':'SRC Links!D2',
                'Medium':'SRC Links!E2'}),
            ('documentation.metadata','fixture', {
                'scenarioId':'SRC Metadata!A2', 'title':'SRC Metadata!B2',
                'notice':'SRC Metadata!C2'}),
        ):
            with self.subTest(target=target, object_id=object_id):
                cells=source_cells(target,object_id)
                for field, expected in fields.items():
                    self.assertEqual(cells[field],expected)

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

    def test_duplicate_source_worksheet_names_are_rejected_as_ambiguous(self):
        with self.assertRaisesRegex(DocumentImportError,'duplicate worksheet names'):
            apply_import(payload(duplicate_source_worksheet_name(
                workbook_bytes(report_wrapper=False))),INVENTORY)

    def test_legacy_import_path_remains_unmodified(self):
        with self.assertRaises((DocumentImportError,ValueError)):
            apply_import({'document':blank(),'files':[],
                          'mode':'source-documented-graph-v3','extra':True},INVENTORY)
        with self.assertRaises((DocumentImportError,ValueError)):
            apply_import({'document':blank(),'files':[],
                          'mappings':[]},INVENTORY)

if __name__=='__main__':unittest.main()
