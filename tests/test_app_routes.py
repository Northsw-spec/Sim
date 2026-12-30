"""Strict product API routing without bypassing the HTTP access boundary.

Actual HTTP-level access-key, CSRF and browser-origin behavior is tested in
test_http_api.py; this module verifies that dispatch cannot conflate routes,
interpret partial paths or accidentally invoke unrelated run actions.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from http import HTTPStatus
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from sim.app_routes import UnknownApiRoute, dispatch_get, dispatch_post

ROOT = Path(__file__).resolve().parents[1]


class ApiRoutingBoundaryTests(unittest.TestCase):
    def _state(self):
        return SimpleNamespace(
            engine_info=Mock(return_value={"status": "UNAVAILABLE"}),
            capability_summary=Mock(return_value={"registeredAdapters": 9}),
            model_list=Mock(return_value={"total": 0, "items": []}),
            model_coverage=Mock(return_value={"coverage": {"declarationCount": 1274}}),
            model_detail=Mock(return_value={"classification": {"status": "BLOCKED"}}),
            scenarios_list=Mock(return_value=[]),
            list_projects=Mock(return_value=[]),
            list_runs=Mock(return_value=[]),
            get_run=Mock(return_value={"id": "run-one"}),
            load_project=Mock(return_value={"id": "project-one",
                                            "document": {"schemaVersion": 3}}),
            observed_icmp_replies=Mock(return_value={"claim": "ICMP"}),
            observed_arp_counters=Mock(return_value={"claim": "ARP"}),
            observed_ethernet_pcap=Mock(return_value={"claim": "PCAP"}),
            observed_run_cable_hops=Mock(return_value={"claim": "HOPS"}),
            observed_run_timeline=Mock(return_value={"claim": "TIMELINE"}),
            observed_control_ports=Mock(return_value={"claim": "CONTROL"}),
            cancel_run=Mock(return_value={"status": "CANCELLED"}),
            delete_completed_run=Mock(return_value={"status": "DELETED"}),
            start_run=Mock(return_value={"status": "QUEUED"}),
            start_icmp_probe=Mock(return_value={"status": "QUEUED"}),
            start_link_fault_probe=Mock(return_value={"status": "QUEUED"}),
            save_project=Mock(return_value={"id": "project-one"}),
            save_project_layout=Mock(return_value={"id": "project-one"}),
            inventory={},
        )

    def test_exact_get_routes_preserve_capability_and_run_boundaries(self):
        state = self._state()
        learning_path = {
            "schemaVersion": 1,
            "id": "test-path",
            "title": "Test path",
            "description": "Recommended order",
            "lessons": [{
                "order": 1,
                "scenarioId": "direct-hosts",
                "module": "Ethernet",
                "objective": "Verify local delivery.",
                "prerequisiteIds": [],
            }],
        }
        args = {"root": ROOT, "scenario_index": {
            "statusNote": "draft", "learningPath": learning_path,
        }}
        self.assertEqual(
            dispatch_get(state, "/api/capabilities", "/api/capabilities", **args),
            {"registeredAdapters": 9},
        )
        state.scenarios_list.return_value = [{"id": "direct-hosts"}]
        self.assertEqual(
            dispatch_get(state, "/api/scenarios", "/api/scenarios", **args),
            {
                "statusNote": "draft",
                "items": [{"id": "direct-hosts"}],
                "learningPath": learning_path,
            },
        )
        state.scenarios_list.assert_called_once_with()
        self.assertEqual(
            dispatch_get(state, "/api/models/coverage", "/api/models/coverage", **args),
            {"coverage": {"declarationCount": 1274}},
        )
        state.model_coverage.assert_called_once_with()
        self.assertEqual(
            dispatch_get(state, "/api/runs/valid/observations",
                         "/api/runs/valid/observations", **args),
            {"claim": "TIMELINE"},
        )
        state.observed_run_timeline.assert_called_once_with("valid")
        self.assertEqual(
            dispatch_get(state, "/api/runs/valid/control-ports",
                         "/api/runs/valid/control-ports", **args), {"claim": "CONTROL"})
        state.observed_control_ports.assert_called_once_with("valid")
        self.assertEqual(
            dispatch_get(state, "/api/runs/valid", "/api/runs/valid", **args),
            {"id": "run-one"},
        )
        state.get_run.assert_called_once_with("valid")
        self.assertEqual(
            dispatch_get(state, "/api/projects/project-one", "/api/projects/project-one", **args),
            {"id": "project-one", "document": {"schemaVersion": 3}},
        )
        for path in (
            "/api/runs/valid/observations/extra", "/api/runs/valid/evidence",
            "/api/projects/project-one/extra", "/api/scenarios/foo/document/extra",
            "/api/capabilities/extra", "/api/runs/valid/unknown",
            "/api/runs//observations", "/api/runs/valid/cancel",
        ):
            with self.subTest(path=path):
                with self.assertRaises(UnknownApiRoute):
                    dispatch_get(state, path, path, **args)
        state.get_run.assert_called_once()

    def test_model_query_limits_still_belong_to_product_route(self):
        state = self._state()
        options = {"root": ROOT, "scenario_index": {"statusNote": "draft"}}
        out = dispatch_get(
            state, "/api/models",
            "/api/models?q=ospf&offset=200000&limit=1000&kind=module&contextStatus=SOURCE_SCHEMA_READY",
            **options,
        )
        self.assertEqual(out, {"total": 0, "items": []})
        state.model_list.assert_called_once_with(
            "ospf", 100000, 200, "module", "SOURCE_SCHEMA_READY")
        with self.assertRaises(ValueError):
            dispatch_get(state, "/api/models", "/api/models?offset=nope", **options)
        detail = dispatch_get(
            state, "/api/models/inet.queueing.contract.IActivePacketSource",
            "/api/models/inet.queueing.contract.IActivePacketSource", **options)
        self.assertEqual(detail["classification"]["status"], "BLOCKED")
        state.model_detail.assert_called_once_with(
            "inet.queueing.contract.IActivePacketSource")

    def test_post_routes_are_strict_and_do_not_evaluate_undesignated_action(self):
        state = self._state()
        ui_tabs = SimpleNamespace(update=Mock(return_value={"active": 1}))
        self.assertEqual(
            dispatch_post(state, ui_tabs, "/api/runs", {"document": {"schemaVersion": 3}}),
            (HTTPStatus.ACCEPTED, {"status": "QUEUED"}),
        )
        state.start_run.assert_called_once_with({"document": {"schemaVersion": 3}})
        self.assertEqual(
            dispatch_post(state, ui_tabs, "/api/runs/abc/cancel", {}),
            (HTTPStatus.ACCEPTED, {"status": "CANCELLED"}),
        )
        state.cancel_run.assert_called_once_with("abc")
        self.assertEqual(
            dispatch_post(state, ui_tabs, "/api/runs/abc/delete", {}),
            (HTTPStatus.OK, {"status": "DELETED"}),
        )
        state.delete_completed_run.assert_called_once_with("abc")
        for path in (
            "/api/runs/abc/cancel/", "/api/runs/abc/cancel/extra",
            "/api/runs/abc/delete/extra", "/api/runs/abc/evidence",
            "/api/runs/abc/observations", "/api/projects/abc",
            "/api/tools/undocumented", "/api/projects/migrate",
        ):
            with self.subTest(path=path):
                with self.assertRaises(UnknownApiRoute):
                    dispatch_post(state, ui_tabs, path, {})
        state.start_run.assert_called_once()
        state.cancel_run.assert_called_once()
        state.delete_completed_run.assert_called_once()

    def test_validation_contracts_still_reject_extra_json_fields(self):
        state = self._state()
        ui_tabs = SimpleNamespace(update=Mock(return_value={"active": 1}))
        for path, body in (
            ("/api/projects/validate", {"project": {}, "other": 1}),
            ("/api/import/inspect", {"files": [], "other": 1}),
            ("/api/export/spreadsheet", {"format": "xlsx", "extra": 1}),
            ("/api/ui/session", {"action": "join", "other": "fake"}),
        ):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    dispatch_post(state, ui_tabs, path, body)
        self.assertEqual(ui_tabs.update.call_count, 0)
        self.assertEqual(state.start_run.call_count, 0)

    def test_pure_route_module_does_not_import_live_http_handler(self):
        source = (ROOT / "sim/app_routes.py").read_text(encoding="utf-8")
        self.assertNotIn("from .app import", source)
        self.assertNotIn("BaseHTTPRequestHandler", source)
        self.assertNotIn("self.send_response", source)
        self.assertNotIn("self.wfile", source)
        # HTML and signed gzip streaming cannot accidentally be served as JSON.
        self.assertNotIn("archive_run_evidence", source)


if __name__ == "__main__":
    unittest.main()
