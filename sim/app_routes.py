"""Authenticated product API route dispatch, independent of HTTP transport.

Only the HTTP handler performs access-key, Host/Origin and CSRF checks.
This module owns endpoint semantics, input contracts and explicit route
matching. Network protocol execution remains in the canonical AppState
and pinned OMNeT++/INET runner, never in the request layer.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from http import HTTPStatus
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import parse_qs, urlsplit

from .dhcp_capture_analysis import analyze_dhcp_pcap, decode_dhcp_pcap_upload
from .domain import validate_document
from .import_service import apply_import
from .importers import (
    ImportError as DocumentImportError, ImportExpansionBudget, decode_upload,
    inspect_document,
)
from .projects import _document_device_ids, _project_layout
from .engine_readiness import engine_binding_readiness
from .semantic_v3 import FACT_SCHEMAS_PATH


class UnknownApiRoute(LookupError):
    """No declared product endpoint matches this complete path."""


def _require_product_v3(document: Any) -> None:
    """Public product endpoints accept one canonical document format only.

    Both custom projects and reference scenarios use canonical NetworkDocument
    v3. Versioned assertion rubrics are separate contracts, not document formats.
    """
    if not isinstance(document, dict) or type(document.get("schemaVersion")) is not int or document["schemaVersion"] != 3:
        raise ValueError("Only NetworkDocument v3 is supported; v1/v2 have no migration or runtime compatibility")


def dispatch_get(
    state: Any, path: str, raw_path: str, *,
    root: Path, scenario_index: Mapping[str, Any],
) -> dict[str, Any]:
    """Return one JSON GET payload after transport-level authorization."""
    if path == "/api/health":
        # Liveness is cheap; checking the pinned engine hashes is an explicit,
        # separate operation because it reads every native artifact.
        return {"status": "ready", "product": "Sim"}
    if path == "/api/engine/verification":
        return state.engine_info()
    if path == "/api/fact-schema-v3":
        return json.loads(FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
    if path == "/api/capabilities":
        return state.capability_summary()
    if path == "/api/scenarios":
        return {"statusNote": scenario_index["statusNote"], "items": state.scenarios_list(),
                "learningPath": scenario_index["learningPath"]}
    scenario = re.fullmatch(r"/api/scenarios/([^/]+)/document", path)
    if scenario:
        scenario_id = scenario.group(1)
        record = next((item for item in state.scenarios if item["id"] == scenario_id), None)
        if record is None:
            raise KeyError("scenario was not found")
        document = json.loads((root / record["document"]).read_text(encoding="utf-8"))
        _require_product_v3(document)
        return {"document": validate_document(document, state.inventory)}
    if path == "/api/models/coverage":
        return state.model_coverage()
    if path == "/api/models":
        query = parse_qs(urlsplit(raw_path).query)
        term = query.get("q", [""])[0][:120]
        offset = max(0, min(int(query.get("offset", ["0"])[0]), 100_000))
        limit = max(1, min(int(query.get("limit", ["100"])[0]), 200))
        kind = query.get("kind", [""])[0][:40]
        context_status = query.get("contextStatus", [""])[0][:40]
        return state.model_list(term, offset, limit, kind, context_status)
    model = re.fullmatch(r"/api/models/([A-Za-z0-9_.]+)", path)
    if model:
        return state.model_detail(model.group(1))
    if path == "/api/projects":
        return {"items": state.list_projects()}
    if path == "/api/runs":
        return {"items": state.list_runs()}
    project = re.fullmatch(r"/api/projects/([^/]+)", path)
    if project:
        loaded = state.load_project(project.group(1))
        _require_product_v3(loaded["document"])
        return loaded
    # Prefer exact observation routes to generic run details. Resolve the
    # handler only when this complete path was matched.
    observation = re.fullmatch(
        r"/api/runs/([^/]+)/(icmp-replies|arp-counters|ethernet-pcap|cable-hops|control-ports|observations)", path,
    )
    if observation:
        observation_methods = {
            "icmp-replies": state.observed_icmp_replies,
            "arp-counters": state.observed_arp_counters,
            "ethernet-pcap": state.observed_ethernet_pcap,
            "cable-hops": state.observed_run_cable_hops,
            "control-ports": state.observed_control_ports,
            "observations": state.observed_run_timeline,
        }
        return observation_methods[observation.group(2)](observation.group(1))
    live = re.fullmatch(r"/api/runs/([^/]+)/live", path)
    if live:
        return state.live_snapshot(live.group(1))
    run = re.fullmatch(r"/api/runs/([^/]+)", path)
    if run:
        return state.get_run(run.group(1))
    raise UnknownApiRoute(path)


def dispatch_post(
    state: Any, ui_tabs: Any, path: str, payload: dict[str, Any],
) -> tuple[HTTPStatus, dict[str, Any]]:
    """Return (HTTP status, response) for one authorized JSON POST."""
    if path == "/api/auth/check":
        return HTTPStatus.OK, {"authenticated": True}
    if path == "/api/ui/session":
        if set(payload) != {"action", "tabId"}:
            raise ValueError("browser lease accepts only action and tabId")
        return HTTPStatus.OK, ui_tabs.update(payload["action"], payload["tabId"])
    if path == "/api/tools/dhcp-pcap/analyze":
        raw, pool = decode_dhcp_pcap_upload(payload)
        return HTTPStatus.OK, analyze_dhcp_pcap(raw, expected_pool=pool)
    if path == "/api/projects/validate":
        if set(payload) != {"project"} or not isinstance(payload["project"], dict):
            raise ValueError("project validation requires one project object")
        project = payload["project"]
        _require_product_v3(project.get("document"))
        document = validate_document(project.get("document"), state.inventory)
        layout = _project_layout(
            project.get("viewLayout", {}), _document_device_ids(document),
            {r["id"]: (r["sourceId"], r["targetId"]) for r in document.get("relations", [])},
            document["id"],
        )
        readiness = engine_binding_readiness(document, state.inventory)
        source_sha256 = hashlib.sha256(json.dumps(
            document, sort_keys=True, ensure_ascii=False,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")).hexdigest()
        return HTTPStatus.OK, {
            "document": document, "viewLayout": layout,
            "sourceDocumentSha256": source_sha256, **readiness,
        }
    if path == "/api/projects/save":
        _require_product_v3(payload.get("document"))
        return HTTPStatus.OK, state.save_project(payload)
    if path == "/api/projects/layout":
        project_id = payload.get("projectId")
        _require_product_v3(state.load_project(project_id)["document"])
        return HTTPStatus.OK, state.save_project_layout(payload)
    if path == "/api/export/spreadsheet":
        if set(payload) != {"document", "format"}:
            raise ValueError("documentation export requires a source document and format")
        fmt = payload["format"]
        if not isinstance(fmt, str) or fmt not in {"xlsx", "ods"}:
            raise ValueError("supported documentation formats: xlsx, ods")
        source = validate_document(payload["document"], state.inventory)
        if source["schemaVersion"] != 3:
            raise ValueError("source-only XLSX/ODS export requires v3")
        from .documentation_workbook import export_documentation
        raw = export_documentation(source, fmt)
        return HTTPStatus.OK, {
            "filename": "network-documentation." + fmt,
            "contentBase64": base64.b64encode(raw).decode("ascii"),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sourceDocumentId": source["id"], "sourceRevision": source["revision"],
            "claim": "SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE",
            "excludesViewLayout": True,
        }
    if path == "/api/runs":
        return HTTPStatus.ACCEPTED, state.start_run(payload)
    if path == "/api/probes/icmp":
        _require_product_v3(payload.get("document"))
        return HTTPStatus.ACCEPTED, state.start_icmp_probe(payload)
    if path == "/api/probes/link-fault":
        _require_product_v3(payload.get("document"))
        return HTTPStatus.ACCEPTED, state.start_link_fault_probe(payload)
    if path == "/api/import/inspect":
        if set(payload) != {"files"}:
            raise ValueError("import inspection accepts only a files array")
        files = payload.get("files")
        if not isinstance(files, list) or not files or len(files) > 20:
            raise ValueError("select 1–20 source files")
        reports = []
        names: set[str] = set()
        total = 0
        budget = ImportExpansionBudget()
        for item in files:
            name, raw = decode_upload(item)
            if name in names:
                raise DocumentImportError(
                    "DUPLICATE_FILENAME",
                    f"source file name {name!r} occurs more than once",
                )
            names.add(name)
            total += len(raw)
            if total > 16 * 1024 * 1024:
                raise DocumentImportError(
                    "UPLOAD_SIZE_LIMIT", "the combined import exceeds 16 MiB",
                )
            reports.append(inspect_document(name, raw, budget))
        return HTTPStatus.OK, {"files": reports}
    if path == "/api/import/apply":
        return HTTPStatus.OK, apply_import(payload, state.inventory)
    live = re.fullmatch(r"/api/runs/([^/]+)/live", path)
    if live:
        return HTTPStatus.ACCEPTED, state.live_command(live.group(1), payload)
    cancellation = re.fullmatch(r"/api/runs/([^/]+)/cancel", path)
    if cancellation:
        run_id = cancellation.group(1)
        if state.get_run(run_id).get("interactive"):
            raise RuntimeError("interactive runs require the run control token")
        return HTTPStatus.ACCEPTED, state.cancel_run(run_id)
    deletion = re.fullmatch(r"/api/runs/([^/]+)/delete", path)
    if deletion:
        return HTTPStatus.OK, state.delete_completed_run(deletion.group(1))
    raise UnknownApiRoute(path)
