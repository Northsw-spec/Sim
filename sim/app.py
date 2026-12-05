"""Local Chrome application service for Sim.

The web process owns projects, validation, imports and OMNeT++ process control.
It has no network protocol simulator: every run is delegated to the real
version-pinned OMNeT++/INET runner.
"""

from __future__ import annotations

import argparse
import copy
import html
import json
import math
import os
import re
import secrets
import shlex
import signal
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .compiler import compile_document
from .domain import DocumentError, validate_document
from .importers import ImportError as DocumentImportError, decode_upload, inspect_document


ROOT = Path(__file__).resolve().parents[1]
INVENTORY_PATH = ROOT / "capabilities" / "inet-4.7.0.json"
SCENARIOS_PATH = ROOT / "capabilities" / "scenarios.json"
SCENARIO_INDEX = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))
# The import API carries files as base64 within one JSON request. Allow the
# encoded form of its 16 MiB combined raw-file limit plus normal JSON overhead.
MAX_JSON_BYTES = 24 * 1024 * 1024
ID_RE = re.compile(r"^[0-9a-f]{32}$")

MODEL_PROFILES = {
    "inet.node.inet.StandardHost": {"title": "StandardHost", "gateSizes": {"ethg": 1}, "parameters": {}},
    "inet.node.ethernet.EthernetSwitch": {"title": "EthernetSwitch", "gateSizes": {"ethg": 2}, "parameters": {"hasStp": False}},
    "inet.node.inet.OspfRouter": {"title": "OspfRouter", "gateSizes": {"ethg": 2}, "parameters": {}},
}


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _project_layout(value: Any, module_ids: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) - {"positions", "zoom"}:
        raise ValueError("viewLayout must contain only positions and zoom")
    positions = value.get("positions", {})
    if not isinstance(positions, dict):
        raise ValueError("viewLayout.positions must be an object")
    clean: dict[str, dict[str, float]] = {}
    for module_id, position in positions.items():
        if module_id not in module_ids or not isinstance(position, dict) or set(position) != {"x", "y"}:
            raise ValueError("viewLayout positions must refer to existing modules and contain x/y")
        x, y = position["x"], position["y"]
        if not _finite_number(x) or not _finite_number(y) or abs(x) > 100_000 or abs(y) > 100_000:
            raise ValueError("viewLayout positions must be finite and within ±100000")
        clean[module_id] = {"x": float(x), "y": float(y)}
    zoom = value.get("zoom", 1)
    if not _finite_number(zoom) or zoom < 0.1 or zoom > 5:
        raise ValueError("viewLayout.zoom must be from 0.1 to 5")
    return {"positions": clean, "zoom": float(zoom)}


class AppState:
    def __init__(self, engine_root: Path, data_root: Path, access_key: str, csrf_token: str):
        self.engine_root = engine_root.resolve()
        self.data_root = data_root.resolve()
        self.projects_root = self.data_root / "projects"
        self.runs_root = self.data_root / "runs"
        self.extensions_root = self.data_root / "extensions"
        self.projects_root.mkdir(parents=True, exist_ok=True)
        self.runs_root.mkdir(parents=True, exist_ok=True)
        self.extensions_root.mkdir(parents=True, exist_ok=True)
        self.access_key = access_key
        self.csrf_token = csrf_token
        self.inventory = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
        self.scenarios = SCENARIO_INDEX["scenarios"]
        self.runs: dict[str, dict[str, Any]] = {}
        self.extensions: dict[str, Path] = {}
        self.lock = threading.RLock()

    def engine_info(self) -> dict[str, Any]:
        inet_root = self.engine_root / "inet-4.7.0"
        opp_root = self.engine_root / "omnetpp-6.4.0"
        library = inet_root / "src" / "libINET.so"
        opp_run = opp_root / "bin" / "opp_run"
        opp_env = self.engine_root / "opp-env-venv" / "bin" / "opp_env"
        activation = self.engine_root / "activate.sh"
        expected = self.inventory.get("inet", {}).get("sharedLibrary", {}).get("sha256")
        import hashlib

        actual = None
        if library.is_file():
            digest = hashlib.sha256()
            with library.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            actual = digest.hexdigest()
        available = all(path.is_file() for path in (library, opp_run, opp_env, activation)) and os.access(opp_run, os.X_OK)
        return {
            "available": available,
            "verifiedLibraryHash": actual == expected,
            "engineRoot": str(self.engine_root),
            "omnetpp": "6.4.0",
            "inet": self.inventory.get("inet", {}).get("version"),
            "inetVersionMetadata": self.inventory.get("inet", {}).get("versionFile"),
            "inetLibrary": str(library),
            "inetLibrarySha256": actual,
            "libraryHashMatchesInventory": actual == expected,
        }

    def capability_summary(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.inventory["schemaVersion"],
            "inet": self.inventory["inet"],
            "discoveredDeclarationCount": self.inventory["inet"]["declarationCount"],
            "discoveredDeclarations": len(self.inventory["declarations"]),
            "productModules": self.inventory.get("productModules", []),
            "statusNote": "DISCOVERED_UPSTREAM means a NED declaration exists; it does not mean the model compiles or is scenario verified.",
        }

    def scenarios_list(self) -> list[dict[str, Any]]:
        return [{key: value for key, value in item.items() if key not in {"document", "expectations"}} for item in self.scenarios]

    def model_list(self, query: str = "", offset: int = 0, limit: int = 100) -> dict[str, Any]:
        records = []
        for item in self.inventory["declarations"]:
            records.append({**item, "profile": MODEL_PROFILES.get(item["type"])})
        for item in self.inventory.get("productModules", []):
            records.append({**item, "profile": None})
        if query:
            needle = query.casefold()
            records = [item for item in records if needle in item["type"].casefold() or needle in item.get("kind", "").casefold()]
        records.sort(key=lambda item: item["type"])
        return {"total": len(records), "offset": offset, "items": records[offset:offset + limit]}

    def list_projects(self) -> list[dict[str, Any]]:
        projects = []
        for path in self.projects_root.glob("*.json"):
            if path.is_symlink() or not ID_RE.fullmatch(path.stem):
                continue
            try:
                if path.stat().st_size > 4 * 1024 * 1024:
                    continue
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            projects.append({"id": path.stem, "name": data.get("name", "Untitled"), "revision": data.get("document", {}).get("revision", 0), "updatedAt": data.get("updatedAt")})
        return sorted(projects, key=lambda item: item.get("updatedAt") or "", reverse=True)

    def load_project(self, project_id: str) -> dict[str, Any]:
        if not ID_RE.fullmatch(project_id):
            raise KeyError("invalid project id")
        path = self.projects_root / f"{project_id}.json"
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
            raise KeyError("project was not found")
        project = json.loads(path.read_text(encoding="utf-8"))
        document = validate_document(project.get("document"), self.inventory)
        layout = _project_layout(project.get("viewLayout", {}), {module["id"] for module in document["modules"]})
        return {"id": project_id, "name": project.get("name", "Untitled"), "document": document, "viewLayout": layout, "updatedAt": project.get("updatedAt")}

    def save_project(self, payload: dict[str, Any]) -> dict[str, Any]:
        if set(payload) - {"projectId", "baseRevision", "name", "document", "viewLayout"}:
            raise ValueError("unsupported project fields")
        document = validate_document(payload.get("document"), self.inventory)
        name = payload.get("name", "Nytt nätverkslabb")
        if not isinstance(name, str) or not name.strip() or len(name) > 120 or any(ord(char) < 32 for char in name):
            raise ValueError("project name must be 1–120 printable characters")
        layout = _project_layout(payload.get("viewLayout", {}), {module["id"] for module in document["modules"]})
        project_id = payload.get("projectId")
        if project_id is None:
            project_id = uuid.uuid4().hex
            current_revision = 0
        else:
            if not isinstance(project_id, str) or not ID_RE.fullmatch(project_id):
                raise ValueError("invalid project id")
            path = self.projects_root / f"{project_id}.json"
            if path.is_symlink() or not path.is_file():
                raise KeyError("project was not found")
            current = json.loads(path.read_text(encoding="utf-8"))
            current_revision = current.get("document", {}).get("revision")
            if payload.get("baseRevision") != current_revision:
                raise RuntimeError("project changed on disk; reload it before saving")
        document = dict(document)
        document["revision"] = current_revision + 1
        project = {"schemaVersion": 1, "id": project_id, "name": name.strip(), "document": document, "viewLayout": layout, "updatedAt": now_utc()}
        rendered = json.dumps(project, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        path = self.projects_root / f"{project_id}.json"
        temporary = self.projects_root / f".{project_id}.{secrets.token_hex(8)}.tmp"
        try:
            with temporary.open("x", encoding="utf-8") as stream:
                stream.write(rendered)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(self.projects_root, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)
        return {"id": project_id, "name": project["name"], "revision": document["revision"], "updatedAt": project["updatedAt"], "document": document, "viewLayout": layout}

    def _ensure_extension(self, extension_name: str) -> Path:
        with self.lock:
            existing = self.extensions.get(extension_name)
            if existing and existing.is_file():
                return existing
            if extension_name != "SimStpObserver":
                raise RuntimeError(f"no builder is registered for product extension {extension_name!r}")
            command = [sys.executable, str(ROOT / "tools" / "build_product_extension.py"), "--engine-root", str(self.engine_root), "--output", str(self.extensions_root)]
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=180)
            if result.returncode != 0:
                raise RuntimeError("product extension build failed: " + (result.stdout + result.stderr)[-3000:])
            try:
                data = json.loads(result.stdout)
                path = Path(data["manifest"]).resolve()
            except (json.JSONDecodeError, KeyError, TypeError) as error:
                raise RuntimeError("product extension builder did not return a valid manifest") from error
            if not path.is_file() or path.parent.parent.resolve() != self.extensions_root.resolve():
                raise RuntimeError("product extension manifest is outside the configured application work directory")
            self.extensions[extension_name] = path
            return path

    def _extension_manifest_for(self, document: dict[str, Any]) -> Path | None:
        used = {module["nedType"] for module in document["modules"]}
        products = {item["type"]: item for item in self.inventory.get("productModules", [])}
        extensions = {products[model].get("extension") for model in used if model in products}
        if not extensions:
            return None
        if len(extensions) != 1:
            raise RuntimeError("one run cannot combine product extensions until their compatibility is explicitly verified")
        return self._ensure_extension(next(iter(extensions)))

    def _run_worker(self, run_id: str, request: dict[str, Any], run_root: Path) -> None:
        cancel_file = run_root / "cancel.request"
        try:
            with self.lock:
                run = self.runs[run_id]
                run["status"] = "PREPARING"
                run["updatedAt"] = now_utc()
            if request.get("scenarioId"):
                scenario = next((item for item in self.scenarios if item["id"] == request["scenarioId"]), None)
                if scenario is None:
                    raise ValueError("unknown training scenario")
                document_path = ROOT / scenario["document"]
                expectations_path = ROOT / scenario["expectations"]
                document = json.loads(document_path.read_text(encoding="utf-8"))
            else:
                document = validate_document(request.get("document"), self.inventory)
                document_path = run_root / "document.json"
                document_path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                expectations = request.get("expectations", {"schemaVersion": 1, "assertions": []})
                if not isinstance(expectations, dict) or set(expectations) - {"schemaVersion", "assertions", "logContains"} or expectations.get("schemaVersion") != 1:
                    raise ValueError("expectations must use the safe schemaVersion 1 shape")
                expectations_path = run_root / "expectations.json"
                expectations_path.write_text(json.dumps(expectations, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            validate_document(document, self.inventory)
            compile_document(document, self.inventory)
            if cancel_file.exists():
                with self.lock:
                    self.runs[run_id].update({"status": "CANCELLED", "finishedAt": now_utc(), "cancelled": True})
                return
            extension_manifest = self._extension_manifest_for(document)
            run_args = [
                sys.executable, str(ROOT / "tools" / "run_scenario.py"), str(document_path), str(expectations_path),
                "--engine-root", str(self.engine_root), "--inventory", str(INVENTORY_PATH),
                "--output", str(run_root / "engine-evidence"), "--timeout", "180", "--cancel-file", str(cancel_file),
            ]
            if extension_manifest:
                run_args.extend(["--extensions", str(extension_manifest)])
            with self.lock:
                self.runs[run_id].update({"status": "RUNNING", "updatedAt": now_utc(), "extensionManifest": str(extension_manifest) if extension_manifest else None})
            process = subprocess.Popen(run_args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            with self.lock:
                self.runs[run_id]["process"] = process
            stdout, _ = process.communicate()
            manifests = sorted((run_root / "engine-evidence").glob("scenario-*/manifest.json"), key=lambda path: path.stat().st_mtime)
            if manifests:
                manifest_path = manifests[-1]
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                with self.lock:
                    self.runs[run_id].update({"status": manifest["status"], "manifest": manifest, "manifestPath": str(manifest_path), "exitCode": process.returncode, "finishedAt": now_utc(), "stdoutTail": stdout[-4000:]})
            else:
                with self.lock:
                    status = "CANCELLED" if cancel_file.exists() else "ENGINE_ERROR"
                    self.runs[run_id].update({"status": status, "exitCode": process.returncode, "finishedAt": now_utc(), "error": stdout[-4000:]})
        except (ValueError, KeyError, DocumentError, DocumentImportError, OSError, subprocess.SubprocessError, RuntimeError) as error:
            with self.lock:
                self.runs[run_id].update({"status": "ENGINE_ERROR" if isinstance(error, RuntimeError) else "INVALID_MODEL", "error": str(error), "finishedAt": now_utc()})

    def start_run(self, request: dict[str, Any]) -> dict[str, Any]:
        if set(request) - {"scenarioId", "document", "expectations"}:
            raise ValueError("unsupported simulation request fields")
        if bool(request.get("scenarioId")) == bool(request.get("document")):
            raise ValueError("provide exactly one of scenarioId or document")
        run_id = uuid.uuid4().hex
        run_root = self.runs_root / run_id
        run_root.mkdir()
        record = {"id": run_id, "status": "QUEUED", "createdAt": now_utc(), "updatedAt": now_utc(), "runDirectory": str(run_root)}
        with self.lock:
            self.runs[run_id] = record
        worker = threading.Thread(target=self._run_worker, args=(run_id, copy.deepcopy(request), run_root), name=f"sim-run-{run_id[:8]}", daemon=True)
        worker.start()
        return {key: value for key, value in record.items() if key != "process"}

    def get_run(self, run_id: str) -> dict[str, Any]:
        if not ID_RE.fullmatch(run_id):
            raise KeyError("run was not found")
        with self.lock:
            run = self.runs.get(run_id)
            if run is None:
                raise KeyError("run was not found")
            return {key: value for key, value in run.items() if key != "process"}

    def cancel_run(self, run_id: str) -> dict[str, Any]:
        if not ID_RE.fullmatch(run_id):
            raise KeyError("run was not found")
        with self.lock:
            run = self.runs.get(run_id)
            if run is None:
                raise KeyError("run was not found")
            if run.get("status") in {"SCENARIO_VERIFIED", "SCENARIO_REJECTED", "ENGINE_TESTED", "ENGINE_ERROR", "INVALID_MODEL", "TIMEOUT", "NOT_OBSERVABLE", "CANCELLED"}:
                return self.get_run(run_id)
            Path(run["runDirectory"], "cancel.request").touch(exist_ok=True)
            run["cancelRequested"] = True
            run["updatedAt"] = now_utc()
            return {key: value for key, value in run.items() if key != "process"}


def _mapped_value(row: dict[str, Any], index: Any, field: str, required: bool = False) -> tuple[Any, str | None]:
    if index is None:
        if required:
            raise ValueError(f"a source column must be mapped to {field}")
        return None, None
    if not isinstance(index, int) or isinstance(index, bool) or index < 0 or index >= len(row["values"]):
        raise ValueError(f"invalid source column index for {field}")
    if index in row.get("formulas", {}):
        raise ValueError(f"formula cell {row['cells'][index]} was not executed and cannot be applied to {field}")
    value = row["values"][index]
    if required and (value is None or value == ""):
        raise ValueError(f"required value for {field} is empty at {row['cells'][index]}")
    return value, row["cells"][index]


def _json_field(value: Any, field: str, default: dict[str, Any]) -> dict[str, Any]:
    if value in (None, ""):
        return default
    try:
        result = json.loads(value) if isinstance(value, str) else value
    except json.JSONDecodeError as error:
        raise ValueError(f"{field} must contain JSON: {error}") from error
    if not isinstance(result, dict):
        raise ValueError(f"{field} must be a JSON object")
    return result


def apply_import(payload: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    if set(payload) != {"document", "files", "mappings"}:
        raise ValueError("import apply requires document, files, and explicit mappings")
    document = copy.deepcopy(validate_document(payload["document"], inventory))
    files = payload["files"]
    mappings = payload["mappings"]
    if not isinstance(files, list) or not files or len(files) > 20 or not isinstance(mappings, list) or not mappings:
        raise ValueError("select 1–20 files and at least one explicit mapping")
    inspected: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    for item in files:
        name, raw = decode_upload(item)
        total_bytes += len(raw)
        if total_bytes > 16 * 1024 * 1024:
            raise DocumentImportError("UPLOAD_SIZE_LIMIT", "the combined import exceeds 16 MiB")
        inspected[name] = inspect_document(name, raw)
    candidate = copy.deepcopy(document)
    imported_modules: list[dict[str, Any]] = []
    imported_links: list[dict[str, Any]] = []
    receipt_rows: list[dict[str, Any]] = []
    allowed_device_fields = {"id", "nedType", "nedName", "gateSizes", "parameters"}
    allowed_link_fields = {"id", "sourceModuleId", "sourceGate", "sourceIndex", "destinationModuleId", "destinationGate", "destinationIndex", "channelType", "channelParameters"}
    for mapping in mappings:
        if not isinstance(mapping, dict) or set(mapping) != {"fileName", "tableIndex", "target", "columns"}:
            raise ValueError("each mapping must contain fileName, tableIndex, target, and columns")
        report = inspected.get(mapping["fileName"])
        target = mapping["target"]
        columns = mapping["columns"]
        index = mapping["tableIndex"]
        if report is None or not isinstance(index, int) or index < 0 or index >= len(report["tables"]):
            raise ValueError("mapping refers to a file or table that was not inspected")
        if target not in {"devices", "links"} or not isinstance(columns, dict):
            raise ValueError("mapping target must be devices or links")
        allowed_fields = allowed_device_fields if target == "devices" else allowed_link_fields
        if set(columns) - allowed_fields:
            raise ValueError(f"unsupported {target} mapping fields: {', '.join(sorted(set(columns) - allowed_fields))}")
        table = report["tables"][index]
        if not table["headers"]:
            raise ValueError(f"table {table['name']!r} has no header row")
        required = {"id", "nedType"} if target == "devices" else {"id", "sourceModuleId", "sourceGate", "sourceIndex", "destinationModuleId", "destinationGate", "destinationIndex"}
        if required - set(columns):
            raise ValueError(f"map required columns for {', '.join(sorted(required - set(columns)))}")
        for row in table["rows"]:
            record: dict[str, Any] = {}
            source_cells: dict[str, str] = {}
            for field, column_index in columns.items():
                value, source_cell = _mapped_value(row, column_index, field, field in required)
                if source_cell:
                    source_cells[field] = source_cell
                if value is not None:
                    record[field] = value
            if target == "devices":
                module = {"id": str(record["id"]), "nedType": str(record["nedType"]), "gateSizes": _json_field(record.get("gateSizes"), "gateSizes", {}), "parameters": _json_field(record.get("parameters"), "parameters", {})}
                if record.get("nedName") not in (None, ""):
                    module["nedName"] = str(record["nedName"])
                imported_modules.append(module)
                object_id = module["id"]
            else:
                try:
                    source_index = int(record["sourceIndex"])
                    destination_index = int(record["destinationIndex"])
                except (TypeError, ValueError) as error:
                    raise ValueError("link port indexes must be integers") from error
                link = {
                    "id": str(record["id"]),
                    "source": {"moduleId": str(record["sourceModuleId"]), "gate": str(record["sourceGate"]), "index": source_index},
                    "destination": {"moduleId": str(record["destinationModuleId"]), "gate": str(record["destinationGate"]), "index": destination_index},
                }
                if record.get("channelType"):
                    link["channelType"] = str(record["channelType"])
                    link["channelParameters"] = _json_field(record.get("channelParameters"), "channelParameters", {})
                imported_links.append(link)
                object_id = link["id"]
            receipt_rows.append({"target": target, "objectId": object_id, "sourceRow": row["rowNumber"], "sourceCells": source_cells, "fileName": mapping["fileName"], "table": table["name"]})
    candidate["modules"].extend(imported_modules)
    candidate["links"].extend(imported_links)
    provenance = candidate.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {"prior": provenance} if provenance is not None else {}
    receipts = provenance.setdefault("imports", [])
    if not isinstance(receipts, list):
        raise ValueError("project provenance.imports must be an array")
    receipt = {"sourceFiles": [{"fileName": name, "sha256": report["sha256"], "sizeBytes": report["sizeBytes"]} for name, report in inspected.items()], "appliedAt": now_utc(), "objects": receipt_rows}
    receipts.append(receipt)
    candidate["provenance"] = provenance
    candidate = validate_document(candidate, inventory)
    compile_document(candidate, inventory)
    return {"document": candidate, "receipt": receipt, "inspection": list(inspected.values()), "added": {"devices": len(imported_modules), "links": len(imported_links)}}


class SimRequestHandler(BaseHTTPRequestHandler):
    server_version = "SimLocal/0.1"
    sys_version = ""

    @property
    def state(self) -> AppState:
        return self.server.app_state  # type: ignore[attr-defined]

    def _headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'")

    def _json(self, status: int, data: Any) -> None:
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._headers()
        self.end_headers()
        self.wfile.write(raw)

    def _error(self, status: int, code: str, message: str) -> None:
        self._json(status, {"error": {"code": code, "message": message}})

    def _host_allowed(self) -> bool:
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def _origin_allowed(self) -> bool:
        return self.headers.get("Origin") == f"http://127.0.0.1:{self.server.server_port}"

    def _authorized(self) -> bool:
        return secrets.compare_digest(self.headers.get("X-Sim-Access-Key", ""), self.state.access_key)

    def _csrf_valid(self) -> bool:
        return secrets.compare_digest(self.headers.get("X-Sim-CSRF", ""), self.state.csrf_token)

    def _body(self) -> dict[str, Any]:
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Content-Type must be application/json")
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ValueError("invalid Content-Length") from error
        if size < 1 or size > MAX_JSON_BYTES:
            raise ValueError(f"request body must be from 1 byte to {MAX_JSON_BYTES} bytes")
        raw = self.rfile.read(size)
        try:
            result = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError("request body is not valid UTF-8 JSON") from error
        if not isinstance(result, dict):
            raise ValueError("request JSON must be an object")
        return result

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_allowed():
            self._error(HTTPStatus.FORBIDDEN, "HOST_REJECTED", "Sim accepts requests only through 127.0.0.1")
            return
        path = urlsplit(self.path).path
        if path == "/":
            raw = (ROOT / "webapp" / "index.html").read_text(encoding="utf-8")
            raw = raw.replace("{{CSRF_TOKEN}}", html.escape(self.state.csrf_token, quote=True))
            body = raw.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._headers()
            self.end_headers()
            self.wfile.write(body)
            return
        assets = {"/styles.css": "styles.css", "/app.js": "app.js", "/favicon.svg": "favicon.svg"}
        if path in assets:
            asset = ROOT / "webapp" / assets[path]
            body = asset.read_bytes()
            content_type = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}[asset.suffix]
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._headers()
            self.end_headers()
            self.wfile.write(body)
            return
        if not path.startswith("/api/"):
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
            return
        if path != "/api/health" and not self._authorized():
            self._error(HTTPStatus.UNAUTHORIZED, "ACCESS_KEY_REQUIRED", "enter the temporary key printed by the local server")
            return
        try:
            if path == "/api/health":
                self._json(HTTPStatus.OK, {"status": "ready", "engine": self.state.engine_info(), "product": "Sim"})
            elif path == "/api/capabilities":
                self._json(HTTPStatus.OK, self.state.capability_summary())
            elif path == "/api/scenarios":
                self._json(HTTPStatus.OK, {"statusNote": SCENARIO_INDEX["statusNote"], "items": self.state.scenarios_list()})
            elif path.startswith("/api/scenarios/") and path.endswith("/document"):
                scenario_id = path.split("/")[-2]
                scenario = next((item for item in self.state.scenarios if item["id"] == scenario_id), None)
                if scenario is None:
                    raise KeyError("scenario was not found")
                document = json.loads((ROOT / scenario["document"]).read_text(encoding="utf-8"))
                self._json(HTTPStatus.OK, {"document": validate_document(document, self.state.inventory)})
            elif path == "/api/models":
                query = parse_qs(urlsplit(self.path).query)
                term = query.get("q", [""])[0][:120]
                offset = max(0, min(int(query.get("offset", ["0"])[0]), 100_000))
                limit = max(1, min(int(query.get("limit", ["100"])[0]), 200))
                self._json(HTTPStatus.OK, self.state.model_list(term, offset, limit))
            elif path == "/api/projects":
                self._json(HTTPStatus.OK, {"items": self.state.list_projects()})
            elif path.startswith("/api/projects/"):
                project_id = path.rsplit("/", 1)[-1]
                self._json(HTTPStatus.OK, self.state.load_project(project_id))
            elif path.startswith("/api/runs/"):
                run_id = path.rsplit("/", 1)[-1]
                self._json(HTTPStatus.OK, self.state.get_run(run_id))
            else:
                self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
        except KeyError as error:
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", str(error))
        except (ValueError, DocumentError) as error:
            self._error(HTTPStatus.BAD_REQUEST, getattr(error, "code", "INVALID_REQUEST"), str(error))

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_allowed() or not self._origin_allowed():
            self._error(HTTPStatus.FORBIDDEN, "ORIGIN_REJECTED", "mutating API calls must originate from this local Sim page")
            return
        if not self._csrf_valid():
            self._error(HTTPStatus.FORBIDDEN, "CSRF_REJECTED", "missing or invalid local request token")
            return
        if not self._authorized():
            self._error(HTTPStatus.UNAUTHORIZED, "ACCESS_KEY_REQUIRED", "enter the temporary key printed by the local server")
            return
        path = urlsplit(self.path).path
        try:
            payload = self._body()
            if path == "/api/auth/check":
                self._json(HTTPStatus.OK, {"authenticated": True, "engine": self.state.engine_info()})
            elif path == "/api/projects/validate":
                if set(payload) != {"project"} or not isinstance(payload["project"], dict):
                    raise ValueError("project validation requires one project object")
                project = payload["project"]
                document = validate_document(project.get("document"), self.state.inventory)
                layout = _project_layout(project.get("viewLayout", {}), {module["id"] for module in document["modules"]})
                compile_document(document, self.state.inventory)
                self._json(HTTPStatus.OK, {"document": document, "viewLayout": layout})
            elif path == "/api/projects/save":
                self._json(HTTPStatus.OK, self.state.save_project(payload))
            elif path == "/api/runs":
                self._json(HTTPStatus.ACCEPTED, self.state.start_run(payload))
            elif path == "/api/import/inspect":
                if set(payload) != {"files"}:
                    raise ValueError("import inspection accepts only a files array")
                files = payload.get("files")
                if not isinstance(files, list) or not files or len(files) > 20:
                    raise ValueError("select 1–20 source files")
                reports = []
                total = 0
                for item in files:
                    name, raw = decode_upload(item)
                    total += len(raw)
                    if total > 16 * 1024 * 1024:
                        raise DocumentImportError("UPLOAD_SIZE_LIMIT", "the combined import exceeds 16 MiB")
                    reports.append(inspect_document(name, raw))
                self._json(HTTPStatus.OK, {"files": reports})
            elif path == "/api/import/apply":
                self._json(HTTPStatus.OK, apply_import(payload, self.state.inventory))
            elif path.startswith("/api/runs/") and path.endswith("/cancel"):
                run_id = path.split("/")[-2]
                self._json(HTTPStatus.ACCEPTED, self.state.cancel_run(run_id))
            else:
                self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", "route not found")
        except RuntimeError as error:
            self._error(HTTPStatus.CONFLICT, "REVISION_CONFLICT", str(error))
        except KeyError as error:
            self._error(HTTPStatus.NOT_FOUND, "NOT_FOUND", str(error))
        except DocumentError as error:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, error.code, error.message)
        except DocumentImportError as error:
            self._error(HTTPStatus.UNPROCESSABLE_ENTITY, error.code, error.message)
        except (ValueError, TypeError, json.JSONDecodeError) as error:
            self._error(HTTPStatus.BAD_REQUEST, "INVALID_REQUEST", str(error))
        except subprocess.TimeoutExpired as error:
            self._error(HTTPStatus.GATEWAY_TIMEOUT, "EXTENSION_BUILD_TIMEOUT", str(error))

    def log_message(self, format: str, *args: Any) -> None:
        sys.stderr.write(f"[{now_utc()}] {self.address_string()} {format % args}\n")


class SimHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], state: AppState):
        self.app_state = state
        super().__init__(address, SimRequestHandler)


def serve(host: str = "127.0.0.1", port: int = 8765, engine_root: Path | None = None, data_root: Path | None = None) -> None:
    if host != "127.0.0.1":
        raise ValueError("the local application binds only to 127.0.0.1")
    engine = engine_root or Path(os.environ.get("SIM_ENGINE_ROOT", "/workspace/Sim-engine"))
    storage = data_root or Path(os.environ.get("SIM_DATA_DIR", str(ROOT / "work" / "app-data")))
    access_key = secrets.token_urlsafe(36)
    csrf_token = secrets.token_urlsafe(32)
    state = AppState(engine, storage, access_key, csrf_token)
    server = SimHTTPServer((host, port), state)
    print(f"Sim local URL: http://127.0.0.1:{server.server_port}", flush=True)
    print(f"Sim temporary access key: {access_key}", flush=True)
    print(f"Sim data directory: {state.data_root}", flush=True)
    print(f"Sim engine available: {state.engine_info()['available']}", flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nStopping Sim local service.", flush=True)
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--engine-root", type=Path)
    parser.add_argument("--data-dir", type=Path)
    args = parser.parse_args(argv)
    if not (1 <= args.port <= 65535):
        parser.error("--port must be from 1 to 65535")
    try:
        serve(args.host, args.port, args.engine_root, args.data_dir)
    except OSError as error:
        print(f"Sim could not start: {error}", file=sys.stderr)
        return 2
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
