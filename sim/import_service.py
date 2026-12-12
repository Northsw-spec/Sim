"""Transactional, provenance-retaining tabular import into NetworkDocument v1.

Every import returns a validated candidate and receipts; it cannot mutate the
existing document or silently overwrite two sources with the same file name.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from typing import Any

from .compiler import compile_document
from .domain import DocumentError, validate_document
from .importers import (
    ImportError as DocumentImportError, decode_upload, inspect_document,
    review_import_coverage, validate_mapping_shapes,
)


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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
    if isinstance(payload, dict) and payload.get("mode") == "documentation-topology-v1":
        from .import_documentation import apply_documentation_import
        return apply_documentation_import(payload, inventory)
    required = {"document", "files", "mappings"}
    decisions = {"rowDecisions", "tableDecisions", "columnDecisions"}
    if (not isinstance(payload, dict) or not required.issubset(payload)
            or set(payload) - (required | decisions)):
        raise ValueError("import apply requires document, files, and explicit mappings")
    document = copy.deepcopy(validate_document(payload["document"], inventory))
    if document["schemaVersion"] == 3:
        from .import_v3 import apply_import_v3
        return apply_import_v3(payload, inventory)
    if "rowDecisions" in payload:
        raise ValueError("rowDecisions are supported only by NetworkDocument v3")
    if document["schemaVersion"] == 2:
        from .import_v2 import apply_import_v2
        return apply_import_v2(payload, inventory)
    files = payload["files"]
    mappings = payload["mappings"]
    if not isinstance(files, list) or not files or len(files) > 20 or not isinstance(mappings, list) or not mappings:
        raise ValueError("select 1–20 files and at least one explicit mapping")
    allowed_device_fields = {"id", "nedType", "nedName", "gateSizes", "parameters"}
    allowed_link_fields = {"id", "sourceModuleId", "sourceGate", "sourceIndex", "destinationModuleId", "destinationGate", "destinationIndex", "channelType", "channelParameters"}
    inspected: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    for item in files:
        name, raw = decode_upload(item)
        total_bytes += len(raw)
        if total_bytes > 16 * 1024 * 1024:
            raise DocumentImportError("UPLOAD_SIZE_LIMIT", "the combined import exceeds 16 MiB")
        if name in inspected:
            raise DocumentImportError("DUPLICATE_FILENAME", f"source file name {name!r} occurs more than once")
        inspected[name] = inspect_document(name, raw)
    validate_mapping_shapes(
        inspected, mappings,
        {"devices": {"id", "nedType"}, "links": {
            "id", "sourceModuleId", "sourceGate", "sourceIndex",
            "destinationModuleId", "destinationGate", "destinationIndex",
        }},
        {"devices": allowed_device_fields, "links": allowed_link_fields},
    )
    # Enforce the total object limit before expanding inspected source rows
    # into candidate records and provenance receipts.
    excluded_tables, excluded_columns = review_import_coverage(
        inspected, mappings, payload.get("tableDecisions"),
        payload.get("columnDecisions"),
    )
    candidate = copy.deepcopy(document)
    imported_modules: list[dict[str, Any]] = []
    imported_links: list[dict[str, Any]] = []
    receipt_rows: list[dict[str, Any]] = []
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
                if record.get("channelType") not in (None, ""):
                    link["channelType"] = str(record["channelType"])
                    link["channelParameters"] = _json_field(record.get("channelParameters"), "channelParameters", {})
                elif "channelParameters" in record:
                    # Preserve the source field so the shared document contract
                    # can reject nonempty parameters without a channel type.
                    link["channelParameters"] = _json_field(record["channelParameters"], "channelParameters", {})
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
    receipt = {
        "sourceFiles": [{"fileName": name, "sha256": report["sha256"],
                          "sizeBytes": report["sizeBytes"]}
                         for name, report in inspected.items()],
        "appliedAt": now_utc(), "objects": receipt_rows,
        "excludedTables": excluded_tables,
        "excludedColumns": excluded_columns,
    }
    receipts.append(receipt)
    candidate["provenance"] = provenance
    candidate = validate_document(candidate, inventory)
    try:
        compile_document(candidate, inventory)
    except DocumentError as error:
        if error.code != "UNVERIFIED_CHANNEL_PARAMETER":
            # Other historical v1 import/compiler failures keep their
            # original fail-closed transaction semantics.
            raise
        # A complete source channel can be valid documentation while its
        # explicit parameters lack a reviewed native executable profile.
        # Preserve source rows/provenance and report that precise blocker,
        # rather than silently erasing data or declaring it runnable.
        readiness = {
            "engineCompilable": False,
            "engineBlocker": {"code": error.code, "message": error.message},
        }
    else:
        readiness = {"engineCompilable": True, "engineBlocker": None}
    return {
        "document": candidate, "receipt": receipt,
        "inspection": list(inspected.values()),
        "added": {"devices": len(imported_modules), "links": len(imported_links)},
        **readiness,
    }
