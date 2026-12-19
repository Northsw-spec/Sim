"""Atomic and source-faithful tabular import into the canonical v3 graph.

This source ingress uses only v3 elements/relations/versioned facts. It never
round-trips through v1 or v2, invents links, or evaluates spreadsheet formulas.
"""
from __future__ import annotations

import copy
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from .domain import validate_document
from .import_service import _mapped_value
from .importers import (
    ImportError as DocumentImportError, ImportExpansionBudget, decode_upload,
    inspect_document, review_import_coverage, validate_mapping_shapes,
)
from .json_contract import loads_strict
from .engine_readiness import engine_binding_readiness

REQUIRED = {
    "elements": frozenset({"id", "kind", "properties"}),
    "relations": frozenset({"id", "kind", "sourceId", "targetId", "properties"}),
    "facts": frozenset({"id", "kind", "kindVersion", "data", "references"}),
}
OPTIONAL = {
    "elements": frozenset({"parentId"}),
    "relations": frozenset(),
    "facts": frozenset({"ownerId"}),
}
JSON_FIELDS = frozenset({"properties", "data", "references"})
MAX_UPLOAD_BYTES = 16 * 1024 * 1024
MAX_FILES = 20
MAX_MAPPINGS = 50


def _json_value(value: Any, label: str, expected: type) -> Any:
    try:
        if isinstance(value, str):
            result = loads_strict(value.encode("utf-8"))
        else:
            result = value
    except (ValueError, UnicodeError) as error:
        raise DocumentImportError("INVALID_JSON_FIELD", label + " must contain strict JSON") from error
    if not isinstance(result, expected):
        raise DocumentImportError("INVALID_JSON_FIELD", label + " has the wrong JSON type")
    return result


def _record(kind: str, values: dict[str, Any]) -> dict[str, Any]:
    item = {}
    for key, value in values.items():
        if key in JSON_FIELDS:
            item[key] = _json_value(value, key, list if key == "references" else dict)
        elif key == "kindVersion":
            if isinstance(value, bool) or not str(value).isascii() or not str(value).isdecimal():
                raise DocumentImportError("INVALID_FACT_VERSION", "kindVersion must be positive decimal")
            item[key] = int(value)
        else:
            if not isinstance(value, (str, int)) or not str(value).strip():
                raise DocumentImportError("INVALID_IMPORT_VALUE", "blank or invalid graph field: " + key)
            item[key] = str(value).strip()
    if not REQUIRED[kind].issubset(item):
        raise DocumentImportError("MISSING_MAPPING", "mandatory v3 graph columns are not mapped")
    return item


def apply_import_v3(payload: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    required_keys = {"document", "files", "mappings"}
    optional_keys = {"rowDecisions", "tableDecisions", "columnDecisions"}
    if (not isinstance(payload, dict)
            or not required_keys.issubset(payload)
            or set(payload) - (required_keys | optional_keys)):
        raise DocumentImportError("INVALID_IMPORT", "v3 import requires document, files, mappings and optional rowDecisions")
    document = copy.deepcopy(validate_document(payload["document"], inventory))
    if document["schemaVersion"] != 3:
        raise DocumentImportError("INVALID_IMPORT", "expected NetworkDocument v3")
    files, mappings = payload["files"], payload["mappings"]
    if (not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES
            or not isinstance(mappings, list) or not 1 <= len(mappings) <= MAX_MAPPINGS):
        raise DocumentImportError("INVALID_IMPORT", "supply bounded files and explicit table mappings")
    inspected = {}
    size = 0
    budget = ImportExpansionBudget()
    for incoming in files:
        name, raw = decode_upload(incoming)
        size += len(raw)
        if size > MAX_UPLOAD_BYTES:
            raise DocumentImportError("UPLOAD_SIZE_LIMIT", "combined source files exceed 16 MiB")
        if name in inspected:
            raise DocumentImportError("DUPLICATE_FILENAME", "source file is repeated")
        inspected[name] = inspect_document(name, raw, budget)
    validate_mapping_shapes(
        inspected, mappings, REQUIRED,
        {target: REQUIRED[target] | OPTIONAL[target] for target in REQUIRED},
        missing_mapping_code="INVALID_MAPPING",
    )
    excluded_tables, excluded_columns = review_import_coverage(
        inspected, mappings, payload.get("tableDecisions"),
        payload.get("columnDecisions"),
    )
    # Explicit, source-row-identified exclusions are the only supported
    # row decisions. Never rewrite a source cell or infer a replacement value.
    raw_decisions = payload.get("rowDecisions", [])
    if not isinstance(raw_decisions, list) or len(raw_decisions) > 10_000:
        raise DocumentImportError("INVALID_ROW_DECISION", "rowDecisions must be a bounded list")
    excluded: set[tuple[int, int]] = set()
    for entry in raw_decisions:
        if not isinstance(entry, dict) or set(entry) != {"mappingIndex", "rowNumber", "action"}:
            raise DocumentImportError("INVALID_ROW_DECISION", "row decision requires mappingIndex, rowNumber and action")
        index, row_number = entry["mappingIndex"], entry["rowNumber"]
        if (type(index) is not int or index < 0 or index >= len(mappings)
                or type(row_number) is not int or row_number <= 0
                or entry["action"] != "exclude"):
            raise DocumentImportError("INVALID_ROW_DECISION", "unknown mapping or unsupported row decision")
        mapping = mappings[index]
        report = inspected.get(mapping.get("fileName")) if isinstance(mapping, dict) else None
        table_index = mapping.get("tableIndex") if isinstance(mapping, dict) else None
        if (report is None or type(table_index) is not int
                or not 0 <= table_index < len(report["tables"])
                or row_number not in {row["rowNumber"] for row in report["tables"][table_index]["rows"]}):
            raise DocumentImportError("INVALID_ROW_DECISION", "excluded source row does not exist in the mapped table")
        key = (index, row_number)
        if key in excluded:
            raise DocumentImportError("INVALID_ROW_DECISION", "duplicate exclusion of one source row")
        excluded.add(key)
    excluded_receipts: list[dict[str, Any]] = []
    parsed: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(list)
    for mapping_index, mapping in enumerate(mappings):
        if not isinstance(mapping, dict) or set(mapping) != {"fileName", "tableIndex", "target", "columns"}:
            raise DocumentImportError("INVALID_MAPPING", "mapping requires fileName/tableIndex/target/columns")
        target = mapping["target"]
        columns = mapping["columns"]
        if target not in REQUIRED or not isinstance(columns, dict):
            raise DocumentImportError("INVALID_MAPPING", "target must be elements, relations or facts")
        if set(columns) - (REQUIRED[target] | OPTIONAL[target]) or REQUIRED[target] - set(columns):
            raise DocumentImportError("INVALID_MAPPING", "all required graph fields must map explicitly")
        report = inspected.get(mapping["fileName"])
        index = mapping["tableIndex"]
        if report is None or type(index) is not int or index < 0 or index >= len(report["tables"]):
            raise DocumentImportError("INVALID_MAPPING", "mapping points to an unknown source table")
        table = report["tables"][index]
        if not table["headers"]:
            raise DocumentImportError("INVALID_MAPPING", "cannot import a table without source headers")
        for table_row in table["rows"]:
            if (mapping_index, table_row["rowNumber"]) in excluded:
                excluded_receipts.append({
                    "fileName": mapping["fileName"], "table": table["name"],
                    "tableIndex": index, "mappingIndex": mapping_index,
                    "sourceRow": table_row["rowNumber"], "target": target,
                    "decision": "EXCLUDED_BY_USER",
                })
                continue
            values = {}
            source_cells = {}
            for field, column in columns.items():
                value, cell = _mapped_value(table_row, column, field, field in REQUIRED[target])
                if value not in (None, ""):
                    values[field] = value
                if cell:
                    source_cells[field] = cell
            record = _record(target, values)
            parsed[target].append((record,{
                "target": target, "objectId": record["id"],
                "sourceRow": table_row["rowNumber"], "sourceCells": source_cells,
                "fileName": mapping["fileName"], "table": table["name"],
            }))
    candidate = copy.deepcopy(document)
    receipts = []
    counts = {name: 0 for name in REQUIRED}
    for target in ("elements", "relations", "facts"):
        for record, receipt in parsed[target]:
            candidate[target].append(record)
            receipts.append(receipt)
            counts[target] += 1
    provenance = candidate.get("provenance")
    if not isinstance(provenance, dict):
        provenance = {"prior": provenance} if provenance is not None else {}
    imports = provenance.setdefault("imports", [])
    if not isinstance(imports, list):
        raise DocumentImportError("INVALID_PROVENANCE", "provenance.imports must be an array")
    receipt = {
        "sourceFiles": [
            {"fileName": name, "sha256": report["sha256"], "sizeBytes": report["sizeBytes"]}
            for name, report in inspected.items()
        ],
        "appliedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "objects": receipts,
        "excludedRows": excluded_receipts,
        "excludedTables": excluded_tables,
        "excludedColumns": excluded_columns,
    }
    imports.append(receipt)
    candidate["provenance"] = provenance
    candidate = validate_document(candidate, inventory)
    readiness = engine_binding_readiness(candidate, inventory)
    return {
        "document": candidate, "receipt": receipt,
        "inspection": list(inspected.values()), "added": counts,
        "excluded": len(excluded_receipts), **readiness,
    }
