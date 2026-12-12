"""Atomic, source-faithful tabular import into typed NetworkDocument v2.

Mappings must be explicit, spreadsheet formulas are never executed, and the
candidate is validated as a whole before being returned. No engine simulation
or inferred link, IP, route, VLAN, or protocol state occurs during import.
"""
from __future__ import annotations

import copy
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from .compiler import compile_document
from .domain import DocumentError, validate_document
from .semantic import engine_binding_readiness
from .importers import (
    ImportError as DocumentImportError, decode_upload, inspect_document,
    review_import_coverage, validate_mapping_shapes,
)
from .import_service import _json_field, _mapped_value

REQUIRED: dict[str, set[str]] = {
    "devices": {"id", "nedType"},
    "links": {"id", "sourceModuleId", "sourceGate", "sourceIndex",
              "destinationModuleId", "destinationGate", "destinationIndex"},
    "ipv4Addresses": {"interfaceId", "address", "prefixLength"},
    "vlans": {"vlanId", "interfaceId", "mode"},
    "staticRoutes": {"deviceId", "destination", "nextHop"},
    "ospfInstances": {"deviceId", "routerId", "areaId", "interfaceIds"},
}
ALLOWED: dict[str, set[str]] = {
    "devices": REQUIRED["devices"] | {"nedName", "gateSizes", "parameters"},
    "links": REQUIRED["links"] | {"channelType", "channelParameters"},
    "ipv4Addresses": REQUIRED["ipv4Addresses"] | {"id"},
    "vlans": REQUIRED["vlans"] | {"id"},
    "staticRoutes": REQUIRED["staticRoutes"] | {"id", "outgoingInterfaceId", "metric"},
    "ospfInstances": REQUIRED["ospfInstances"] | {"id"},
}


def _integer(value: Any, label: str, minimum: int, maximum: int) -> int:
    text = str(value).strip()
    if not re.fullmatch(r"[0-9]+", text):
        raise DocumentImportError("INVALID_INTEGER", f"{label} must be a nonnegative decimal integer")
    result = int(text)
    if not minimum <= result <= maximum:
        raise DocumentImportError("INVALID_INTEGER", f"{label} must be between {minimum} and {maximum}")
    return result


def _new_id(items: list[dict[str, Any]], prefix: str, preferred: Any = None) -> str:
    ids = {item["id"] for item in items}
    if preferred not in (None, ""):
        identifier = str(preferred)
        if identifier in ids:
            raise DocumentImportError("DUPLICATE_ID", f"{identifier!r} exists in this document")
        return identifier
    number = 1
    while f"{prefix}-{number}" in ids:
        number += 1
    return f"{prefix}-{number}"


def _port(doc: dict[str, Any], device: str, gate: str, index: int) -> str:
    matches = [
        item["id"] for item in doc["interfaces"]
        if item["deviceId"] == device and item["binding"] == {"gate": gate, "index": index}
    ]
    if len(matches) != 1:
        raise DocumentImportError("MISSING_INTERFACE", f"{device}.{gate}[{index}] does not map to one explicit v2 interface")
    return matches[0]


def _process_record(doc: dict[str, Any], target: str, row: dict[str, Any]) -> str:
    if target == "devices":
        identifier = str(row["id"])
        module = {
            "id": identifier,
            "binding": {
                "engine": "inet", "nedType": str(row["nedType"]),
                "gateSizes": _json_field(row.get("gateSizes"), "gateSizes", {}),
                "parameters": _json_field(row.get("parameters"), "parameters", {}),
            },
        }
        if row.get("nedName"):
            module["binding"]["nedName"] = str(row["nedName"])
        doc["devices"].append(module)
        for gate, count in sorted(module["binding"]["gateSizes"].items()):
            # These are explicit gate sizes, not guessed from the type name.
            size = _integer(count, "gateSizes", 0, 8192)
            for index in range(size):
                doc["interfaces"].append({
                    "id": _new_id(doc["interfaces"], "if"), "deviceId": identifier,
                    "kind": "ethernet" if gate == "ethg" else "other",
                    "adminState": "up", "binding": {"gate": gate, "index": index},
                })
        return identifier
    if target == "links":
        src = _port(doc, str(row["sourceModuleId"]), str(row["sourceGate"]),
                    _integer(row["sourceIndex"], "sourceIndex", 0, 8191))
        dst = _port(doc, str(row["destinationModuleId"]), str(row["destinationGate"]),
                    _integer(row["destinationIndex"], "destinationIndex", 0, 8191))
        binding: dict[str, Any] = {}
        channel_type = row.get("channelType")
        channel_parameters = _json_field(row.get("channelParameters"), "channelParameters", {})
        if channel_type not in (None, ""):
            binding["channelType"] = str(channel_type)
            binding["channelParameters"] = channel_parameters
        elif "channelParameters" in row:
            # Keep mapped source facts intact so semantic validation rejects an
            # incomplete channel binding instead of silently dropping them.
            binding["channelParameters"] = channel_parameters
        doc["links"].append({
            "id": str(row["id"]), "sourceInterfaceId": src,
            "destinationInterfaceId": dst, "binding": binding,
        })
        return str(row["id"])
    if target == "ipv4Addresses":
        identifier = _new_id(doc["ipv4Addresses"], "ip", row.get("id"))
        doc["ipv4Addresses"].append({
            "id": identifier, "interfaceId": str(row["interfaceId"]),
            "address": str(row["address"]),
            "prefixLength": _integer(row["prefixLength"], "prefixLength", 0, 32),
        })
        return identifier
    if target == "vlans":
        vlan_id = _integer(row["vlanId"], "vlanId", 1, 4094)
        match = next((item for item in doc["vlans"] if item["vlanId"] == vlan_id), None)
        if match is None:
            preferred = row.get("id")
            identifier = _new_id(doc["vlans"], "vlan", preferred)
            match = {"id": identifier, "vlanId": vlan_id, "memberships": []}
            doc["vlans"].append(match)
        elif row.get("id") not in (None, "", match["id"]):
            raise DocumentImportError("CONFLICTING_VLAN_ID", "same VLAN number mapped to multiple stable IDs")
        match["memberships"].append({
            "interfaceId": str(row["interfaceId"]), "mode": str(row["mode"]),
        })
        return match["id"]
    if target == "staticRoutes":
        identifier = _new_id(doc["staticRoutes"], "route", row.get("id"))
        route = {
            "id": identifier, "deviceId": str(row["deviceId"]),
            "destination": str(row["destination"]), "nextHop": str(row["nextHop"]),
        }
        if row.get("outgoingInterfaceId"):
            route["outgoingInterfaceId"] = str(row["outgoingInterfaceId"])
        if row.get("metric") not in (None, ""):
            route["metric"] = _integer(row["metric"], "metric", 0, 65535)
        doc["staticRoutes"].append(route)
        return identifier
    if target == "ospfInstances":
        identifier = _new_id(doc["ospfInstances"], "ospf", row.get("id"))
        try:
            interface_ids = __import__("json").loads(row["interfaceIds"])
        except (ValueError, TypeError) as error:
            raise DocumentImportError("INVALID_OSPF_INTERFACES", "interfaceIds must be a JSON string array") from error
        if not isinstance(interface_ids, list) or not all(isinstance(item, str) for item in interface_ids):
            raise DocumentImportError("INVALID_OSPF_INTERFACES", "interfaceIds must be a JSON string array")
        doc["ospfInstances"].append({
            "id": identifier, "deviceId": str(row["deviceId"]),
            "routerId": str(row["routerId"]), "areaId": str(row["areaId"]),
            "interfaceIds": interface_ids,
        })
        return identifier
    raise DocumentImportError("INVALID_MAPPING_TARGET", "unsupported v2 import target")


def apply_import_v2(payload: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    required_keys = {"document", "files", "mappings"}
    optional_keys = {"tableDecisions", "columnDecisions"}
    if (not isinstance(payload, dict) or not required_keys.issubset(payload)
            or set(payload) - (required_keys | optional_keys)):
        raise DocumentImportError("INVALID_IMPORT", "v2 import requires document, files and explicit mappings")
    document = copy.deepcopy(validate_document(payload["document"], inventory))
    if document["schemaVersion"] != 2:
        raise DocumentImportError("INVALID_IMPORT", "expected NetworkDocument v2")
    files, mappings = payload["files"], payload["mappings"]
    if (not isinstance(files, list) or not 1 <= len(files) <= 20
            or not isinstance(mappings, list) or not 1 <= len(mappings) <= 50):
        raise DocumentImportError("INVALID_IMPORT", "provide 1–20 files and at least one mapping")
    inspected: dict[str, dict[str, Any]] = {}
    total_bytes = 0
    for item in files:
        name, raw = decode_upload(item)
        total_bytes += len(raw)
        if total_bytes > 16 * 1024 * 1024:
            raise DocumentImportError("UPLOAD_SIZE_LIMIT", "combined upload exceeds 16 MiB")
        if name in inspected:
            raise DocumentImportError("DUPLICATE_FILENAME", f"source name {name!r} occurs twice")
        inspected[name] = inspect_document(name, raw)
    validate_mapping_shapes(inspected, mappings, REQUIRED, ALLOWED)
    excluded_tables, excluded_columns = review_import_coverage(
        inspected, mappings, payload.get("tableDecisions"),
        payload.get("columnDecisions"),
    )
    parsed: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = defaultdict(list)
    for mapping in mappings:
        if not isinstance(mapping, dict) or set(mapping) != {"fileName", "tableIndex", "target", "columns"}:
            raise DocumentImportError("INVALID_MAPPING", "mapping must have fileName, tableIndex, target, columns")
        target = mapping["target"]
        columns = mapping["columns"]
        if target not in REQUIRED or not isinstance(columns, dict) or set(columns) - ALLOWED[target]:
            raise DocumentImportError("INVALID_MAPPING", "unsupported v2 mapping target or column")
        if REQUIRED[target] - set(columns):
            raise DocumentImportError("MISSING_MAPPING", f"map all required {target} fields")
        report = inspected.get(mapping["fileName"])
        index = mapping["tableIndex"]
        if report is None or type(index) is not int or index < 0 or index >= len(report["tables"]):
            raise DocumentImportError("INVALID_MAPPING", "unknown uploaded file or table")
        table = report["tables"][index]
        if not table["headers"]:
            raise DocumentImportError("INVALID_MAPPING", "mapped table has no header row")
        for table_row in table["rows"]:
            values: dict[str, Any] = {}
            source_cells: dict[str, str] = {}
            for field, column in columns.items():
                value, cell = _mapped_value(table_row, column, field, field in REQUIRED[target])
                if value not in (None, ""):
                    values[field] = value
                if cell:
                    source_cells[field] = cell
            receipt = {
                "target": target, "sourceRow": table_row["rowNumber"],
                "sourceCells": source_cells, "fileName": mapping["fileName"],
                "table": table["name"],
            }
            parsed[target].append((values, receipt))
    candidate = copy.deepcopy(document)
    receipts = []
    added = {target: 0 for target in REQUIRED}
    # Topological order only: devices create ports, links use them, typed facts
    # refer to the fully assembled graph. No implicit links or addresses.
    for target in ("devices", "links", "ipv4Addresses", "vlans", "staticRoutes", "ospfInstances"):
        for values, receipt in parsed[target]:
            object_id = _process_record(candidate, target, values)
            receipts.append({**receipt, "objectId": object_id})
            added[target] += 1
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
        "excludedTables": excluded_tables,
        "excludedColumns": excluded_columns,
    }
    imports.append(receipt)
    candidate["provenance"] = provenance
    candidate = validate_document(candidate, inventory)
    readiness = engine_binding_readiness(candidate, inventory)
    return {
        "document": candidate, "receipt": receipt, "inspection": list(inspected.values()),
        "added": added, **readiness,
    }
