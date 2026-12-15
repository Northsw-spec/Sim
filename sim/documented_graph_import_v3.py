"""Import user-approved, named source worksheets into canonical v3 documentation.

The source workbooks list nodes and relationships, but do NOT identify physical
INET gates, verified devices or cables. Never synthesize any engine binding,
physical interface, network.physical-link, protocol fact or packet outcome.
"""
from __future__ import annotations

import copy
import re
from datetime import datetime, timezone
from typing import Any

from .domain import ID_RE, validate_document
from .importers import (
    decode_upload, inspect_document, review_import_coverage,
    ImportError as SourceImportError,
)
from .engine_readiness import engine_binding_readiness

MODE = "source-documented-graph-v3"
SOURCE_TABLES = ("Nodes", "Interfaces", "Links", "Zones", "Layout", "Metadata")
REQUIRED_HEADERS = {
    "Nodes": ("nodeId", "displayName", "type", "zoneId"),
    "Interfaces": ("nodeId", "interfaceId", "name", "IPv4", "prefix"),
    "Links": ("linkId", "nodeA", "nodeB", "kind"),
    "Zones": ("zoneId", "displayName", "kind"),
    "Layout": ("nodeId", "rank"),
    "Metadata": ("scenarioId", "title", "notice"),
}
SOURCE_HEADERS = {
    "Nodes": frozenset((*REQUIRED_HEADERS["Nodes"], "Department", "Floor / Area", "Function")),
    "Interfaces": frozenset(REQUIRED_HEADERS["Interfaces"]),
    "Links": frozenset((*REQUIRED_HEADERS["Links"], "Medium", "Training Note")),
    "Zones": frozenset((*REQUIRED_HEADERS["Zones"], "Illustrative Subnet")),
    "Layout": frozenset(REQUIRED_HEADERS["Layout"]),
    "Metadata": frozenset(REQUIRED_HEADERS["Metadata"]),
}
MAX_SOURCE_RECORDS = 3000
MAX_TEXT = 512


def _reject(message: str) -> None:
    raise SourceImportError("INVALID_DOCUMENTATION_IMPORT", message)


def _read(row: dict[str, Any], headers: dict[str, int], field: str, *, required: bool = True) -> str:
    index = headers.get(field)
    if index is None:
        if required:
            _reject("missing required column " + field)
        return ""
    if index in row["formulas"]:
        _reject("formula is not source evidence: " + str(row["cells"][index]))
    value = row["values"][index]
    result = "" if value is None else str(value).strip()
    if len(result) > MAX_TEXT:
        _reject("source cell exceeds the bounded text limit: " + str(row["cells"][index]))
    if required and not result:
        _reject("required source cell is blank: " + str(row["cells"][index]))
    return result


def _id(value: str, role: str) -> str:
    if not ID_RE.fullmatch(value):
        _reject("invalid source " + role + " identity: " + value[:60])
    return value


def _positive_prefix(value: str) -> int:
    if not value.isascii() or not value.isdecimal() or not 0 <= int(value) <= 32:
        _reject("source IPv4 prefix must be a decimal 0–32, not inferred")
    return int(value)


def apply_documented_graph_v3(payload: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    """Return a validated candidate; the caller must explicitly approve it."""
    required_keys = {"document", "files", "mode"}
    optional_keys = {"tableDecisions", "columnDecisions"}
    if (not isinstance(payload, dict) or not required_keys.issubset(payload)
            or set(payload) - (required_keys | optional_keys) or payload["mode"] != MODE):
        _reject("explicit documentation-only import mode is required")
    document = copy.deepcopy(validate_document(payload["document"], inventory))
    if document["schemaVersion"] != 3 or document["elements"] or document["relations"] or document["facts"]:
        _reject("documentation import requires an empty v3 candidate; never overwrite existing graph data")
    files = payload["files"]
    if not isinstance(files, list) or len(files) != 1:
        _reject("select exactly one of the source workbooks; they share the same source topology")
    name, raw = decode_upload(files[0])
    if not name.lower().endswith(".xlsx"):
        _reject("this validated workbook profile supports .xlsx only")
    report = inspect_document(name, raw)
    if len({table["name"] for table in report["tables"]}) != len(report["tables"]):
        _reject("duplicate worksheet names are ambiguous for the documented source profile")
    tables = {t["name"]: t for t in report["tables"]}
    profiles = [prefix for prefix in ("", "SRC ")
                if all(prefix + table in tables for table in SOURCE_TABLES)]
    if len(profiles) != 1:
        if len(profiles) > 1:
            _reject("multiple complete documentation source profiles are ambiguous")
        _reject("expected the complete Nodes/Interfaces/Links/Zones/Layout/Metadata source profile; no positional inference")
    profile = profiles[0]
    sources = {key: tables[profile + key] for key in SOURCE_TABLES}
    columns = {}
    table_mappings = []
    for key, table in sources.items():
        headers = table["headers"]
        if len(set(headers)) != len(headers):
            _reject("duplicate column labels in " + table["name"])
        columns[key] = {head: i for i, head in enumerate(headers)}
        if any(header not in columns[key] for header in REQUIRED_HEADERS[key]):
            _reject("missing mandatory documented columns in " + table["name"])
        table_index = report["tables"].index(table)
        table_mappings.append({
            "fileName": name, "tableIndex": table_index,
            "columns": {header: index for header, index in columns[key].items()
                        if header in SOURCE_HEADERS[key]},
        })
    excluded_tables, excluded_columns = review_import_coverage(
        {name: report}, table_mappings, payload.get("tableDecisions"),
        payload.get("columnDecisions"),
    )
    if sum(len(t["rows"]) for t in sources.values()) > MAX_SOURCE_RECORDS:
        _reject("too many source documentation records")

    def entries(table: str):
        for row in sources[table]["rows"]:
            fields = columns[table]
            yield row, lambda field, required=True: _read(row, fields, field, required=required)

    receipts = []

    def source_receipt(target: str, object_id: str, table_key: str,
                       row: dict[str, Any]) -> dict[str, Any]:
        fields = (field for field in columns[table_key]
                  if field in SOURCE_HEADERS[table_key])
        return {
            "target": target, "objectId": object_id, "fileName": name,
            "table": sources[table_key]["name"], "sourceRow": row["rowNumber"],
            "sourceCells": {
                field: row["cells"][columns[table_key][field]]
                for field in fields
                if (columns[table_key][field] < len(row["cells"])
                    and row["cells"][columns[table_key][field]] is not None)
            },
        }

    zones = []
    seen_zones = set()
    for row, get in entries("Zones"):
        identity = _id(get("zoneId"), "zone")
        if identity in seen_zones:
            _reject("duplicate zone identity: " + identity)
        seen_zones.add(identity)
        zones.append({"id": identity, "label": get("displayName"), "kind": get("kind"),
                      "subnet": get("Illustrative Subnet", False)})
        receipts.append(source_receipt("documentation.zone", identity, "Zones", row))

    rank = {}
    for row, get in entries("Layout"):
        identity = _id(get("nodeId"), "layout node")
        value = get("rank")
        if not value.isascii() or not value.isdecimal() or int(value) > 10000:
            _reject("layout rank must be a bounded source integer")
        if identity in rank:
            _reject("duplicate layout rank identity: " + identity)
        rank[identity] = int(value)
        receipts.append(source_receipt("documentation.layout", identity, "Layout", row))

    elements = []
    seen_nodes = set()
    for row, get in entries("Nodes"):
        identity = _id(get("nodeId"), "node")
        zone = _id(get("zoneId"), "zone reference")
        if identity in seen_nodes:
            _reject("duplicate node: " + identity)
        if zone not in seen_zones:
            _reject("node refers to an unknown zone: " + zone)
        seen_nodes.add(identity)
        source_type = get("type")
        elements.append({"id": identity, "kind": "network.device", "properties": {
            "label": get("displayName"), "documentedType": source_type,
            "documentation": {"scope": "DOCUMENTATION_ONLY", "zoneId": zone,
                              "rank": rank.get(identity),
                              "department": get("Department", False),
                              "area": get("Floor / Area", False),
                              "function": get("Function", False)},
        }})
        receipts.append(source_receipt("elements", identity, "Nodes", row))
    if set(rank) != seen_nodes:
        _reject("layout table must name each documented node exactly once")

    interfaces = {}
    for row, get in entries("Interfaces"):
        owner = _id(get("nodeId"), "interface owner")
        interface = _id(get("interfaceId"), "interface")
        if owner not in seen_nodes:
            _reject("interface refers to an unknown source node")
        key = (owner, interface)
        if key in interfaces:
            _reject("duplicate documented interface ID for node: " + owner)
        ipv4 = get("IPv4", False)
        prefix = get("prefix", False)
        if bool(ipv4) != bool(prefix):
            _reject("source IPv4 and prefix must be supplied together")
        if ipv4:
            import ipaddress
            try:
                ipaddress.IPv4Address(ipv4)
            except ipaddress.AddressValueError:
                _reject("invalid source IPv4 address")
            _positive_prefix(prefix)
        interfaces[key] = {"id": interface, "name": get("name"), "ipv4": ipv4,
                           "prefix": int(prefix) if prefix else None}
        receipts.append(source_receipt(
            "documentation.interface", owner + ":" + interface, "Interfaces", row))
    for element in elements:
        element["properties"]["documentation"]["interfaces"] = [
            item for (owner, _), item in interfaces.items() if owner == element["id"]]

    relations = []
    seen_links = set()
    for row, get in entries("Links"):
        identity = _id(get("linkId"), "link")
        left, right = _id(get("nodeA"), "left device"), _id(get("nodeB"), "right device")
        if identity in seen_links or identity in seen_nodes:
            _reject("duplicate source link identity: " + identity)
        if left not in seen_nodes or right not in seen_nodes or left == right:
            _reject("documentation link references missing or identical nodes")
        seen_links.add(identity)
        # These are declared relationships, NOT physical interfaces or NED links.
        relations.append({"id": identity, "kind": "documentation.connection",
                          "sourceId": left, "targetId": right,
                          "properties": {"sourceKind": get("kind"),
                                         "medium": get("Medium", False),
                                         "note": get("Training Note", False),
                                         "portIdentity": "NOT_DOCUMENTED",
                                         "scope": "DOCUMENTATION_ONLY"}})
        receipts.append(source_receipt(
            "documentation.connection", identity, "Links", row))
    if set(seen_links) & set(seen_zones):
        _reject("link and zone IDs overlap")

    metadata = list(entries("Metadata"))
    if len(metadata) != 1:
        _reject("one unambiguous source metadata record is required")
    metadata_row, get = metadata[0]
    scenario_id = get("scenarioId")
    title, notice = get("title"), get("notice")
    receipts.append(source_receipt(
        "documentation.metadata", scenario_id, "Metadata", metadata_row))
    receipt = {"sourceFiles": [{"fileName": name, "sha256": report["sha256"],
                                "sizeBytes": report["sizeBytes"]}],
               "appliedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "mode": MODE, "objects": receipts,
               "excludedTables": excluded_tables,
               "excludedColumns": excluded_columns}
    provenance = copy.deepcopy(document.get("provenance", {}))
    if not isinstance(provenance, dict):
        _reject("existing import provenance must be an object")
    provenance.setdefault("imports", []).append(receipt)
    provenance["documentationOverview"] = {
        "scope": "DOCUMENTATION_ONLY", "title": title, "notice": notice,
        "sourceScenarioId": scenario_id, "zones": zones,
        "identityClaim": "SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE",
    }
    candidate = {**document, "elements": elements, "relations": relations,
                 "provenance": provenance}
    candidate = validate_document(candidate, inventory)
    readiness = engine_binding_readiness(candidate, inventory)
    if readiness["engineCompilable"]:
        _reject("documentation-only graph must not be executable")
    return {"document": candidate, "receipt": receipt,
            "added": {"elements": len(elements), "relations": len(relations), "facts": 0},
            "documentationOnly": True, "sourceTitle": title,
            "sourceNotice": notice, "zoneCount": len(zones), **readiness}
