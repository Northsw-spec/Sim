"""Validate source mappings and record explicit exclusions for import receipts."""
from __future__ import annotations

from typing import Any

from .import_contract import ImportError, MAX_IMPORT_MAPPINGS, MAX_IMPORT_RECORDS


def validate_mapping_shapes(
    inspected: dict[str, dict[str, Any]], mappings: Any,
    required_by_target: dict[str, set[str] | frozenset[str]],
    allowed_by_target: dict[str, set[str] | frozenset[str]],
    *, missing_mapping_code: str = "MISSING_MAPPING",
) -> None:
    """Validate mapping structure before coverage checks or row expansion."""
    if not isinstance(mappings, list) or not 1 <= len(mappings) <= MAX_IMPORT_MAPPINGS:
        raise ImportError("INVALID_MAPPING", "provide 1–50 explicit source mappings")
    for mapping in mappings:
        if not isinstance(mapping, dict) or set(mapping) != {"fileName", "tableIndex", "target", "columns"}:
            raise ImportError("INVALID_MAPPING", "mapping must contain fileName, tableIndex, target and columns")
        target, columns = mapping["target"], mapping["columns"]
        if not isinstance(target, str) or target not in required_by_target or not isinstance(columns, dict):
            raise ImportError("INVALID_MAPPING", "mapping target or columns are invalid")
        if set(columns) - allowed_by_target[target]:
            raise ImportError("INVALID_MAPPING", "mapping contains unsupported target columns")
        if required_by_target[target] - set(columns):
            raise ImportError(missing_mapping_code, "map all required fields for " + target)
        report = inspected.get(mapping["fileName"]) if isinstance(mapping["fileName"], str) else None
        index = mapping["tableIndex"]
        if report is None or type(index) is not int or not 0 <= index < len(report["tables"]):
            raise ImportError("INVALID_MAPPING", "mapping refers to an unknown source table")
        table = report["tables"][index]
        if not table["headers"]:
            raise ImportError("INVALID_MAPPING", "mapped source table has no header row")
        for column in columns.values():
            if type(column) is not int or not 0 <= column < len(table["headers"]):
                raise ImportError("INVALID_MAPPING", "mapping column index is outside the source header")


def review_import_coverage(
    inspected: dict[str, dict[str, Any]], mappings: list[dict[str, Any]],
    table_decisions: Any = None, column_decisions: Any = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Require explicit mapping or exclusion for every source table and column.

    A file hash alone does not make it clear which parts of an uploaded
    workbook were deliberately left out. This check makes that choice part of
    the persisted import receipt and keeps unmapped cells from disappearing
    silently. Excluded cell values remain in the user's original source file;
    the receipt stores its digest and the source locations/counts needed to
    review the exclusion without copying large or formula-bearing data into a
    network document.
    """
    if table_decisions is None:
        table_decisions = []
    if column_decisions is None:
        column_decisions = []
    if (not isinstance(table_decisions, list) or len(table_decisions) > 1000
            or not isinstance(column_decisions, list) or len(column_decisions) > 5000
            or not isinstance(mappings, list) or not 1 <= len(mappings) <= MAX_IMPORT_MAPPINGS):
        raise ImportError("INVALID_IMPORT_DECISION", "source exclusions must be bounded lists")

    by_table: dict[tuple[str, int], list[dict[str, Any]]] = {}
    mapped_records = 0
    for mapping in mappings:
        if not isinstance(mapping, dict):
            continue  # The format-specific mapper reports the structural error.
        name, index, columns = mapping.get("fileName"), mapping.get("tableIndex"), mapping.get("columns")
        report = inspected.get(name) if isinstance(name, str) else None
        if (report is None or type(index) is not int or not 0 <= index < len(report["tables"])
                or not isinstance(columns, dict)):
            continue  # The format-specific mapper reports the structural error.
        mapped_records += len(report["tables"][index]["rows"])
        if mapped_records > MAX_IMPORT_RECORDS:
            raise ImportError("IMPORT_RECORD_LIMIT", "mapped source rows exceed the 50000-record import limit")
        by_table.setdefault((name, index), []).append(mapping)

    excluded_tables: dict[tuple[str, int], dict[str, Any]] = {}
    for decision in table_decisions:
        if (not isinstance(decision, dict)
                or set(decision) != {"fileName", "tableIndex", "action"}
                or not isinstance(decision["fileName"], str)
                or type(decision["tableIndex"]) is not int
                or decision["action"] != "exclude"):
            raise ImportError("INVALID_IMPORT_DECISION", "table exclusion requires fileName, tableIndex and action=exclude")
        key = (decision["fileName"], decision["tableIndex"])
        report = inspected.get(key[0])
        if report is None or not 0 <= key[1] < len(report["tables"]):
            raise ImportError("INVALID_IMPORT_DECISION", "excluded source table does not exist")
        if key in excluded_tables:
            raise ImportError("INVALID_IMPORT_DECISION", "source table was excluded more than once")
        excluded_tables[key] = decision

    excluded_columns: dict[tuple[str, int, int], dict[str, Any]] = {}
    for decision in column_decisions:
        if (not isinstance(decision, dict)
                or set(decision) != {"fileName", "tableIndex", "columnIndex", "action"}
                or not isinstance(decision["fileName"], str)
                or type(decision["tableIndex"]) is not int
                or type(decision["columnIndex"]) is not int
                or decision["action"] != "exclude"):
            raise ImportError("INVALID_IMPORT_DECISION", "column exclusion requires fileName, tableIndex, columnIndex and action=exclude")
        key = (decision["fileName"], decision["tableIndex"], decision["columnIndex"])
        report = inspected.get(key[0])
        if (report is None or not 0 <= key[1] < len(report["tables"])
                or not 0 <= key[2] < len(report["tables"][key[1]]["headers"])):
            raise ImportError("INVALID_IMPORT_DECISION", "excluded source column does not exist")
        if key in excluded_columns:
            raise ImportError("INVALID_IMPORT_DECISION", "source column was excluded more than once")
        if (key[0], key[1]) in excluded_tables:
            raise ImportError("INVALID_IMPORT_DECISION", "a table cannot be excluded both by table and column decisions")
        excluded_columns[key] = decision

    table_receipts: list[dict[str, Any]] = []
    column_receipts: list[dict[str, Any]] = []
    for name, report in inspected.items():
        for table_index, table in enumerate(report["tables"]):
            key = (name, table_index)
            maps = by_table.get(key, [])
            has_information = bool(table["headers"] or table["rows"])
            if not maps:
                decision = excluded_tables.get(key)
                if has_information and decision is None:
                    raise ImportError(
                        "UNMAPPED_SOURCE_INFORMATION",
                        f"{name} · {table['name']} must be mapped or explicitly excluded",
                    )
                if decision is not None:
                    first_cell = next((cell for row in table["rows"]
                                       for cell in row.get("cells", []) if cell), None)
                    last_cell = next((cell for row in reversed(table["rows"])
                                      for cell in reversed(row.get("cells", [])) if cell), None)
                    table_receipts.append({
                        "fileName": name, "table": table["name"],
                        "tableIndex": table_index, "sourceColumns": len(table["headers"]),
                        "excludedRows": len(table["rows"]),
                        "firstSourceCell": first_cell,
                        "lastSourceCell": last_cell,
                        "decision": "EXCLUDED_BY_USER",
                    })
                continue
            if key in excluded_tables:
                raise ImportError("INVALID_IMPORT_DECISION", "a mapped table cannot also be excluded")
            mapped_columns: set[int] = set()
            for mapping in maps:
                for column in mapping["columns"].values():
                    if type(column) is int and 0 <= column < len(table["headers"]):
                        mapped_columns.add(column)
            populated_counts = [0] * len(table["headers"])
            formula_counts = [0] * len(table["headers"])
            first_cells: list[str | None] = [None] * len(table["headers"])
            last_cells: list[str | None] = [None] * len(table["headers"])
            for row in table["rows"]:
                formulas = row.get("formulas", {})
                for column_index, value in enumerate(row["values"][:len(table["headers"])]):
                    if value not in (None, "") or column_index in formulas:
                        populated_counts[column_index] += 1
                        if column_index in formulas:
                            formula_counts[column_index] += 1
                        cell = row["cells"][column_index] if column_index < len(row["cells"]) else None
                        if first_cells[column_index] is None:
                            first_cells[column_index] = cell
                        if cell is not None:
                            last_cells[column_index] = cell
            for column_index, header in enumerate(table["headers"]):
                populated_count = populated_counts[column_index]
                has_information = header not in (None, "") or populated_count > 0
                decision_key = (name, table_index, column_index)
                decision = excluded_columns.get(decision_key)
                if column_index in mapped_columns:
                    if decision is not None:
                        raise ImportError("INVALID_IMPORT_DECISION", "a mapped source column cannot also be excluded")
                    continue
                if has_information and decision is None:
                    raise ImportError(
                        "UNMAPPED_SOURCE_INFORMATION",
                        f"{name} · {table['name']} column {column_index + 1} ({header or 'unnamed'}) must be mapped or explicitly excluded",
                    )
                if decision is not None:
                    column_receipts.append({
                        "fileName": name, "table": table["name"],
                        "tableIndex": table_index, "columnIndex": column_index,
                        "header": header[:512] if isinstance(header, str) else header,
                        "headerTruncated": isinstance(header, str) and len(header) > 512,
                        "populatedCells": populated_count,
                        "formulaCells": formula_counts[column_index],
                        "firstSourceCell": first_cells[column_index],
                        "lastSourceCell": last_cells[column_index],
                        "decision": "EXCLUDED_BY_USER",
                    })
    return table_receipts, column_receipts
