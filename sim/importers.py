"""Read-only inspection for CSV, XLSX and ODS network documents.

Spreadsheet formulas are returned as source text and are never evaluated.
ZIP containers are bounded and validated before XML is parsed.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import posixpath
import re
import zipfile
import zlib
from pathlib import PurePosixPath
from typing import Any
from xml.parsers import expat
from xml.etree import ElementTree as ET


MAX_UPLOAD_BYTES = 12 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 80
MAX_ARCHIVE_UNCOMPRESSED = 32 * 1024 * 1024
MAX_TABLE_ROWS = 5000
MAX_TABLE_COLUMNS = 200
MAX_WORKSHEETS = 20
MAX_XLSX_WORKSHEETS = 32
MAX_XML_BYTES = 24 * 1024 * 1024
MAX_IMPORT_MAPPINGS = 50
MAX_IMPORT_RECORDS = 50_000
MAX_IMPORT_EXPANDED_CELLS = 250_000
CELL_REF = re.compile(r"^([A-Z]+)([1-9][0-9]*)$")


class ImportError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class ImportExpansionBudget:
    """One bounded expansion budget shared across a complete import operation."""

    def __init__(
        self, *, max_rows: int = MAX_IMPORT_RECORDS,
        max_cells: int = MAX_IMPORT_EXPANDED_CELLS,
    ) -> None:
        if (type(max_rows) is not int or max_rows < 1
                or type(max_cells) is not int or max_cells < 1):
            raise ValueError("import expansion limits must be positive integers")
        self.max_rows = max_rows
        self.max_cells = max_cells
        self.rows = 0
        self.cells = 0

    def consume_rows(self, count: int, context: str) -> None:
        if type(count) is not int or count < 0 or self.rows + count > self.max_rows:
            raise ImportError(
                "IMPORT_ROW_LIMIT",
                f"{context} exceeds the combined {self.max_rows}-row import limit",
            )
        self.rows += count

    def consume_cells(self, count: int, context: str) -> None:
        if type(count) is not int or count < 0 or self.cells + count > self.max_cells:
            raise ImportError(
                "IMPORT_CELL_LIMIT",
                f"{context} exceeds the combined {self.max_cells}-cell import limit",
            )
        self.cells += count


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _column_index(reference: str) -> int:
    match = CELL_REF.fullmatch(reference.upper()) if reference.isascii() else None
    if not match:
        raise ImportError("INVALID_CELL_REFERENCE", f"unsupported spreadsheet cell reference {reference!r}")
    column, row = match.groups()
    if len(column) > 3:
        raise ImportError("TABLE_COLUMN_LIMIT", f"spreadsheet cell reference {reference!r} exceeds the column limit")
    if len(row) > len(str(MAX_TABLE_ROWS)):
        raise ImportError("TABLE_ROW_LIMIT", f"spreadsheet cell reference {reference!r} exceeds the row limit")
    if int(row) > MAX_TABLE_ROWS:
        raise ImportError("TABLE_ROW_LIMIT", f"spreadsheet cell reference {reference!r} exceeds the row limit")
    value = 0
    for character in column:
        value = value * 26 + ord(character) - 64
    if value > MAX_TABLE_COLUMNS:
        raise ImportError("TABLE_COLUMN_LIMIT", f"spreadsheet cell reference {reference!r} exceeds the column limit")
    return value - 1


def _bounded_repeat(raw: str, maximum: int, code: str, context: str) -> int:
    """Parse an ODS repeat count without converting an unbounded digit string."""
    if not raw or not raw.isascii() or not raw.isdigit():
        raise ImportError("INVALID_REPEAT_COUNT", f"{context} has an invalid repeat count")
    significant = raw.lstrip("0") or "0"
    if len(significant) > len(str(maximum)):
        raise ImportError(code, f"{context} exceeds its expansion limit")
    value = int(significant)
    if not 1 <= value <= maximum:
        raise ImportError(code, f"{context} exceeds its expansion limit")
    return value


def _parse_xml(data: bytes, member: str) -> ET.Element:
    if len(data) > MAX_XML_BYTES:
        raise ImportError("XML_TOO_LARGE", f"{member} exceeds the XML size limit")
    def reject_declaration(*_args: Any) -> None:
        raise ImportError("UNSAFE_XML", f"{member} contains a document type or entity declaration")

    # Expat recognizes the XML encoding from its BOM/signature/declaration, so
    # this rejects markup declarations in UTF-8, UTF-16 and UTF-32 alike.
    declaration_guard = expat.ParserCreate()
    declaration_guard.StartDoctypeDeclHandler = reject_declaration
    declaration_guard.EntityDeclHandler = reject_declaration
    declaration_guard.ExternalEntityRefHandler = reject_declaration
    try:
        declaration_guard.Parse(data, True)
        return ET.fromstring(data)
    except ImportError:
        raise
    except (expat.ExpatError, LookupError, UnicodeError) as error:
        raise ImportError("INVALID_XML", f"{member}: {error}") from error
    except ET.ParseError as error:
        raise ImportError("INVALID_XML", f"{member}: {error}") from error


def _archive(data: bytes) -> zipfile.ZipFile:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as error:
        raise ImportError("INVALID_ARCHIVE", "workbook ZIP container is damaged") from error
    members = archive.infolist()
    if len(members) > MAX_ARCHIVE_MEMBERS:
        archive.close()
        raise ImportError("ARCHIVE_MEMBER_LIMIT", "workbook contains too many ZIP members")
    names: set[str] = set()
    total = 0
    for item in members:
        name = item.filename
        path = PurePosixPath(name)
        if name in names or path.is_absolute() or ".." in path.parts or "\\" in name:
            archive.close()
            raise ImportError("UNSAFE_ARCHIVE_PATH", f"unsafe or duplicate ZIP member {name!r}")
        names.add(name)
        if item.flag_bits & 0x1:
            archive.close()
            raise ImportError("ENCRYPTED_ARCHIVE", "encrypted workbook members are not supported")
        if item.file_size > MAX_ARCHIVE_UNCOMPRESSED or item.compress_size == 0 and item.file_size > 0:
            archive.close()
            raise ImportError("ARCHIVE_SIZE_LIMIT", "workbook member exceeds the size limit")
        if item.compress_size and item.file_size / item.compress_size > 200:
            archive.close()
            raise ImportError("ARCHIVE_RATIO_LIMIT", "workbook compression ratio exceeds the safety limit")
        total += item.file_size
        if total > MAX_ARCHIVE_UNCOMPRESSED:
            archive.close()
            raise ImportError("ARCHIVE_SIZE_LIMIT", "workbook expands beyond the size limit")
    return archive


def _member(archive: zipfile.ZipFile, name: str) -> bytes:
    try:
        data = archive.read(name)
    except KeyError as error:
        raise ImportError("MISSING_WORKBOOK_MEMBER", f"workbook is missing {name}") from error
    except (zipfile.BadZipFile, OSError, RuntimeError, EOFError,
            NotImplementedError, zlib.error) as error:
        raise ImportError("INVALID_ARCHIVE", f"workbook member {name} is damaged or unsupported") from error
    if len(data) > MAX_XML_BYTES:
        raise ImportError("XML_TOO_LARGE", f"{name} exceeds the XML size limit")
    return data


def _flatten_xlsx_cell(cell: ET.Element, shared: list[str], sheet_name: str, row_number: int) -> dict[str, Any]:
    reference = cell.attrib.get("r", "")
    column_index = _column_index(reference)
    reference_row = int(CELL_REF.fullmatch(reference.upper()).group(2))
    if reference_row != row_number:
        raise ImportError("INVALID_CELL_REFERENCE", f"cell {sheet_name}!{reference} does not match its row")
    formula_node = cell.find("{*}f")
    value_node = cell.find("{*}v")
    kind = cell.attrib.get("t", "n")
    formula = (formula_node.text or "FORMULA_NOT_EXECUTED") if formula_node is not None else None
    if formula_node is not None:
        value: str | None = None
    elif kind == "inlineStr":
        value = "".join(node.text or "" for node in cell.findall(".//{*}t"))
    elif value_node is None:
        value = None
    elif kind == "s":
        raw_index = value_node.text or ""
        try:
            if not raw_index.isascii() or not raw_index.isdigit():
                raise ValueError("shared string index is not a nonnegative integer")
            string_index = int(raw_index)
            if string_index >= len(shared):
                raise IndexError("shared string index is outside the table")
            value = shared[string_index]
        except (ValueError, IndexError) as error:
            raise ImportError("INVALID_SHARED_STRING", f"bad shared string index at {sheet_name}!{reference}") from error
    elif kind == "b":
        raw_boolean = value_node.text
        if raw_boolean not in {"0", "1"}:
            raise ImportError(
                "INVALID_BOOLEAN_CELL",
                f"invalid boolean value at {sheet_name}!{reference}",
            )
        value = "TRUE" if raw_boolean == "1" else "FALSE"
    else:
        value = value_node.text
    return {"columnIndex": column_index, "value": value, "formula": formula, "location": f"{sheet_name}!{reference}"}


def _make_table(
    name: str, rows: list[list[dict[str, Any]]], source_sheet: str,
    budget: ImportExpansionBudget | None = None,
) -> dict[str, Any]:
    for row in rows:
        seen_columns: set[int] = set()
        for cell in row:
            column_index = cell.get("columnIndex")
            if column_index in seen_columns:
                location = cell.get("location") or "unknown cell"
                raise ImportError(
                    "DUPLICATE_CELL_REFERENCE",
                    f"{name}: multiple cells map to column {column_index} at {location}",
                )
            seen_columns.add(column_index)
    nonempty = next((row for row in rows if any(cell.get("value") not in (None, "") or cell.get("formula") for cell in row)), [])
    if not nonempty:
        return {"name": name, "sheet": source_sheet, "headers": [], "rows": []}
    width = max((cell["columnIndex"] for cell in nonempty), default=-1) + 1
    if width > MAX_TABLE_COLUMNS:
        raise ImportError("TABLE_COLUMN_LIMIT", f"{name} contains more than {MAX_TABLE_COLUMNS} columns")
    headers = ["" for _ in range(width)]
    for cell in nonempty:
        headers[cell["columnIndex"]] = cell.get("value") or ("FORMULA_NOT_EXECUTED" if cell.get("formula") else "")
    header_line = nonempty[0].get("rowNumber", 1)
    data_rows: list[tuple[int, list[dict[str, Any]]]] = []
    for row in rows:
        row_number = row[0].get("rowNumber", 0) if row else 0
        if (row_number <= header_line
                or not any(cell.get("value") not in (None, "") or cell.get("formula") for cell in row)):
            continue
        data_rows.append((row_number, row))
    if budget is not None:
        budget.consume_cells(width * (1 + 2 * len(data_rows)), f"{name} table materialization")
    output_rows = []
    for row_number, row in data_rows:
        values: list[str | None] = [None] * width
        cells = [None] * width
        formulas: dict[int, str] = {}
        for cell in row:
            index = cell["columnIndex"]
            if index >= width:
                if cell.get("value") not in (None, "") or cell.get("formula") is not None:
                    raise ImportError("EXTRA_UNMAPPED_COLUMNS", f"{name}: data at {cell.get('location') or 'unknown cell'} extends beyond the table header")
                continue
            values[index] = cell.get("value")
            cells[index] = cell.get("location")
            if cell.get("formula") is not None:
                formulas[index] = cell["formula"]
        output_rows.append({"rowNumber": row_number, "values": values, "cells": cells, "formulas": formulas})
    return {"name": name, "sheet": source_sheet, "headers": headers, "headerRow": header_line, "rows": output_rows}


def _inspect_xlsx(data: bytes, budget: ImportExpansionBudget) -> list[dict[str, Any]]:
    archive = _archive(data)
    try:
        names = {item.filename for item in archive.infolist()}
        workbook = _parse_xml(_member(archive, "xl/workbook.xml"), "xl/workbook.xml")
        rel_root = _parse_xml(_member(archive, "xl/_rels/workbook.xml.rels"), "xl/_rels/workbook.xml.rels")
        relationships: dict[str, str] = {}
        for item in rel_root.findall("{*}Relationship"):
            relationship_id = item.attrib.get("Id")
            target = item.attrib.get("Target")
            if (not relationship_id or relationship_id in relationships
                    or not target or item.attrib.get("TargetMode") == "External"):
                raise ImportError(
                    "INVALID_WORKBOOK_RELATIONSHIP",
                    "workbook relationships must have unique IDs and internal targets",
                )
            relationships[relationship_id] = target
        shared: list[str] = []
        if "xl/sharedStrings.xml" in names:
            shared_root = _parse_xml(_member(archive, "xl/sharedStrings.xml"), "xl/sharedStrings.xml")
            shared = ["".join(node.text or "" for node in item.findall(".//{*}t")) for item in shared_root.findall("{*}si")]
        tables = []
        sheets = workbook.findall(".//{*}sheet")
        if len(sheets) > MAX_XLSX_WORKSHEETS:
            raise ImportError("WORKSHEET_LIMIT", f"XLSX workbook contains {len(sheets)} worksheets; maximum is {MAX_XLSX_WORKSHEETS}")
        for sheet in sheets:
            title = sheet.attrib.get("name", "Sheet")
            relationship_id = next((value for key, value in sheet.attrib.items() if key.endswith("}id")), None)
            target = relationships.get(relationship_id, "")
            member_name = posixpath.normpath(target.lstrip("/") if target.startswith("/") else posixpath.join("xl", target))
            if member_name.startswith("../") or member_name not in names:
                raise ImportError("INVALID_WORKSHEET_PATH", f"worksheet {title!r} has an unsafe or missing target")
            root = _parse_xml(_member(archive, member_name), member_name)
            row_elements = root.findall(".//{*}sheetData/{*}row")
            if len(row_elements) > MAX_TABLE_ROWS:
                raise ImportError("TABLE_ROW_LIMIT", f"worksheet {title!r} contains more than {MAX_TABLE_ROWS} rows")
            rows = []
            previous_row_number = 0
            for row_element in row_elements:
                row_number = _bounded_repeat(
                    row_element.attrib.get("r", str(previous_row_number + 1)),
                    MAX_TABLE_ROWS, "TABLE_ROW_LIMIT", f"worksheet {title!r}",
                )
                if row_number <= previous_row_number:
                    raise ImportError("INVALID_ROW_REFERENCE", f"worksheet {title!r} row references are not strictly increasing")
                previous_row_number = row_number
                budget.consume_rows(1, f"worksheet {title!r}")
                row = []
                for cell in row_element:
                    if cell.tag.rsplit("}", 1)[-1] != "c":
                        continue
                    budget.consume_cells(1, f"worksheet {title!r}")
                    item = _flatten_xlsx_cell(cell, shared, title, row_number)
                    item["rowNumber"] = row_number
                    row.append(item)
                rows.append(row)
            tables.append(_make_table(f"{title}", rows, title, budget))
        if not tables:
            raise ImportError("NO_WORKSHEETS", "XLSX workbook contains no readable worksheets")
        return tables
    finally:
        archive.close()


NS = {
    "table": "urn:oasis:names:tc:opendocument:xmlns:table:1.0",
    "text": "urn:oasis:names:tc:opendocument:xmlns:text:1.0",
    "office": "urn:oasis:names:tc:opendocument:xmlns:office:1.0",
}


def _ods_value(cell: ET.Element) -> tuple[str | None, str | None]:
    formula = cell.attrib.get(f"{{{NS['table']}}}formula")
    value_type = cell.attrib.get(f"{{{NS['office']}}}value-type", "")
    if formula:
        return None, formula
    for attribute in ("string-value", "value", "date-value", "time-value", "boolean-value"):
        value = cell.attrib.get(f"{{{NS['office']}}}{attribute}")
        if value is not None:
            return value, None
    paragraphs = ["".join(node.itertext()) for node in cell.findall(".//text:p", NS)]
    return ("\n".join(paragraphs) if paragraphs else None), None


def _inspect_ods(data: bytes, budget: ImportExpansionBudget) -> list[dict[str, Any]]:
    archive = _archive(data)
    try:
        content = _parse_xml(_member(archive, "content.xml"), "content.xml")
        tables = []
        worksheets = content.findall(".//table:table", NS)
        if len(worksheets) > MAX_WORKSHEETS:
            raise ImportError("WORKSHEET_LIMIT", f"ODS workbook contains {len(worksheets)} worksheets; maximum is {MAX_WORKSHEETS}")
        for table in worksheets:
            sheet_name = table.attrib.get(f"{{{NS['table']}}}name", f"Sheet{len(tables) + 1}")
            rows: list[list[dict[str, Any]]] = []
            row_number = 0
            for row_element in table.findall("table:table-row", NS):
                repeat_rows = _bounded_repeat(
                    row_element.attrib.get(f"{{{NS['table']}}}number-rows-repeated", "1"),
                    MAX_TABLE_ROWS, "TABLE_ROW_LIMIT", f"worksheet {sheet_name!r}",
                )
                if row_number + repeat_rows > MAX_TABLE_ROWS:
                    raise ImportError("TABLE_ROW_LIMIT", f"worksheet {sheet_name!r} exceeds {MAX_TABLE_ROWS} rows")
                budget.consume_rows(repeat_rows, f"worksheet {sheet_name!r}")
                cells = []
                column_number = 0
                for cell in row_element:
                    if cell.tag not in {f"{{{NS['table']}}}table-cell", f"{{{NS['table']}}}covered-table-cell"}:
                        continue
                    repeat_columns = _bounded_repeat(
                        cell.attrib.get(f"{{{NS['table']}}}number-columns-repeated", "1"),
                        MAX_TABLE_COLUMNS, "TABLE_COLUMN_LIMIT", f"worksheet {sheet_name!r}",
                    )
                    if column_number + repeat_columns > MAX_TABLE_COLUMNS:
                        raise ImportError("TABLE_COLUMN_LIMIT", f"worksheet {sheet_name!r} exceeds {MAX_TABLE_COLUMNS} columns")
                    budget.consume_cells(repeat_rows * repeat_columns, f"worksheet {sheet_name!r}")
                    value, formula = _ods_value(cell)
                    for _ in range(repeat_columns):
                        cells.append({
                            "columnIndex": column_number,
                            "value": value,
                            "formula": formula,
                            "location": f"{sheet_name}!R{row_number + 1}C{column_number + 1}",
                            "rowNumber": row_number + 1,
                        })
                        column_number += 1
                for repeated in range(repeat_rows):
                    current_row = row_number + repeated + 1
                    rows.append([{**cell, "rowNumber": current_row, "location": f"{sheet_name}!R{current_row}C{cell['columnIndex'] + 1}"} for cell in cells])
                row_number += repeat_rows
            tables.append(_make_table(sheet_name, rows, sheet_name, budget))
        if not tables:
            raise ImportError("NO_WORKSHEETS", "ODS workbook contains no readable worksheets")
        return tables
    finally:
        archive.close()


def _inspect_csv(data: bytes, file_name: str, budget: ImportExpansionBudget) -> list[dict[str, Any]]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ImportError("INVALID_ENCODING", "CSV must be UTF-8 or UTF-8 with BOM") from error
    sample = text[:8192]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|") if sample.strip() else csv.excel
        delimiter = dialect.delimiter
    except csv.Error:
        delimiter = ","
    rows = []
    try:
        for row_number, raw in enumerate(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter), start=1):
            if row_number > MAX_TABLE_ROWS:
                raise ImportError("TABLE_ROW_LIMIT", f"CSV exceeds {MAX_TABLE_ROWS} rows")
            if len(raw) > MAX_TABLE_COLUMNS:
                raise ImportError("TABLE_COLUMN_LIMIT", f"CSV exceeds {MAX_TABLE_COLUMNS} columns")
            budget.consume_rows(1, file_name)
            budget.consume_cells(len(raw), file_name)
            cells = []
            for column_index, value in enumerate(raw):
                formula = value if value.startswith("=") else None
                cells.append({"columnIndex": column_index, "value": value, "formula": formula, "location": f"{file_name}:R{row_number}C{column_index + 1}", "rowNumber": row_number})
            rows.append(cells)
    except csv.Error as error:
        raise ImportError("INVALID_CSV", f"invalid CSV record: {error}") from error
    table = _make_table(file_name, rows, file_name, budget)
    table["delimiter"] = delimiter
    return [table]


def inspect_document(
    file_name: str, data: bytes,
    budget: ImportExpansionBudget | None = None,
) -> dict[str, Any]:
    if not isinstance(file_name, str) or not file_name or len(file_name) > 255 or any(char in file_name for char in ("/", "\\", "\x00")):
        raise ImportError("INVALID_FILENAME", "provide a plain file name without path components")
    if not data or len(data) > MAX_UPLOAD_BYTES:
        raise ImportError("UPLOAD_SIZE_LIMIT", f"file must be between 1 byte and {MAX_UPLOAD_BYTES} bytes")
    if budget is None:
        budget = ImportExpansionBudget()
    if not isinstance(budget, ImportExpansionBudget):
        raise TypeError("budget must be an ImportExpansionBudget")
    suffix = file_name.lower().rsplit(".", 1)[-1] if "." in file_name else ""
    if suffix == "csv":
        tables = _inspect_csv(data, file_name, budget)
    elif suffix == "xlsx":
        tables = _inspect_xlsx(data, budget)
    elif suffix == "ods":
        tables = _inspect_ods(data, budget)
    else:
        raise ImportError("UNSUPPORTED_FILE_TYPE", "supported import formats are CSV, XLSX, and ODS")
    return {"fileName": file_name, "sha256": sha256(data), "sizeBytes": len(data), "tables": tables}


def decode_upload(item: Any) -> tuple[str, bytes]:
    if not isinstance(item, dict) or set(item) != {"fileName", "contentBase64"}:
        raise ImportError("INVALID_UPLOAD", "each file must contain only fileName and contentBase64")
    name = item["fileName"]
    encoded = item["contentBase64"]
    if not isinstance(encoded, str) or len(encoded) > (MAX_UPLOAD_BYTES * 4 // 3 + 16):
        raise ImportError("UPLOAD_SIZE_LIMIT", "encoded file exceeds the upload limit")
    try:
        data = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise ImportError("INVALID_UPLOAD", "file content is not valid base64") from error
    return name, data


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
