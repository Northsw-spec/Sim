"""Read-only inspection for CSV, XLSX and ODS network documents.

Spreadsheet formulas are returned as source text and are never evaluated.
ZIP containers are bounded and validated before XML is parsed.
"""

from __future__ import annotations

import base64
import csv
import io
import posixpath
import re
import zipfile
import zlib
from pathlib import PurePosixPath
from typing import Any
from xml.parsers import expat
from xml.etree import ElementTree as ET

from .import_contract import (
    ImportError, ImportExpansionBudget, MAX_IMPORT_MAPPINGS,
    MAX_IMPORT_RECORDS, MAX_IMPORT_EXPANDED_CELLS, sha256,
)
from .import_coverage import review_import_coverage, validate_mapping_shapes


MAX_UPLOAD_BYTES = 12 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 80
MAX_ARCHIVE_UNCOMPRESSED = 32 * 1024 * 1024
MAX_TABLE_ROWS = 5000
MAX_TABLE_COLUMNS = 200
MAX_WORKSHEETS = 20
MAX_XLSX_WORKSHEETS = 32
MAX_XML_BYTES = 24 * 1024 * 1024
CELL_REF = re.compile(r"^([A-Z]+)([1-9][0-9]*)$")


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


def _validate_file_name(file_name: Any) -> str:
    if (not isinstance(file_name, str) or not file_name or len(file_name) > 255
            or any(char in file_name for char in ("/", "\\", "\x00"))):
        raise ImportError("INVALID_FILENAME", "provide a plain file name without path components")
    return file_name


def inspect_document(
    file_name: str, data: bytes,
    budget: ImportExpansionBudget | None = None,
) -> dict[str, Any]:
    file_name = _validate_file_name(file_name)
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
    name = _validate_file_name(item["fileName"])
    encoded = item["contentBase64"]
    if not isinstance(encoded, str) or len(encoded) > (MAX_UPLOAD_BYTES * 4 // 3 + 16):
        raise ImportError("UPLOAD_SIZE_LIMIT", "encoded file exceeds the upload limit")
    try:
        data = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise ImportError("INVALID_UPLOAD", "file content is not valid base64") from error
    return name, data
