"""Deterministic, presentation-free Sim v3 network documentation to XLSX/ODS.

This module serializes SOURCE facts. It does NOT run the network or interpret
reachability, and it does NOT depend on any YadiLab legacy Python engine.
ZIP/XML writer is deliberately self-contained for offline Linux distribution.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from xml.sax.saxutils import escape, quoteattr

MIME_ODS = "application/vnd.oasis.opendocument.spreadsheet"
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
_ILLEGAL_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\r]")
MAX_ROWS_PER_SHEET = 75_000
MAX_TEXT_CHARS = 32_767
MAX_WORKBOOK_BYTES = 16 * 1024 * 1024
COLUMNS = {
    "Document": ("field", "value"),
    "Devices": ("id", "kind", "nedType", "nedName", "gateSizes", "parameters", "parentId"),
    "Interfaces": ("id", "parentId", "mediaKind", "adminState", "gate", "index", "direction", "IPv4"),
    "Links": ("id", "kind", "sourceId", "targetId", "channelType", "channelParameters", "scopeGroupId"),
    "Groups": ("id", "parentId", "kind"),
    "Facts": ("id", "kind", "kindVersion", "ownerId", "data", "references"),
}


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _scalar(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = _json(value)
    else:
        value = str(value)
    if len(value) > MAX_TEXT_CHARS or _ILLEGAL_XML.search(value):
        raise ValueError("documentation export contains nonrepresentable XML cell text")
    return value


def _records(document: dict) -> dict[str, list[tuple[str, ...]]]:
    if (type(document.get("schemaVersion")) is not int
            or document["schemaVersion"] != 3
            or not isinstance(document.get("elements"), list)
            or not isinstance(document.get("relations"), list)
            or not isinstance(document.get("facts"), list)):
        raise ValueError("documentation export requires canonical NetworkDocument v3")
    elements = document["elements"]
    links = document["relations"]
    facts = document["facts"]
    original = _json(document).encode("utf-8")
    rows = {name: [] for name in COLUMNS}
    for key,value in (
        ("schemaVersion", "3"),
        ("documentId", document["id"]),
        ("documentRevision", str(document["revision"])),
        ("simTimeLimit", document["simulation"]["simTimeLimit"]),
        ("seed", str(document["simulation"]["seed"])),
        ("sourceSha256", hashlib.sha256(original).hexdigest()),
        ("provenanceType", "SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE"),
        ("viewCoordinates", "EXCLUDED"),
    ):
        rows["Document"].append((key,_scalar(value)))
    by_id={e["id"]:e for e in elements}
    ip_by_port={}
    for fact in facts:
        if fact["kind"]=="network.ipv4.address" and fact.get("kindVersion")==1:
            ip_by_port.setdefault(fact["ownerId"],[]).append(
                str(fact["data"]["address"])+"/"+str(fact["data"]["prefixLength"]))
    for e in elements:
        props=e.get("properties") or {}
        binding=props.get("binding") or {}
        if e["kind"] in {"network.device","network.module"}:
            rows["Devices"].append(tuple(_scalar(x) for x in (
                e["id"],e["kind"],binding.get("nedType"),
                binding.get("nedName"),binding.get("gateSizes"),
                binding.get("parameters"),e.get("parentId")
            )))
        elif e["kind"] in {"network.interface","network.gate"}:
            rows["Interfaces"].append(tuple(_scalar(x) for x in (
                e["id"],e.get("parentId"),props.get("mediaKind") or binding.get("mediaKind"),
                props.get("adminState"),binding.get("gate"),binding.get("index"),
                props.get("direction"),"|".join(sorted(ip_by_port.get(e["id"],())))
            )))
        elif e["kind"]=="network.group":
            rows["Groups"].append(tuple(_scalar(x) for x in (
                e["id"],e.get("parentId"),e["kind"])))
    for link in links:
        props=link.get("properties") or {}
        rows["Links"].append(tuple(_scalar(x) for x in (
            link["id"],link["kind"],link["sourceId"],link["targetId"],
            props.get("channelType"),props.get("channelParameters"),
            props.get("scopeGroupId")
        )))
    for fact in facts:
        rows["Facts"].append(tuple(_scalar(x) for x in (
            fact["id"],fact["kind"],fact["kindVersion"],fact.get("ownerId"),
            fact["data"],fact.get("references",[])
        )))
    if any(len(sheet_rows)>MAX_ROWS_PER_SHEET for sheet_rows in rows.values()):
        raise ValueError("documentation export exceeds bounded workbook row limit")
    return rows


def _zip_write(output: zipfile.ZipFile, path: str, data: bytes,
               compression: int = zipfile.ZIP_DEFLATED) -> None:
    entry=zipfile.ZipInfo(path, date_time=ZIP_TIMESTAMP)
    entry.compress_type=compression
    entry.create_system=3
    entry.external_attr=0o600<<16
    output.writestr(entry,data)


def _xlsx(rows: dict[str,list[tuple[str,...]]]) -> bytes:
    main="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    sheets=[]
    rels=[]
    overrides=[]
    members={}
    for n,(name,values) in enumerate(rows.items(),start=1):
        sheets.append(f'<sheet name={quoteattr(name)} sheetId="{n}" r:id="rId{n}"/>')
        rels.append(f'<Relationship Id="rId{n}" '
                    'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                    f'Target="worksheets/sheet{n}.xml"/>')
        overrides.append(f'<Override PartName="/xl/worksheets/sheet{n}.xml" '
                         'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>')
        xml_rows=[]
        for row_idx,record in enumerate([COLUMNS[name],*values],start=1):
            cells=[]
            for col_idx,text in enumerate(record):
                if not text:
                    continue
                col=chr(ord("A")+col_idx)
                cellref=f"{col}{row_idx}"
                # inlineStr, not a formula or numeric cell: no formula
                # injection, no loss of initial 0, IDs, CIDR or IP values.
                cells.append(f'<c r="{cellref}" t="inlineStr"><is>'
                             f'<t xml:space="preserve">{escape(text)}</t></is></c>')
            xml_rows.append(f'<row r="{row_idx}">{"".join(cells)}</row>')
        members[f"xl/worksheets/sheet{n}.xml"]=(
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<worksheet xmlns="{main}">'
            '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" '
            'activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
            f'<sheetData>{"".join(xml_rows)}</sheetData></worksheet>'
        ).encode("utf-8")
    content=(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        +"".join(overrides)+"</Types>"
    )
    members["[Content_Types].xml"]=content.encode("utf-8")
    members["_rels/.rels"]=(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rIdWorkbook" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/></Relationships>'
    ).encode("utf-8")
    members["xl/workbook.xml"]=(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<sheets>{"".join(sheets)}</sheets></workbook>'
    ).encode("utf-8")
    members["xl/_rels/workbook.xml.rels"]=(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        +"".join(rels)+"</Relationships>"
    ).encode("utf-8")
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w") as archive:
        for path,data in members.items():
            _zip_write(archive,path,data)
    return out.getvalue()


def _odf_text(value: str) -> str:
    return escape(value).replace("\t","<text:tab/>").replace("\n","<text:line-break/>")


def _ods(rows: dict[str,list[tuple[str,...]]]) -> bytes:
    ns=(
        'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"'
    )
    sheets=[]
    for name,records in rows.items():
        lines=[]
        for record in [COLUMNS[name],*records]:
            cells=[]
            for value in record:
                if not value:
                    cells.append("<table:table-cell/>")
                else:
                    cells.append('<table:table-cell office:value-type="string">'
                                 f'<text:p>{_odf_text(value)}</text:p></table:table-cell>')
            lines.append(f'<table:table-row>{"".join(cells)}</table:table-row>')
        sheets.append(f'<table:table table:name={quoteattr(name)}>'
                      +"".join(lines)+"</table:table>")
    content=(
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<office:document-content {ns} office:version="1.2">'
        '<office:body><office:spreadsheet>'
        +"".join(sheets)+"</office:spreadsheet></office:body></office:document-content>"
    )
    manifest=(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" '
        'manifest:version="1.2">'
        f'<manifest:file-entry manifest:full-path="/" manifest:media-type="{MIME_ODS}"/>'
        '<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
        '</manifest:manifest>'
    )
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w") as archive:
        _zip_write(archive,"mimetype",MIME_ODS.encode("ascii"),zipfile.ZIP_STORED)
        _zip_write(archive,"content.xml",content.encode("utf-8"))
        _zip_write(archive,"META-INF/manifest.xml",manifest.encode("utf-8"))
    return out.getvalue()


def export_documentation(document: dict, extension: str) -> bytes:
    """Source-only documentation; excludes all X/Y/ELK and engine results.

    A valid output can be opened in an Office-compatible application, but
    it is NOT a lossless editable Sim project and cannot replace .sim JSON.
    """
    if extension not in {"xlsx","ods"}:
        raise ValueError("documentation format must be xlsx or ods")
    rows=_records(document)
    body=_xlsx(rows) if extension=="xlsx" else _ods(rows)
    if len(body)>MAX_WORKBOOK_BYTES:
        raise ValueError("documentation export exceeds maximum workbook bytes")
    return body
