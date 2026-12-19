"""Small, reproducible XLSX test profile for source-only topology import.

Uses only stdlib ZIP/XML; never executes formulas or produces engine bindings.
The 22-sheet form exercises source worksheets embedded in a consultant report.
"""
from __future__ import annotations

import io
import zipfile
from xml.sax.saxutils import escape


def workbook_bytes(*, report_wrapper: bool = True, invalid_link: bool = False,
                   formula_cell: bool = False, worksheet_count: int | None = None,
                   portless_pair: bool = False, hub_topology: bool = False,
                   unmapped_column: bool = False, both_profiles: bool = False) -> bytes:
    zones = [["zoneId", "displayName", "kind", "Illustrative Subnet"]] + [
        [f"zone{i:02d}", f"Department {i:02d}", "department", ""] for i in range(15)]
    nodes = [["nodeId", "displayName", "type", "zoneId"]] + [
        [f"node{i:03d}", f"Documented device {i:03d}",
         "network.switch" if i % 4 == 0 else "endpoint.windows",
         f"zone{i % 15:02d}"] for i in range(47)]
    if unmapped_column:
        nodes[0].append("analystNote")
        for i, row in enumerate(nodes[1:]):
            row.append(f"review-only note {i:03d}")
    interfaces = [["nodeId", "interfaceId", "name", "IPv4", "prefix"]] + [
        [f"node{i:03d}", "primary", "primary", f"10.77.0.{i+1}", "24"]
        for i in range(47)]
    # A graph whose root has 14 distinct documented neighbors. This is a
    # synthetic layout regression, never a fictional INET physical lab.
    if hub_topology:
        pairs = [(0,i) for i in range(1,15)] + [
            (i % 15,i) for i in range(15,47)]
    else:
        pairs = [(i,i+1) for i in range(46)]
    links = [["linkId", "nodeA", "nodeB", "kind", "Medium"]] + [
        [f"link{i:03d}", f"node{a:03d}",
         ("unknown-node" if invalid_link and i == 0 else f"node{b:03d}"),
         "network", "Logical relation (no verified port)"]
        for i,(a,b) in enumerate(pairs)]
    ranks = [["nodeId", "rank"]] + [[f"node{i:03d}", str(i)] for i in range(47)]
    metadata = [["scenarioId", "title", "notice"],
                ["fixture", "Documented fictional training network",
                 "This topology is fictional, non-executable and has no physical port evidence"]]
    if portless_pair:
        nodes = [nodes[0], ["Router-A", "Router-A", "network.router", "zone00"],
                 ["Switch-B", "Switch-B", "network.switch", "zone00"]]
        zones = zones[:2]
        interfaces = interfaces[:1]
        ranks = [ranks[0], ["Router-A", "0"], ["Switch-B", "1"]]
        links = [links[0], ["relation01", "Router-A", "Switch-B", "network", ""]]
    content = {"Nodes":nodes,"Interfaces":interfaces,"Links":links,
               "Zones":zones,"Layout":ranks,"Metadata":metadata}
    prefix="SRC " if report_wrapper else ""
    sheets=[(prefix+name,rows) for name,rows in content.items()]
    if both_profiles:
        other_prefix="" if prefix else "SRC "
        sheets.extend((other_prefix+name,rows) for name,rows in content.items())
    if report_wrapper:
        sheets=[(f"Report {i:02d}",[["Read-only report"],["Not topology source"]])
                for i in range(16)] + sheets
    if worksheet_count is not None:
        while len(sheets)<worksheet_count:
            sheets.append((f"Additional {len(sheets):02d}",[["Empty report"]]))
    if len(sheets)>36:
        raise ValueError("fixture worksheet count too high")
    def cell(col,row,value):
        ref=f"{chr(65+col)}{row}"
        if formula_cell and ref=="D2":
            return f'<c r="{ref}"><f>1+1</f><v>2</v></c>'
        return f'<c r="{ref}" t="inlineStr"><is><t>{escape(str(value))}</t></is></c>'
    def sheet_xml(rows):
        records=[]
        for i,row in enumerate(rows,1):
            records.append(f'<row r="{i}">'+''.join(cell(j,i,x) for j,x in enumerate(row))+'</row>')
        return ('<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData>'+''.join(records)+'</sheetData></worksheet>').encode()
    workbook_sheets=[]
    relationships=[]
    buffer=io.BytesIO()
    with zipfile.ZipFile(buffer,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for i,(name,rows) in enumerate(sheets,1):
            workbook_sheets.append(f'<sheet name="{escape(name)}" sheetId="{i}" r:id="rId{i}"/>')
            relationships.append(f'<Relationship Id="rId{i}" '
              f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
              f'Target="worksheets/sheet{i}.xml"/>')
            z.writestr(f"xl/worksheets/sheet{i}.xml",sheet_xml(rows))
        z.writestr("xl/workbook.xml",('''<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
 xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'''
            +''.join(workbook_sheets)+'</sheets></workbook>').encode())
        z.writestr("xl/_rels/workbook.xml.rels",('''<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'''
            +''.join(relationships)+'</Relationships>').encode())
    return buffer.getvalue()
