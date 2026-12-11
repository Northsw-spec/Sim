#!/usr/bin/env python3
"""Export *source declarations* from the pinned INET NEDXML AST.

This does not grant protocol bindings, infer effective inherited parameters,
evaluate NED expressions, or claim runtime behavior. It records direct NED
declarations and connection syntax for audited future adapter work.

Uses the REAL pinned OMNeT++ 6.4 opp_nedtool 'convert --xml --merge' parser,
not a regex that can confuse comments and nested statements with declarations.
No INET source file is modified; the XML AST is emitted to a temporary file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any, Mapping
from xml.etree import ElementTree as ET

MAX_NED_XML_BYTES = 80 * 1024 * 1024
AST_KIND = {
    "simple-module": "simple",
    "compound-module": "module",
    "module-interface": "moduleinterface",
    "channel": "channel",
    "channel-interface": "channelinterface",
}


def source_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _relative_ned_path(ned_file: str, inet_root: Path) -> tuple[Path, str]:
    if not ned_file:
        raise ValueError("NEDXML AST omits source filename")
    root = inet_root.resolve()
    candidate = Path(ned_file)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve(strict=True)
    try:
        relative = resolved.relative_to(root).as_posix()
    except ValueError as error:
        raise ValueError("AST NED path leaves pinned INET source root") from error
    if not relative.startswith("src/") or not relative.endswith(".ned"):
        raise ValueError("AST NED path does not belong to INET src/")
    return resolved, relative


def _properties(parameters: ET.Element | None) -> list[dict[str, Any]]:
    if parameters is None:
        return []
    result = []
    for prop in parameters.findall("property"):
        keys = []
        for key in prop.findall("property-key"):
            keys.append({
                "name": key.get("name", ""),
                "literals": [literal.get("value", "") for literal in key.findall("literal")],
            })
        result.append({"name": prop.get("name"), "keys": keys})
    return result


def _ast_attributes(node: ET.Element) -> dict[str, str]:
    """Keep native NEDXML expressions, excluding host-specific source locations."""
    return dict(sorted(
        (name, value) for name, value in node.attrib.items()
        if name not in {"src-loc", "src-region"}
    ))


def _parameter_entries(parameters: ET.Element | None) -> list[dict[str, Any]]:
    return [
        {"attributes": _ast_attributes(param), "properties": _properties(param)}
        for param in (parameters.findall("param") if parameters is not None else [])
    ]


def _connection(node: ET.Element) -> dict[str, Any]:
    if node.tag != "connection":
        raise ValueError("unexpected native NED connection node: " + node.tag)
    parameters = node.find("parameters")
    return {
        "attributes": _ast_attributes(node),
        "parameters": _parameter_entries(parameters),
        "properties": _properties(parameters),
        "loops": [_ast_attributes(loop) for loop in node.findall("loop")],
        "conditions": [
            _ast_attributes(condition) for condition in node.findall("condition")
        ],
    }


def _connections(node: ET.Element | None) -> dict[str, Any] | None:
    if node is None:
        return None
    entries = []
    for child in node:
        if child.tag == "comment":
            continue
        if child.tag == "connection":
            entries.append({"kind": "connection", **_connection(child)})
        elif child.tag == "connection-group":
            entries.append({
                "kind": "connection-group",
                "attributes": _ast_attributes(child),
                "loops": [_ast_attributes(loop) for loop in child.findall("loop")],
                "conditions": [
                    _ast_attributes(condition)
                    for condition in child.findall("condition")
                ],
                "connections": [
                    _connection(connection) for connection in child.findall("connection")
                ],
            })
        else:
            raise ValueError("unexpected native NED connections child: " + child.tag)
    return {"attributes": _ast_attributes(node), "entries": entries}


def _read_declaration(
    node: ET.Element, package: str, imports: list[str],
) -> dict[str, Any]:
    short = node.get("name")
    if not short or not short.isidentifier():
        raise ValueError("NEDXML declaration has an invalid name")
    name = package + "." + short if package else short
    params = node.find("parameters")
    gates = node.find("gates")
    submodules = node.find("submodules")
    properties = _properties(params)
    nested = node.find("types")
    inner_types: list[dict[str, str]] = []
    inner_names: set[str] = set()
    if nested is not None:
        if node.tag != "compound-module":
            raise ValueError("unexpected nested NED types outside compound module: " + name)
        for child in nested:
            if child.tag == "comment":
                continue
            if child.tag not in AST_KIND:
                raise ValueError("unexpected native inner NED node: " + child.tag)
            inner_name = child.get("name")
            if not isinstance(inner_name, str) or not inner_name.isidentifier():
                raise ValueError("invalid native inner NED type name in " + name)
            if inner_name in inner_names:
                raise ValueError("duplicate native inner NED type in " + name)
            if child.find("types") is not None:
                raise ValueError("nested inner NED types exceed the supported depth")
            inner_names.add(inner_name)
            inner_types.append({
                "name": inner_name,
                "kind": AST_KIND[child.tag],
                "qualifiedOwnerScopedName": name + "." + inner_name,
                "status": "DISCOVERED_AST_NOT_EXECUTABLE",
            })
    network_markers = [prop for prop in properties if prop["name"] == "isNetwork"]
    if len(network_markers) > 1:
        raise ValueError("duplicate native @isNetwork annotations on " + name)
    network = False
    if network_markers:
        marker = network_markers[0]
        literals = [
            literal
            for key in marker["keys"] for literal in key["literals"]
        ]
        if not marker["keys"] or literals == ["true"]:
            network = True
        elif literals != ["false"]:
            raise ValueError("unrecognized native @isNetwork annotation on " + name)
    # NED 'network Foo' is exported as a compound-module annotated with
    # @isNetwork. Preserve the source inventory's distinct network kind.
    kind = ("network" if network and node.tag == "compound-module"
            else AST_KIND[node.tag])
    return {
        "type": name,
        "kind": kind,
        "imports": list(imports),
        "innerTypes": inner_types,
        "extends": [x.get("name", "") for x in node.findall("extends")],
        "implements": [x.get("name", "") for x in node.findall("interface-name")],
        "parameters": [
            {
                "name": param.get("name"),
                "type": param.get("type"),
                "isPattern": param.get("is-pattern") == "true",
                "isDefault": param.get("is-default") == "true",
                "isVolatile": param.get("is-volatile") == "true",
                "declaredValue": param.get("value"),
                "properties": _properties(param),
            }
            for param in (params.findall("param") if params is not None else [])
        ],
        "properties": properties,
        "gates": [
            {
                "name": gate.get("name"),
                "direction": gate.get("type"),
                "isVector": gate.get("is-vector") == "true",
                "sizeExpression": gate.get("vector-size"),
            }
            for gate in (gates.findall("gate") if gates is not None else [])
        ],
        "submodules": [
            {
                "name": child.get("name"),
                "type": child.get("type"),
                "likeType": child.get("like-type"),
                "likeExpression": child.get("like-expr"),
                "typenameHasDefault": child.get("is-default") == "true",
                "vectorSizeExpression": child.get("vector-size"),
                "condition": condition.get("condition") if
                    (condition := child.find("condition")) is not None else None,
                "parameters": _parameter_entries(child.find("parameters")),
                "properties": _properties(child.find("parameters")),
                "gates": [
                    {"attributes": _ast_attributes(gate),
                     "properties": _properties(gate)}
                    for gate in child.findall("gates/gate")
                ],
            }
            for child in (submodules.findall("submodule") if submodules is not None else [])
        ],
        "connections": _connections(node.find("connections")),
    }


def index_ned_ast(
    xml_bytes: bytes, inventory: Mapping[str, Any], inet_root: Path,
) -> dict[str, Any]:
    """Parse native NEDXML, retaining incomplete coverage as explicit metadata.

    Do not silently interpret source declarations not in the pinned inventory.
    AST parsing is syntactic only. The product registry remains independent.
    """
    if not isinstance(xml_bytes, bytes) or len(xml_bytes) > MAX_NED_XML_BYTES:
        raise ValueError("pinned NEDXML AST is missing or oversized")
    if inventory.get("inet", {}).get("version") != "4.7.0":
        raise ValueError("this source index requires the pinned INET 4.7.0")
    top = ET.fromstring(xml_bytes)
    file_nodes = [top] if top.tag == "ned-file" else (
        list(top.findall("ned-file")) if top.tag == "files" else []
    )
    if not file_nodes:
        raise ValueError("NEDXML AST contains no NED files")
    source_inventory = {
        item["type"]: item for item in inventory["declarations"]
    }
    if len(source_inventory) != len(inventory["declarations"]):
        raise ValueError("duplicate types in pinned source inventory")
    output: list[dict[str, Any]] = []
    already: set[str] = set()
    unmatched: list[str] = []
    file_count = 0
    for source in file_nodes:
        path, relative = _relative_ned_path(source.get("filename", ""), inet_root)
        package_node = source.find("package")
        package = package_node.get("name", "") if package_node is not None else ""
        imports = [item.get("import-spec") for item in source.findall("import")]
        if any(not isinstance(spec, str) or not spec for spec in imports):
            raise ValueError("native NEDXML contains empty import specification")
        digest = source_sha256(path)
        file_count += 1
        for declaration in source:
            if declaration.tag not in AST_KIND:
                continue
            entry = _read_declaration(declaration, package, imports)
            declared_type = entry["type"]
            if declared_type in already:
                raise ValueError("duplicate top-level INET NED declaration: " + declared_type)
            already.add(declared_type)
            registered = source_inventory.get(declared_type)
            matched = bool(
                registered
                and registered.get("source") == relative
                and registered.get("sourceSha256") == digest
                and registered.get("kind") == entry["kind"]
            )
            if not matched:
                unmatched.append(declared_type)
            entry.update({
                "source": relative,
                "sourceSha256": digest,
                "status": "DISCOVERED_AST_NOT_EXECUTABLE",
                "inventoryMatched": matched,
            })
            output.append(entry)
    output.sort(key=lambda item: (item["type"], item["source"]))
    inventory_only = sorted(source_inventory.keys() - already)
    inner_count = sum(len(item["innerTypes"]) for item in output)
    return {
        "schemaVersion": 1,
        "kind": "inet-ned-ast-source-shapes",
        "status": "DISCOVERED_AST_NOT_EXECUTABLE",
        "inetVersion": "4.7.0",
        "guarantees": [
            "The native OMNeT++ NEDXML parser, not a local regex, identified these declarations.",
            "Only source-file bytes and inventory hashes are matched; inheritance, parameter defaults and runtime semantics are not evaluated.",
            "No new product binding, protocol behavior or executable-status endorsement is implied.",
        ],
        "sourceFilesParsed": file_count,
        "topLevelDeclarationsParsed": len(output),
        "innerTypeDeclarationsParsed": inner_count,
        "inventoryMatchedDeclarations": len(output) - len(unmatched),
        "inventoryMismatches": sorted(unmatched),
        "inventoryOnlyDeclarations": inventory_only,
        "declarations": output,
    }


def assert_reviewed_examples(index: Mapping[str, Any]) -> None:
    """Known source facts that must survive the NEDXML export unambiguously."""
    declarations = {item["type"]: item for item in index["declarations"]}
    def exact(name: str) -> Mapping[str, Any]:
        item = declarations.get(name)
        if item is None or item["inventoryMatched"] is not True:
            raise ValueError("pinned native NEDXML cannot prove " + name)
        return item
    app_layer = exact("inet.node.base.ApplicationLayerNodeBase")
    app = [m for m in app_layer["submodules"] if m["name"] == "app"]
    if (len(app) != 1
            or app[0]["likeType"] != "IApp"
            or app[0]["vectorSizeExpression"] != "numApps"):
        raise ValueError("native NEDXML app[numApps] like IApp signature drifted")
    ping = exact("inet.applications.pingapp.PingApp")
    if not any(value.endswith("IApp") for value in ping["implements"]):
        raise ValueError("pinned PingApp no longer implements IApp")
    ipapp = exact("inet.applications.ipapp.IpApp")
    names = {child["name"] for child in ipapp["submodules"]}
    if not {"source", "sink", "tagger", "measurementStarter",
            "measurementRecorder", "io"}.issubset(names):
        raise ValueError("pinned IpApp direct child model changed")
    interface = exact("inet.queueing.contract.IPacketFlow")
    if not any(
        prop["name"] == "omittedTypename" and any(
            "OmittedPacketFlow" in literal
            for key in prop["keys"] for literal in key["literals"]
        ) for prop in interface["properties"]
    ):
        raise ValueError("pinned IPacketFlow @omittedTypename AST changed")
    exact("inet.queueing.common.OmittedPacketFlow")
    tsn = exact("inet.node.tsn.TsnDevice")
    gptp = [child for child in tsn["submodules"] if child["name"] == "gptp"]
    if (len(gptp) != 1
            or gptp[0]["condition"] != "hasTimeSynchronization"
            or not any(param["attributes"].get("name") == "gptpNodeType"
                       and param["attributes"].get("value") == '"SLAVE_NODE"'
                       for param in gptp[0]["parameters"])):
        raise ValueError("pinned TsnDevice gptp submodule override drifted")
    grouped = [entry for entry in tsn["connections"]["entries"]
               if entry["kind"] == "connection-group"]
    if (len(grouped) != 1
            or grouped[0]["conditions"] != [{"condition": "hasTimeSynchronization"}]
            or len(grouped[0]["connections"]) != 2):
        raise ValueError("pinned TsnDevice conditional connections drifted")


def assert_full_inventory_parity(index: Mapping[str, Any]) -> None:
    """Fail if either side of the pinned upstream declaration map is missing."""
    native_only = index["inventoryMismatches"]
    source_only = index["inventoryOnlyDeclarations"]
    if native_only or source_only:
        raise ValueError(
            "pinned native NEDXML/source inventory parity failed: "
            + str(len(native_only)) + " unmatched AST declarations, "
            + str(len(source_only)) + " inventory-only declarations"
        )


def export_from_pinned_engine(
    engine_root: Path, inventory: Mapping[str, Any],
    *, timeout: int = 100,
) -> dict[str, Any]:
    engine = engine_root.resolve()
    inet = engine / "inet-4.7.0"
    nedtool = engine / "omnetpp-6.4.0" / "bin" / "opp_nedtool"
    if not nedtool.is_file() or not (inet / "src").is_dir():
        raise ValueError("pinned OMNeT++/INET NED sources or NEDXML tool absent")
    with tempfile.TemporaryDirectory(prefix="sim-pinned-nedxml-") as directory:
        output = Path(directory) / "inet.xml"
        environment = dict(os.environ)
        lib = str(engine / "omnetpp-6.4.0" / "lib")
        environment["LD_LIBRARY_PATH"] = lib + ":" + environment.get("LD_LIBRARY_PATH", "")
        validated = subprocess.run(
            [str(nedtool), "validate", str(inet / "src")],
            capture_output=True, text=True, timeout=timeout,
            env=environment, cwd=directory,
        )
        if validated.returncode:
            raise ValueError("pinned native NED validation failed: "
                             + validated.stderr[-3000:])
        result = subprocess.run(
            [str(nedtool), "convert", "--xml", "--merge", "--srcloc",
             "-o", str(output), str(inet / "src")],
            capture_output=True, text=True, timeout=timeout,
            env=environment, cwd=directory,
        )
        if result.returncode:
            raise ValueError(
                "pinned native NEDXML conversion failed: "
                + result.stderr[-3000:],
            )
        if not output.is_file() or output.stat().st_size > MAX_NED_XML_BYTES:
            raise ValueError("native NEDXML export is missing or too large")
        index = index_ned_ast(output.read_bytes(), inventory, inet)
    assert_reviewed_examples(index)
    assert_full_inventory_parity(index)
    return index


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
        result = export_from_pinned_engine(args.engine_root, inventory)
        output = args.output.resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        print(json.dumps({
            "status": "DISCOVERED_AST_NOT_EXECUTABLE",
            "files": result["sourceFilesParsed"],
            "declarations": result["topLevelDeclarationsParsed"],
            "innerTypes": result["innerTypeDeclarationsParsed"],
            "matched": result["inventoryMatchedDeclarations"],
            "mismatches": len(result["inventoryMismatches"]),
            "inventoryOnly": len(result["inventoryOnlyDeclarations"]),
        }, sort_keys=True))
    except (ValueError, OSError, subprocess.TimeoutExpired, ET.ParseError) as error:
        print("pinned NEDXML inventory failed: " + str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
