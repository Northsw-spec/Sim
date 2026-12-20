"""Source catalogue and capability views shared by authenticated endpoints."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .binding_registry import describe_graph_capabilities
from .semantic_v3 import load_current_fact_catalogue

ROOT = Path(__file__).resolve().parents[1]
DEVICE_PROFILES = json.loads((ROOT / "capabilities/device_profiles.json").read_text(encoding="utf-8"))["profiles"]
MODEL_PROFILES = {
    name: {"title": profile["title"], "gateSizes": profile["gates"], "parameters": profile["parameters"]}
    for name, profile in DEVICE_PROFILES.items()
}


def _summary(contract: dict[str, Any] | None) -> dict[str, Any] | None:
    if contract is None:
        return None
    return {
        "status": contract["status"],
        "configurationStatus": contract["configurationStatus"],
        "generalConfigurationEligible": contract["generalConfigurationEligible"],
        "genericInstantiationEligible": contract.get("genericInstantiationEligible", False),
        "genericChannelEligible": contract.get("genericChannelEligible", False),
        "contextCoverage": contract.get("contextCoverage", []),
        "engineIrCompatible": contract["engineIrCompatible"],
        "abstract": contract["abstract"],
        "requiredParameters": contract["requiredParameters"],
        "blockers": contract["blockers"],
        "sourceStatus": contract["sourceStatus"],
        "compileStatus": contract["compileStatus"],
        "engineStatus": contract["engineStatus"],
        "behaviorStatus": contract["behaviorStatus"],
    }


class ModelCatalogueMixin:
    inventory: dict[str, Any]
    scenarios: list[dict[str, Any]]

    def capability_summary(self) -> dict[str, Any]:
        graph_bindings = describe_graph_capabilities()
        bound_fact_kinds = sorted({
            kind for contract in graph_bindings for kind in contract["factKinds"]
        })
        fact_catalogue = load_current_fact_catalogue()
        if not set(bound_fact_kinds) <= fact_catalogue.keys():
            raise RuntimeError("registered protocol facts are missing their source schemas")
        return {
            "schemaVersion": self.inventory["schemaVersion"],
            "inet": self.inventory["inet"],
            "discoveredDeclarationCount": self.inventory["inet"]["declarationCount"],
            "profiles": DEVICE_PROFILES,
            "discoveredDeclarations": len(self.inventory["declarations"]),
            "productModules": self.inventory.get("productModules", []),
            # Engine support is declared once per versioned v3 fact family.
            # An INET model being discovered upstream does not make its
            # protocol executable, and source registration is not native proof.
            "graphBindingContracts": graph_bindings,
            "graphFactSchemas": {kind: fact_catalogue[kind] for kind in bound_fact_kinds},
            "statusNote": "Upstream NED discovery, implemented source bindings and real-engine verification are different claims. Historical evidence does not certify this HEAD.",
        }

    def scenarios_list(self) -> list[dict[str, Any]]:
        return [{key: value for key, value in item.items() if key not in {"document", "expectations"}} for item in self.scenarios]

    def model_list(self, query: str = "", offset: int = 0, limit: int = 100,
                   kind: str = "", context_status: str = "") -> dict[str, Any]:
        from .ned_source_classification import load_classification
        classified = {row["type"]: row for row in load_classification()["models"]}
        needle = query.casefold()
        records = []
        # Keep references local to the request. Build response dictionaries
        # only for the requested page, after filtering and stable ordering.
        for product, items in ((False, self.inventory["declarations"]),
                               (True, self.inventory.get("productModules", []))):
            for item in items:
                if kind and item.get("kind") != kind:
                    continue
                if needle and needle not in item["type"].casefold() and needle not in item.get("kind", "").casefold():
                    continue
                contract = None if product else classified.get(item["type"])
                if contract is not None and contract["sourceSha256"] != item["sourceSha256"]:
                    contract = None
                if context_status and (contract is None or not any(
                    context.get("status") == context_status
                    for context in contract.get("contextCoverage", [])
                )):
                    continue
                records.append((item, contract, product))
        records.sort(key=lambda row: row[0]["type"])
        page = []
        for item, contract, product in records[offset:offset + limit]:
            if product:
                page.append({**item, "profile": None})
            else:
                page.append({**item, "profile": MODEL_PROFILES.get(item["type"]),
                             "classification": _summary(contract)})
        return {"total": len(records), "offset": offset, "items": page}

    def model_coverage(self) -> dict[str, Any]:
        """Return the complete source-derived context matrix and its counts."""
        from .ned_source_classification import load_classification
        catalog = load_classification()
        by_name = {item["type"]: item for item in catalog.get("models", [])}
        declarations = {item["type"]: item for item in self.inventory["declarations"]}
        if (catalog.get("inetVersion") != self.inventory.get("inet", {}).get("version")
                or catalog.get("omnetppVersion") != self.inventory.get("engineArtifacts", {}).get("omnetppVersion")
                or catalog.get("sourceInventoryDeclarationCount") != len(declarations)
                or by_name.keys() != declarations.keys()
                or len(by_name) != len(catalog.get("models", []))
                or any(by_name[name].get("sourceSha256") != item.get("sourceSha256")
                       for name, item in declarations.items())):
            raise RuntimeError("pinned model coverage matrix does not match INET source inventory")
        summary = catalog.get("coverageSummary")
        if not isinstance(summary, dict) or summary.get("declarationCount") != len(declarations):
            raise RuntimeError("pinned model coverage matrix lacks a complete coverage summary")
        return {"inetVersion": catalog["inetVersion"],
                "omnetppVersion": catalog.get("omnetppVersion"),
                "contractId": catalog["contractId"],
                "coverage": summary,
                "catalogueUri": "/api/models",
                "detailUri": "/api/models/{fully-qualified-type}"}

    def model_detail(self, name: str) -> dict[str, Any]:
        from .ned_source_classification import load_classification
        declared = next((row for row in self.inventory["declarations"]
                         if row["type"] == name), None)
        if declared is None:
            raise KeyError("INET model was not found")
        classified = next((row for row in load_classification()["models"]
                           if row["type"] == name), None)
        if classified is None or classified["sourceSha256"] != declared["sourceSha256"]:
            raise ValueError("pinned model classification does not match source inventory")
        return {"inventory": declared, "classification": classified}
