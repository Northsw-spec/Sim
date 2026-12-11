"""Source-faithful native network selection for the protocol-neutral EngineIR.

Only carries immutable source identity and typed root parameter facts. The
OMNeT++/INET runner, not this model, evaluates or executes the NED network.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class EngineNativeRoot:
    ned_type: str
    model_contract: str
    source_contract_sha256: str | None
    parameters: Mapping[str, Any]

    def stable_fingerprint(self) -> dict[str, Any]:
        return {
            "nedType": self.ned_type,
            "modelContract": self.model_contract,
            "modelSourceContractSha256": self.source_contract_sha256,
            "parameters": copy.deepcopy(self.parameters),
        }


def native_root_from_graph(
    simulation: Mapping[str, Any], source_hashes: Mapping[str, str],
) -> EngineNativeRoot | None:
    root = simulation.get("nativeRoot")
    if root is None:
        return None
    return EngineNativeRoot(
        root["nedType"], root["modelContract"],
        source_hashes.get(root["nedType"]),
        copy.deepcopy(root.get("parameters", {})),
    )
