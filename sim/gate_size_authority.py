"""Reject contradictory *authored* NED gate vector sizes and source parameters.

OMNeT++ gate vector counts are runtime facts, not NED source defaults.
This module checks only a narrower invariant: for a reviewed NED gate
with a known size symbol, two explicit project declarations must not
specify different integers. It never evaluates NED expressions or INI
wildcard matching and cannot certify arbitrary port counts.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .domain import DocumentError
from .ned_gate_vector_size_contracts import (
    NED_GATE_VECTOR_SIZE_CONTRACTS, NedGateVectorSizeSource,
)

PINNED_INET = "4.7.0"


def validate_authored_gate_size_authorities(
    nodes: Sequence[Any],
    settings: Sequence[Any],
    inet_version: str | None,
    *,
    contracts: Sequence[NedGateVectorSizeSource] = NED_GATE_VECTOR_SIZE_CONTRACTS,
) -> None:
    """Fail closed on conflicting explicit sizes, not on source defaults.

    For example, StandardHost.ethg[1] and explicitly authored
    StandardHost.numEthInterfaces=2 disagree even when each is valid NED
    syntax separately. The source-reviewed binding of the vector size to
    this parameter allows an exact, conservative conflict check.

    Wildcard INI settings that could override a reviewed size symbol are
    refused when the module also explicitly sizes that vector. Resolving
    wildcard precedence or arbitrary NED expressions requires a separate
    pinned runtime implementation, not guessing a match here.
    """
    if inet_version != PINNED_INET:
        return

    by_key: dict[tuple[str, str], NedGateVectorSizeSource] = {}
    for entry in contracts:
        key = (entry.owner_type, entry.gate)
        if key in by_key:
            raise DocumentError(
                "AMBIGUOUS_GATE_SIZE_AUTHORITY",
                "duplicate source-reviewed vector size binding",
            )
        by_key[key] = entry

    # Index once: the document budget allows thousands of gates and tens
    # of thousands of INI settings. A nested full settings scan per gate
    # would make adversarial but valid-size documents needlessly expensive.
    exact_ini: dict[tuple[str, str], Any] = {}
    wildcard_names: set[str] = set()
    for setting in settings:
        if setting.scope == "module":
            exact_ini[(setting.module_id, setting.path)] = setting.value
        elif setting.scope == "pattern":
            wildcard_names.add(setting.path)

    for node in nodes:
        if not isinstance(node.gate_sizes, Mapping) or not isinstance(node.parameters, Mapping):
            # The normal EngineIR validator produces the shape diagnostic.
            continue
        for gate, explicitly_sized in node.gate_sizes.items():
            entry = by_key.get((node.ned_type, gate))
            if entry is None or entry.parameter is None:
                # An unsized vector or an unreviewed module is not a
                # license to infer a size parameter.
                continue
            symbol = entry.parameter
            if symbol in node.parameters:
                value = node.parameters[symbol]
                if type(value) is not int or value != explicitly_sized:
                    raise DocumentError(
                        "CONFLICTING_GATE_SIZE_AUTHORITY",
                        "explicit NED gate " + node.identity + "." + gate
                        + "[" + str(explicitly_sized) + "] contradicts "
                        + "authored source parameter " + symbol,
                    )

            ini_key = (node.identity, symbol)
            if ini_key in exact_ini:
                ini_value = exact_ini[ini_key]
                if type(ini_value) is not int or ini_value != explicitly_sized:
                    raise DocumentError(
                        "CONFLICTING_GATE_SIZE_AUTHORITY",
                        "module INI " + node.identity + "." + symbol
                        + " contradicts explicit NED gate " + gate,
                    )
            if symbol in wildcard_names:
                # A pattern can match this module after renaming or adapter
                # projection. Do not invent a native wildcard resolver.
                raise DocumentError(
                    "AMBIGUOUS_GATE_SIZE_AUTHORITY",
                    "pattern INI may override explicitly sized "
                    + node.identity + "." + gate,
                )
