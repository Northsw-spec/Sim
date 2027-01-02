"""Readiness classification for canonical v3 documents.

Source-valid documents may contain explicit facts without an executable
INET adapter. This reports that distinction without changing the document.
"""
from __future__ import annotations

from typing import Any, Mapping

from .domain import DocumentError


DOCUMENT_ONLY_ENGINE_ERRORS = frozenset({
    "NOT_SEMANTICALLY_BOUND", "MISSING_BINDING",
    "UNSUPPORTED_BINDING", "DUPLICATE_SEMANTIC_AUTHORITY", "UNSAFE_INI_SETTING",
    "CONFLICTING_GATE_SIZE_AUTHORITY", "AMBIGUOUS_GATE_SIZE_AUTHORITY",
    "UNVERIFIED_CHANNEL_PARAMETER",
    # These are reviewed adapter profile denials, not malformed v3 graph
    # errors or internal compiler failures. A partially authored source may
    # be kept for further editing; run admission still requires compilation.
    "UNBOUND_RADIO_MEDIUM", "UNBOUND_RADIO_INTERFACE",
    "UNBOUND_RADIO_POSITION", "UNBOUND_RADIO_MOBILITY",
    "UNSUPPORTED_WLAN_PROFILE", "UNSUPPORTED_MANET_PROFILE",
    "INVALID_CONTROL_PROFILE", "UNSUPPORTED_PIM_PROFILE",
    "INVALID_UDP_MULTICAST_PROFILE", "INVALID_RIPNG_PROFILE",
    "INVALID_RIPNG_TOPOLOGY", "UNSUPPORTED_RIPNG_PROFILE",
    "UNSUPPORTED_RIPNG_TOPOLOGY", "UNSUPPORTED_RIPV2_PROFILE",
    "UNSUPPORTED_BGP_PROFILE", "INVALID_BGP_TOPOLOGY",
    "UNSUPPORTED_EIGRP_PROFILE",
})


def engine_binding_readiness(
    document: dict[str, Any], inventory: Mapping[str, Any],
) -> dict[str, Any]:
    from .compiler import compile_document

    try:
        compile_document(document, inventory)
    except DocumentError as error:
        if error.code not in DOCUMENT_ONLY_ENGINE_ERRORS:
            raise
        return {"engineCompilable": False,
                "engineBlocker": {"code": error.code, "message": error.message}}
    return {"engineCompilable": True, "engineBlocker": None}
