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
