"""A single version-pinned inventory snapshot per protocol compilation.

Each adapter receives its own independent working copy; source contracts
read from the stable baseline. The expensive canonical baseline signature
and deep copy are computed once for the complete dependency schedule.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import json
from typing import Any, Mapping

from .domain import DocumentError
from .source_contracts import _require_exact_json_tree


@dataclass(frozen=True)
class PinnedInventoryContext:
    baseline: dict[str, Any]
    canonical_signature: str

    @staticmethod
    def _signature(value: Mapping[str, Any], adapter_id: str) -> str:
        # Preserve the exact encoder and diagnostic family used previously
        # by the per-adapter projection loop.
        try:
            encoded = json.dumps(
                value, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            )
            _require_exact_json_tree(value)
            return encoded
        except (TypeError, ValueError, OverflowError, RecursionError) as error:
            raise DocumentError(
                "UNSAFE_BINDING_EFFECT",
                adapter_id + " corrupted the pinned NED inventory structure",
            ) from error

    @classmethod
    def capture(
        cls, inventory: Mapping[str, Any], adapter_id: str,
    ) -> "PinnedInventoryContext":
        baseline = deepcopy(dict(inventory))
        return cls(baseline, cls._signature(baseline, adapter_id))

    def fresh_adapter_inventory(self) -> dict[str, Any]:
        return deepcopy(self.baseline)

    def verify_after_adapter(
        self, adapter_inventory: Mapping[str, Any],
        source_inventory: Mapping[str, Any], adapter_id: str,
    ) -> None:
        # The baseline is checked too: source-contract validations share
        # its read-only role even though Python dicts are mutable.
        for value in (self.baseline, adapter_inventory, dict(source_inventory)):
            if self._signature(value, adapter_id) != self.canonical_signature:
                raise DocumentError(
                    "UNSAFE_BINDING_EFFECT",
                    adapter_id + " mutated the pinned engine NED inventory",
                )
