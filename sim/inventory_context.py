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
    clone_payload: str | None = None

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
        canonical = cls._signature(baseline, adapter_id)
        # Exact JSON-only input is already enforced by _signature. Preserve
        # original mapping insertion order for adapters that iterate NED
        # declaration fields; the canonical signature remains sorted.
        # Parsing one validated snapshot is cheaper than traversing the
        # entire nested NED inventory with deepcopy for EACH adapter.
        clone_payload = json.dumps(
            baseline, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
        )
        return cls(baseline, canonical, clone_payload)

    def fresh_adapter_inventory(self) -> dict[str, Any]:
        # Each renderer receives an independent, mutable JSON tree.
        # The source snapshot is never handed out by reference. Existing
        # instances constructed with the two-field API retain the old path.
        if self.clone_payload is None:
            return deepcopy(self.baseline)
        return json.loads(self.clone_payload)

    def verify_after_adapter(
        self, adapter_inventory: Mapping[str, Any],
        source_inventory: Mapping[str, Any], adapter_id: str, *,
        defer_shared_verification: bool = False,
    ) -> None:
        # Standalone stages preserve the original three-way verification.
        # Only the coordinator may defer SHARED baselines: the adapter's own
        # working copy is always independently checked before the next stage.
        values = ((adapter_inventory,) if defer_shared_verification else
                  (self.baseline, adapter_inventory, dict(source_inventory)))
        for value in values:
            if self._signature(value, adapter_id) != self.canonical_signature:
                raise DocumentError(
                    "UNSAFE_BINDING_EFFECT",
                    adapter_id + " mutated the pinned engine NED inventory",
                )

    def verify_shared_sources(
        self, source_inventory: Mapping[str, Any], adapter_id: str,
    ) -> None:
        """Check the shared baselines before accepting a completed schedule.

        This check runs after all source oracles and renderers, but BEFORE
        the coordinator returns an EngineIR or the compiler emits NED/INI.
        """
        for value in (self.baseline, dict(source_inventory)):
            if self._signature(value, adapter_id) != self.canonical_signature:
                raise DocumentError(
                    "UNSAFE_BINDING_EFFECT",
                    adapter_id + " mutated the pinned engine NED inventory",
                )
