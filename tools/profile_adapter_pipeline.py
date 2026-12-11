#!/usr/bin/env python3
"""Bounded, source-only copy-cost diagnostics for the real v3 product compiler.

This never starts OMNeT++. Reported times are environmental observations,
not release thresholds or evidence of packet delivery.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import ExitStack
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
from time import perf_counter_ns
from unittest.mock import patch
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim import adapter_stage, inventory_context, protocol_projection, source_contracts
from sim.compiler import compile_document
from tools.typed_v3_multiapp_fixture import three_family_document


def _document(case: str, inventory: dict[str, Any]) -> dict[str, Any]:
    if case == "mixed-3":
        return three_family_document()
    if case == "scale-25":
        from tools.run_v3_scale_integration import build_typed_scale_document
        document, _ = build_typed_scale_document(
            25, topology="one-switch", traffic=True,
            inventory=inventory, traffic_sources=1,
        )
        return document
    raise ValueError("unsupported source-only profile case")


def _copy_kind(value: Any) -> str:
    if isinstance(value, dict):
        if "declarations" in value:
            return "inventory"
        if "elements" in value and "relations" in value:
            return "document"
    if type(value).__name__ == "EngineIR":
        return "EngineIR"
    return type(value).__name__


def _profile_once(document: dict[str, Any], inventory: dict[str, Any]) -> dict[str, Any]:
    # Patch the imported deepcopy aliases, never the global copy.deepcopy.
    # Each intercepted call delegates to the original standard-library API.
    # Adapter inputs and ownership boundaries remain untouched.
    counts: dict[str, int] = defaultdict(int)
    elapsed_by_copy: dict[str, int] = defaultdict(int)
    elapsed_by_stage: dict[str, int] = defaultdict(int)
    clone_ns: dict[str, int] = defaultdict(int)
    clone_calls: dict[str, int] = defaultdict(int)
    original_stage = protocol_projection.apply_adapter_stage
    original_fresh = inventory_context.PinnedInventoryContext.fresh_adapter_inventory
    original_verify = inventory_context.PinnedInventoryContext.verify_after_adapter
    original_verify_shared = inventory_context.PinnedInventoryContext.verify_shared_sources
    original_capture = inventory_context.PinnedInventoryContext.capture

    def track_inventory(name: str, original: Any):
        def call(*args: Any, **kwargs: Any) -> Any:
            begin = perf_counter_ns()
            try:
                return original(*args, **kwargs)
            finally:
                clone_calls[name] += 1
                clone_ns[name] += perf_counter_ns() - begin
        return call

    def recorded_copy(area: str):
        def invoke(value: Any, *args: Any, **kwargs: Any) -> Any:
            key = area + ":" + _copy_kind(value)
            begin = perf_counter_ns()
            try:
                return deepcopy(value, *args, **kwargs)
            finally:
                counts[key] += 1
                elapsed_by_copy[key] += perf_counter_ns() - begin
        return invoke

    def recorded_stage(item: Any, *args: Any, **kwargs: Any) -> Any:
        start = perf_counter_ns()
        try:
            return original_stage(item, *args, **kwargs)
        finally:
            elapsed_by_stage[item.id] += perf_counter_ns() - start

    with ExitStack() as stack:
        for area, module in (
            ("adapter_stage", adapter_stage),
            ("inventory_context", inventory_context),
            ("source_contracts", source_contracts),
        ):
            stack.enter_context(patch.object(module, "deepcopy", recorded_copy(area)))
        stack.enter_context(patch.object(
            protocol_projection, "apply_adapter_stage", recorded_stage))
        stack.enter_context(patch.object(
            inventory_context.PinnedInventoryContext,
            "fresh_adapter_inventory",
            track_inventory("freshInventory", original_fresh)))
        stack.enter_context(patch.object(
            inventory_context.PinnedInventoryContext,
            "verify_after_adapter",
            track_inventory("verifyInventory", original_verify)))
        stack.enter_context(patch.object(
            inventory_context.PinnedInventoryContext,
            "verify_shared_sources",
            track_inventory("verifyShared", original_verify_shared)))
        stack.enter_context(patch.object(
            inventory_context.PinnedInventoryContext,
            "capture", classmethod(
                lambda cls, *args, **kwargs: track_inventory(
                    "captureInventory", original_capture)(*args, **kwargs))))
        start = perf_counter_ns()
        output = compile_document(document, inventory)
        elapsed_ns = perf_counter_ns() - start
    return {
        "elapsedMs": round(elapsed_ns / 1e6, 3),
        "inventoryOperations": [
            {"operation": key, "count": clone_calls[key],
             "elapsedMs": round(clone_ns[key] / 1e6, 3)}
            for key in sorted(clone_calls)
        ],
        "copyCalls": sum(counts.values()),
        "copyElapsedMs": round(sum(elapsed_by_copy.values()) / 1e6, 3),
        "copies": [
            {"label": key, "count": counts[key],
             "elapsedMs": round(elapsed_by_copy[key] / 1e6, 3)}
            for key in sorted(counts)
        ],
        "adapterStagesMs": {
            key: round(value / 1e6, 3)
            for key, value in sorted(elapsed_by_stage.items())
        },
        "modelDigestSha256": hashlib.sha256(
            (output.ned_source + "\x00" + output.ini_source).encode("utf-8")
        ).hexdigest(),
        "modelStatus": output.status,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", action="append", dest="cases",
                        choices=("mixed-3", "scale-25"))
    args = parser.parse_args(argv)
    inventory = json.loads(
        (ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
    for case in args.cases or ["mixed-3"]:
        document = _document(case, inventory)
        # Compare instrumented compiler output against the real uninstrumented
        # product compiler before printing any performance observations.
        baseline = compile_document(document, inventory)
        baseline_digest = hashlib.sha256(
            (baseline.ned_source + "\x00" + baseline.ini_source).encode("utf-8")
        ).hexdigest()
        result = _profile_once(document, inventory)
        if result["modelDigestSha256"] != baseline_digest or baseline.status != result["modelStatus"]:
            raise RuntimeError("profiling changed actual NED/INI compilation")
        print(json.dumps({"case": case, "scope": "source-only-product-compiler",
                          "baselineEquivalent": True, **result}, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
