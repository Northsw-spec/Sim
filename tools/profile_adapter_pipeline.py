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
import tracemalloc
from time import perf_counter_ns, process_time_ns
from unittest.mock import patch
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim import adapter_stage, inventory_context, ir_validation, protocol_projection, source_contracts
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


def _profile_once(document: dict[str, Any], inventory: dict[str, Any],
                  *, memory: bool = False) -> dict[str, Any]:
    # Only patch imported aliases. All measured operations delegate to the
    # product implementation. Nested costs are inclusive, never additive.
    counts: dict[str, int] = defaultdict(int)
    elapsed: dict[str, int] = defaultdict(int)
    cpu: dict[str, int] = defaultdict(int)
    elapsed_by_stage: dict[str, int] = defaultdict(int)
    peaks: dict[str, int] = defaultdict(int)
    original_stage = protocol_projection.apply_adapter_stage
    context = inventory_context.PinnedInventoryContext

    def measured(key: str, original: Any, *args: Any, **kwargs: Any) -> Any:
        if memory:
            # Each reset ends one segment. Keep its absolute high-water
            # mark so a nested copy cannot hide its caller's earlier peak.
            base, previous = tracemalloc.get_traced_memory()
            peak_stack[-1] = max(peak_stack[-1], previous)
            peak_stack.append(base)
            tracemalloc.reset_peak()
        start = perf_counter_ns()
        start_cpu = process_time_ns()
        try:
            return original(*args, **kwargs)
        finally:
            cpu[key] += process_time_ns() - start_cpu
            elapsed[key] += perf_counter_ns() - start
            counts[key] += 1
            if memory:
                high = max(peak_stack.pop(), tracemalloc.get_traced_memory()[1])
                peak_stack[-1] = max(peak_stack[-1], high)
                peaks[key] = max(peaks[key], high - base)
                tracemalloc.reset_peak()

    def track(name: str, original: Any):
        def call(*args: Any, **kwargs: Any) -> Any:
            return measured(name, original, *args, **kwargs)
        return call

    def recorded_copy(area: str):
        def invoke(value: Any, *args: Any, **kwargs: Any) -> Any:
            key = area + ":" + _copy_kind(value)
            return measured(key, deepcopy, value, *args, **kwargs)
        return invoke

    def metrics(key: str) -> dict[str, Any]:
        return {"count": counts[key], "elapsedMs": round(elapsed[key] / 1e6, 3),
                "cpuMs": round(cpu[key] / 1e6, 3),
                **({"maxPeakDeltaBytes": peaks[key]} if memory else {})}

    peak_stack = [0]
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
        for name, operation in (
            ("fresh_adapter_inventory", "freshInventory"),
            ("verify_after_adapter", "verifyInventory"),
            ("verify_shared_sources", "verifyShared"),
        ):
            stack.enter_context(patch.object(context, name, track(operation, getattr(context, name))))
        capture = track("captureInventory", context.capture)
        stack.enter_context(patch.object(context, "capture", classmethod(
            lambda cls, *args, **kwargs: capture(*args, **kwargs))))
        stack.enter_context(patch.object(ir_validation, "validate_engine_ir",
                                         track("validateEngineIR", ir_validation.validate_engine_ir)))
        if memory:
            if tracemalloc.is_tracing():
                raise RuntimeError("memory profiling needs a private tracemalloc session")
            tracemalloc.start()
            stack.callback(tracemalloc.stop)
        output = measured("compile", compile_document, document, inventory)
    copies = sorted(key for key in counts if ":" in key)
    return {
        **metrics("compile"),
        "inventoryOperations": [
            {"operation": key, **metrics(key)}
            for key in sorted(counts) if key.endswith(("Inventory", "Shared"))
        ],
        "validateEngineIR": metrics("validateEngineIR"),
        "copyCalls": sum(counts[key] for key in copies),
        "copyElapsedMs": round(sum(elapsed[key] for key in copies) / 1e6, 3),
        "copies": [{"label": key, **metrics(key)} for key in copies],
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
    parser.add_argument("--memory", action="store_true",
                        help="trace Python allocation peaks (adds timing overhead)")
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
        result = _profile_once(document, inventory, memory=args.memory)
        if result["modelDigestSha256"] != baseline_digest or baseline.status != result["modelStatus"]:
            raise RuntimeError("profiling changed actual NED/INI compilation")
        print(json.dumps({"case": case, "scope": "source-only-product-compiler",
                          "baselineEquivalent": True, **result}, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
