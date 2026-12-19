"""Protocol-neutral EngineIR lowering with isolated, source-owned adapters.

This module contains no concrete protocol registration, packet behavior, or
vendor-specific branching. Every adapter runs with independent source-oracle
effects, an isolated input graph and a cloned engine inventory.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from .domain import DocumentError
from .engine_ir import (
    EngineIR, EngineNode, EngineConnection, EngineSetting, validate_engine_ir,
)
from .protocol_contracts import GraphBindingContract, plan_graph_bindings


# Retain historical internal aliases for regression and callers.
from .source_contracts import (
    _strict_ir_equal, _require_exact_json_tree, _freeze_source_expectation,
)
from .adapter_effects import _verify_node_source_effects, _assert_adapter_effects
from .execution_gate import validate_executable_graph
from .inventory_context import PinnedInventoryContext
from .adapter_stage import AdapterCompilationContext, freeze_adapter_source_fields, apply_adapter_stage


def lower_protocol_graph(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
    *, bindings: Sequence[GraphBindingContract],
) -> EngineIR:
    """Protocol-neutral validation and deterministic, isolated adapter lowering."""
    validate_executable_graph(document, inventory)
    schedule = plan_graph_bindings(document, bindings)
    # A supported fact and a supported protocol do not automatically form
    # a supported runtime interaction; keep known engine bugs fail-closed.
    from .runtime_interactions import require_verified_compositions
    require_verified_compositions(
        document, plan, inventory,
        guards=tuple(
            guard for binding in bindings for guard in binding.composition_guards
        ),
    )
    from .host_app_composition import (
        compose_host_app_bundles, validate_composed_host_app_vectors,
    )
    # One shared compile context; INI source oracles still see independently
    # validated prior effects immediately before their own renderer.
    context = AdapterCompilationContext.capture(document, inventory, schedule)
    app_bundles = []
    for item in schedule:
        result = apply_adapter_stage(
            item, document, plan, inventory, context,
            defer_shared_verification=True,
        )
        plan = result.plan
        app_bundles.extend(result.app_bundles)
    # Private mutable source snapshots are never passed to adapters. Their
    # hashes need checking only once after the complete DAG; every separate
    # adapter inventory has already been checked immediately after rendering.
    # This still fails closed before composition or any NED/INI output.
    if context.inventory is not None:
        context.inventory.verify_shared_sources(inventory, schedule[-1].id)
    plan = compose_host_app_bundles(
        plan, context.multi_app_hosts, app_bundles, context.multi_app_counts,
    )
    validate_composed_host_app_vectors(plan, context.app_counts, inventory)
    return validate_engine_ir(plan, inventory)
