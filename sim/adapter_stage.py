"""Independent version-pinned projection and verification of ONE adapter.

The coordinator alone plans dependency order. This module owns the
per-adapter lifecycle: independently predicted source effects, immutable
input snapshots, native model preflight, renderer output validation and
host application bundles. It emits only EngineIR; no simulated packets.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .domain import DocumentError
from .engine_ir import EngineIR, EngineSetting, validate_engine_ir
from .protocol_contracts import GraphBindingContract
from .source_contracts import _strict_ir_equal, _freeze_source_expectation
from .adapter_effects import _assert_adapter_effects, _verify_node_source_effects
from .inventory_context import PinnedInventoryContext
from .host_app_composition import (
    capture_host_app_bundles, host_app_expectations, verify_host_app_emissions,
)


@dataclass(frozen=True)
class AdapterStageResult:
    plan: EngineIR
    app_bundles: tuple[tuple[str, str, tuple[EngineSetting, ...]], ...]


def freeze_adapter_source_fields(
    document: dict[str, Any],
    schedule: Sequence[GraphBindingContract],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Freeze document-only node and app contracts BEFORE any renderer."""
    expected_app_fields = {}
    expected_node_fields = {}
    for item in schedule:
        if item.node_parameter_claims:
            if item.node_source_contract is None:
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    item.id + " has no independent source node field contract",
                )
            expected_node_fields[item.id] = _freeze_source_expectation(
                item, "nodes",
                lambda: item.node_source_contract(deepcopy(document)),
            )
        if item.emits_host_apps:
            if item.app_source_contract is None:
                raise DocumentError(
                    "INVALID_BINDING_REGISTRY",
                    item.id + " has no independent source app field contract",
                )
            expected_app_fields[item.id] = _freeze_source_expectation(
                item, "apps",
                lambda: item.app_source_contract(deepcopy(document)),
            )
    return expected_node_fields, expected_app_fields


def freeze_native_root_app_source_fields(
    document: dict[str, Any], inventory: Mapping[str, Any],
    schedule: Sequence[GraphBindingContract],
) -> dict[str, tuple[EngineSetting, ...]]:
    """Freeze native-root application settings before any adapter runs."""
    expected: dict[str, tuple[EngineSetting, ...]] = {}
    for item in schedule:
        if not item.native_root_app_kinds:
            continue
        if item.native_root_app_source_contract is None:
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                item.id + " has no independent native-root application source contract",
            )
        expected[item.id] = _freeze_source_expectation(
            item, "settings",
            lambda: item.native_root_app_source_contract(
                deepcopy(document), deepcopy(inventory),
            ),
        )
    return expected


@dataclass(frozen=True)
class AdapterCompilationContext:
    """Source-fact ownership and NED snapshot shared by an entire adapter DAG.

    Per-stage render inputs remain isolated copies. Independent source app
    and node expectations are captured once, before the first renderer.
    """
    inventory: PinnedInventoryContext | None
    node_fields: Mapping[str, Any]
    app_fields: Mapping[str, Any]
    native_root_app_fields: Mapping[str, tuple[EngineSetting, ...]]
    app_counts: Mapping[str, Mapping[str, int]]
    app_hosts: frozenset[str]
    multi_app_hosts: frozenset[str]
    multi_app_counts: Mapping[str, Mapping[str, int]]

    @classmethod
    def capture(
        cls, document: dict[str, Any], inventory: Mapping[str, Any],
        schedule: Sequence[GraphBindingContract],
    ) -> "AdapterCompilationContext":
        app_counts = host_app_expectations(document, schedule)
        node_fields, app_fields = freeze_adapter_source_fields(
            document, schedule,
        )
        native_root_app_fields = freeze_native_root_app_source_fields(
            document, inventory, schedule,
        )
        multi_counts = {
            host: owners for host, owners in app_counts.items()
            if sum(owners.values()) > 1
        }
        return cls(
            inventory=(PinnedInventoryContext.capture(inventory, schedule[0].id)
                       if schedule else None),
            node_fields=node_fields,
            app_fields=app_fields,
            native_root_app_fields=native_root_app_fields,
            app_counts=app_counts,
            app_hosts=frozenset(app_counts),
            multi_app_hosts=frozenset(multi_counts),
            multi_app_counts=multi_counts,
        )


def apply_adapter_stage(
    item: GraphBindingContract, document: dict[str, Any],
    plan: EngineIR, inventory: Mapping[str, Any],
    context: AdapterCompilationContext, *,
    defer_shared_verification: bool = False,
) -> AdapterStageResult:
    """One deterministic verified transition using the shared source context."""
    if context.inventory is None:
        raise DocumentError(
            "INVALID_BINDING_REGISTRY",
            "adapter stage requires a nonempty captured schedule",
        )
    expected_ini_fields: dict[str, Any] = {}
    expected_module_fields: dict[str, Any] = {}
    expected_connection_fields: dict[str, Any] = {}
    app_bundles: list[tuple[str, str, tuple[EngineSetting, ...]]] = []
    if inventory.get("inet", {}).get("version") != item.inet_version:
        raise DocumentError("UNSUPPORTED_BINDING", "INET version mismatch for " + item.id)
    # Frozen dataclasses are not deeply immutable. Isolate source,
    # EngineIR and the pinned NED inventory for each adapter. In
    # particular, passing the shared inventory directly would allow a
    # faulty renderer to rewrite the very declarations used by the final
    # compiler validation, or affect subsequent adapter behavior.
    before = deepcopy(plan)
    inventory_baseline = context.inventory.baseline
    adapter_inventory = context.inventory.fresh_adapter_inventory()
    # Source oracles are independent of the renderer AND of each other:
    # each receives a fresh mutable copy from the validated inventory
    # snapshot, never the canonical baseline by reference.
    # Derive topology contributions from the already *verified* output of
    # prior dependency adapters, not the original empty network. Their
    # independent oracle is still frozen BEFORE this adapter's renderer.
    # This allows a dependent binding to wire an earlier adapter's
    # generated INET module without a controller/compiler special case.
    if item.module_source_contract is not None:
        expected_module_fields[item.id] = _freeze_source_expectation(
            item, "modules",
            lambda: item.module_source_contract(
                deepcopy(document), deepcopy(before),
                context.inventory.fresh_adapter_inventory(),
            ),
        )
    if item.connection_source_contract is not None:
        expected_connection_fields[item.id] = _freeze_source_expectation(
            item, "connections",
            lambda: item.connection_source_contract(
                deepcopy(document), deepcopy(before),
                context.inventory.fresh_adapter_inventory(),
            ),
        )
    # The source-based projection is NOT the renderer's output. It is an
    # independent, validated context containing any new NED modules and
    # gates that the current binding is already obligated to emit.
    # This allows a single future IPv6/DHCP/radio adapter to author its
    # own infrastructure module and configure it without editing the
    # central compiler, while dependencies see verified prior effects.
    source_context = before
    if (item.module_source_contract is not None
            or item.connection_source_contract is not None):
        source_context = EngineIR(
            before.identity, before.revision, before.seed, before.time_limit,
            before.nodes + expected_module_fields.get(item.id, ()),
            before.connections + expected_connection_fields.get(item.id, ()),
            before.settings, before.provenance,
            before.naming_policy, before.groups,
        )
        # Syntax/types and NED module existence are checked before
        # reviewing the narrower version-pinned gate signatures, so
        # malformed vector lengths retain their precise diagnostics.
        validate_engine_ir(source_context, inventory_baseline)
        if item.module_source_contract is not None:
            from .physical_bindings import validate_source_created_gate_signatures
            validate_source_created_gate_signatures(
                expected_module_fields[item.id], inventory_baseline,
            )
    if item.setting_source_contract is not None:
        expected_ini_fields[item.id] = _freeze_source_expectation(
            item, "settings",
            lambda: item.setting_source_contract(
                deepcopy(document), deepcopy(source_context),
                context.inventory.fresh_adapter_inventory(),
            ),
        )
    # Check type/interface decisions against reviewed NED declarations
    # while their source-oracle effects are still independent of renderers.
    from .ned_model_contracts import validate_profiled_module_effects
    validate_profiled_module_effects(
        expected_module_fields.get(item.id, ()),
        expected_ini_fields.get(item.id, ()),
        source_context.nodes, inventory_baseline,
        prior_settings=source_context.settings,
    )
    # Catch unexpected implementation failures at the trusted adapter
    # boundary. Deliberate domain diagnostics must remain unchanged;
    # programming defects must not leak as uncaught API exceptions.
    try:
        next_plan = item.renderer(
            deepcopy(document), deepcopy(plan), adapter_inventory,
        )
    except DocumentError:
        raise
    except Exception as error:
        raise DocumentError(
            "INVALID_BINDING_EXECUTION",
            item.id + " raised an unexpected adapter implementation error: "
            + type(error).__name__,
        ) from error
    context.inventory.verify_after_adapter(
        adapter_inventory, inventory, item.id,
        defer_shared_verification=defer_shared_verification,
    )
    _assert_adapter_effects(item, before, next_plan, document)
    if item.module_source_contract is not None and not _strict_ir_equal(
            next_plan.nodes[len(before.nodes):], expected_module_fields[item.id]):
        raise DocumentError(
            "INVALID_MODULE_SEMANTICS",
            item.id + " omitted, added or altered source-authored INET modules",
        )
    if item.connection_source_contract is not None and not _strict_ir_equal(
            next_plan.connections[len(before.connections):],
            expected_connection_fields[item.id]):
        raise DocumentError(
            "INVALID_CONNECTION_SEMANTICS",
            item.id + " omitted, added or rewired source-authored INET connections",
        )
    if item.setting_source_contract is not None:
        emitted_settings = next_plan.settings[len(before.settings):]
        if not _strict_ir_equal(
                emitted_settings, expected_ini_fields[item.id]):
            raise DocumentError(
                "INVALID_SETTING_SEMANTICS",
                item.id + " generated mismatched source-authored INI settings",
            )
    if item.native_root_app_kinds:
        root_settings = tuple(
            setting for setting in next_plan.settings[len(before.settings):]
            if setting.scope == "native-root-module"
        )
        if not _strict_ir_equal(
                root_settings, context.native_root_app_fields[item.id]):
            raise DocumentError(
                "INVALID_NATIVE_ROOT_APPLICATION_SEMANTICS",
                item.id + " generated native-root application settings that differ from its source oracle",
            )
    if item.node_parameter_claims:
        _verify_node_source_effects(
            item, before, next_plan, context.node_fields[item.id],
        )
    # Every active source fact needs observable, owned engine effects.
    # A registered adapter that simply returns the unchanged IR is NOT
    # an implemented protocol binding. Host-app omissions are checked
    # more precisely by the source-app inventory gate below.
    # Explicit model activation can legitimately require no additional
    # settings (e.g. diagnostic disabled or already correctly configured).
    # All source oracles have already been checked above. This exception is
    # never available to an adapter with any authored fact of its own.
    model_only_noop = (
        bool(item.activation_node_types)
        and item.setting_source_contract is not None
        and not expected_ini_fields[item.id]
        and any(node.ned_type in item.activation_node_types for node in before.nodes)
        and not any(
            fact["kind"] + "@" + str(fact["kindVersion"]) in item.kinds
            for fact in document["facts"]
        )
    )
    if (not item.emits_host_apps and not model_only_noop
            and _strict_ir_equal(before, next_plan)):
        raise DocumentError(
            "MISSING_BINDING_EFFECT",
            item.id + " produced no engine configuration for authored facts",
        )
    if item.emits_host_apps:
        # Audit all source-owned apps in one pass. Strip only multiplexed
        # provisional slots; singleton settings retain their exact order.
        next_plan, emitted = capture_host_app_bundles(
            before, next_plan, item.id, context.app_hosts,
            strip_hosts=context.multi_app_hosts,
        )
        verify_host_app_emissions(
            before, next_plan, item.id,
            {host: owners[item.id] for host, owners in context.app_counts.items()
             if item.id in owners},
            context.app_hosts, context.app_fields[item.id],
            emitted_bundles=emitted,
        )
        app_bundles.extend(
            bundle for bundle in emitted
            if bundle[0] in context.multi_app_hosts
        )
    return AdapterStageResult(next_plan, tuple(app_bundles))

