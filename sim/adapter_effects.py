"""Verification of one adapter's independently owned EngineIR effects.

A registered adapter may only append the topology or typed settings
accounted for by its source contracts. No packet simulation or actual
native engine invocation belongs here.
"""
from __future__ import annotations

from typing import Any, Mapping

from .domain import DocumentError
from .engine_ir import EngineIR, EngineNode, EngineConnection, EngineSetting
from .protocol_contracts import GraphBindingContract, setting_target_types
from .source_contracts import _strict_ir_equal


def _verify_node_source_effects(
    binding: GraphBindingContract, before: EngineIR, after: EngineIR,
    expected: Mapping[str, Mapping[str, Any]],
) -> None:
    """Fail closed on omitted, fabricated, or semantically wrong node fields.

    Only adapter-registered source projections know protocol-specific
    parameters. This audit remains protocol-neutral and matches the
    *exact newly added fields* per owner, rather than total node state.
    """
    if len(before.nodes) > len(after.nodes):
        raise DocumentError("UNSAFE_BINDING_EFFECT",
                            binding.id + " removed existing nodes")
    observed: dict[str, dict[str, Any]] = {}
    for previous, current in zip(before.nodes, after.nodes):
        delta = {
            name: value for name, value in current.parameters.items()
            if name not in previous.parameters
        }
        if delta:
            observed[previous.identity] = delta
    if not _strict_ir_equal(observed, dict(expected)):
        raise DocumentError(
            "INVALID_NODE_SEMANTICS",
            binding.id + " omitted or corrupted source-authored node parameters",
        )


def _assert_adapter_effects(
    binding: GraphBindingContract, before: EngineIR, after: EngineIR,
    document: Mapping[str, Any] | None = None,
) -> None:
    """A protocol adapter may only append owned INI settings or node params.

    It must not remove a prior adapter's writes or mutate time, seed,
    topology, identity or source provenance. Controls apply before merging.
    """
    if not isinstance(after, EngineIR):
        raise DocumentError("UNSAFE_BINDING_EFFECT", binding.id + " returned non-EngineIR")
    # EngineIR is a frozen dataclass, but its annotations do not enforce
    # runtime field types. A defective renderer can return None, a list,
    # or a malformed EngineSetting/EngineNode. Check the boundary shape
    # before accessing .path, .parameters or tuple slices, so the public
    # compiler fails closed with a stable DocumentError rather than an
    # uncontrolled AttributeError/TypeError.
    if (type(after.connections) is not tuple
            or any(not isinstance(link, EngineConnection)
                   for link in after.connections)
            or type(after.settings) is not tuple
            or any(not isinstance(row, EngineSetting)
                   or not isinstance(row.path, str)
                   for row in after.settings)
            or type(after.nodes) is not tuple
            or any(not isinstance(node, EngineNode)
                   or not isinstance(node.parameters, Mapping)
                   for node in after.nodes)
            or type(after.groups) is not tuple):
        raise DocumentError(
            "UNSAFE_BINDING_EFFECT",
            binding.id + " returned malformed EngineIR fields",
        )
    owned_ids = {
        fact.get("ownerId") for fact in (document or {}).get("facts", ())
        if fact["kind"] + "@" + str(fact["kindVersion"]) in binding.kinds
    }
    owned_ids.discard(None)
    # A fact may author an INET infrastructure module that does not exist in
    # the source graph. The same adapter may configure that newly created
    # module by INI, provided both emissions pass independent source oracles.
    if binding.module_source_contract is not None:
        owned_ids.update(node.identity for node in after.nodes[len(before.nodes):])
    stable_fields = ("identity", "revision", "seed", "time_limit",
                     "provenance", "naming_policy", "native_root")
    if any(not _strict_ir_equal(getattr(before, field), getattr(after, field))
           for field in stable_fields):
        raise DocumentError("UNSAFE_BINDING_EFFECT", binding.id + " altered network identity or topology")
    if (len(after.connections) < len(before.connections)
            or not _strict_ir_equal(
                after.connections[:len(before.connections)], before.connections)
            or (len(after.connections) > len(before.connections)
                and binding.connection_source_contract is None)):
        raise DocumentError(
            "UNSAFE_BINDING_EFFECT",
            binding.id + " rewrote source topology or added connections without a source contract",
        )
    if not _strict_ir_equal(after.settings[:len(before.settings)], before.settings):
        raise DocumentError("UNSAFE_BINDING_EFFECT", binding.id + " rewrote existing INI settings")
    # Resolve module identities once for all emitted settings. A broad
    # multi-protocol plan may emit many fields per device; searching the
    # complete node array for each field was O(settings * nodes).
    node_types = {node.identity: node.ned_type for node in after.nodes}
    for setting in after.settings[len(before.settings):]:
        if not (
            setting.path in binding.setting_claims
            or any(setting.path.startswith(prefix) for prefix in binding.setting_prefixes)
        ):
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " emitted an unowned INI parameter: " + setting.path)
        target_type = dict(binding.scoped_setting_types).get(setting.path)
        if target_type and (setting.scope != "module" or node_types.get(setting.module_id) not in setting_target_types(target_type)):
            raise DocumentError("UNSAFE_BINDING_EFFECT", binding.id + " targeted an unowned NED type")
        if binding.allowed_setting_scopes and setting.scope not in binding.allowed_setting_scopes:
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " wrote INI setting in an unowned scope")
        if (setting.scope == "pattern" and binding.allowed_setting_patterns
                and setting.pattern not in binding.allowed_setting_patterns):
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " used an unregistered INI wildcard")
        if document is not None and binding.module_targets_must_own_facts:
            if (setting.scope == "module" and setting.module_id not in owned_ids
                    or setting.scope not in {"module", "native-root-module"}):
                raise DocumentError("UNSAFE_BINDING_EFFECT",
                                    binding.id + " changed a module with no matching owned fact or root application")
        if (setting.scope == "native-root-module"
                and not binding.native_root_app_kinds):
            raise DocumentError(
                "UNSAFE_BINDING_EFFECT",
                binding.id + " emitted native-root settings without owning native-root application kinds",
            )
        if binding.allowed_setting_node_types and (
            setting.scope != "module"
            or node_types.get(setting.module_id) not in binding.allowed_setting_node_types
        ):
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " emitted an INI setting on an unowned NED type")
    if (len(after.nodes) < len(before.nodes)
            or (len(after.nodes) > len(before.nodes)
                and binding.module_source_contract is None)
            or not _strict_ir_equal(before.groups, after.groups)):
        raise DocumentError("UNSAFE_BINDING_EFFECT",
                            binding.id + " changed engine modules without a source module contract")
    # Existing nodes form an immutable ordered prefix. Newly source-authored
    # modules are checked independently against the frozen module oracle;
    # neither replacing nor reordering existing nodes is a module append.
    for original, updated in zip(before.nodes, after.nodes[:len(before.nodes)]):
        if (
            original.identity != updated.identity
            or original.ned_type != updated.ned_type
            or original.ned_name != updated.ned_name
            or not _strict_ir_equal(original.gate_sizes, updated.gate_sizes)
            or not _strict_ir_equal(original.scalar_gates, updated.scalar_gates)
            or original.parent_group != updated.parent_group
            or not _strict_ir_equal(original.ned_position, updated.ned_position)
            or original.model_contract != updated.model_contract
            or original.model_source_contract_sha256 != updated.model_source_contract_sha256
            or original.gate_sizes_present != updated.gate_sizes_present
            or original.parameters_present != updated.parameters_present
            or any(name not in updated.parameters
                   or not _strict_ir_equal(value, updated.parameters[name])
                   for name, value in original.parameters.items())
            or set(updated.parameters) - set(original.parameters)
               - binding.node_parameter_claims
            or (document is not None
                and bool(set(updated.parameters) - set(original.parameters))
                and original.identity not in owned_ids)
        ):
            raise DocumentError("UNSAFE_BINDING_EFFECT",
                                binding.id + " changed physical devices or unowned NED parameters")


