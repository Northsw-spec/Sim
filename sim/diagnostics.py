"""Protocol-agnostic controlled-intervention evidence comparison.

Structural diffs and scalar observations are not automatically causal proof.
This module accepts previously replay-verified results but never verifies engine
binaries or executes a protocol. The output makes that distinction explicit.
"""
from __future__ import annotations

import json
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping

from .domain import DocumentError, validate_document
from .json_contract import canonical_json_sha256

PASS_STATUSES = frozenset({"SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED", "REPAIR_OUTCOME_PASSED"})


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _as_graph(document: Any, inventory: Mapping[str, Any]) -> dict[str, Any]:
    doc = validate_document(document, inventory)
    if doc["schemaVersion"] != 3:
        raise DocumentError("UNSUPPORTED_SCHEMA",
                            "controlled diagnosis requires canonical NetworkDocument v3")
    return doc


def _by_id(items: list[dict[str, Any]]) -> dict[str, str]:
    return {item["id"]: _canonical(item) for item in items}


def _diff(first: list[dict[str, Any]], second: list[dict[str, Any]]) -> list[dict[str, str]]:
    before, after = _by_id(first), _by_id(second)
    changes = []
    for identity in sorted(set(before) | set(after)):
        if identity not in before:
            changes.append({"id": identity, "operation": "added"})
        elif identity not in after:
            changes.append({"id": identity, "operation": "removed"})
        elif before[identity] != after[identity]:
            changes.append({"id": identity, "operation": "modified"})
    return changes


def _read_scalar(result: Mapping[str, Any], scalar: str) -> Decimal:
    matches = [record for record in result.get("assertions", [])
               if isinstance(record, Mapping) and record.get("scalar") == scalar]
    if len(matches) != 1 or matches[0].get("actual") is None:
        raise DocumentError("NOT_OBSERVABLE", "expected exactly one observed scalar: " + scalar)
    try:
        actual = Decimal(str(matches[0]["actual"]))
    except (InvalidOperation, ValueError, TypeError) as error:
        raise DocumentError("NOT_OBSERVABLE", "scalar is not finite numeric evidence") from error
    if not actual.is_finite():
        raise DocumentError("NOT_OBSERVABLE", "nonfinite numeric evidence is forbidden")
    return actual


def analyze_controlled_intervention(
    baseline: Any, negative_control: Any, intervention: Any,
    baseline_run: Mapping[str, Any], control_run: Mapping[str, Any],
    intervention_run: Mapping[str, Any], inventory: Mapping[str, Any],
    observed_scalar: str,
) -> dict[str, Any]:
    """Compare same-source, same-engine runs without asserting proven causation.

    The caller must pass results from independent `verify_evidence` replay;
    the function *also* checks replay markers and exact binary/commit identity.
    """
    sources = [_as_graph(doc, inventory) for doc in (baseline, negative_control, intervention)]
    runs = [baseline_run, control_run, intervention_run]
    replay_keys = ("commitSha", "seed", "inetLibrarySha256", "oppRunSha256")
    for source, run in zip((baseline, negative_control, intervention), runs):
        replay = run.get("independentReplay")
        if (run.get("status") not in PASS_STATUSES or not isinstance(replay, Mapping)
                or replay.get("verified") is not True
                or replay.get("status") != run["status"]):
            raise DocumentError("EVIDENCE_UNVERIFIED", "independent replay is required")
        engine_meta = run.get("engine") if isinstance(run.get("engine"), Mapping) else {}
        if any((run.get(key) if key in run else engine_meta.get(key)) != replay.get(key)
               for key in replay_keys):
            raise DocumentError("EVIDENCE_UNVERIFIED", "replay and case provenance disagree")
        # A document ID and seed are deliberately shared across interventions.
        # They do not bind the evidence to the exact source or observed values.
        # The independent verifier derives these content digests from archived
        # input and recomputed raw scalar assertions, not a caller's pass flag.
        try:
            bound = (isinstance(run.get("manifestSha256"), str)
                     and len(run["manifestSha256"]) == 64
                     and all(c in "0123456789abcdef" for c in run["manifestSha256"])
                     and replay.get("manifestSha256") == run["manifestSha256"]
                     and replay.get("sourceDocumentContentSha256") == canonical_json_sha256(source)
                     and isinstance(run.get("assertions"), list)
                     and replay.get("assertionResultsSha256") == canonical_json_sha256(run["assertions"]))
        except (ValueError, TypeError) as error:
            raise DocumentError("EVIDENCE_UNVERIFIED", "invalid replay-bound content") from error
        if not bound:
            raise DocumentError("EVIDENCE_UNVERIFIED", "replay is not bound to the exact source and assertions")

    common_id = len({doc["id"] for doc in sources}) == 1
    common_seed = len({doc["simulation"]["seed"] for doc in sources}) == 1 and all(
        run["seed"] == sources[0]["simulation"]["seed"] for run in runs
    )
    common_engine = all(
        len({run["independentReplay"][field] for run in runs}) == 1
        for field in ("commitSha", "inetLibrarySha256", "oppRunSha256")
    )
    topology_fixed = all(
        not _diff(sources[0][field], candidate[field])
        for candidate in sources[1:] for field in ("elements", "relations")
    )
    stable_simulation = all(candidate["simulation"] == sources[0]["simulation"]
                            for candidate in sources[1:])
    intervention_changes = _diff(sources[0]["facts"], sources[2]["facts"])
    control_changes = _diff(sources[0]["facts"], sources[1]["facts"])
    values = [_read_scalar(run, observed_scalar) for run in runs]
    negative_unchanged = values[0] == values[1]
    observed_change = values[0] != values[2]
    single_fact_intervention = len(intervention_changes) == 1
    guards = {
        "sameDocumentIdentity": common_id,
        "sameSimulationSeed": common_seed,
        "samePinnedEngineAndCommit": common_engine,
        "samePhysicalTopology": topology_fixed,
        "sameSimulationSettings": stable_simulation,
        "noFactChangeInNegativeControl": not control_changes,
        "singleVersionedFactChange": single_fact_intervention,
        "negativeControlOutcomeUnchanged": negative_unchanged,
        "interventionOutcomeChanged": observed_change,
    }
    supported = all(guards.values())
    return {
        "schemaVersion": 1,
        "classification": "CONTROLLED_ASSOCIATION" if supported else "INCONCLUSIVE",
        "causalityProven": False,
        "provenanceRequirement": "independent engine evidence replay",
        "observedScalar": observed_scalar,
        "observations": [str(value) for value in values],
        "guardrails": guards,
        "interventionFactChanges": intervention_changes,
        "negativeControlFactChanges": control_changes,
        "note": ("A controlled single-fact intervention is associated with a changed observed "
                 "outcome. This cannot prove a unique protocol-level root cause."
                 if supported else "Evidence does not support a controlled single-fact association."),
    }
