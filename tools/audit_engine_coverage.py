#!/usr/bin/env python3
"""Fail-closed, same-commit proof ledger for every executable v3 fact kind.

Static mode compares the authoritative adapter registry with the checked-in
acceptance contract. Engine mode verifies actual pinned INET suite reports,
all case replay markers and source-document hashes, then checks that EVERY
registered fact kind occurs in a replay-verified *positive* engine case.
This is evidence coverage, not Cisco or complete Packet Tracer fidelity.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.runner_protocol import MAX_MANIFEST_BYTES  # noqa: E402
from sim.assess import validate_expectations  # noqa: E402
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")
FORMATS = {"matrix", "primary-negative", "primary-negative-nested", "primary", "results"}


class CoverageError(RuntimeError):
    """A missing or inconsistent proof must never be treated as PASS."""


def _fail(message: str) -> None:
    raise CoverageError(message)


def _json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CoverageError("required evidence file missing or invalid: " + str(path)) from error
    if not isinstance(data, dict):
        _fail("expected a JSON object in " + str(path))
    return data


def _sha(path: Path) -> str:
    # Raw vector/scalar files can be large in 500+ host runs. Hash them in
    # bounded chunks rather than materializing every evidence file in RAM.
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _index_original_raw_manifests(folder: Path) -> dict[str, Path]:
    """Bind each evidence assertion to the raw, unhashed source manifest.

    Validate every path's containment, forbid ambiguous identical manifests
    and avoid an unbounded recursive scan from untrusted filenames.
    """
    matches = sorted(folder.rglob("manifest.json"))
    if not matches or len(matches) > 256:
        _fail("missing or unbounded raw engine manifests: " + folder.name)
    indexed: dict[str, Path] = {}
    for file in matches:
        if file.is_symlink():
            _fail("raw engine manifest cannot be a symlink")
        try:
            path = file.resolve(strict=True)
            path.relative_to(folder)
        except (OSError, ValueError) as error:
            raise CoverageError("raw manifest escaped its evidence suite") from error
        # Match the publisher and independent verifier's common bounded
        # manifest limit. Real 500-host runs may exceed the old 16 MiB
        # audit-only ceiling; they are still subject to the 32 MiB
        # persistence/verifier cap, SHA binding and full raw-file checks.
        if not path.is_file() or path.stat().st_size > MAX_MANIFEST_BYTES:
            _fail("raw engine manifest is missing or exceeds the shared bounded limit")
        sha = _sha(path)
        if sha in indexed:
            _fail("ambiguous identical raw engine manifests in " + folder.name)
        indexed[sha] = path
    return indexed


def _check_original_raw(
    case: Mapping[str, Any], commit: str,
    original_manifests: Mapping[str, Path],
) -> None:
    """Check original manifest bytes and every referenced raw source artifact."""
    identity = case.get("id", case.get("documentId", "<unnamed>"))
    original_path = original_manifests.get(case["manifestSha256"])
    if original_path is None:
        _fail("case does not match an original raw manifest SHA: " + identity)
    raw = _json(original_path)
    # The report may omit this field (legacy suite layouts do), but the
    # SHA-bound original engine manifest must positively prove a clean tree.
    # Missing, false or non-boolean values must never become native evidence.
    if raw.get("workingTreeClean") is not True:
        _fail("original raw engine run has no verified clean source tree: " + identity)
    expected_seed = case.get("seed", case["independentReplay"].get("seed"))
    if (raw.get("commitSha") != commit
            or raw.get("status") != case.get("status")
            or raw.get("seed") != expected_seed
            or raw.get("assertions") != case.get("assertions")
            or raw.get("rawFilesSha256") != case.get("rawFilesSha256")):
        _fail("report diverges from original raw engine observations: " + identity)
    if "documentId" in case and raw.get("scenarioId") != case["documentId"]:
        _fail("reported document identity differs from original engine run: " + identity)
    replay = case["independentReplay"]
    if (raw.get("oppRunSha256") != replay.get("oppRunSha256")
            or raw.get("inetLibrarySha256") != replay.get("inetLibrarySha256")):
        _fail("binary source fingerprint diverges from raw engine manifest: " + identity)
    parent = original_path.parent
    for name, digest in case["rawFilesSha256"].items():
        if not isinstance(name, str) or not name or Path(name).is_absolute():
            _fail("invalid relative raw source path: " + identity)
        try:
            target = (parent / name).resolve(strict=True)
            target.relative_to(parent)
        except (OSError, ValueError) as error:
            raise CoverageError("raw evidence referenced outside the engine run") from error
        if not target.is_file() or _sha(target) != digest:
            _fail("raw evidence file missing or SHA-256 mismatch: " + identity + " " + name)


def validate_contract(manifest: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    from sim.binding_registry import GRAPH_BINDINGS

    if manifest.get("schemaVersion") != 1:
        _fail("unknown proof contract schema")
    expected = manifest.get("requiredBoundFactKinds")
    registered = sorted({kind for adapter in GRAPH_BINDINGS for kind in adapter.kinds})
    if (not isinstance(expected, list) or not expected
            or sorted(set(expected)) != registered or len(expected) != len(set(expected))):
        _fail("registry/engine-proof coverage drift: all executable v3 kinds require a declared proof")
    suites = manifest.get("suites")
    if not isinstance(suites, list) or not suites:
        _fail("at least one pinned engine suite must be declared")
    indexed: dict[str, dict[str, Any]] = {}
    for entry in suites:
        if not isinstance(entry, dict):
            _fail("malformed evidence suite entry")
        name, fmt, report, cases = (entry.get("id"), entry.get("format"),
                                   entry.get("report"), entry.get("expectedCases"))
        if (not isinstance(name, str) or not NAME.fullmatch(name)
                or name in indexed or fmt not in FORMATS
                or report not in {"suite-report.json", "scale-report.json"}
                or type(cases) is not int or not (1 <= cases <= 256)):
            _fail("ambiguous or invalid suite report declaration")
        for field in ("requiredCaseIds", "requiredNegativeIds", "observationOnlyIds"):
            ids = entry.get(field, [])
            if (not isinstance(ids, list)
                    or any(not isinstance(item, str) or not NAME.fullmatch(item) for item in ids)
                    or len(ids) != len(set(ids))):
                _fail("invalid suite case ID contract: " + name)
        # A count and a subset of named controls are not sufficient. Every
        # real native case needs a pinned label.
        all_ids = entry.get("allCaseIds")
        if (not isinstance(all_ids, list) or len(all_ids) != cases
                or any(not isinstance(item, str) or not NAME.fullmatch(item)
                       for item in all_ids)
                or len(set(all_ids)) != cases):
            _fail("native suite has incomplete mandatory case identities: " + name)
        positive = set(entry.get("requiredCaseIds", []))
        negative = set(entry.get("requiredNegativeIds", []))
        observation = set(entry.get("observationOnlyIds", []))
        if (positive & negative or negative & observation
                or not (positive | negative | observation).issubset(set(all_ids))):
            _fail("native suite control roles disagree with mandatory cases: " + name)
        # A report label alone cannot prove which cable intervention ran.
        if name == "v3-fault-evidence" and "requiredSourceByCase" not in entry:
            _fail("native fault case-to-source contract is missing")
        source_cases = entry.get("requiredSourceByCase")
        if source_cases is not None:
            names = set(entry.get("requiredCaseIds", [])) | set(entry.get("requiredNegativeIds", []))
            if (fmt != "results" or not isinstance(source_cases, dict)
                    or set(source_cases) != names or len(names) != cases):
                _fail("required native source cases are incomplete: " + name)
            for identity, rule in source_cases.items():
                if (not isinstance(rule, dict)
                        or not {"documentId", "seed", "simTimeLimit", "events"}.issubset(rule)
                        or not set(rule).issubset({
                            "documentId", "seed", "simTimeLimit", "events",
                            "requiredFactCounts"})
                        or not isinstance(rule["documentId"], str)
                        or not NAME.fullmatch(rule["documentId"])
                        or type(rule["seed"]) is not int or rule["seed"] < 0
                        or not isinstance(rule["simTimeLimit"], str)
                        or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?(?:ns|us|ms|s|min|h)",
                                            rule["simTimeLimit"])
                        or not isinstance(rule["events"], list)
                        or len(rule["events"]) > 32):
                    _fail("invalid native source case: " + identity)
                event_ids = []
                for item in rule["events"]:
                    if (not isinstance(item, dict)
                            or set(item) != {"id", "kind", "kindVersion", "ownerId", "at"}
                            or not all(isinstance(item[key], str) and item[key]
                                       for key in ("id", "kind", "ownerId", "at"))
                            or item["kind"] not in {"network.fault.link-down",
                                                    "network.fault.link-up"}
                            or type(item["kindVersion"]) is not int
                            or item["kindVersion"] !=
                            (2 if item["kind"] == "network.fault.link-down" else 1)):
                        _fail("invalid native source event: " + identity)
                    event_ids.append(item["id"])
                if len(event_ids) != len(set(event_ids)):
                    _fail("duplicate native source event: " + identity)
                # Source-authored traffic multiplicity is an optional,
                # protocol-neutral rule. A new performance scenario must
                # not silently replace six native applications with one.
                fact_counts = rule.get("requiredFactCounts", [])
                if not isinstance(fact_counts, list) or len(fact_counts) > 32:
                    _fail("invalid native source fact multiplicity contract: " + identity)
                seen_fact_counts: set[tuple[str, int, str]] = set()
                for fact in fact_counts:
                    if (not isinstance(fact, dict)
                            or set(fact) != {"kind", "kindVersion", "ownerId", "count"}
                            or not isinstance(fact["kind"], str)
                            or not re.fullmatch(r"[a-z][a-z0-9._-]*", fact["kind"])
                            or type(fact["kindVersion"]) is not int or fact["kindVersion"] < 1
                            or not isinstance(fact["ownerId"], str)
                            or not NAME.fullmatch(fact["ownerId"])
                            or type(fact["count"]) is not int or not (1 <= fact["count"] <= 16)):
                        _fail("invalid native source fact multiplicity entry: " + identity)
                    key = (fact["kind"], fact["kindVersion"], fact["ownerId"])
                    if key in seen_fact_counts:
                        _fail("duplicate native source fact multiplicity entry: " + identity)
                    seen_fact_counts.add(key)
        native_cases = entry.get("requiredNativeRootByCase")
        if name == "v3-general-model-evidence" and native_cases is None:
            _fail("native-root positive behavior lacks mandatory source obligations")
        if native_cases is not None:
            required_native_ids = {item for item in all_ids
                                   if item.startswith("general-linear-native-")
                                   and item.endswith("-positive")}
            if (name != "v3-general-model-evidence"
                    or not isinstance(native_cases, dict)
                    or set(native_cases) != required_native_ids
                    or not required_native_ids.issubset(positive)
                    or (required_native_ids & (negative | observation))):
                _fail("native-root source obligations missing or contradictory: " + name)
            for identity, rule in native_cases.items():
                if (not isinstance(rule, dict) or set(rule) != {
                        "documentId", "nedType", "source", "destination",
                        "seed", "simTimeLimit", "count", "moduleParameters"}
                        or rule["documentId"] != identity
                        or rule["nedType"] != "inet.networks.ethernet.LinearNetwork"
                        or type(rule["seed"]) is not int or rule["seed"] != 17
                        or rule["simTimeLimit"] != "4s"
                        or type(rule["count"]) is not int or rule["count"] != 3
                        or rule["source"] not in {"client", "server"}
                        or rule["destination"] not in {"client", "server"}
                        or rule["source"] == rule["destination"]):
                    _fail("native-root positive case has an invalid source contract: " + identity)
                children = rule["moduleParameters"]
                if not isinstance(children, dict) or len(children) > 16:
                    _fail("native-root case children must be a bounded JSON object")
                for path, values in children.items():
                    if (not isinstance(path, str)
                            or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*){0,3}", path)
                            or not isinstance(values, dict) or len(values) > 16
                            or any(not isinstance(key, str)
                                   or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", key)
                                   or type(value) not in {str, int, float, bool}
                                   for key, value in values.items())):
                        _fail("native-root case has malformed bounded child parameters")
                if "numApps" in children.get(rule["source"], {}):
                    _fail("native-root PingApp conflicts with authored numApps")
        multi = entry.get("requiredNativeMultiProbeByCase")
        if name == "v3-general-model-evidence":
            identity = "general-dual-native-icmp-positive"
            if (not isinstance(multi, dict) or set(multi) != {identity}
                    or identity not in positive or identity not in all_ids
                    or identity in negative | observation):
                _fail("native dual-source real traffic proof is missing from release contract")
            rule = multi[identity]
            expected_probes = [
                {"source": "client", "destination": "server", "count": 3},
                {"source": "server", "destination": "client", "count": 3},
            ]
            if (not isinstance(rule, dict) or set(rule) != {
                    "documentId", "nedType", "simTimeLimit", "seed",
                    "moduleParameters", "probes"}
                    or rule["documentId"] != identity
                    or rule["nedType"] != "inet.networks.ethernet.LinearNetwork"
                    or rule["simTimeLimit"] != "4s"
                    or type(rule["seed"]) is not int or rule["seed"] != 17
                    or rule["moduleParameters"] != {}
                    or rule["probes"] != expected_probes):
                _fail("native dual-source behavior case has a malformed source contract")
        elif multi is not None:
            _fail("native dual-source contract must belong to general INET suite")
        root_controls = entry.get("requiredNativeRootCausalNegativeByCase")
        if name == "v3-general-model-evidence":
            identity = "general-linear-native-icmp-single-packet-control"
            if (not isinstance(root_controls, dict)
                    or set(root_controls) != {identity}
                    or identity not in positive or identity not in all_ids
                    or identity in negative | observation):
                _fail("native-root causal negative control is missing or contradictory")
            rule = root_controls[identity]
            if (not isinstance(rule, dict) or set(rule) != {
                    "baselineCaseId", "baselineCount", "count", "destination",
                    "documentId", "moduleParameters", "nedType", "seed",
                    "simTimeLimit", "source"}
                    or rule["documentId"] != identity
                    or rule["baselineCaseId"] != "general-linear-native-icmp-positive"
                    or type(rule["baselineCount"]) is not int or rule["baselineCount"] != 3
                    or type(rule["count"]) is not int or rule["count"] != 1
                    or rule["nedType"] != "inet.networks.ethernet.LinearNetwork"
                    or type(rule["seed"]) is not int or rule["seed"] != 17
                    or rule["simTimeLimit"] != "4s"
                    or rule["source"] != "client"
                    or rule["destination"] != "server"
                    or rule["moduleParameters"] != {}):
                _fail("native-root causal control has an invalid paired source contract")
            baseline = native_cases.get(rule["baselineCaseId"])
            if (not isinstance(baseline, dict)
                    or baseline.get("count") != rule["baselineCount"]
                    or baseline.get("source") != rule["source"]
                    or baseline.get("destination") != rule["destination"]
                    or baseline.get("moduleParameters") != rule["moduleParameters"]
                    or baseline.get("nedType") != rule["nedType"]
                    or baseline.get("seed") != rule["seed"]
                    or baseline.get("simTimeLimit") != rule["simTimeLimit"]):
                _fail("native-root causal control baseline does not match the paired source")
        elif root_controls is not None:
            _fail("native-root causal control must belong to general INET suite")
        indexed[name] = entry
    sources = manifest.get("proofSourceSuiteIds")
    if (not isinstance(sources, list) or not sources
            or len(sources) != len(set(sources))
            or any(name not in indexed or indexed[name]["format"] != "results"
                   for name in sources)):
        _fail("proof sources must name distinct declared per-case report suites")
    return tuple(suites)


def _check_case(case: Mapping[str, Any], commit: str,
                *, observation_only: bool = False) -> None:
    identity = case.get("id", case.get("documentId", "<unnamed>"))
    if case.get("commitSha", commit) != commit:
        _fail("scenario source commit differs from checked out revision: " + identity)
    status = case.get("status")
    if status != ("ENGINE_TESTED" if observation_only else "CUSTOM_ASSERTIONS_PASSED"):
        _fail("non-verifying or unexpectedly unasserted scenario: " + identity + " " + str(status))
    replay = case.get("independentReplay")
    if (not isinstance(replay, dict) or replay.get("verified") is not True
            or replay.get("commitSha") != commit
            or replay.get("status") != status
            or not isinstance(replay.get("rawFiles"), int)
            or replay["rawFiles"] < 4
            or not HEX64.fullmatch(str(replay.get("oppRunSha256", "")))
            or not HEX64.fullmatch(str(replay.get("inetLibrarySha256", "")))):
        _fail("missing, forged or stale independent raw replay: " + identity)
    assertions = case.get("assertions")
    if (not isinstance(assertions, list)
            or (not observation_only and not assertions)
            or (observation_only and assertions)):
        _fail("untrusted or empty assertion rubric: " + identity)
    for assertion in assertions:
        if (not isinstance(assertion, dict) or assertion.get("passed") is not True
                or assertion.get("matches") != 1
                or not isinstance(assertion.get("scalar"), str)):
            _fail("failed or ambiguous scalar assertion: " + identity)
    if replay.get("assertions") != len(assertions):
        _fail("raw-replay assertion count mismatch: " + identity)
    if not HEX64.fullmatch(str(case.get("manifestSha256", ""))):
        _fail("missing original engine manifest checksum: " + identity)
    hashes = case.get("rawFilesSha256")
    if (not isinstance(hashes, dict) or not hashes
            or any(not HEX64.fullmatch(str(sha)) for sha in hashes.values())):
        _fail("missing or malformed raw-file SHA-256 evidence: " + identity)
    if "workingTreeClean" in case and case["workingTreeClean"] is not True:
        _fail("unclean or invalid report source-tree provenance: " + identity)


def _assert_native_root_source_case_contract(
    case: Mapping[str, Any], document: Mapping[str, Any],
    rule: Mapping[str, Any],
) -> None:
    """Bind the engine's *actual* native document and two raw ping scalars.

    A green PingApp run from a different host, different NED network, or a
    weaker counter rubric must not replace the required source-owned case.
    Independent replay separately proves every raw observation and checksum.
    """
    identity = rule["documentId"]
    root = {
        "nedType": rule["nedType"],
        "modelContract": "inet-ast-4.7.0",
        "parameters": {},
        "applications": [{
            "id": "native-icmp-" + rule["source"],
            "kind": "network.traffic.icmp", "kindVersion": 2,
            "modulePath": rule["source"],
            "data": {"destinationModule": rule["destination"],
                     "count": rule["count"]},
        }],
    }
    if rule["moduleParameters"]:
        root["moduleParameters"] = rule["moduleParameters"]
    expected = {
        "schemaVersion": 3, "id": identity, "revision": 0,
        "elements": [], "relations": [], "facts": [],
        "simulation": {"simTimeLimit": rule["simTimeLimit"],
                       "seed": rule["seed"], "nativeRoot": root},
        "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
    }
    if document != expected or case.get("documentId") != identity:
        _fail("native-root raw source document was replaced or weakened: " + identity)
    asserted = case.get("assertions")
    if not isinstance(asserted, list) or len(asserted) != 2:
        _fail("native-root real traffic requires two nonempty raw counter assertions")
    expected_scalars = [
        {"moduleId": rule["source"], "moduleSuffix": "app[0]",
         "scalar": scalar, "operator": ">=", "expected": 2}
        for scalar in ("pingTxSeq:count", "pingRxSeq:count")
    ]
    actual = [
        {key: item.get(key) for key in expected_scalars[0]}
        for item in asserted if isinstance(item, dict)
    ]
    if actual != expected_scalars:
        _fail("native-root PingApp counters, source or thresholds drifted: " + identity)


def _assert_native_dual_source_case_contract(
    case: Mapping[str, Any], document: Mapping[str, Any],
    rule: Mapping[str, Any],
) -> None:
    """Independent source/rubric binding for both concurrent INET PingApps."""
    identity = rule["documentId"]
    expected = {
        "schemaVersion": 3, "id": identity, "revision": 0,
        "elements": [], "relations": [], "facts": [],
        "simulation": {"simTimeLimit": rule["simTimeLimit"],
                       "seed": rule["seed"],
                       "nativeRoot": {
                           "nedType": rule["nedType"],
                           "modelContract": "inet-ast-4.7.0",
                           "parameters": {},
                           "applications": [{
                               "id": "native-icmp-" + probe["source"],
                               "kind": "network.traffic.icmp", "kindVersion": 2,
                               "modulePath": probe["source"],
                               "data": {"destinationModule": probe["destination"],
                                        "count": probe["count"]},
                           } for probe in rule["probes"]],
                       }},
        "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
    }
    if document != expected or case.get("documentId") != identity:
        _fail("native dual-source source document was replaced or weakened: " + identity)
    asserted = case.get("assertions")
    if not isinstance(asserted, list) or len(asserted) != 4:
        _fail("native dual-source behavior requires four raw PingApp assertions")
    expected_scalars = [
        {"moduleId": host, "moduleSuffix": "app[0]",
         "scalar": scalar, "operator": ">=", "expected": 2}
        for host in ("client", "server")
        for scalar in ("pingTxSeq:count", "pingRxSeq:count")
    ]
    actual = [
        {key: item.get(key) for key in expected_scalars[0]}
        for item in asserted if isinstance(item, dict)
    ]
    if actual != expected_scalars:
        _fail("native dual-source PingApp scalar proof source/threshold drift: " + identity)


def _assert_native_root_causal_negative_case_contract(
    case: Mapping[str, Any], document: Mapping[str, Any],
    baseline_document: Mapping[str, Any], rule: Mapping[str, Any],
) -> None:
    """Prove one adapter-owned count change yields exactly one real packet."""
    identity = rule["documentId"]
    expected = {
        "schemaVersion": 3, "id": identity, "revision": 0,
        "elements": [], "relations": [], "facts": [],
        "simulation": {"seed": 17, "simTimeLimit": "4s", "nativeRoot": {
            "nedType": "inet.networks.ethernet.LinearNetwork",
            "modelContract": "inet-ast-4.7.0", "parameters": {},
            "applications": [{
                "id": "native-icmp-client", "kind": "network.traffic.icmp",
                "kindVersion": 2, "modulePath": "client",
                "data": {"destinationModule": "server", "count": 1},
            }],
        }},
        "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
    }
    if document != expected or case.get("documentId") != identity:
        _fail("native-root causal negative source document changed: " + identity)
    paired = copy.deepcopy(baseline_document)
    paired["id"] = identity
    paired["simulation"]["nativeRoot"]["applications"][0]["data"]["count"] = 1
    if paired != document:
        _fail("native-root causal control changed more than PingApp count: " + identity)
    assertions = case.get("assertions")
    if (not isinstance(assertions, list) or len(assertions) != 2
            or any(not isinstance(item, dict) for item in assertions)):
        _fail("native-root causal control needs exactly two raw counter assertions: " + identity)
    try:
        validate_expectations({
            "schemaVersion": 1,
            "assertions": [{
                "moduleId": item.get("moduleId"),
                **({"moduleSuffix": item["moduleSuffix"]}
                   if "moduleSuffix" in item else {}),
                "scalar": item.get("scalar"), "operator": item.get("operator"),
                "value": item.get("expected"),
            } for item in assertions],
        })
    except (TypeError, ValueError) as error:
        _fail("native-root causal assertion violates the product scalar evaluator: "
              + str(error))
    expected_scalars = [
        {"moduleId": "client", "moduleSuffix": "app[0]",
         "scalar": scalar, "operator": "=", "expected": 1}
        for scalar in ("pingTxSeq:count", "pingRxSeq:count")
    ]
    actual = [
        {key: item.get(key) for key in expected_scalars[0]}
        for item in assertions if isinstance(item, dict)
    ] if isinstance(assertions, list) else []
    if actual != expected_scalars:
        _fail("native-root causal control lacks exact one-packet raw assertions: " + identity)


def _can_prove_fact_kind(
    identity: str, negative: set[str], observation_only: set[str],
) -> bool:
    """Only independently asserted native behavior may cover an adapter fact.

    A required test identity is not inherently a positive traffic result:
    e.g. the compulsory idle scale case is also observation-only.
    """
    return identity not in negative and identity not in observation_only


def _extract_suite_cases(report: Mapping[str, Any], fmt: str, name: str) -> list[dict[str, Any]]:
    """Use only the declared engine evidence format, never an implicit sidecar.

    An additional real scenario must become a mandatory audited case,
    not simply appear in an unattested suite-report.json member.
    """
    if fmt == "matrix":
        cases = report.get("cases")
        if not isinstance(cases, list):
            _fail("invalid typed IPv4 matrix structure")
        return cases
    if fmt == "results":
        cases = report.get("results")
        if not isinstance(cases, list) or report.get("cases") != len(cases):
            _fail("report result list count does not match declared cases: " + name)
        return cases
    if fmt not in {"primary", "primary-negative", "primary-negative-nested"}:
        _fail("unknown native suite case format: " + name)
    primary = dict(report)
    primary["status"] = primary.get("independentReplay", {}).get("status")
    cases = [primary]
    if fmt in {"primary-negative", "primary-negative-nested"}:
        secondary = report.get("negativeControl")
        if not isinstance(secondary, dict):
            _fail("missing negative engine control in " + name)
        cases.append(secondary)
    if fmt == "primary-negative-nested":
        if report.get("cases") != 3:
            _fail("nested OSPF report must explicitly declare all three actual engine cases")
        nested = report.get("nestedPositive")
        if not isinstance(nested, dict):
            _fail("missing audited nested positive engine control in " + name)
        cases.append(nested)
    return cases


def _assert_source_case_contract(
    case: Mapping[str, Any], document: Mapping[str, Any],
    rule: Mapping[str, Any],
) -> None:
    """Bind the required native label to its exact, SHA-bound source events."""
    identity = case.get("id", case.get("documentId", "<unnamed>"))
    if (case.get("documentId") != rule["documentId"]
            or document.get("id") != rule["documentId"]
            or document.get("schemaVersion") != 3):
        _fail("native label does not match required source document: " + identity)
    simulation = document.get("simulation")
    if (not isinstance(simulation, dict)
            or simulation.get("seed") != rule["seed"]
            or simulation.get("simTimeLimit") != rule["simTimeLimit"]):
        _fail("native source seed or time axis differs: " + identity)
    facts = document.get("facts")
    if not isinstance(facts, list):
        _fail("native source has no original facts: " + identity)
    actual = []
    for fact in facts:
        if not isinstance(fact, dict):
            _fail("invalid native source fact: " + identity)
        if fact.get("kind") not in {"network.fault.link-down", "network.fault.link-up"}:
            continue
        data = fact.get("data")
        if not isinstance(data, dict):
            _fail("invalid native link event source: " + identity)
        actual.append({
            "id": fact.get("id"), "kind": fact["kind"],
            "kindVersion": fact.get("kindVersion"),
            "ownerId": fact.get("ownerId"), "at": data.get("at"),
        })
    if sorted(actual, key=lambda x: str(x["id"])) != sorted(
            rule["events"], key=lambda x: x["id"]):
        _fail("native original link events contradict named intervention: " + identity)
    for expected in rule.get("requiredFactCounts", []):
        count = sum(
            fact.get("kind") == expected["kind"]
            and fact.get("kindVersion") == expected["kindVersion"]
            and fact.get("ownerId") == expected["ownerId"]
            for fact in facts
        )
        if count != expected["count"]:
            _fail("native original source fact multiplicity contradicts case: " + identity)



def _assert_same_control_family(
    case: Mapping[str, Any], document: Mapping[str, Any],
    fingerprints: dict[str, tuple[str, str]],
) -> None:
    """Compare independently archived native control sources, not suite claims.

    Only explicitly authored link-down/link-up events may differ between
    baseline, interruption and restoration for one named fault native case.
    The original simulation, topology, traffic, settings and all other facts
    must remain identical. Fact input order is not semantically significant.
    """
    identity = case.get("id", case.get("documentId", "<unnamed>"))
    source_id = document["id"]
    neutral = {key: value for key, value in document.items() if key != "facts"}
    neutral["facts"] = sorted(
        (fact for fact in document["facts"]
         if fact["kind"] not in {"network.fault.link-down", "network.fault.link-up"}),
        key=lambda fact: fact["id"],
    )
    fingerprint = hashlib.sha256(json.dumps(
        neutral, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    prior = fingerprints.get(source_id)
    if prior is not None and prior[1] != fingerprint:
        _fail("native fault controls changed non-event source graph: "
              + prior[0] + " vs " + identity)
    fingerprints.setdefault(source_id, (identity, fingerprint))



def _assert_exact_suite_case_ids(
    suite: str, actual_ids: list[str], mandatory_ids: list[str],
) -> None:
    """A passed native run cannot substitute an undeclared case label."""
    if len(actual_ids) != len(mandatory_ids) or set(actual_ids) != set(mandatory_ids):
        _fail("native suite differs from exact mandatory case identities: " + suite)


def _assert_original_run_inventory_complete(
    suite: str, cases: list[dict[str, Any]],
    originals: Mapping[str, Path],
) -> None:
    """Require a one-to-one claim for every original native run in a suite.

    A summary may neither reuse one real run under multiple case labels nor
    silently leave an additional original run (including a failed run)
    outside the mandatory coverage ledger. SHA matching alone is insufficient.
    """
    claimed: dict[str, str] = {}
    for case in cases:
        identity = case.get("id", case.get("documentId", "<unnamed>"))
        digest = case.get("manifestSha256")
        if not isinstance(digest, str) or not HEX64.fullmatch(digest):
            _fail("native suite has missing or malformed original run claim: " + suite)
        if digest in claimed:
            _fail("native suite reuses one original engine run for two cases: "
                  + claimed[digest] + " vs " + identity)
        claimed[digest] = identity
    if set(claimed) - set(originals):
        _fail("native suite claimed an original run absent from source archive: " + suite)
    if set(originals) - set(claimed):
        _fail("native suite contains an unreported original engine run: " + suite)


def audit_engine(manifest: Mapping[str, Any], evidence_root: Path,
                 commit: str) -> dict[str, Any]:
    suites = validate_contract(manifest)
    if not HEX40.fullmatch(commit):
        _fail("exact 40-character source commit SHA required")
    if not evidence_root.is_dir():
        _fail("engine evidence root is missing")

    observed: set[str] = set()
    suite_counts: dict[str, int] = {}
    engine_binary_pairs: set[tuple[str, str]] = set()
    proof_source_suites = set(manifest["proofSourceSuiteIds"])
    engine_root = evidence_root.resolve(strict=True)
    for entry in suites:
        name, fmt = entry["id"], entry["format"]
        try:
            folder = (engine_root / name).resolve(strict=True)
        except OSError as error:
            raise CoverageError("required evidence suite directory is missing: " + name) from error
        if folder.parent != engine_root:
            _fail("suite report escaped its evidence root")
        original_manifests = _index_original_raw_manifests(folder)
        control_families: dict[str, tuple[str, str]] = {}
        report = _json(folder / entry["report"])
        if report.get("status") != "PASS" or report.get("commitSha") != commit:
            _fail("suite not actually passed on this source SHA: " + name)
        cases = _extract_suite_cases(report, fmt, name)
        if len(cases) != entry["expectedCases"]:
            _fail("required engine case count was reduced or inflated: " + name)
        ids = [case.get("id", case.get("documentId")) for case in cases]
        if (any(not isinstance(identity, str) or not NAME.fullmatch(identity) for identity in ids)
                or len(ids) != len(set(ids))):
            _fail("missing or duplicate engine scenario identities: " + name)
        _assert_exact_suite_case_ids(name, ids, entry["allCaseIds"])
        required = set(entry.get("requiredCaseIds", []))
        negative = set(entry.get("requiredNegativeIds", []))
        if not (required | negative).issubset(set(ids)):
            _fail("mandatory positive or negative control missing: " + name)
        observation_only = set(entry.get("observationOnlyIds", []))
        if not observation_only.issubset(set(ids)):
            _fail("declared observation-only case was removed: " + name)
        for case, identity in zip(cases, ids):
            if not isinstance(case, dict):
                _fail("invalid case object in " + name)
            if fmt.startswith("primary") and case is cases[0]:
                case["id"] = identity
            _check_case(case, commit, observation_only=identity in observation_only)
            _check_original_raw(case, commit, original_manifests)
            if name == "v3-igmp-evidence":
                from tools.run_v3_igmp_integration import cases as igmp_cases
                from sim.pcap_igmp import verify_igmp_capture
                reviewed = {label: (doc, expected) for label, doc, expected in igmp_cases()}
                if identity not in reviewed:
                    _fail("unknown native IGMP proof case: " + identity)
                expected_doc, expected_assertions = reviewed[identity]
                document = _json(folder / identity / "document.json")
                if (document != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("IGMP source or assertions differ from the reviewed fixture: " + identity)
                original = original_manifests[case["manifestSha256"]]
                if case.get("igmpObservations") != verify_igmp_capture(
                        original.parent, _json(original), document):
                    _fail("IGMP report differs from independently replayed packets: " + identity)
            if name == "v3-eigrp-evidence":
                from tools.run_v3_eigrp_integration import cases as eigrp_cases
                from sim.verified_eigrp_routes import verify_eigrp_route_state
                reviewed = {label: (doc, expected) for label, doc, expected in eigrp_cases()}
                if identity not in reviewed:
                    _fail("unknown native EIGRP proof case: " + identity)
                expected_doc, expected_assertions = reviewed[identity]
                document = _json(folder / identity / "document.json")
                if (document != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("EIGRP source or assertions differ from the reviewed fixture: " + identity)
                original = original_manifests[case["manifestSha256"]]
                if case.get("eigrpRouteObservations") != verify_eigrp_route_state(
                        original.parent, _json(original), document):
                    _fail("EIGRP report differs from independently replayed routes: " + identity)
            if name == "v3-pim-evidence":
                from tools.run_v3_pim_integration import cases as pim_cases
                from sim.pcap_pim import verify_pim_captures
                from sim.verified_pim_forwarding import verify_pim_forwarding
                from tools.typed_v3_pim_forwarding_fixture import CASE_IDS as forward_cases
                reviewed = {label: (doc, expected) for label, doc, expected in pim_cases()}
                if identity not in reviewed:
                    _fail("unknown native PIM proof case: " + identity)
                expected_doc, expected_assertions = reviewed[identity]
                document = _json(folder / identity / "document.json")
                if (document != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("PIM source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                verify = verify_pim_forwarding if identity in forward_cases else verify_pim_captures
                observation_key = "pimForwardingObservations" if identity in forward_cases else "pimObservations"
                observations = verify(
                    original.parent, _json(original), document,
                )
                if case.get(observation_key) != observations:
                    _fail("PIM report differs from independently replayed native bytes")
            if name == "v3-sctp-evidence":
                from tools.run_v3_sctp_integration import cases as sctp_cases
                reviewed = {label: (doc, expected) for label, doc, expected in sctp_cases()}
                if identity not in reviewed:
                    _fail("unknown native SCTP proof case: " + identity)
                expected_doc, expected_assertions = reviewed[identity]
                if (_json(folder / identity / "document.json") != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("SCTP source or assertions differ from the reviewed fixture: " + identity)
            if name == "v3-control-evidence":
                from tools.run_v3_control_integration import cases as control_cases
                reviewed = {label: (doc, expected) for label, doc, expected in control_cases(True)}
                if identity not in reviewed:
                    _fail("unknown native control-plane proof case: " + identity)
                expected_doc, expected_assertions = reviewed[identity]
                if (_json(folder / identity / "document.json") != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("control-plane source or assertions differ from the reviewed fixture: " + identity)
            if name == "v3-arp-evidence":
                from tools.run_v3_arp_integration import cases as arp_cases
                reviewed = {label: (doc, expected) for label, doc, expected in arp_cases()}
                if identity not in reviewed:
                    _fail("unknown native ARP proof case: " + identity)
                expected_doc, expected_assertions = reviewed[identity]
                if (_json(folder / identity / "document.json") != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("ARP source or assertions differ from the reviewed fixture: " + identity)
            # Replay the native IPv6 packet proof from the original, SHA-checked
            # capture rather than trusting a summary written by the suite.
            if name == "v3-ipv6-evidence":
                from sim.pcap_ndp import verify_ipv6_observations, verify_ipv6_routing, verify_ipv6_slaac
                from tools.typed_v3_ipv6_fixture import ipv6_document, ipv6_routed_document, ipv6_slaac_document
                cases6 = {"ipv6-nd-onlink": (False, False), "ipv6-isolated-prefix": (False, True),
                          "ipv6-routed-positive": (True, False), "ipv6-routed-no-return": (True, True)}
                slaac = {"ipv6-slaac-positive": True, "ipv6-slaac-no-autonomous": False}
                document = _json(folder / identity / "document.json")
                original = original_manifests[case["manifestSha256"]]
                if identity in slaac:
                    expected_doc = ipv6_slaac_document(autonomous=slaac[identity])
                    if document != expected_doc:
                        _fail("SLAAC evidence source differs from the reviewed fixture")
                    observations = verify_ipv6_slaac(original.parent, _json(original), document, slaac[identity])
                else:
                    if identity not in cases6:
                        _fail("unknown IPv6 evidence case")
                    routed, isolated = cases6[identity]
                    expected_doc = (ipv6_routed_document(missing_return=isolated) if routed
                                    else ipv6_document(isolated=isolated))
                    if document != expected_doc:
                        _fail("IPv6 evidence source differs from the reviewed fixture")
                    verify = verify_ipv6_routing if routed else verify_ipv6_observations
                    observations = verify(original.parent, _json(original), document, not isolated)
                if case.get("ipv6Observations") != observations:
                    _fail("IPv6 report differs from independently replayed native packets")
            if name == "v3-dhcpv6-evidence":
                from sim.pcap_dhcpv6 import verify_dhcpv6_information, verify_dhcpv6_na, verify_dhcpv6_lease
                from tools.typed_v3_dhcpv6_fixture import dhcpv6_document, dhcpv6_na_document, dhcpv6_lease_document
                from tools.run_v3_dhcpv6_integration import expectations, na_expectations, lease_expectations
                info_cases = {"dhcpv6-information-dns": True, "dhcpv6-information-no-dns": False}
                na_cases = {"dhcpv6-ia-na-bound": True, "dhcpv6-ia-na-no-offer": False}
                if identity in info_cases:
                    value = info_cases[identity]
                    expected_doc, expected_assertions = dhcpv6_document(request_dns=value), expectations(value)
                    verify = verify_dhcpv6_information
                elif identity in na_cases:
                    value = na_cases[identity]
                    expected_doc, expected_assertions = dhcpv6_na_document(respond=value), na_expectations(value)
                    verify = verify_dhcpv6_na
                elif identity in {"dhcpv6-lease-renew", "dhcpv6-lease-rebind", "dhcpv6-lease-expire"}:
                    renew = identity == "dhcpv6-lease-renew"
                    rebind = identity != "dhcpv6-lease-expire"
                    expected_doc = dhcpv6_lease_document(answer_renew=renew, answer_rebind=rebind)
                    expected_assertions, verify = lease_expectations(renew, rebind), verify_dhcpv6_lease
                else:
                    _fail("unknown DHCPv6 evidence case")
                document = _json(folder / identity / "document.json")
                if document != expected_doc or _json(folder / identity / "expectations.json") != expected_assertions:
                    _fail("DHCPv6 source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                if case.get("dhcpv6Observations") != verify(original.parent, _json(original), document):
                    _fail("DHCPv6 report differs from independently replayed packets")
            if name == "v3-dns-evidence":
                from sim.pcap_dns import verify_dns_capture
                from tools.typed_v3_dns_fixture import dns_document
                from tools.run_v3_dns_integration import expectations
                positive = identity == "dns-a-positive"
                if identity not in {"dns-a-positive", "dns-a-nxdomain"}:
                    _fail("unknown DNS evidence case")
                expected_doc = dns_document(positive=positive)
                expected_assertions = expectations(positive)
                document = _json(folder / identity / "document.json")
                if (document != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("DNS source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                observations = verify_dns_capture(original.parent, _json(original), document)
                if case.get("dnsObservations") != observations:
                    _fail("DNS report differs from independently replayed native packets")
            if name == "v3-snmp-evidence":
                from sim.pcap_snmp import verify_snmp_capture
                from tools.typed_v3_snmp_fixture import CASES, snmp_document
                from tools.run_v3_snmp_integration import expectations
                modes = {label: mode for mode, label in CASES.items()}
                if identity not in modes:
                    _fail("unknown SNMP proof case")
                mode = modes[identity]
                document = _json(folder / identity / "document.json")
                if (document != snmp_document(mode)
                        or _json(folder / identity / "expectations.json") != expectations(mode)):
                    _fail("SNMP source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                if case.get("snmpObservations") != verify_snmp_capture(original.parent, _json(original), document):
                    _fail("SNMP report differs from independently replayed packets")
            if name == "v3-syslog-evidence":
                from sim.pcap_syslog import verify_syslog_capture
                from tools.typed_v3_syslog_fixture import CASES, syslog_document
                from tools.run_v3_syslog_integration import expectations
                modes = {label: mode for mode, label in CASES.items()}
                if identity not in modes:
                    _fail("unknown Syslog proof case")
                mode = modes[identity]
                document = _json(folder / identity / "document.json")
                if (document != syslog_document(mode)
                        or _json(folder / identity / "expectations.json") != expectations(mode)):
                    _fail("Syslog source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                if case.get("syslogObservations") != verify_syslog_capture(original.parent, _json(original), document):
                    _fail("Syslog report differs from independently replayed packets")
            if name == "v3-ntp-evidence":
                from sim.pcap_ntp import verify_ntp_capture
                from tools.typed_v3_ntp_fixture import CASES, ntp_document
                from tools.run_v3_ntp_integration import expectations
                modes = {label: mode for mode, label in CASES.items()}
                if identity not in modes:
                    _fail("unknown NTP proof case")
                mode = modes[identity]
                document = _json(folder / identity / "document.json")
                if (document != ntp_document(mode)
                        or _json(folder / identity / "expectations.json") != expectations(mode)):
                    _fail("NTP source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                if case.get("ntpObservations") != verify_ntp_capture(original.parent, _json(original), document):
                    _fail("NTP report differs from independently replayed packets")
            if name == "v3-tftp-evidence":
                from sim.pcap_tftp import verify_tftp_capture
                from tools.typed_v3_tftp_fixture import tftp_document
                from tools.run_v3_tftp_integration import CASES, expectations
                modes = {label: mode for mode, label in CASES.items()}
                if identity not in modes:
                    _fail("unknown TFTP proof case")
                mode = modes[identity]
                document = _json(folder / identity / "document.json")
                if (document != tftp_document(mode)
                        or _json(folder / identity / "expectations.json") != expectations(mode)):
                    _fail("TFTP source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                if case.get("tftpObservations") != verify_tftp_capture(original.parent, _json(original), document):
                    _fail("TFTP report differs from independently replayed packets")
            if name == "v3-acl-evidence":
                from sim.pcap_ipv4_acl import verify_ipv4_egress_acl
                from tools.typed_v3_acl_fixture import ipv4_acl_document
                from tools.run_v3_acl_integration import CASES, expectations
                labels = {label: mode for mode, label in CASES.items()}
                if identity not in labels:
                    _fail("unknown IPv4 ACL proof case")
                mode = labels[identity]
                document = _json(folder / identity / "document.json")
                if (document != ipv4_acl_document(mode)
                        or _json(folder / identity / "expectations.json") != expectations(mode)):
                    _fail("IPv4 ACL source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                observations = verify_ipv4_egress_acl(
                    original.parent, _json(original), document, case=mode)
                if case.get("aclObservations") != observations:
                    _fail("IPv4 ACL report differs from independently replayed packets")
            if name == "v3-nat-evidence":
                from sim.pcap_ipv4_nat import verify_ipv4_static_udp_nat
                from tools.typed_v3_nat_fixture import (
                    ipv4_nat_document, nat_observation_contract,
                )
                from tools.run_v3_nat_integration import expectations
                positive = identity == "nat-static-udp-positive"
                if identity not in {"nat-static-udp-positive", "nat-static-udp-no-translation"}:
                    _fail("unknown IPv4 static NAT evidence case")
                document = _json(folder / identity / "document.json")
                expected_doc = ipv4_nat_document(translation_enabled=positive)
                expected_assertions = expectations(translation_enabled=positive)
                if (document != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("IPv4 static NAT source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                observations = verify_ipv4_static_udp_nat(
                    original.parent, _json(original), document,
                    nat_observation_contract(), translation_enabled=positive,
                )
                if case.get("natObservations") != observations:
                    _fail("IPv4 static NAT report differs from independently replayed packet bytes")
            if name == "v3-bgp-evidence":
                from sim.verified_bgp_routes import (
                    verify_bgp_open_identifiers, verify_bgp_route_transitions,
                )
                from tools.typed_v3_bgp_fixture import bgp_direct_pair_document
                from tools.run_v3_bgp_integration import native_expectations
                if identity != "typed-v3-bgpv4-direct-ebgp-route-cycle":
                    _fail("unknown BGP evidence case")
                document = _json(folder / identity / "document.json")
                expected_doc = bgp_direct_pair_document()
                expected_assertions = native_expectations()
                if (document != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("BGP source or native assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                observations = verify_bgp_route_transitions(
                    original.parent, _json(original), document,
                )
                if case.get("bgpObservations") != observations:
                    _fail("BGP report differs from independently replayed INET route changes")
                open_identifiers = verify_bgp_open_identifiers(
                    original.parent, _json(original), document,
                )
                if case.get("bgpOpenIdentifierObservations") != open_identifiers:
                    _fail("BGP OPEN identifier report differs from hash-bound INET logs")
            if name == "v3-ripv2-evidence":
                from sim.verified_ripv2_routes import verify_ripv2_route_state
                from tools.typed_v3_ripv2_fixture import ripv2_direct_pair_document
                from tools.typed_v3_ripv2_fixture import ripv2_expectations
                positive = identity == "typed-v3-ripv2-direct-pair-positive"
                if identity not in {
                        "typed-v3-ripv2-direct-pair-positive",
                        "typed-v3-ripv2-peer-interface-disabled"}:
                    _fail("unknown RIPv2 evidence case")
                document = _json(folder / identity / "document.json")
                expected_doc = ripv2_direct_pair_document(
                    disable_router_a_peer=not positive,
                )
                expected_assertions = ripv2_expectations(expect_delivery=positive)
                if (document != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("RIPv2 source or native assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                observations = verify_ripv2_route_state(
                    original.parent, _json(original), document,
                )
                if case.get("ripv2RouteObservations") != observations:
                    _fail("RIPv2 report differs from independently replayed INET route state")
            if name == "v3-manet-evidence":
                from sim.verified_manet_routes import verify_manet_routes
                from tools.typed_v3_manet_fixture import CASE_IDS, manet_document, manet_expectations
                if identity not in CASE_IDS:
                    _fail("unknown MANET evidence case")
                document = _json(folder / identity / "document.json")
                if (document != manet_document(identity) or
                        _json(folder / identity / "expectations.json") != manet_expectations(identity)):
                    _fail("MANET source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                if case.get("manetObservations") != verify_manet_routes(original.parent, _json(original), document):
                    _fail("MANET report differs from independently replayed native diagnostics")
            if name == "v3-aodv-evidence":
                from sim.verified_aodv_discovery import verify_aodv_discovery
                from tools.typed_v3_aodv_fixture import aodv_document, aodv_expectations
                if identity not in {"typed-v3-aodv-discovery", "typed-v3-aodv-no-destination"}:
                    _fail("unknown AODV evidence case")
                enabled = identity == "typed-v3-aodv-discovery"
                document = _json(folder / identity / "document.json")
                if (document != aodv_document(destination_enabled=enabled)
                        or _json(folder / identity / "expectations.json") !=
                        aodv_expectations(destination_enabled=enabled)):
                    _fail("AODV source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                if case.get("aodvObservations") != verify_aodv_discovery(original.parent, _json(original), document):
                    _fail("AODV report differs from independently replayed native diagnostics")
            if name == "v3-mrp-evidence":
                from sim.verified_mrp_states import verify_mrp_states
                from tools.typed_v3_mrp_fixture import mrp_document, mrp_expectations
                if identity not in {"typed-v3-mrp-ring-recovery", "typed-v3-mrp-ring-intact"}:
                    _fail("unknown MRP evidence case")
                document = _json(folder / identity / "document.json")
                expected_doc = mrp_document(broken=identity == "typed-v3-mrp-ring-recovery")
                if (document != expected_doc or
                        _json(folder / identity / "expectations.json") != mrp_expectations()):
                    _fail("MRP source or assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                if case.get("mrpObservations") != verify_mrp_states(original.parent, _json(original), document):
                    _fail("MRP report differs from independently replayed native state vectors")
            if name == "v3-ripng-evidence":
                from sim.pcap_ripng import verify_ripng_captures
                from tools.typed_v3_ripng_fixture import (
                    ripng_direct_pair_document, ripng_expectations,
                )
                positive = identity == "typed-v3-ripng-direct-pair-positive"
                if identity not in {
                        "typed-v3-ripng-direct-pair-positive",
                        "typed-v3-ripng-peer-interfaces-disabled"}:
                    _fail("unknown RIPng evidence case")
                document = _json(folder / identity / "document.json")
                expected_doc = ripng_direct_pair_document(disable_peer_interfaces=not positive)
                expected_assertions = ripng_expectations(expect_delivery=positive)
                if (document != expected_doc
                        or _json(folder / identity / "expectations.json") != expected_assertions):
                    _fail("RIPng source or native assertions differ from the reviewed fixture")
                original = original_manifests[case["manifestSha256"]]
                observations = verify_ripng_captures(
                    original.parent, _json(original), document, expect_exchange=positive,
                )
                if case.get("ripngObservations") != observations:
                    _fail("RIPng report differs from independently replayed native PCAP")
            replay = case["independentReplay"]
            engine_binary_pairs.add((replay["oppRunSha256"], replay["inetLibrarySha256"]))
            source_rule = entry.get("requiredSourceByCase", {}).get(identity)
            native_rule = entry.get("requiredNativeRootByCase", {}).get(identity)
            dual_rule = entry.get("requiredNativeMultiProbeByCase", {}).get(identity)
            causal_negative_rule = entry.get(
                "requiredNativeRootCausalNegativeByCase", {}).get(identity)
            if (source_rule is not None or native_rule is not None or dual_rule is not None
                    or causal_negative_rule is not None
                    or (name in proof_source_suites and identity not in negative)):
                # A verified assertion is not enough to prove a *fact kind*:
                # tie it to the exact source document whose SHA was preserved.
                try:
                    path = (folder / identity / "document.json").resolve(strict=True)
                except OSError as error:
                    raise CoverageError("missing source document in real proof: " + identity) from error
                if (path.parent.parent != folder
                        or not path.is_file()
                        or case.get("rawFilesSha256", {}).get("document.json") != _sha(path)):
                    _fail("verified scenario document source hash missing or changed: " + identity)
                doc = _json(path)
                if doc.get("schemaVersion") != 3 or doc.get("id") != case.get("documentId"):
                    _fail("positive source document identity/version mismatch: " + identity)
                if source_rule is not None:
                    _assert_source_case_contract(case, doc, source_rule)
                    _assert_same_control_family(case, doc, control_families)
                if native_rule is not None:
                    _assert_native_root_source_case_contract(case, doc, native_rule)
                if dual_rule is not None:
                    _assert_native_dual_source_case_contract(case, doc, dual_rule)
                if causal_negative_rule is not None:
                    baseline_path = (folder / causal_negative_rule["baselineCaseId"]
                                     / "document.json").resolve(strict=True)
                    baseline_doc = _json(baseline_path)
                    _assert_native_root_causal_negative_case_contract(
                        case, doc, baseline_doc, causal_negative_rule,
                    )
                pcap_protocol_positive = (
                    name == "v3-pim-evidence"
                    and identity in set(entry.get("requiredCaseIds", []))
                )
                if (not _can_prove_fact_kind(identity, negative, observation_only)
                        and not pcap_protocol_positive):
                    # Neither negative controls nor construction-only/idle
                    # engine runs can prove executable protocol semantics,
                    # even when listed among mandatory requiredCaseIds.
                    continue
                facts = doc.get("facts")
                if not isinstance(facts, list):
                    _fail("positive source document missing facts: " + identity)
                for fact in facts:
                    if not isinstance(fact, dict) or not isinstance(fact.get("kind"), str):
                        _fail("malformed versioned fact in verified source")
                    kind = fact["kind"] + "@" + str(fact.get("kindVersion"))
                    observed.add(kind)
        # All original runs in the archived suite, not just the successful
        # rows selected by its summary, must have exactly one audited claim.
        _assert_original_run_inventory_complete(name, cases, original_manifests)
        suite_counts[name] = len(cases)

    if len(engine_binary_pairs) != 1:
        _fail("engine binary hashes drifted between supposedly comparable native cases")
    required = set(manifest["requiredBoundFactKinds"])
    missing = required - observed
    if missing:
        _fail("executable fact kinds without any positive raw-replayed INET proof: "
              + ", ".join(sorted(missing)))
    return {
        "schemaVersion": 1, "status": "PASS", "commitSha": commit,
        "engine": manifest["engine"], "totalCases": sum(suite_counts.values()),
        "suites": suite_counts,
        "engineBinaries": {"oppRunSha256": next(iter(engine_binary_pairs))[0],
                           "inetLibrarySha256": next(iter(engine_binary_pairs))[1]},
        "boundFactKinds": sorted(required),
        "positiveProofKinds": sorted(observed & required),
        "claim": "actual checked-in positive cases and raw replay, not all protocol states or vendor correctness",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("static", "engine"), required=True)
    parser.add_argument("--manifest", type=Path,
                        default=ROOT / "capabilities/engine-proof-coverage-v1.json")
    parser.add_argument("--evidence-root", type=Path)
    parser.add_argument("--commit")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        manifest = _json(args.manifest)
        suites = validate_contract(manifest)
        if args.mode == "static":
            print(json.dumps({"status": "SOURCE_CONTRACT_VERIFIED",
                              "suites": len(suites),
                              "boundFactKinds": len(manifest["requiredBoundFactKinds"])},
                             sort_keys=True))
            return 0
        if args.evidence_root is None or args.commit is None:
            _fail("engine mode requires exact --evidence-root and --commit")
        result = audit_engine(manifest, args.evidence_root, args.commit)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                                   encoding="utf-8")
        print(json.dumps(result, sort_keys=True))
        return 0
    except CoverageError as error:
        print(json.dumps({"status": "FAIL", "reason": str(error)}, sort_keys=True),
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
