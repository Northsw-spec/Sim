#!/usr/bin/env python3
"""Offline raw replay of native DHCP two-physical-host evidence.

Do not trust the PASS summary, cached parsed observations, or names alone:
recompile the source-only topology, independently reopen the archived
original NED/INI/.sca/PCAP/log and native-library bytes, hash each, parse
again and rerun the DHCP two-host fail-closed oracle. Engine identity is
verified by CLI. A synthetic source-only unit test is NOT native evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from sim.evidence_io import read_bounded_regular_bytes  # noqa: E402
from sim.pcap_dhcp import MAX_BYTES, inspect_ethernet_dhcp_pcap  # noqa: E402
from sim.verified_native_dhcp_two_hosts import (  # noqa: E402
    MAX_SCALAR_BYTES, parse_two_host_native_scalars,
    verify_native_dhcp_two_physical_hosts,
    verify_native_dhcp_second_free_lease,
)
from tools.run_native_dhcp_two_host_probe import (  # noqa: E402
    LOG_LIMIT, augment_two_host_native_ned, native_two_host_capture_ini,
)
from tools.run_v3_gate_vector_runtime import engine_identity  # noqa: E402
from tools.typed_v3_dhcp_two_host_fixture import native_two_host_dhcp_document  # noqa: E402

CASE_NAMES = ("upstream-server", "guarded-server",
              "upstream-legitimate", "guarded-legitimate")
PCAP_NAMES = ("server", "client", "challenger")
_MAX_REPORT = 2 * 1024 * 1024
_COMMIT = re.compile(r"[a-f0-9]{40}\Z")
_SHA = re.compile(r"[a-f0-9]{64}\Z")


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in native DHCP suite report")
        result[key] = value
    return result


def _load_report(root: Path) -> dict[str, Any]:
    raw = read_bounded_regular_bytes(root / "suite-report.json", _MAX_REPORT)
    try:
        report = json.loads(raw.decode("utf-8", "strict"),
                            object_pairs_hook=_reject_duplicate_pairs,
                            parse_constant=lambda value: (_ for _ in ()).throw(
                                ValueError("nonfinite native report number")))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("invalid native DHCP evidence report encoding") from error
    if not isinstance(report, dict):
        raise ValueError("native DHCP report is not an object")
    return report


def _owned_bytes(path: Path, expected_sha: str, maximum: int) -> bytes:
    if (not isinstance(expected_sha, str)
            or _SHA.fullmatch(expected_sha) is None):
        raise ValueError("missing or malformed recorded original SHA-256")
    raw = read_bounded_regular_bytes(path, maximum)
    if _digest(raw) != expected_sha:
        raise ValueError("original native evidence SHA-256 mismatch: " + path.name)
    return raw


def replay_two_host_raw_evidence(
    evidence_root: Path, inventory: dict, *,
    expected_commit: str, expected_engine_identity: dict[str, str],
) -> dict[str, Any]:
    # engine_identity() returns FOUR pinned binary SHA values, not one
    # concatenated digest. Verify every component before comparing the
    # stored native report; never weaken this to a string representation.
    engine_parts = {"inetLibrary", "oppRun", "oppEnv", "activateScript"}
    if (type(expected_commit) is not str
            or _COMMIT.fullmatch(expected_commit) is None
            or type(expected_engine_identity) is not dict
            or set(expected_engine_identity) != engine_parts
            or any(type(value) is not str or _SHA.fullmatch(value) is None
                   for value in expected_engine_identity.values())):
        raise ValueError("native replay requires explicit exact source/engine pins")
    root = evidence_root.resolve()
    report = _load_report(root)
    if (report.get("schemaVersion") != 1
            or report.get("suite") != "research-only-two-physical-inet-hosts-dhcp-collision"
            or report.get("status") != "PASS"
            or report.get("sourceCommit") != expected_commit
            or report.get("engineIdentitySha256") != expected_engine_identity
            or report.get("typedV3DhcpProductBinding") != "NOT_SEMANTICALLY_BOUND"):
        raise ValueError("unapproved native DHCP replay source/engine/status")
    doc = validate_document(native_two_host_dhcp_document(), inventory)
    model = compile_document(doc, inventory)
    source_sha = _digest(json.dumps(doc, sort_keys=True).encode())
    reference_ned = augment_two_host_native_ned(model.ned_source).encode("utf-8")
    libraries = list((root / "compiled-library").rglob("libSimDhcpIpv4Probe.so"))
    if len(libraries) != 1:
        raise ValueError("missing or ambiguous archived native DHCP C++ library")
    originals = {}
    for key, guarded, requested_collision, label in (
        ("upstream", False, True, CASE_NAMES[0]),
        ("guarded", True, True, CASE_NAMES[1]),
        ("upstreamLegitimate", False, False, CASE_NAMES[2]),
        ("guardedLegitimate", True, False, CASE_NAMES[3]),
    ):
        case = report.get(key)
        if (not isinstance(case, dict) or case.get("scenario") != label
                or case.get("challengerIntent") != (
                    "CLAIM_OCCUPIED_OPTION_50" if requested_collision
                    else "REQUEST_NEXT_FREE_ADDRESS")
                or case.get("sourceDocumentSha256") != source_sha
                or case.get("network") != model.network_type
                or case.get("firstHostModule") != "client"
                or case.get("secondHostModule") != "challenger"
                or case.get("physicalSwitchModule") != "switch"):
            raise ValueError("native two-host source/topology record altered")
        location = root / label
        if location.is_symlink() or (location / "results").is_symlink():
            raise ValueError("native two-host evidence directory is a symlink")
        ned_bytes = _owned_bytes(
            location / model.ned_path, case.get("nativeNedSha256"), MAX_BYTES)
        if ned_bytes != reference_ned:
            raise ValueError("native two-host generated NED differs from source")
        ini_bytes = _owned_bytes(
            location / "omnetpp.ini", case.get("nativeIniSha256"), MAX_BYTES)
        if ini_bytes != native_two_host_capture_ini(
                model.ini_source, guarded=guarded,
                requested_collision=requested_collision).encode("utf-8"):
            raise ValueError("native two-host INI differs from source-owned research settings")
        _owned_bytes(
            location / "run.log", case.get("originalRunLogSha256"), LOG_LIMIT)
        _owned_bytes(
            libraries[0], case.get("nativeObserverLibrarySha256"), 64 * 1024 * 1024)
        sca_files = list((location / "results").glob("*.sca"))
        if len(sca_files) != 1:
            raise ValueError("ambiguous original two-host native scalar archive")
        sca_bytes = _owned_bytes(
            sca_files[0], case.get("originalScaSha256"), MAX_SCALAR_BYTES)
        scalars = parse_two_host_native_scalars(
            sca_bytes, network=model.network_type.rsplit(".", 1)[-1])
        if scalars != case.get("nativeHostScalars"):
            raise ValueError("cached native two-host IPv4 observation changed")
        raw_record = case.get("nativePcapByInterface")
        if not isinstance(raw_record, dict) or set(raw_record) != set(PCAP_NAMES):
            raise ValueError("missing native three-interface DHCP PCAP record")
        pcaps = {}
        for host in PCAP_NAMES:
            info = raw_record[host]
            relative = "results/dhcp-" + host + ".pcap"
            if not isinstance(info, dict) or info.get("relativePath") != relative:
                raise ValueError("unapproved native DHCP PCAP source location")
            pcap_bytes = _owned_bytes(
                location / relative, info.get("originalPcapSha256"), MAX_BYTES)
            parsed = inspect_ethernet_dhcp_pcap(pcap_bytes)
            if parsed != info.get("observations") or not parsed["captureComplete"]:
                raise ValueError("redecoded native DHCP original bytes disagree with report")
            pcaps[host] = parsed
        originals[key] = (pcaps, scalars)
    upstream, guarded = originals["upstream"], originals["guarded"]
    recomputed = verify_native_dhcp_two_physical_hosts(
        upstream[0]["server"], guarded[0]["server"],
        upstream[0]["client"], guarded[0]["client"],
        upstream[0]["challenger"], guarded[0]["challenger"],
        upstream[1], guarded[1],
    )
    if (recomputed != report.get("verified")
            or recomputed.get("productDhcpBindingAuthorized") is not False
            or recomputed.get("upstreamSecondHostIpv4") != "192.0.2.100"
            or recomputed.get("guardedSecondHostUnassigned") is not True):
        raise ValueError("independent two-host raw replay contradicted asserted proof")
    legitimate_upstream, legitimate_guard = (
        originals["upstreamLegitimate"], originals["guardedLegitimate"])
    legit_recomputed = verify_native_dhcp_second_free_lease(
        legitimate_upstream[0]["server"], legitimate_guard[0]["server"],
        legitimate_upstream[0]["client"], legitimate_guard[0]["client"],
        legitimate_upstream[0]["challenger"], legitimate_guard[0]["challenger"],
        legitimate_upstream[1], legitimate_guard[1],
    )
    if (legit_recomputed != report.get("legitimateVerified")
            or legit_recomputed.get("guardedSecondIpv4") != "192.0.2.101"
            or legit_recomputed.get("nonConflictingSecondClientBlocked") is not False):
        raise ValueError("independent native free-lease replay contradicted original PCAP/SCA")
    return {
        "status": "RAW_TWO_NATIVE_DHCP_HOSTS_REPLAY_VERIFIED",
        "sourceCommit": expected_commit,
        "engineIdentitySha256": expected_engine_identity,
        "originalPhysicalHostPcapFilesReparsed": 12,
        "originalNativeInterfaceScalarFilesReparsed": 4,
        "rawNativeNedAndIniFilesRechecked": 8,
        "compiledNativeLibraryShaRechecked": True,
        "upstreamTwoIndependentHostsShareIpv4": "192.0.2.100",
        "guardedChallengerUnassigned": True,
        "guardedNormalSecondHostIpv4": "192.0.2.101",
        "guardedNonConflictingClientAccepted": True,
        "productBindingAuthorized": False,
    }


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--evidence-root", type=Path, required=True)
    arg.add_argument("--engine-root", type=Path, required=True)
    arg.add_argument("--expected-commit", required=True)
    arg.add_argument("--inventory", type=Path,
                     default=ROOT / "capabilities/inet-4.7.0.json")
    args = arg.parse_args()
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    identity = engine_identity(args.engine_root.resolve(), inventory)
    result = replay_two_host_raw_evidence(
        args.evidence_root, inventory,
        expected_commit=args.expected_commit, expected_engine_identity=identity,
    )
    (args.evidence_root / "independent-replay.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
