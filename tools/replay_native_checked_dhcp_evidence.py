#!/usr/bin/env python3
"""Independent offline replay of six REAL native CheckedDhcpServer runs.

This reopens every source-created NED/INI, original PCAP, real interface
table scalar file, run log and compiled library; validates SHA-256 and the
source-owned INI server class; THEN derives the collision, safe allocation
and expired-lease behavior from original bytes. Cached decode, PASS flags
and claims in suite-report.json cannot replace original engine evidence.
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
from sim.verified_native_dhcp_expiry import (  # noqa: E402
    MAX_SCALAR_BYTES as EXPIRY_SCA_MAX, parse_expiry_native_scalars,
)
from sim.verified_native_dhcp_two_hosts import (  # noqa: E402
    MAX_SCALAR_BYTES as TWO_HOST_SCA_MAX, parse_two_host_native_scalars,
)
from tools.replay_native_dhcp_two_host_evidence import (  # noqa: E402
    _owned_bytes, _load_report,
)
from tools.run_native_checked_dhcp import (  # noqa: E402
    SERVER_TYPE, CPP, NED, _prove, _validate_pair,
)
from tools.run_native_dhcp_expiry_probe import (  # noqa: E402
    LOG_LIMIT, expiry_source_ned, expiry_capture_ini,
)
from tools.run_native_dhcp_two_host_probe import (  # noqa: E402
    augment_two_host_native_ned, native_two_host_capture_ini,
)
from tools.run_v3_gate_vector_runtime import engine_identity  # noqa: E402
from tools.typed_v3_dhcp_expiry_fixture import native_dhcp_expiry_document  # noqa: E402
from tools.typed_v3_dhcp_two_host_fixture import native_two_host_dhcp_document  # noqa: E402

_CASES = {"collision", "legitimate", "expired"}
_ALLOWED_TYPES = {"upstream", "checked"}
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_EXPECTED_ENGINE_PARTS = {"inetLibrary", "oppRun", "oppEnv", "activateScript"}
_HOSTS = ("server", "client", "challenger")


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _same_ini(source: str, *, checked: bool) -> bytes:
    if checked:
        exact = '*.server.app[0].typename = "DhcpServer"'
        if source.count(exact) != 1:
            raise ValueError("checked INI cannot replace nonupstream DHCP server")
        source = source.replace(
            exact, '*.server.app[0].typename = "' + SERVER_TYPE + '"')
    return source.encode("utf-8")


def replay_checked_native_evidence(
    evidence_root: Path, inventory: dict, *,
    expected_commit: str, expected_engine_identity: dict[str, str],
) -> dict[str, Any]:
    if (type(expected_commit) is not str
            or _COMMIT.fullmatch(expected_commit) is None
            or type(expected_engine_identity) is not dict
            or set(expected_engine_identity) != _EXPECTED_ENGINE_PARTS
            or any(type(v) is not str or _SHA.fullmatch(v) is None
                   for v in expected_engine_identity.values())):
        raise ValueError("checked native DHCP requires exact source/four pinned engine identities")
    root = evidence_root.resolve()
    report = _load_report(root)
    if (report.get("schemaVersion") != 1
            or report.get("suite") != "native-inet-executable-checked-dhcp-server"
            or report.get("status") != "PASS"
            or report.get("sourceCommit") != expected_commit
            or report.get("engineIdentitySha256") != expected_engine_identity
            or report.get("typedV3DhcpProductBinding") != "NOT_SEMANTICALLY_BOUND"
            or type(report.get("cases")) is not dict
            or set(report["cases"]) != _CASES
            or type(report.get("verified")) is not dict
            or set(report["verified"]) != _CASES):
        raise ValueError("checked native DHCP source/engine/report identity mismatch")
    for field, path in (("checkedServerCppSha256", CPP),
                        ("checkedServerNedSha256", NED)):
        raw = read_bounded_regular_bytes(path, 2 * 1024 * 1024)
        if _hash(raw) != report.get(field):
            raise ValueError("checked native DHCP source C++/NED SHA changed")
    native_libraries = list((root / "compiled-library").rglob(
        "libSimDhcpIpv4Probe.so"))
    if len(native_libraries) != 1:
        raise ValueError("checked native DHCP compiled original library is missing/ambiguous")
    _owned_bytes(native_libraries[0],
                 report.get("nativeCompiledDhcpLibrarySha256"), 64 * 1024 * 1024)
    if native_libraries[0].is_symlink():
        raise ValueError("compiled library cannot be a symlink")
    replayed: dict[str, dict[str, Any]] = {}
    proofs: dict[str, dict[str, Any]] = {}
    for category in ("collision", "legitimate", "expired"):
        scenario = report["cases"][category]
        if type(scenario) is not dict or set(scenario) != _ALLOWED_TYPES:
            raise ValueError("checked native DHCP case is missing original/control")
        doc = validate_document(
            native_dhcp_expiry_document() if category == "expired"
            else native_two_host_dhcp_document(), inventory)
        model = compile_document(doc, inventory)
        ned = (expiry_source_ned(model.ned_source) if category == "expired"
               else augment_two_host_native_ned(model.ned_source)).encode()
        reference_source_sha = _hash(json.dumps(doc, sort_keys=True).encode())
        parsed_cases: dict[str, Any] = {}
        for variant in ("upstream", "checked"):
            item = scenario[variant]
            checked = variant == "checked"
            source_ini = (
                expiry_capture_ini(model.ini_source, reclaim=False)
                if category == "expired"
                else native_two_host_capture_ini(
                    model.ini_source, guarded=False,
                    requested_collision=category == "collision"))
            expected_ini = _same_ini(source_ini, checked=checked)
            subdirectory = (("checked-" + category + "-" +
                             ("safe" if checked else "upstream")))
            case_label = ("upstream-expired" if category == "expired"
                          else "upstream-" + ("server" if category == "collision"
                                              else "legitimate"))
            folder = root / subdirectory / case_label
            if (folder.is_symlink() or (folder / "results").is_symlink()
                    or type(item) is not dict
                    or item.get("scenario") != case_label
                    or item.get("sourceDocumentSha256") != reference_source_sha
                    or item.get("network") != model.network_type
                    or item.get("nativeObserverLibrarySha256") !=
                       report["nativeCompiledDhcpLibrarySha256"]):
                raise ValueError("checked native DHCP original/control source metadata differ")
            if category != "expired":
                expected_intent = ("CLAIM_OCCUPIED_OPTION_50" if category == "collision"
                                   else "REQUEST_NEXT_FREE_ADDRESS")
                if item.get("challengerIntent") != expected_intent:
                    raise ValueError("checked DHCP native challenger intent altered")
            else:
                if item.get("leaseReclamationEnabled") is not False:
                    raise ValueError("checked expiry research variant must be original/checked")
            original_ned = _owned_bytes(
                folder / model.ned_path, item.get("nativeNedSha256"), MAX_BYTES)
            original_ini = _owned_bytes(
                folder / "omnetpp.ini", item.get("nativeIniSha256"), MAX_BYTES)
            if original_ned != ned or original_ini != expected_ini:
                raise ValueError("checked DHCP native NED/INI differs from exact source")
            _owned_bytes(folder / "run.log",
                         item.get("originalRunLogSha256"), LOG_LIMIT)
            scalar_files = list((folder / "results").glob("*.sca"))
            if len(scalar_files) != 1:
                raise ValueError("checked DHCP native original IPv4 SCA missing")
            original_scalars = _owned_bytes(
                scalar_files[0], item.get("originalScaSha256"),
                EXPIRY_SCA_MAX if category == "expired" else TWO_HOST_SCA_MAX)
            network = model.network_type.rsplit(".", 1)[-1]
            scalar_values = (
                parse_expiry_native_scalars(original_scalars, network=network)
                if category == "expired"
                else parse_two_host_native_scalars(original_scalars, network=network))
            if scalar_values != item.get("nativeHostScalars"):
                raise ValueError("checked native DHCP cached IPv4 state differs from SCA bytes")
            by_host = item.get("nativePcapByInterface")
            if type(by_host) is not dict or set(by_host) != set(_HOSTS):
                raise ValueError("checked native DHCP original capture list missing")
            parsed_pcaps = {}
            for host in _HOSTS:
                stored = by_host[host]
                path = "results/dhcp-" + host + ".pcap"
                if type(stored) is not dict or stored.get("relativePath") != path:
                    raise ValueError("checked native DHCP PCAP path changed")
                raw = _owned_bytes(
                    folder / path, stored.get("originalPcapSha256"), MAX_BYTES)
                parsed = inspect_ethernet_dhcp_pcap(raw)
                if parsed != stored.get("observations") or not parsed.get("captureComplete"):
                    raise ValueError("checked native DHCP cached PCAP differs from original bytes")
                parsed_pcaps[host] = {
                    "relativePath": path,
                    "originalPcapSha256": _hash(raw),
                    "observations": parsed,
                }
            parsed_cases[variant] = {
                **item, "nativeHostScalars": scalar_values,
                "nativePcapByInterface": parsed_pcaps,
            }
        _validate_pair(parsed_cases["upstream"], parsed_cases["checked"],
                       case_title=category)
        proof = _prove(parsed_cases["upstream"], parsed_cases["checked"],
                       category=category)
        if proof != report["verified"][category]:
            raise ValueError("checked native DHCP raw replay contradicts stored proof")
        proofs[category] = proof
        replayed[category] = parsed_cases

    expected_results = {
        "collisionSecondHostIpv4": "UNASSIGNED",
        "legitimateSecondHostIpv4": "192.0.2.101",
        "reusedExpiredIpv4": "192.0.2.100",
        "nativeScenariosExecuted": 6,
        "originalPhysicalHostPcapFiles": 18,
        "actualOriginalNativeHostScalarFiles": 6,
        "productionDhcpFullyCertified": False,
        "typedV3DhcpProductBindingAuthorized": False,
    }
    if report.get("results") != expected_results:
        raise ValueError("checked native DHCP claimed result summary does not match raw proof")
    return {
        "status": "CHECKED_DHCP_SIX_NATIVE_CASES_RAW_REPLAY_VERIFIED",
        "sourceCommit": expected_commit,
        "originalPhysicalHostPcapFilesReparsed": 18,
        "originalNativeHostScalarFilesReparsed": 6,
        "sourceNedIniFilesRechecked": 12,
        "nativeCheckedServerActuallyExecuted": True,
        "collisionPrevented": True,
        "legitimateSecondClientAccepted": True,
        "expiredLeaseReallocated": True,
        "productBindingAuthorized": False,
    }


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--evidence-root", type=Path, required=True)
    arg.add_argument("--engine-root", type=Path, required=True)
    arg.add_argument("--expected-commit", required=True)
    args = arg.parse_args()
    inventory = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
    identity = engine_identity(args.engine_root.resolve(), inventory)
    output = replay_checked_native_evidence(
        args.evidence_root, inventory,
        expected_commit=args.expected_commit, expected_engine_identity=identity)
    (args.evidence_root / "independent-replay.json").write_text(
        json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(output, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
