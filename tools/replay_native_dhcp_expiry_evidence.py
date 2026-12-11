#!/usr/bin/env python3
"""Independent raw replay for the pinned native one-IP expired DHCP lease.

Reconstruct source NED/INI, independently re-open ORIGINAL compiled observer
and server/client original PCAP and native IPv4InterfaceData scalar files,
verify recorded SHAs, re-decode original packets and recompute the native
two-host lease-expiration contradiction. No stored PASS string is trusted.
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
    MAX_SCALAR_BYTES, parse_expiry_native_scalars,
    verify_native_dhcp_expired_lease_reclamation,
)
from tools.replay_native_dhcp_two_host_evidence import (  # noqa: E402
    _load_report, _owned_bytes,
)
from tools.run_native_dhcp_expiry_probe import (  # noqa: E402
    CASES, LOG_LIMIT, OWNER_CPP, OWNER_NED, SERVER_CPP, SERVER_NED,
    PROBE_CPP, PROBE_NED, _check_fixture, expiry_capture_ini,
    expiry_source_ned,
)
from tools.run_v3_gate_vector_runtime import engine_identity  # noqa: E402
from tools.typed_v3_dhcp_expiry_fixture import native_dhcp_expiry_document  # noqa: E402

_COMMIT = re.compile(r"[a-f0-9]{40}\Z")
_SHA = re.compile(r"[a-f0-9]{64}\Z")
ENGINE_KEYS = {"inetLibrary", "oppRun", "oppEnv", "activateScript"}
SOURCE_KEYS = {
    "researchOwnerCppSha256": OWNER_CPP,
    "researchOwnerNedSha256": OWNER_NED,
    "researchServerCppSha256": SERVER_CPP,
    "researchServerNedSha256": SERVER_NED,
    "researchProbeCppSha256": PROBE_CPP,
    "researchProbeNedSha256": PROBE_NED,
}


def replay_expired_native_lease(
    evidence_root: Path, inventory: dict, *,
    expected_commit: str, expected_engine_identity: dict[str, str],
) -> dict[str, Any]:
    if (type(expected_commit) is not str
            or _COMMIT.fullmatch(expected_commit) is None
            or type(expected_engine_identity) is not dict
            or set(expected_engine_identity) != ENGINE_KEYS
            or any(type(v) is not str or _SHA.fullmatch(v) is None
                   for v in expected_engine_identity.values())):
        raise ValueError("native expiry replay requires pinned source/four engine identities")
    root = evidence_root.resolve()
    report = _load_report(root)
    if (report.get("schemaVersion") != 1
            or report.get("suite") != "research-only-two-inet-hosts-one-slot-lease-expiry"
            or report.get("status") != "PASS"
            or report.get("sourceCommit") != expected_commit
            or report.get("engineIdentitySha256") != expected_engine_identity
            or report.get("typedV3DhcpProductBinding") != "NOT_SEMANTICALLY_BOUND"):
        raise ValueError("expired-lease native report has incorrect source/engine/status")
    for field, source in SOURCE_KEYS.items():
        raw = read_bounded_regular_bytes(source, 2 * 1024 * 1024)
        if report.get(field) != hashlib.sha256(raw).hexdigest():
            raise ValueError("expired-lease source observer hash mismatch: " + field)
    doc = validate_document(native_dhcp_expiry_document(), inventory)
    model = compile_document(doc, inventory)
    _check_fixture(doc, model)
    expected_source_sha = hashlib.sha256(
        json.dumps(doc, sort_keys=True).encode()).hexdigest()
    expected_ned = expiry_source_ned(model.ned_source).encode("utf-8")
    libraries = list((root / "compiled-library").rglob("libSimDhcpIpv4Probe.so"))
    if len(libraries) != 1:
        raise ValueError("missing or ambiguous pinned original compiled DHCP library")
    observed = {}
    for key, reclaim, label in (
        ("upstream", False, CASES[0]),
        ("guarded", True, CASES[1]),
    ):
        case = report.get(key)
        if (not isinstance(case, dict) or case.get("scenario") != label
                or case.get("leaseReclamationEnabled") is not reclaim
                or case.get("sourceDocumentSha256") != expected_source_sha
                or case.get("network") != model.network_type
                or case.get("firstHostModule") != "client"
                or case.get("secondHostModule") != "challenger"
                or case.get("physicalSwitchModule") != "switch"):
            raise ValueError("expired native lease source topology/report mismatch")
        location = root / label
        if location.is_symlink() or (location / "results").is_symlink():
            raise ValueError("native expiry evidence cannot be a symlink")
        ned = _owned_bytes(
            location / model.ned_path, case.get("nativeNedSha256"), MAX_BYTES)
        if ned != expected_ned:
            raise ValueError("expired-lease original NED differs from pinned source")
        ini = _owned_bytes(
            location / "omnetpp.ini", case.get("nativeIniSha256"), MAX_BYTES)
        if ini != expiry_capture_ini(
                model.ini_source, reclaim=reclaim).encode("utf-8"):
            raise ValueError("expired-lease original INI differs from source control")
        _owned_bytes(
            location / "run.log", case.get("originalRunLogSha256"), LOG_LIMIT)
        _owned_bytes(
            libraries[0], case.get("nativeObserverLibrarySha256"), 64 * 1024 * 1024)
        sca_files = list((location / "results").glob("*.sca"))
        if len(sca_files) != 1:
            raise ValueError("missing original expiry native host IPv4 .sca")
        scalar_bytes = _owned_bytes(
            sca_files[0], case.get("originalScaSha256"), MAX_SCALAR_BYTES)
        ipv4 = parse_expiry_native_scalars(
            scalar_bytes, network=model.network_type.rsplit(".", 1)[-1])
        if ipv4 != case.get("nativeHostScalars"):
            raise ValueError("cached expired native lease host-state evidence manipulated")
        pcaps = case.get("nativePcapByInterface")
        if type(pcaps) is not dict or set(pcaps) != {"server", "client", "challenger"}:
            raise ValueError("native expiry missing three real physical PCAP recorders")
        redecoded = {}
        for host in ("server", "client", "challenger"):
            info = pcaps[host]
            relative = "results/dhcp-" + host + ".pcap"
            if type(info) is not dict or info.get("relativePath") != relative:
                raise ValueError("native expiry PCAP source location manipulated")
            raw = _owned_bytes(
                location / relative, info.get("originalPcapSha256"), MAX_BYTES)
            parsed = inspect_ethernet_dhcp_pcap(raw)
            if parsed != info.get("observations") or not parsed.get("captureComplete"):
                raise ValueError("native expiry original packet bytes changed after capture")
            redecoded[host] = parsed
        observed[key] = (redecoded, ipv4)
    a, b = observed["upstream"], observed["guarded"]
    recomputed = verify_native_dhcp_expired_lease_reclamation(
        a[0]["server"], b[0]["server"],
        a[0]["client"], b[0]["client"],
        a[0]["challenger"], b[0]["challenger"],
        a[1], b[1],
    )
    if recomputed != report.get("verified"):
        raise ValueError("native expiry raw replay contradicted stored lease outcome")
    if (recomputed.get("upstreamNextHostIpv4") != "UNASSIGNED"
            or recomputed.get("researchNextHostIpv4") != "192.0.2.100"
            or recomputed.get("productBindingAuthorized") is not False):
        raise ValueError("native expiry source-to-wire result is not the fixed negative")
    return {
        "status": "RAW_NATIVE_DHCP_ONE_SLOT_EXPIRY_REPLAY_VERIFIED",
        "sourceCommit": expected_commit,
        "engineIdentitySha256": expected_engine_identity,
        "originalPhysicalHostPcapFilesReparsed": 6,
        "originalNativeInterfaceScalarFilesReparsed": 2,
        "originalNedIniFilesRechecked": 4,
        "compiledNativeLibraryShaRechecked": True,
        "normalClientRenewalT1T2Proven": False,
        "upstreamExpiredSlotNotReallocated": True,
        "researchExpiredSlotReallocated": True,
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
    outcome = replay_expired_native_lease(
        args.evidence_root, inventory,
        expected_commit=args.expected_commit, expected_engine_identity=identity,
    )
    (args.evidence_root / "independent-replay.json").write_text(
        json.dumps(outcome, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(outcome, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
