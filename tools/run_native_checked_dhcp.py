#!/usr/bin/env python3
"""Execute an actual checked DHCP server in pinned OMNeT++/INET.

A genuine compiled C++ CheckedDhcpServer, not Python lease simulation,
is exercised over actual EthernetSwitch links with two independent
StandardHost NICs and real DHCP packet exchanges. Compare SIX native
cases in three pairs: occupied-address collision, two legitimate clients,
and reclaiming an expired one-slot lease. Each pair reuses the same
source-owned graph, checked versus original upstream INET server, full
native PCAP bytes and actual IPv4 interface table scalars.

This is a user-invokable native engine executable experiment; it does not
register executable v3 DHCP facts or claim all RFC 2131 semantics.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.verified_native_dhcp_expiry import (  # noqa: E402
    verify_native_dhcp_expired_lease_reclamation,
)
from sim.verified_native_dhcp_two_hosts import (  # noqa: E402
    verify_native_dhcp_two_physical_hosts,
    verify_native_dhcp_second_free_lease,
)
from tools.run_native_dhcp_address_probe import build_probe, digest  # noqa: E402
from tools.run_native_dhcp_expiry_probe import run_case as expired_case  # noqa: E402
from tools.run_native_dhcp_two_host_probe import _case as two_host_case  # noqa: E402
from tools.run_v3_gate_vector_runtime import engine_identity  # noqa: E402

CPP = ROOT / "sim/observers/cpp/CheckedDhcpServer.cc"
NED = ROOT / "sim/observers/CheckedDhcpServer.ned"
SERVER_TYPE = "sim.observers.CheckedDhcpServer"
MAX_TIMEOUT = 90


def _capture(case: dict[str, Any], host: str) -> dict[str, Any]:
    return case["nativePcapByInterface"][host]["observations"]


def _validate_pair(
    before: dict[str, Any], corrected: dict[str, Any], *,
    case_title: str,
) -> None:
    for key in ("sourceDocumentSha256", "nativeNedSha256",
                "nativeObserverLibrarySha256", "network",
                "firstHostModule", "secondHostModule",
                "physicalSwitchModule"):
        if before[key] != corrected[key]:
            raise RuntimeError(case_title + ": native source topology/library changed: " + key)
    if before["nativeIniSha256"] == corrected["nativeIniSha256"]:
        raise RuntimeError(case_title + ": checked server was not selected in native INI")
    if set(before["nativePcapByInterface"]) != {"server", "client", "challenger"}:
        raise RuntimeError(case_title + ": no three actual original PCAP capture interfaces")
    if set(corrected["nativePcapByInterface"]) != {"server", "client", "challenger"}:
        raise RuntimeError(case_title + ": no three actual checked PCAP capture interfaces")


def _prove(
    before: dict[str, Any], checked: dict[str, Any], *, category: str,
) -> dict[str, Any]:
    packets = (
        _capture(before, "server"), _capture(checked, "server"),
        _capture(before, "client"), _capture(checked, "client"),
        _capture(before, "challenger"), _capture(checked, "challenger"),
        before["nativeHostScalars"], checked["nativeHostScalars"],
    )
    if category == "collision":
        proof = verify_native_dhcp_two_physical_hosts(*packets)
        if (proof["upstreamSecondHostIpv4"] != "192.0.2.100"
                or proof["guardedSecondHostUnassigned"] is not True):
            raise RuntimeError("checked server failed to reject occupied .100 address")
    elif category == "legitimate":
        proof = verify_native_dhcp_second_free_lease(*packets)
        if (proof["upstreamSecondIpv4"] != "192.0.2.101"
                or proof["guardedSecondIpv4"] != "192.0.2.101"):
            raise RuntimeError("checked server blocked legitimate free .101 address")
    elif category == "expired":
        proof = verify_native_dhcp_expired_lease_reclamation(*packets)
        if (proof["upstreamNextHostIpv4"] != "UNASSIGNED"
                or proof["researchNextHostIpv4"] != "192.0.2.100"):
            raise RuntimeError("checked server did not reclaim expired one-slot address")
    else:
        raise RuntimeError("unknown checked native DHCP category")
    if (proof.get("productBindingAuthorized") is not False
            and proof.get("productDhcpBindingAuthorized") is not False):
        raise RuntimeError("checked DHCP proof illegitimately enabled product adapter")
    return proof


def _source_owned_case_root(output: Path, name: str) -> Path:
    """Each imported native runner resolves its OWN case-root/ned path.

    The compiled C++ library is common, but NED import paths are resolved
    per scenario and must exist there. Copy the exact already-built
    source-owned NED files; never rely on missing paths or ambient NEDPATH.
    """
    base = output / name
    if base.exists():
        raise ValueError("checked DHCP native case output already exists")
    shutil.copytree(output / "ned", base / "ned")
    return base


def run_checked_dhcp(engine_root: Path, output: Path, *,
                     timeout: int = 55) -> dict[str, Any]:
    if type(timeout) is not int or not 10 <= timeout <= MAX_TIMEOUT:
        raise ValueError("checked DHCP native timeout must be 10–90 seconds")
    output = output.resolve()
    engine_root = engine_root.resolve()
    output.mkdir(parents=True, exist_ok=False)
    inventory = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
    identity = engine_identity(engine_root, inventory)
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=5).strip()
    if (re.fullmatch(r"[a-f0-9]{40}", commit) is None
            or subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=ROOT,
                text=True, timeout=5).strip()):
        raise RuntimeError("checked native DHCP requires exact clean source HEAD")
    library = build_probe(engine_root, output, timeout + 70)
    variants = [
        ("collision", True),
        ("legitimate", False),
    ]
    cases: dict[str, dict[str, Any]] = {}
    verified: dict[str, dict[str, Any]] = {}
    for category, collision in variants:
        before = two_host_case(
            engine_root, _source_owned_case_root(
                output, "checked-" + category + "-upstream"),
            inventory, library, guarded=False, requested_collision=collision,
            timeout=timeout)
        checked = two_host_case(
            engine_root, _source_owned_case_root(
                output, "checked-" + category + "-safe"),
            inventory, library, guarded=False, requested_collision=collision,
            server_override=SERVER_TYPE, timeout=timeout)
        _validate_pair(before, checked, case_title=category)
        verified[category] = _prove(before, checked, category=category)
        cases[category] = {"upstream": before, "checked": checked}

    expired_before = expired_case(
        engine_root, _source_owned_case_root(
            output, "checked-expired-upstream"), inventory, library,
        reclaim=False, timeout=timeout)
    expired_checked = expired_case(
        engine_root, _source_owned_case_root(
            output, "checked-expired-safe"), inventory, library,
        reclaim=False, server_override=SERVER_TYPE, timeout=timeout)
    _validate_pair(expired_before, expired_checked, case_title="expired")
    verified["expired"] = _prove(
        expired_before, expired_checked, category="expired")
    cases["expired"] = {"upstream": expired_before, "checked": expired_checked}
    if not all(item.get("status", "").endswith("VERIFIED")
               for item in verified.values()):
        raise RuntimeError("incomplete checked DHCP native proof statuses")
    result = {
        "schemaVersion": 1,
        "suite": "native-inet-executable-checked-dhcp-server",
        "status": "PASS",
        "sourceCommit": commit,
        "engineIdentitySha256": identity,
        "checkedServerCppSha256": digest(CPP),
        "checkedServerNedSha256": digest(NED),
        "nativeCompiledDhcpLibrarySha256": digest(library),
        "cases": cases,
        "verified": verified,
        "results": {
            "collisionSecondHostIpv4": "UNASSIGNED",
            "legitimateSecondHostIpv4": "192.0.2.101",
            "reusedExpiredIpv4": "192.0.2.100",
            "nativeScenariosExecuted": 6,
            "originalPhysicalHostPcapFiles": 18,
            "actualOriginalNativeHostScalarFiles": 6,
            "productionDhcpFullyCertified": False,
            "typedV3DhcpProductBindingAuthorized": False,
        },
        "typedV3DhcpProductBinding": "NOT_SEMANTICALLY_BOUND",
    }
    (output / "suite-report.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "PASS", "sourceCommit": commit,
        **result["results"],
    }, sort_keys=True), flush=True)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=55)
    args = parser.parse_args()
    run_checked_dhcp(args.engine_root, args.output, timeout=args.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
