#!/usr/bin/env python3
"""Real pinned INET WLAN infrastructure AP->Ethernet delivery falsification.

The matched and mismatched SSID cases are identical apart from a station
SSID filter, source-document ID and expected packet count. Observations
come exclusively from the actual pinned OMNeT++/INET runner and raw replay.

This is NOT direct association-handshake evidence or a product SSID fact.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from sim.evidence_io import read_bounded_regular_bytes  # noqa: E402
from sim.observed_timeline import MAX_TIMELINE_VECTOR_BYTES  # noqa: E402
from sim.verified_wifi_agent_trace import verify_wifi_agent_trace  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_infrastructure_fixture import (  # noqa: E402
    infrastructure_document, infrastructure_expectations,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=55)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))

    results = []
    for label, mismatched in (
        ("infrastructure-ssid-matched-udp-positive", False),
        ("infrastructure-ssid-mismatched-udp-negative", True),
    ):
        source = infrastructure_document(ssid_mismatch=mismatched)
        document = validate_document(source, inventory)
        model = compile_document(document, inventory)
        ap_name, sta_name, wired_name = (
            model.module_names[key] for key in ("access-point", "host-a", "host-b")
        )
        cable = document["relations"]
        if (model.status != "GENERATED_NOT_RUN"
                or len(cable) != 1
                or cable[0]["id"] != "ap-to-wired"
                or model.ned_source.count("AccessPoint") != 2
                or model.ned_source.count("WirelessHost") != 2
                or "radioMedium: Ieee80211ScalarRadioMedium" not in model.ned_source
                or "Eth100M" not in model.ned_source
                or f"{ap_name}.ethg[0]" not in model.ned_source
                or f"{wired_name}.ethg[0]" not in model.ned_source
                or f"{sta_name}.ethg[" in model.ned_source
                or "Ieee80211MgmtAp" not in model.ini_source
                or "Ieee80211MgmtSta" not in model.ini_source
                or "Ieee80211AgentSta" not in model.ini_source
                or "defaultSsid" not in model.ini_source):
            raise RuntimeError(label + ": NED model lacks exact AP bridge and SSID inputs")
        result = _verified_case(
            label, document, infrastructure_expectations(ssid_mismatch=mismatched),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        # The runner has now checked the exact engine binary, all raw SHA256
        # and a separate verifier replay of this same run. Inspect *only*
        # the bound native vector bytes and refuse made-up command sequences,
        # missing samples, spoofed module names, or a stale file hash.
        manifests = list((output / label).glob("scenario-*/manifest.json"))
        if len(manifests) != 1:
            raise RuntimeError(label + ": no unique original engine manifest")
        manifest_path = manifests[0]
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        vector_path = manifest_path.parent / "results" / "General-#0.vec"
        vector_rel = "results/General-#0.vec"
        vector_raw = read_bounded_regular_bytes(vector_path, MAX_TIMELINE_VECTOR_BYTES)
        vector_digest = hashlib.sha256(vector_raw).hexdigest()
        if (vector_digest != manifest.get("rawFilesSha256", {}).get(vector_rel)
                or vector_digest != result["rawFilesSha256"].get(vector_rel)
                or result["commitSha"] != manifest.get("commitSha")):
            raise RuntimeError(label + ": native agent vector SHA/commit differs from raw replay")
        trace = verify_wifi_agent_trace(
            vector_raw,
            # OMNeT's NED compiler uses a package-qualified network type,
            # while native .vec module paths begin at the NED instance name.
            # Do not let the package qualifier masquerade as an INET module.
            engine_module=f"{model.network_type.rsplit('.', 1)[-1]}.{sta_name}.wlan[0].agent",
            ssid_mismatch=mismatched,
            app_start_seconds="5",
        )
        result["wifiAgentVectorProof"] = dict(trace, sourceRawVecSha256=vector_digest)
        results.append(result)
        print(json.dumps({"id": label, "status": result["status"],
                          "commitSha": result["commitSha"]}, sort_keys=True), flush=True)

    if len({r["commitSha"] for r in results}) != 1 or len({r["seed"] for r in results}) != 1:
        raise RuntimeError("infrastructure SSID controls differ in source revision or seed")
    if not all(r["workingTreeClean"] for r in results):
        raise RuntimeError("infrastructure evidence used an unclean checkout")
    report = {
        "schemaVersion": 1,
        "suite": "v3-inet-infrastructure-ssid-dependent-udp",
        "status": "PASS", "cases": len(results),
        "commitSha": results[0]["commitSha"],
        "claim": "native INET AP->Ethernet UDP delivery plus independent SHA-pinned raw agent E/T/V scan/authenticate/associate ordering and wrong-SSID scan-only control; no 802.11 frame-byte proof",
        "results": results,
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "cases": report["cases"],
                      "commitSha": report["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
