#!/usr/bin/env python3
"""Independent pinned native Eth1G delay control; no product override admission.

The unchanged v3 product compiles Eth1G without overrides. A *research-only*
NED intervention sets 5ms on one physical Ethernet link in the second run.
Real UDP receiver scalars and both actual cDatarateChannel directions are
required. This suite is never a substitute for authored-product execution.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.run_v3_gate_vector_runtime import engine_identity  # noqa: E402
from tools.run_v3_eth_delay_native import (  # noqa: E402
    build_native_probe, digest, run_eth_delay_case,
)
from tools.typed_v3_infrastructure_fixture import (  # noqa: E402
    infrastructure_document, infrastructure_expectations,
)
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.verified_native_eth_delay import (  # noqa: E402
    ETH1G_NEEDLE, ETH1G_CONTROL, MODES, replay_native_eth_delay_evidence,
    verify_native_eth_delay_pair,
)

CHANNEL = "inet.node.ethernet.Eth1G"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path,
                        default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=55)
    args = parser.parse_args()
    if not 10 <= args.timeout <= 90:
        parser.error("--timeout must be between 10 and 90 seconds")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    engine_root = args.engine_root.resolve()
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    identity = engine_identity(engine_root, inventory)
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=5,
    ).strip()
    if (not re.fullmatch(r"[a-f0-9]{40}", commit)
            or subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=ROOT, text=True, timeout=5,
            ).strip()):
        raise RuntimeError("native Eth1G research must use clean source HEAD")

    source = infrastructure_document(ssid_mismatch=False)
    if (len(source["relations"]) != 1
            or source["relations"][0]["id"] != "ap-to-wired"
            or source["relations"][0]["properties"]["channelType"]
               != "inet.node.ethernet.Eth100M"
            or source["relations"][0]["properties"].get("channelParameters") != {}):
        raise RuntimeError("native Eth1G research source topology is not pinned")
    source["relations"][0]["properties"]["channelType"] = CHANNEL
    baseline = compile_document(validate_document(source, inventory), inventory)
    if (baseline.status != "GENERATED_NOT_RUN"
            or baseline.ned_source.count(ETH1G_NEEDLE) != 1
            or ETH1G_CONTROL in baseline.ned_source):
        raise RuntimeError("product baseline cannot compile the exact native Eth1G link")

    observer = build_native_probe(engine_root, output, args.timeout + 50)
    cases = [
        run_eth_delay_case(
            engine_root, output, observer, source, inventory,
            mode, args.timeout, channel_type="Eth1G",
        )
        for mode in MODES
    ]
    if (len({item["networkType"] for item in cases}) != 1
            or cases[0]["sourceNedSha256"] == cases[1]["sourceNedSha256"]
            or cases[0]["sourceIniSha256"] != cases[1]["sourceIniSha256"]):
        raise RuntimeError("Eth1G native cases differ beyond the controlled delay")
    verified = verify_native_eth_delay_pair(
        *(item["observed"] for item in cases), channel_type="Eth1G",
    )

    # The research-only NED intervention does not grant product support by
    # itself. A separate editable, typed v3 source must pass the *actual*
    # application compiler, run real INET UDP and independently replay its
    # raw scenario manifest, all on the exact same clean source commit.
    product = deepcopy(source)
    product["relations"][0]["properties"]["channelParameters"] = {
        "delay": {"type": "duration", "value": "5ms"},
    }
    product_generated = compile_document(
        validate_document(product, inventory), inventory,
    )
    if (product_generated.status != "GENERATED_NOT_RUN"
            or product_generated.ned_source.count(ETH1G_CONTROL) != 1
            or product_generated.ned_source.count(ETH1G_NEEDLE) != 0
            or product_generated.network_type == baseline.network_type):
        raise RuntimeError("authored v3 Eth1G.delay did not compile the exact 5ms channel")
    product_proof = _verified_case(
        "product-authored-eth1g-delay-5ms",
        product, infrastructure_expectations(),
        output=output, engine_root=engine_root,
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
    )
    replay = product_proof.get("independentReplay")
    if (product_proof.get("status") != "CUSTOM_ASSERTIONS_PASSED"
            or product_proof.get("commitSha") != commit
            or product_proof.get("workingTreeClean") is not True
            or not isinstance(replay, dict)
            or replay.get("verified") is not True
            or replay.get("commitSha") != commit):
        raise RuntimeError("product-authored Eth1G.delay lacks same-commit real UDP/replay proof")

    report = {
        "schemaVersion": 1,
        "suite": "native-ethernet-channel-delay-control",
        "channelType": "Eth1G",
        "status": "PASS",
        "sourceCommit": commit,
        "omnetppVersion": "6.4.0",
        "inetVersion": "4.7.0",
        "engineIdentitySha256": identity,
        "observerSourceSha256": digest(
            ROOT / "sim/observers/cpp/EthernetChannelDelayProbe.cc"
        ),
        "observerNedSha256": digest(
            ROOT / "sim/observers/EthernetChannelDelayProbe.ned"
        ),
        "verification": verified,
        "cases": cases,
        "productAuthoredNativeIntegration": product_proof,
        "limitations": [
            "Two channel instance measurements are research-only NED controls; the authored 5ms product document is a distinct, same-commit native UDP execution.",
            "Only typed Eth1G.delay is admitted by the adapter; other Eth1G fields remain blocked.",
            "Channel instance parameters plus UDP reception do not prove packet-specific latency.",
            "Offline SHA-bound replay is not a second independent OMNeT++ execution.",
        ],
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    replayed = replay_native_eth_delay_evidence(output)
    if (replayed["verification"] != verified
            or replayed["sourceCommit"] != commit):
        raise RuntimeError("original native Eth1G raw replay disagrees with engine")
    print(json.dumps({
        "status": "PASS",
        "sourceCommit": commit,
        "channelType": "Eth1G",
        "cases": len(cases),
        "verification": verified,
        "productAuthored": "CUSTOM_ASSERTIONS_PASSED",
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
