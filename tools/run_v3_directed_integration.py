#!/usr/bin/env python3
"""Real pinned INET packet source/sink and directed connection engine proof."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_directed_fixture import (  # noqa: E402
    directed_packet_document, directed_packet_expectations,
    directed_vector_document, directed_vector_expectations,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=40)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))

    reports: list[dict] = []
    for label, slow in (
        ("source-sink-forward-positive", False),
        ("source-sink-slower-control", True),
    ):
        source = directed_packet_document(slow=slow)
        document = validate_document(source, inventory)
        model = compile_document(document, inventory)
        sender = model.module_names["packet-producer"]
        receiver = model.module_names["packet-consumer"]
        if (f"{sender}.out --> {receiver}.in;" not in model.ned_source
                or "ActivePacketSource" not in model.ned_source
                or "PassivePacketSink" not in model.ned_source
                or "packetLength = 100B;" not in model.ned_source):
            raise RuntimeError(label + ": directed scalar NED gates were not emitted")
        report = _verified_case(
            label, document, directed_packet_expectations(slow=slow),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        reports.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    # Reuse the same real engine/rubric/replay pipeline for a second,
    # structurally different module family with explicitly indexed input
    # gates; no Python-produced packet events or guessed NED gates.
    for label, slow in (
        ("dual-source-mux-positive", False),
        ("dual-source-mux-slow-control", True),
    ):
        document = validate_document(directed_vector_document(slow_second=slow), inventory)
        model = compile_document(document, inventory)
        a = model.module_names["producer-a"]
        b = model.module_names["producer-b"]
        mux = model.module_names["packet-mux"]
        consumer = model.module_names["consumer"]
        for marker in (
            f"{a}.out --> {mux}.in[0];",
            f"{b}.out --> {mux}.in[1];",
            f"{mux}.out --> {consumer}.in;",
            "in[2];",
            "PacketMultiplexer",
        ):
            if marker not in model.ned_source:
                raise RuntimeError(label + ": directed indexed INET gate not emitted: " + marker)
        report = _verified_case(
            label, document, directed_vector_expectations(slow_second=slow),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        reports.append(report)
        print(json.dumps({"id": label, "status": report["status"],
                          "commitSha": report["commitSha"]}, sort_keys=True), flush=True)

    if len({r["commitSha"] for r in reports}) != 1 or len({r["seed"] for r in reports}) != 1:
        raise RuntimeError("directed source/negative-control provenance mismatch")
    if not all(r["workingTreeClean"] for r in reports):
        raise RuntimeError("dirty source tree in directed engine evidence")
    result = {
        "schemaVersion": 1, "suite": "v3-native-inet-directed-scalar-gates",
        "status": "PASS", "cases": len(reports),
        "commitSha": reports[0]["commitSha"],
        "scope": "Real scalar source->sink and indexed two-source->PacketMultiplexer.in[0,1]->sink with packet-count positive/slow controls",
        "results": reports,
    }
    (output / "suite-report.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    print(json.dumps({"status": result["status"], "cases": result["cases"],
                      "commitSha": result["commitSha"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
