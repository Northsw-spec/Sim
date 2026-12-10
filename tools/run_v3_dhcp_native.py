#!/usr/bin/env python3
"""Real pinned INET DHCP client/server native research: DORA vs no-offer.

This is NOT a typed product DHCP adapter and DOES NOT authorize one.
Both source fixtures have zero typed DHCP facts. The positive case observes
DHCP client/server log messages and independent ICMP reply scalars; the
negative case has a server starting beyond sim-time limit, and must have
neither DHCPACK nor lease assignment nor a successful ICMP reply.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from sim.evidence_io import read_bounded_regular_bytes  # noqa: E402
from sim.verified_native_dhcp_kernel_events import (  # noqa: E402
    verify_native_dhcp_kernel_events,
)
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_dhcp_native_fixture import (  # noqa: E402
    native_dhcp_document, native_dhcp_expectations,
)

POSITIVE = "dhcp-native-server-enabled-positive"
NO_OFFER = "dhcp-native-server-delayed-negative"
MAX_LOG = 12 * 1024 * 1024


def _check_fixture(
    document: dict, model: object, *, unavailable_server: bool,
) -> None:
    """Fail closed before simulation on exact source and generated effects."""
    if (document.get("schemaVersion") != 1 or "facts" in document
            or len(document["links"]) != 1):
        raise RuntimeError("DHCP research must remain isolated legacy NED/INI")
    if (model.status != "GENERATED_NOT_RUN"
            or "DhcpClient" not in model.ini_source
            or "DhcpServer" not in model.ini_source
            or "PingApp" not in model.ini_source
            or "Eth100M" not in model.ned_source):
        raise RuntimeError("DHCP native research source did not compile exact model")
    raw = model.ini_source + "\n" + model.ned_source
    for marker in (
        "numReservedAddresses = 100", "maxNumClients = 100",
        "addStaticRoutes = false", "assignAddresses = true",
        "192.0.2.1", "255.255.255.0",
    ):
        if marker not in raw:
            raise RuntimeError("DHCP research native parameter missing: " + marker)
    if 'address="192.0.2.100"' in raw or "192.0.2.100/24" in raw:
        raise RuntimeError("DHCP client was preassigned a fake lease")
    # Prove exactly the negative intervention (server starts after horizon)
    # while the client timer is unchanged in both controls.
    source = document["settings"]
    global_options = [s for s in source if s["scope"] == "global"
                      and s["path"] == "cmdenv-express-mode"]
    logging_options = [s for s in source if s["scope"] == "pattern"
                       and s["pattern"] == "**"
                       and s["path"] == "cmdenv-log-level"]
    if (len(global_options) != 1
            or global_options[0]["value"] is not False
            or len(logging_options) != 1
            or logging_options[0]["value"] != "info"):
        raise RuntimeError("DHCP native DORA research requires raw native EV_INFO output")
    expected_start = "100s" if unavailable_server else "0s"
    matching = [s for s in source if s.get("moduleId") == "server"
                and s["path"] == "app[0].startTime"]
    if len(matching) != 1 or matching[0]["value"] != {"type": "duration", "value": expected_start}:
        raise RuntimeError("DHCP research control did not isolate server start time")


def _verified_native_log(
    output: Path, label: str, result: dict, *, negative: bool,
) -> dict:
    paths = sorted((output / label).glob("scenario-*/manifest.json"))
    if len(paths) != 1:
        raise RuntimeError(label + ": no single original SHA-bound native manifest")
    manifest = json.loads(read_bounded_regular_bytes(paths[0], 4 * 1024 * 1024))
    raw = read_bounded_regular_bytes(paths[0].parent / "run.log", MAX_LOG)
    digest = hashlib.sha256(raw).hexdigest()
    if (result["commitSha"] != manifest.get("commitSha")
            or digest != manifest.get("rawFilesSha256", {}).get("run.log")
            or digest != result.get("rawFilesSha256", {}).get("run.log")
            or result["status"] != "CUSTOM_ASSERTIONS_PASSED"):
        raise RuntimeError(label + ": native log or commit is not SHA-bound")
    log = raw.decode("utf-8", "strict")
    if negative:
        forbidden = (
            "DHCPOFFER message arrived in SELECTING state",
            "DHCPACK message arrived in REQUESTING state",
            "The requested IP 192.0.2.100/255.255.255.0 is available. Assigning it to",
        )
        if any(marker in log for marker in forbidden):
            raise RuntimeError(label + ": client bound a lease despite unavailable server")
    else:
        sequence = (
            "Sending DHCPDISCOVER.",
            "DHCPDISCOVER arrived. Handling it.",
            "DHCPOFFER message arrived in SELECTING state",
            "Sending DHCPREQUEST asking for IP 192.0.2.100 via broadcast.",
            "DHCPREQUEST arrived. Handling it.",
            "DHCPACK message arrived in REQUESTING state",
            "The requested IP 192.0.2.100/255.255.255.0 is available. Assigning it to",
        )
        offsets = [log.find(marker) for marker in sequence]
        if -1 in offsets or offsets != sorted(offsets) or len(set(offsets)) != len(offsets):
            raise RuntimeError(label + ": DHCP source-to-native log order is contradictory")
    return {
        "originalRunLogSha256": digest,
        "messageSequenceChecked": not negative,
        "negativeNoLeaseChecked": negative,
    }


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--engine-root", type=Path, required=True)
    arg.add_argument("--inventory", type=Path,
                     default=ROOT / "capabilities/inet-4.7.0.json")
    arg.add_argument("--output", type=Path, required=True)
    arg.add_argument("--timeout", type=int, default=55)
    args = arg.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    inventory_path, engine_root = args.inventory.resolve(), args.engine_root.resolve()
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    results = []
    for label, negative in ((POSITIVE, False), (NO_OFFER, True)):
        source = native_dhcp_document(unavailable_server=negative)
        doc = validate_document(source, inventory)
        model = compile_document(doc, inventory)
        _check_fixture(doc, model, unavailable_server=negative)
        native = _verified_case(
            label, doc, native_dhcp_expectations(unavailable_server=negative),
            output=output, engine_root=engine_root,
            inventory_path=inventory_path, timeout=args.timeout,
        )
        log = _verified_native_log(output, label, native, negative=negative)
        # Re-read the same original SHA-bound log. Kernel-dispatched Ethernet
        # and UDP events must independently prove DORA transit and chronology;
        # mere EV_INFO strings or PingApp scalar values cannot substitute.
        manifests = list((output / label).glob("scenario-*/manifest.json"))
        if len(manifests) != 1 or doc["simTimeLimit"] != "14s":
            raise RuntimeError(label + ": ambiguous original native run/horizon")
        original_log = read_bounded_regular_bytes(manifests[0].parent / "run.log", MAX_LOG)
        if hashlib.sha256(original_log).hexdigest() != log["originalRunLogSha256"]:
            raise RuntimeError(label + ": independent kernel event log SHA mismatch")
        try:
            log["nativeKernelEventProof"] = verify_native_dhcp_kernel_events(
                original_log, network=model.network_type.rsplit(".", 1)[-1],
                server=model.module_names["server"], client=model.module_names["client"],
                no_offer=negative, maximum_time="14",
            )
        except ValueError as error:
            raise RuntimeError(label + ": original native DHCP kernel events invalid: "
                               + str(error)) from error
        results.append({"id": label, "result": native, "rawLogProof": log})
        print(json.dumps({"id": label, "status": native["status"],
                          "commitSha": native["commitSha"]}, sort_keys=True), flush=True)
    positive, negative = results
    if (positive["result"]["commitSha"] != negative["result"]["commitSha"]
            or positive["result"]["seed"] != negative["result"]["seed"]
            or not positive["result"]["workingTreeClean"]
            or not negative["result"]["workingTreeClean"]):
        raise RuntimeError("native DHCP controls have differing source/seed/dirty tree")
    report = {
        "schemaVersion": 1,
        "suite": "pinned-inet-dhcp-native-research-only",
        "status": "PASS",
        "sourceCommit": positive["result"]["commitSha"],
        "cases": results,
        "productDhcpRuntimeStatus": "NOT_SEMANTICALLY_BOUND",
        "limitations": [
            "DHCP clients and servers were configured using raw INET overrides, not versioned executable source facts.",
            "Engine-log messages plus received ICMP scalar are not decoded native DHCP wire bytes.",
            "Client pre-lease IPv4 absence has not yet been measured from native interface table.",
            "Source-observed explicit requested-address DHCP pool bypass remains untested.",
        ],
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"],
                      "sourceCommit": report["sourceCommit"],
                      "cases": len(results)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
