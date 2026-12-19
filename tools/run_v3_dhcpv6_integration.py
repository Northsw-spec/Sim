#!/usr/bin/env python3
"""Verify the bounded native DHCPv6 information product profile."""
import argparse
import ipaddress
import json
from pathlib import Path
import subprocess
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.pcap_dhcpv6 import verify_dhcpv6_information, verify_dhcpv6_na, verify_dhcpv6_lease
from tools.run_v3_mixed_integration import _verified_case
from tools.typed_v3_dhcpv6_fixture import dhcpv6_document, dhcpv6_na_document, dhcpv6_lease_document


def expectations(request_dns):
    words = (struct.unpack("!IIII", ipaddress.IPv6Address("2001:db8::53").packed)
             if request_dns else (0, 0, 0, 0))
    values = [("client", "dhcpv6InformationRequests", 1),
              ("client", "dhcpv6InformationAccepted", 1),
              ("server", "dhcpv6InformationReplies", 1)]
    values.extend(("client", "dhcpv6DnsWord" + str(i), word) for i, word in enumerate(words))
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": host, "moduleSuffix": "app[0]", "scalar": scalar, "operator": "=", "value": value}
        for host, scalar, value in values]}


def na_expectations(respond):
    values = [("client", "iaNaSolicits", 1), ("server", "iaNaSolicits", 1),
              ("client", "iaNaBound", int(respond)), ("server", "iaNaAdverts", int(respond)),
              ("client", "iaNaRequests", int(respond)), ("server", "iaNaReplies", int(respond))]
    words = struct.unpack("!IIII", ipaddress.IPv6Address("2001:db8::100").packed) if respond else (0, 0, 0, 0)
    values.extend(("client", "iaNaAddressWord" + str(i), word) for i, word in enumerate(words))
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": host, "moduleSuffix": "app[0]", "scalar": scalar, "operator": "=", "value": value}
        for host, scalar, value in values]}


def lease_expectations(answer_renew, answer_rebind):
    rebound = not answer_renew
    updated = answer_renew or answer_rebind
    base = na_expectations(True)
    values = {(a["moduleId"], a["scalar"]): a["value"] for a in base["assertions"]}
    values[("server", "iaNaReplies")] = 1 + int(updated)
    values[("client", "iaNaBound")] = int(updated)
    if not updated:
        for i in range(4):
            values[("client", "iaNaAddressWord" + str(i))] = 0
    values.update({("client", "iaNaReplies"): 1 + int(updated),
                   ("client", "iaNaRenewSent"): 1, ("server", "iaNaRenewReceived"): 1,
                   ("client", "iaNaRebindSent"): int(rebound),
                   ("server", "iaNaRebindReceived"): int(rebound),
                   ("client", "iaNaLeaseUpdates"): int(updated),
                   ("client", "iaNaExpired"): int(not updated)})
    return {"schemaVersion": 1, "assertions": [
        {"moduleId": host, "moduleSuffix": "app[0]", "scalar": scalar, "operator": "=", "value": value}
        for (host, scalar), value in values.items()]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    built = subprocess.run([sys.executable, str(ROOT / "tools/build_product_extension.py"),
                            "--extension", "SimDhcpv6", "--engine-root", str(args.engine_root.resolve()),
                            "--output", str(output / "native-product")],
                           cwd=ROOT, capture_output=True, text=True, timeout=180)
    if built.returncode:
        raise RuntimeError("DHCPv6 native build failed: " + built.stderr[-8000:])
    extension = Path(json.loads(built.stdout)["manifest"])
    results = []
    for label, request_dns in (("dhcpv6-information-dns", True), ("dhcpv6-information-no-dns", False)):
        doc = dhcpv6_document(request_dns=request_dns)
        result = _verified_case(label, doc, expectations(request_dns), output=output,
                                engine_root=args.engine_root.resolve(),
                                inventory_path=ROOT / "capabilities/inet-4.7.0.json",
                                timeout=args.timeout, record_eventlog=True, record_pcap=True, extension_manifest=extension)
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        result["dhcpv6Observations"] = verify_dhcpv6_information(
            manifest_path.parent, json.loads(manifest_path.read_text()), doc)
        results.append(result)
    for label, respond in (("dhcpv6-ia-na-bound", True), ("dhcpv6-ia-na-no-offer", False)):
        doc = dhcpv6_na_document(respond=respond)
        result = _verified_case(label, doc, na_expectations(respond), output=output,
                                engine_root=args.engine_root.resolve(),
                                inventory_path=ROOT / "capabilities/inet-4.7.0.json",
                                timeout=args.timeout, record_eventlog=True, record_pcap=True, extension_manifest=extension)
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        result["dhcpv6Observations"] = verify_dhcpv6_na(
            manifest_path.parent, json.loads(manifest_path.read_text()), doc)
        results.append(result)
    for label, renew, rebind in (("dhcpv6-lease-renew", True, True),
                                 ("dhcpv6-lease-rebind", False, True),
                                 ("dhcpv6-lease-expire", False, False)):
        doc = dhcpv6_lease_document(answer_renew=renew, answer_rebind=rebind)
        result = _verified_case(label, doc, lease_expectations(renew, rebind), output=output,
                                engine_root=args.engine_root.resolve(),
                                inventory_path=ROOT / "capabilities/inet-4.7.0.json",
                                timeout=args.timeout, record_eventlog=True, record_pcap=True, extension_manifest=extension)
        manifest_path, = (output / label).glob("scenario-*/manifest.json")
        result["dhcpv6Observations"] = verify_dhcpv6_lease(
            manifest_path.parent, json.loads(manifest_path.read_text()), doc)
        results.append(result)
    if len({r["commitSha"] for r in results}) != 1 or not all(r["workingTreeClean"] for r in results):
        raise RuntimeError("DHCPv6 cases require one clean revision")
    report = {"schemaVersion": 1, "status": "PASS", "cases": len(results),
              "commitSha": results[0]["commitSha"], "results": results}
    (output / "suite-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("status", "cases", "commitSha")}))


if __name__ == "__main__":
    main()
