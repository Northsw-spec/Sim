#!/usr/bin/env python3
"""Run normal v3 DHCP product source with actual INET and compiled C++ apps.

The same compile_document, product extension builder, run_scenario and
independent verify_evidence used by the desktop app are exercised here.
This runs only an ordinary executable NetworkDocument
v3 with declared DHCP server/client @3 facts and a PingApp user traffic fact.
Success requires original native client traffic scalars, pinned binary IDs
and independent source/engine evidence verification.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from sim.engine_artifacts import (  # noqa: E402
    PRODUCT_EXTENSION_ENGINE_FIELDS,
    PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION,
)
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_dhcp_product_fixture import (  # noqa: E402
    typed_v3_dhcp_document, typed_v3_dhcp_staggered_document,
    typed_v3_dhcp_no_offer_document, typed_v3_dhcp_last_host_document,
    typed_v3_dhcp_t1_renew_document, typed_v3_dhcp_t2_rebind_document,
    typed_v3_dhcp_dual_t1_document,
    typed_v3_dhcp_expectations,
)

LABEL = "typed-v3-executable-dhcp-two-hosts"
STAGGERED_LABEL = "typed-v3-executable-dhcp-staggered-start"
NO_OFFER_LABEL = "typed-v3-executable-dhcp-no-offer-before-ping"
LAST_HOST_LABEL = "typed-v3-executable-dhcp-last-usable-host"
T1_LABEL = "typed-v3-executable-dhcp-t1-renewal"
T2_LABEL = "typed-v3-executable-dhcp-t2-rebinding-after-outage"
DUAL_T1_LABEL = "typed-v3-executable-dhcp-dual-t1-renewal"
EXTENSION = "SimCheckedDhcp"


def _is_expected_native_dhcp_manifest(manifest: object) -> bool:
    """Check the native builder output before handing it to the scenario runner."""
    if (type(manifest) is not dict
            or type(manifest.get("schemaVersion")) is not int
            or manifest["schemaVersion"] != PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION):
        return False
    extensions = manifest.get("extensions")
    if type(extensions) is not list or len(extensions) != 1:
        return False
    extension = extensions[0]
    if type(extension) is not dict or extension.get("name") != EXTENSION:
        return False
    ned_types = extension.get("nedTypes")
    if (type(ned_types) is not list
            or len(ned_types) != 2
            or any(type(name) is not str for name in ned_types)
            or set(ned_types) != {
                "sim.observers.CheckedDhcpServer",
                "sim.observers.Rfc2131DhcpClient",
            }):
        return False
    engine = manifest.get("engine")
    return (
        type(engine) is dict
        and set(engine) == PRODUCT_EXTENSION_ENGINE_FIELDS
        and all(type(value) is str and value for value in engine.values())
    )


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--engine-root", type=Path, required=True)
    arg.add_argument("--inventory", type=Path, default=(
        ROOT / "capabilities/inet-4.7.0.json"))
    arg.add_argument("--output", type=Path, required=True)
    arg.add_argument("--timeout", type=int, default=55)
    args = arg.parse_args()
    output, engine, inventory_path = (
        args.output.resolve(), args.engine_root.resolve(),
        args.inventory.resolve())
    if not 10 <= args.timeout <= 90:
        arg.error("native product run timeout must be 10..90s")
    output.mkdir(parents=True, exist_ok=True)
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    cases = (
        (LABEL, typed_v3_dhcp_document()),
        (STAGGERED_LABEL, typed_v3_dhcp_staggered_document()),
        (NO_OFFER_LABEL, typed_v3_dhcp_no_offer_document()),
        (LAST_HOST_LABEL, typed_v3_dhcp_last_host_document()),
        (T1_LABEL, typed_v3_dhcp_t1_renew_document()),
        (T2_LABEL, typed_v3_dhcp_t2_rebind_document()),
        (DUAL_T1_LABEL, typed_v3_dhcp_dual_t1_document()),
    )
    documents = []
    required = (
        'app[0].typename = "sim.observers.CheckedDhcpServer"',
        'app[0].typename = "sim.observers.Rfc2131DhcpClient"',
        'app[1].typename = "PingApp"',
        # Server allocation parameters are checked separately per pool.
    )
    for label, source in cases:
        doc = validate_document(source, inventory)
        model = compile_document(doc, inventory)
        if (model.status != "GENERATED_NOT_RUN"
                or any(item not in model.ini_source for item in required)):
            raise RuntimeError(label + ": v3 did not emit real DHCP applications")
        server_name = model.module_names["server"]
        offset, count = (254, 1) if label == LAST_HOST_LABEL else (100, 100)
        for setting, expected in (
            ("numReservedAddresses", offset), ("maxNumClients", count),
        ):
            authored = f"*.{server_name}.app[0].{setting} = {expected}"
            if authored not in model.ini_source:
                raise RuntimeError(label + ": native address pool mismatch: " + authored)
        timed_cases = {
            STAGGERED_LABEL: {
                "server": "1s", "client-a": "2s", "client-b": "3s",
            },
            NO_OFFER_LABEL: {
                "server": "11.9s", "client-a": "0s", "client-b": "0s",
            },
        }
        if label == DUAL_T1_LABEL:
            # Two distinct DHCP clients and real PingApps, on separately
            # named INET hosts. It must not be just one host pinging twice.
            if (model.ini_source.count('app[0].typename = "sim.observers.Rfc2131DhcpClient"') != 2
                    or model.ini_source.count('app[1].typename = "PingApp"') != 2):
                raise RuntimeError(label + ": both native DHCP/Ping app pairs required")
            name = model.module_names["client-b"]
            for field, value in (("app[0].startTime", "2s"),
                                 ("app[1].startTime", "19s"),
                                 ("app[1].stopTime", "23s")):
                if f"*.{name}.{field} = {value}" not in model.ini_source:
                    raise RuntimeError(label + ": second client startup/ping did not compile")
        if label in timed_cases:
            # Verify each timer is actually attached to the correct
            # resolved INET module, not merely present somewhere in INI.
            for host, seconds in timed_cases[label].items():
                name = model.module_names[host]
                expected = f"*.{name}.app[0].startTime = {seconds}"
                if expected not in model.ini_source:
                    raise RuntimeError(label + ": source-owned " + host
                                       + " native startTime missing: " + expected)
        if label == T2_LABEL:
            if "scenarioManager: ScenarioManager" not in model.ned_source:
                raise RuntimeError(label + ": explicit native ScenarioManager is missing")
            for marker in ("scenarioManager.script", "disconnect", "14.9s",
                           "connect", "25.9s", "Eth100M"):
                if marker not in model.ini_source:
                    raise RuntimeError(label + ": native T1/T2 outage contract missing " + marker)
        documents.append((label, doc))
    # Compiles real named shared C++ classes; no temporary INI rewrite or
    # canonical product topology is used by this product scenario.
    builder = subprocess.run([
        sys.executable, str(ROOT / "tools/build_product_extension.py"),
        "--extension", EXTENSION,
        "--engine-root", str(engine),
        "--output", str(output / "native-product"),
    ], cwd=ROOT, capture_output=True, text=True, timeout=180)
    if builder.returncode:
        raise RuntimeError(
            "native checked DHCP product build failed: " +
            builder.stdout[-5000:] + builder.stderr[-6000:])
    built = json.loads(builder.stdout)
    manifest_path = Path(built["manifest"])
    if not _is_expected_native_dhcp_manifest(built):
        raise RuntimeError("native DHCP build generated an unexpected library manifest")
    proofs = []
    for label, doc in documents:
        proof = _verified_case(
            label, doc,
            typed_v3_dhcp_expectations(
                no_offer=(label == NO_OFFER_LABEL),
                t1_renewal=(label in (T1_LABEL, DUAL_T1_LABEL)),
                t2_rebinding=(label == T2_LABEL),
                dual_t1=(label == DUAL_T1_LABEL),
                last_host=(label == LAST_HOST_LABEL),
            ),
            output=output, engine_root=engine, inventory_path=inventory_path,
            timeout=args.timeout, extension_manifest=manifest_path,
        )
        expected_count = (10 if label == DUAL_T1_LABEL else 7 if label == T2_LABEL else 5
                          if label == T1_LABEL else 3
                          if label == LAST_HOST_LABEL else 2)
        if (proof["status"] != "CUSTOM_ASSERTIONS_PASSED"
                or not proof["independentReplay"]["verified"]
                or not proof["workingTreeClean"]
                or len(proof["assertions"]) != expected_count):
            raise RuntimeError(label + ": native DHCP-backed ping not verified")
        # Genuine .sca scalars, checked by independent replay.
        if not all(assertion["passed"] is True and assertion["matches"] == 1
                   for assertion in proof["assertions"]):
            raise RuntimeError(label + ": native DHCP/ICMP scalars did not pass")
        if label in (T1_LABEL, DUAL_T1_LABEL):
            # In native evidence every *distinct* client must have its
            # own authenticated T1 send, bound ACK and actual interface IP.
            expected = {"client-a": 3221226084}  # 192.0.2.100
            if label == DUAL_T1_LABEL:
                expected["client-b"] = 3221226085  # 192.0.2.101
            for host, ipv4 in expected.items():
                observed = {x["scalar"]: x for x in proof["assertions"]
                            if x["moduleId"] == host and x["moduleSuffix"] == "app[0]"}
                if (set(observed) != {
                        "dhcpT1RenewRequestsSent", "dhcpT1RenewAcksAccepted",
                        "dhcpLastBoundIpv4U32"}
                        or any(not item["passed"] or item["matches"] != 1
                               for item in observed.values())
                        or observed["dhcpLastBoundIpv4U32"]["expected"] != ipv4):
                    raise RuntimeError("native DHCP T1/IPv4 not independently verified on " + host)
        if label == T2_LABEL:
            observed = {x["scalar"]: x for x in proof["assertions"]
                        if x["moduleId"] == "client-a"
                        and x["moduleSuffix"] == "app[0]"}
            if (set(observed) != {
                    "dhcpT1RenewRequestsSent", "dhcpT1RenewAcksAccepted",
                    "dhcpT2RebindRequestsSent", "dhcpT2RebindAcksAccepted",
                    "dhcpLastBoundIpv4U32"}
                    or any(not item["passed"] or item["matches"] != 1
                           for item in observed.values())
                    or str(observed["dhcpT1RenewAcksAccepted"]["actual"]) != "0"
                    or str(observed["dhcpLastBoundIpv4U32"]["actual"]) != "3221226084"
                    or observed["dhcpLastBoundIpv4U32"]["expected"] != 3221226084):
                raise RuntimeError(
                    "native DHCP T1 loss/T2 rebind/address state not independently verified")
        proofs.append(proof)
    suite = {
        "schemaVersion": 1,
        "suite": "v3-checked-dhcp-product-executable-network-document",
        "status": "PASS",
        "commitSha": proofs[0]["commitSha"],
        "cases": len(proofs),
        "results": proofs,
        "scope": (
            "ordinary v3 DHCP @3 source facts emit real C++ DHCP server/client "
            "apps; a dynamically configured host exchanges actual PingApp "
            "IPv4/ICMP traffic with the statically configured server, "
            "including source-scheduled startup and a no-offer-before-ping "
            "control with no successful ICMP replies, exact native last-host "
            "/24 allocation, and independently replayed native T1 "
            "renewals from two distinct bound IPv4 clients, plus a source-owned "
            "server-link outage where T1 has no ACK and native T2 rebinding "
            "restores the actual client address"
        ),
        "productDhcpFullyRfc2131Certified": False,
    }
    (output / "suite-report.json").write_text(
        json.dumps(suite, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    print(json.dumps({
        "status": "PASS", "commitSha": proofs[0]["commitSha"],
        "sourceDocumentIds": [doc["id"] for _, doc in documents],
        "productExtension": EXTENSION,
        "cases": len(proofs), "nativePingAsserted": True,
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
