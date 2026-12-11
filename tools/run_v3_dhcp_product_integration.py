#!/usr/bin/env python3
"""Run normal v3 DHCP product source with actual INET and compiled C++ apps.

The same compile_document, product extension builder, run_scenario and
independent verify_evidence used by the desktop app are exercised here.
Unlike the isolated DHCP experiments, this runs an ordinary NetworkDocument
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
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.typed_v3_dhcp_product_fixture import (  # noqa: E402
    typed_v3_dhcp_document, typed_v3_dhcp_expectations,
)

LABEL = "typed-v3-executable-dhcp-two-hosts"
EXTENSION = "SimCheckedDhcp"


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
    doc = validate_document(typed_v3_dhcp_document(), inventory)
    model = compile_document(doc, inventory)
    required = (
        'app[0].typename = "sim.observers.CheckedDhcpServer"',
        'app[0].typename = "sim.observers.Rfc2131DhcpClient"',
        'app[1].typename = "PingApp"',
        "numReservedAddresses = 100",
        "maxNumClients = 100",
    )
    if (model.status != "GENERATED_NOT_RUN"
            or any(item not in model.ini_source for item in required)):
        raise RuntimeError("executable product DHCP v3 did not emit real DHCP apps")
    # Compiles real named shared C++ classes; no temporary INI rewrite or
    # research-only source topology is used by this product scenario.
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
    if (built.get("schemaVersion") != 1
            or len(built["extensions"]) != 1
            or built["extensions"][0]["name"] != EXTENSION
            or set(built["extensions"][0]["nedTypes"]) != {
                "sim.observers.CheckedDhcpServer",
                "sim.observers.Rfc2131DhcpClient",
            }):
        raise RuntimeError("native DHCP build generated an unexpected library manifest")
    proof = _verified_case(
        LABEL, doc, typed_v3_dhcp_expectations(),
        output=output, engine_root=engine, inventory_path=inventory_path,
        timeout=args.timeout, extension_manifest=manifest_path,
    )
    if (proof["status"] != "CUSTOM_ASSERTIONS_PASSED"
            or not proof["independentReplay"]["verified"]
            or not proof["workingTreeClean"]
            or len(proof["assertions"]) != 2):
        raise RuntimeError("real DHCP-backed ping was not independently verified")
    # Native actual assertions are read from the original .sca and independently
    # replayed, not parsed from optimistic application log messages.
    if not all(assertion["passed"] is True and assertion["matches"] == 1
               for assertion in proof["assertions"]):
        raise RuntimeError("real DHCP client's ICMP scalars did not pass")
    suite = {
        "schemaVersion": 1,
        "suite": "v3-checked-dhcp-product-executable-network-document",
        "status": "PASS",
        "commitSha": proof["commitSha"],
        "cases": 1,
        "results": [proof],
        "scope": (
            "ordinary v3 DHCP @3 source facts emit real C++ DHCP server/client "
            "apps; a dynamically configured host exchanges actual PingApp "
            "IPv4/ICMP traffic with the statically configured server"
        ),
        "productDhcpFullyRfc2131Certified": False,
    }
    (output / "suite-report.json").write_text(
        json.dumps(suite, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    print(json.dumps({
        "status": "PASS", "commitSha": proof["commitSha"],
        "sourceDocumentId": doc["id"],
        "productExtension": EXTENSION,
        "nativePingAsserted": True,
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
