#!/usr/bin/env python3
"""Real pinned INET DHCP 30s lease-expiry reclamation original-vs-guard.

The first *independent* StandardHost suppresses T1/T2 in a research
subclass and unbinds at 30s using inherited native lease timer.
A second normal StandardHost starts at 31s and requests a lease from
a one-IP pool. Upstream server stays silent despite the expiry; a
research-only server frees .100 and performs real DORA. Never product DHCP.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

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
from tools.run_native_dhcp_address_probe import build_probe, digest  # noqa: E402
from tools.run_native_dhcp_two_host_probe import (  # noqa: E402
    augment_two_host_native_ned, native_two_host_capture_ini,
)
from tools.run_scenario import (  # noqa: E402
    INET_LIBRARY_LINE, VERSION_LINE, build_engine_command,
)
from tools.run_v3_gate_vector_runtime import engine_identity  # noqa: E402
from tools.typed_v3_dhcp_expiry_fixture import native_dhcp_expiry_document  # noqa: E402

OWNER_CPP = ROOT / "sim/observers/cpp/LeaseHoldOwnerDhcpClient.cc"
OWNER_NED = ROOT / "sim/observers/LeaseHoldOwnerDhcpClient.ned"
SERVER_CPP = ROOT / "sim/observers/cpp/LeaseReclaimDhcpServer.cc"
SERVER_NED = ROOT / "sim/observers/LeaseReclaimDhcpServer.ned"
PROBE_CPP = ROOT / "sim/observers/cpp/DhcpExpiryAddressProbe.cc"
PROBE_NED = ROOT / "sim/observers/DhcpExpiryAddressProbe.ned"
LOG_LIMIT = 4 * 1024 * 1024
CASES = ("upstream-expired", "research-reclaimed")


def expiry_source_ned(generated: str) -> str:
    """Replace only the research observer; preserve real native topology."""
    old_import = "import sim.observers.DhcpTwoHostAddressProbe;"
    old_module = "dhcpTwoHostAddressProbe: DhcpTwoHostAddressProbe {"
    if (generated.count("package sim.generated;\n") != 1
            or "DhcpExpiryAddressProbe" in generated):
        raise ValueError("unapproved source NED for expiry fixture")
    ned = augment_two_host_native_ned(generated)
    if ned.count(old_import) != 1 or ned.count(old_module) != 1:
        raise ValueError("expiry observer replacement not source-bound")
    return (ned.replace(old_import, "import sim.observers.DhcpExpiryAddressProbe;")
               .replace(old_module, "dhcpExpiryAddressProbe: DhcpExpiryAddressProbe {"))


def expiry_capture_ini(source_ini: str, *, reclaim: bool) -> str:
    if type(reclaim) is not bool:
        raise ValueError("native expiry server variant requires exact bool")
    # Start with the same original native recorder configuration and the
    # untouched second client's DHCP state machine.
    ini = native_two_host_capture_ini(
        source_ini, guarded=False, requested_collision=False)
    owner = '*.client.app[0].typename = "DhcpClient"'
    server = '*.server.app[0].typename = "DhcpServer"'
    if (ini.count(owner) != 1 or ini.count(server) != 1
            or ini.count('*.challenger.app[0].typename = "DhcpClient"') != 1):
        raise ValueError("expired-lease fixture lost exact native client/server classes")
    ini = ini.replace(
        owner, '*.client.app[0].typename = "sim.observers.LeaseHoldOwnerDhcpClient"')
    if reclaim:
        ini = ini.replace(
            server, '*.server.app[0].typename = "sim.observers.LeaseReclaimDhcpServer"')
    return ini


def _check_fixture(doc: dict, model) -> None:
    if (doc.get("schemaVersion") != 1 or "facts" in doc
            or doc.get("simTimeLimit") != "33s"
            or len(doc.get("links", [])) != 3
            or len([module for module in doc.get("modules", [])
                    if module.get("nedType") == "inet.node.inet.StandardHost"]) != 3
            or len([module for module in doc.get("modules", [])
                    if module.get("nedType") == "inet.node.ethernet.EthernetSwitch"]) != 1
            or model.status != "GENERATED_NOT_RUN"):
        raise ValueError("expired-lease source cannot change fixed native topology")
    expected = {
        ("server", "app[0].leaseTime"): {"type": "duration", "value": "30s"},
        ("server", "app[0].maxNumClients"): 1,
        ("server", "app[0].numReservedAddresses"): 100,
        ("challenger", "app[0].startTime"): {"type": "duration", "value": "31s"},
        ("client", "app[0].startTime"): {"type": "duration", "value": "0s"},
        ("client", "app[0].typename"): "DhcpClient",
        ("challenger", "app[0].typename"): "DhcpClient",
        ("server", "app[0].typename"): "DhcpServer",
    }
    for (module, path), wanted in expected.items():
        matches = [item["value"] for item in doc["settings"]
                   if item.get("moduleId") == module and item.get("path") == path]
        if len(matches) != 1 or matches[0] != wanted:
            raise ValueError("expired-lease fixture has wrong runtime setting")
    configs = [item["value"]["value"] for item in doc["settings"]
               if item.get("moduleId") == "configurator"
               and item.get("path") == "config"]
    if (len(configs) != 1 or
            configs[0].count('hosts="client" names="eth0" />') != 1 or
            configs[0].count('hosts="challenger" names="eth0" />') != 1 or
            configs[0].count('hosts="server" names="eth0"') != 1 or
            "192.0.2.100" in configs[0]):
        raise ValueError("expired-lease source preassigned client IP")
    if "192.0.2.100/24" in model.ini_source:
        raise ValueError("expired-lease generated INI preassigned pool client")


def run_case(engine_root: Path, output: Path, inventory: dict,
             library: Path, *, reclaim: bool, timeout: int,
             server_override: str | None = None) -> dict:
    if type(reclaim) is not bool:
        raise ValueError("native lease-reclaim variant must be explicit bool")
    if server_override not in (None, "sim.observers.CheckedDhcpServer"):
        raise ValueError("unsupported DHCP expiry native server override")
    if reclaim and server_override is not None:
        raise ValueError("checked server cannot be combined with research reclaim")
    key = CASES[1] if reclaim else CASES[0]
    case = output / key
    case.mkdir(parents=True, exist_ok=False)
    doc = validate_document(native_dhcp_expiry_document(), inventory)
    model = compile_document(doc, inventory)
    _check_fixture(doc, model)
    ned = expiry_source_ned(model.ned_source)
    ned_path = case / model.ned_path
    ned_path.parent.mkdir(parents=True, exist_ok=True)
    ned_path.write_text(ned, encoding="utf-8")
    ini_path = case / "omnetpp.ini"
    source_ini = expiry_capture_ini(model.ini_source, reclaim=reclaim)
    if server_override is not None:
        if source_ini.count('*.server.app[0].typename = "DhcpServer"') != 1:
            raise ValueError("checked expiry server cannot replace wrong native type")
        source_ini = source_ini.replace(
            '*.server.app[0].typename = "DhcpServer"',
            '*.server.app[0].typename = "sim.observers.CheckedDhcpServer"')
    ini_path.write_text(source_ini, encoding="utf-8")
    results = case / "results"
    results.mkdir()
    ned_paths = [
        engine_root / "inet-4.7.0/examples", case,
        engine_root / "inet-4.7.0/src", output / "ned",
    ]
    command = build_engine_command(
        engine_root, case, results,
        [engine_root / "inet-4.7.0/src/libINET.so", library], ned_paths,
    )
    argv = [
        str(engine_root / "opp-env-venv/bin/opp_env"), "run", "-w",
        str(engine_root), "--init", "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build", "-c", command,
    ]
    proc = subprocess.run(
        ["bash", "-lc",
         "source " + shlex.quote(str(engine_root / "activate.sh"))
         + " && " + shlex.join(argv)],
        cwd=engine_root, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=timeout,
    )
    log = case / "run.log"
    log.write_text(proc.stdout[-LOG_LIMIT:], encoding="utf-8")
    if proc.returncode:
        failures = [line.strip() for line in proc.stdout.splitlines()
                    if "<!> Error:" in line or "Error:" in line
                    or "Assertion failed" in line]
        raise RuntimeError(key + ": actual native lease-expiry run failed: "
                           + ("\n".join(failures[-12:]) if failures
                              else proc.stdout[-2000:]))
    v = VERSION_LINE.search(proc.stdout)
    loaded = INET_LIBRARY_LINE.search(proc.stdout)
    if (v is None or v.group(1) != "6.4.0" or loaded is None
            or Path(loaded.group(1)).resolve()
               != (engine_root / "inet-4.7.0/src/libINET.so").resolve()
            or str(library) not in proc.stdout):
        raise RuntimeError(key + ": native pinned engine/probe library not proven")
    sca_files = list(results.glob("*.sca"))
    if len(sca_files) != 1:
        raise RuntimeError(key + ": original native IPv4 scalar evidence missing")
    sca = read_bounded_regular_bytes(sca_files[0], MAX_SCALAR_BYTES)
    scalars = parse_expiry_native_scalars(
        sca, network=model.network_type.rsplit(".", 1)[-1])
    expected_files = {"dhcp-server.pcap", "dhcp-client.pcap",
                      "dhcp-challenger.pcap"}
    pcap_files = {file.name for file in results.iterdir()
                  if file.suffix in (".pcap", ".pcapng")}
    if pcap_files != expected_files:
        raise RuntimeError(key + ": missing one of three real original PCAPs")
    pcaps = {}
    for host in ("server", "client", "challenger"):
        path = results / ("dhcp-" + host + ".pcap")
        raw = read_bounded_regular_bytes(path, MAX_BYTES)
        parsed = inspect_ethernet_dhcp_pcap(raw)
        if parsed.get("captureComplete") is not True:
            raise RuntimeError(key + ": original native DHCP PCAP truncated")
        pcaps[host] = {
            "relativePath": "results/" + path.name,
            "originalPcapSha256": hashlib.sha256(raw).hexdigest(),
            "observations": parsed,
        }
    return {
        "scenario": key,
        "leaseReclamationEnabled": reclaim,
        "sourceDocumentSha256": hashlib.sha256(
            json.dumps(doc, sort_keys=True).encode()).hexdigest(),
        "nativeNedSha256": digest(ned_path),
        "nativeIniSha256": digest(ini_path),
        "originalScaSha256": hashlib.sha256(sca).hexdigest(),
        "originalRunLogSha256": digest(log),
        "nativeObserverLibrarySha256": digest(library),
        "network": model.network_type,
        "firstHostModule": "client",
        "secondHostModule": "challenger",
        "physicalSwitchModule": "switch",
        "nativeHostScalars": scalars,
        "nativePcapByInterface": pcaps,
    }


def main() -> int:
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("--engine-root", type=Path, required=True)
    arg.add_argument("--output", type=Path, required=True)
    arg.add_argument("--inventory", type=Path,
                     default=ROOT / "capabilities/inet-4.7.0.json")
    arg.add_argument("--timeout", type=int, default=55)
    args = arg.parse_args()
    if not 10 <= args.timeout <= 90:
        arg.error("--timeout must be between 10 and 90")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    engine_root = args.engine_root.resolve()
    identity = engine_identity(engine_root, inventory)
    head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=5).strip()
    if (re.fullmatch(r"[a-f0-9]{40}", head) is None
            or subprocess.check_output(
                ["git", "status", "--porcelain"],
                cwd=ROOT, text=True, timeout=5).strip()):
        raise RuntimeError("native DHCP expiry run requires clean exact HEAD")
    library = build_probe(engine_root, output, args.timeout + 50)
    upstream = run_case(
        engine_root, output, inventory, library, reclaim=False, timeout=args.timeout)
    guarded = run_case(
        engine_root, output, inventory, library, reclaim=True, timeout=args.timeout)
    if (upstream["sourceDocumentSha256"] != guarded["sourceDocumentSha256"]
            or upstream["nativeNedSha256"] != guarded["nativeNedSha256"]
            or upstream["nativeObserverLibrarySha256"] !=
               guarded["nativeObserverLibrarySha256"]
            or upstream["nativeIniSha256"] == guarded["nativeIniSha256"]
            or upstream["network"] != guarded["network"]):
        raise RuntimeError("original and reclaim corrected lease experiment differ")
    def capture(case: dict, host: str) -> dict:
        return case["nativePcapByInterface"][host]["observations"]
    verified = verify_native_dhcp_expired_lease_reclamation(
        capture(upstream, "server"), capture(guarded, "server"),
        capture(upstream, "client"), capture(guarded, "client"),
        capture(upstream, "challenger"), capture(guarded, "challenger"),
        upstream["nativeHostScalars"], guarded["nativeHostScalars"],
    )
    result = {
        "schemaVersion": 1,
        "suite": "research-only-two-inet-hosts-one-slot-lease-expiry",
        "status": "PASS",
        "sourceCommit": head,
        "engineIdentitySha256": identity,
        "researchOwnerCppSha256": digest(OWNER_CPP),
        "researchOwnerNedSha256": digest(OWNER_NED),
        "researchServerCppSha256": digest(SERVER_CPP),
        "researchServerNedSha256": digest(SERVER_NED),
        "researchProbeCppSha256": digest(PROBE_CPP),
        "researchProbeNedSha256": digest(PROBE_NED),
        "upstream": upstream,
        "guarded": guarded,
        "verified": verified,
        "typedV3DhcpProductBinding": "NOT_SEMANTICALLY_BOUND",
    }
    (output / "suite-report.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "PASS", "sourceCommit": head,
        "upstreamExpiredSlotNotReallocated": True,
        "researchExpiredSlotReallocated": True,
        "productBindingAuthorized": False,
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
