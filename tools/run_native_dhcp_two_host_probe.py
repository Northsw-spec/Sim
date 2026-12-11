#!/usr/bin/env python3
"""Actual two independent INET hosts competing for one DHCP lease.

Source-only fixtures never authorize native evidence. Builds the research
modules in pinned OMNeT++/INET and checks THREE Ethernet PCAPs, original
native scalars for TWO interface tables, and byte-identical requests
between upstream and guarded server controls. Never binds product DHCP.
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
from sim.verified_native_dhcp_two_hosts import (  # noqa: E402
    MAX_SCALAR_BYTES, parse_two_host_native_scalars,
    verify_native_dhcp_two_physical_hosts,
    verify_native_dhcp_second_free_lease,
)
from tools.run_native_dhcp_address_probe import (  # noqa: E402
    build_probe, digest, native_dhcp_research_capture_ini,
)
from tools.run_scenario import (  # noqa: E402
    INET_LIBRARY_LINE, VERSION_LINE, build_engine_command,
)
from tools.run_v3_gate_vector_runtime import engine_identity  # noqa: E402
from tools.typed_v3_dhcp_two_host_fixture import (  # noqa: E402
    native_two_host_dhcp_document,
)

TWO_HOST_CPP = ROOT / "sim/observers/cpp/DhcpTwoHostAddressProbe.cc"
TWO_HOST_NED = ROOT / "sim/observers/DhcpTwoHostAddressProbe.ned"
CLAIM_CPP = ROOT / "sim/observers/cpp/InPoolClaimDhcpClient.cc"
CLAIM_NED = ROOT / "sim/observers/InPoolClaimDhcpClient.ned"
LOG_LIMIT = 4 * 1024 * 1024


def augment_two_host_native_ned(ned: str) -> str:
    """Add a single passive witness without replacing generated model nodes."""
    pkg, section = "package sim.generated;\n", "    connections:\n"
    if (ned.count(pkg) != 1 or ned.count(section) != 1
            or ned.count("client: StandardHost") != 1
            or ned.count("challenger: StandardHost") != 1
            or ned.count("server: StandardHost") != 1
            or ned.count("switch: EthernetSwitch") != 1
            or ned.count("switch.ethg[") != 3
            or "DhcpTwoHostAddressProbe" in ned):
        raise ValueError("unapproved native two-physical-host topology")
    return ned.replace(
        pkg, pkg + "\nimport sim.observers.DhcpTwoHostAddressProbe;\n"
    ).replace(
        section,
        "        dhcpTwoHostAddressProbe: DhcpTwoHostAddressProbe {\n"
        "        }\n" + section,
    )


def native_two_host_capture_ini(source_ini: str, *, guarded: bool,
                                requested_collision: bool = True) -> str:
    """Research-only exactly-one INI typename replacement per app."""
    if type(guarded) is not bool or type(requested_collision) is not bool:
        raise ValueError("two-host research guard must be an explicit bool")
    # A legitimate native DhcpClient stays named DhcpClient after rewrite.
    # A repeat call could otherwise silently append a *second* recorder
    # and invalidate the source-owned attack-versus-legitimate boundary.
    if ("dhcp-challenger.pcap" in source_ini
            or "*.challenger.eth[0].recordPcap" in source_ini):
        raise ValueError("unapproved repeated two-host research INI")
    original = '*.challenger.app[0].typename = "DhcpClient"'
    if source_ini.count(original) != 1:
        raise ValueError("two-host challenger lacks exactly one original DHCP typename")
    ini = native_dhcp_research_capture_ini(source_ini, guarded_server=guarded)
    if requested_collision:
        ini = ini.replace(
            original, '*.challenger.app[0].typename = "sim.observers.InPoolClaimDhcpClient"')
    # Valid control retains the actual pinned upstream DhcpClient,
    # with NO option 50 in its initial DHCPDISCOVER.
    if ini.count("*.challenger.app[0].typename") != 1:
        raise ValueError("unapproved two-host DHCP app override")
    fields = [
        '*.challenger.fcsMode = "computed"',
        '*.challenger.ipv4.ip.checksumMode = "computed"',
        '*.challenger.udp.checksumMode = "computed"',
        "*.challenger.eth[0].recordPcap = true",
        '*.challenger.eth[0].pcapRecorder[0].fileFormat = "pcap"',
        '*.challenger.eth[0].pcapRecorder[0].dumpProtocols = "ethernetmac"',
        '*.challenger.eth[0].pcapRecorder[0].pcapFile = "${resultdir}/dhcp-challenger.pcap"',
        "*.challenger.eth[0].pcapRecorder[0].alwaysFlush = true",
        "*.challenger.eth[0].pcapRecorder[0].verbose = false",
        "*.challenger.eth[0].pcapRecorder[0].timePrecision = 9",
        '*.switch.fcsMode = "computed"',
    ]
    return ini + "\n".join(fields) + "\n"


def _case(engine_root: Path, output: Path, inventory: dict,
          library: Path, *, guarded: bool, timeout: int,
          requested_collision: bool = True,
          server_override: str | None = None) -> dict:
    if type(requested_collision) is not bool:
        raise ValueError("two-host client variant must be an exact boolean")
    if server_override not in (None, "sim.observers.CheckedDhcpServer"):
        raise ValueError("unsupported checked-DHCP native server override")
    key = (("guarded-server" if guarded else "upstream-server")
           if requested_collision else
           ("guarded-legitimate" if guarded else "upstream-legitimate"))
    case = output / key
    case.mkdir(parents=True, exist_ok=False)
    doc = validate_document(native_two_host_dhcp_document(), inventory)
    if (doc.get("schemaVersion") != 1 or "facts" in doc
            or len(doc["links"]) != 3
            or len([m for m in doc["modules"] if m["nedType"] ==
                    "inet.node.inet.StandardHost"]) != 3
            or len([m for m in doc["modules"] if m["nedType"] ==
                    "inet.node.ethernet.EthernetSwitch"]) != 1
            or doc["simTimeLimit"] != "3s"):
        raise RuntimeError("two-host research must be a fixed legacy source topology")
    model = compile_document(doc, inventory)
    original_configs = [
        item["value"]["value"] for item in doc["settings"]
        if item.get("moduleId") == "configurator" and item["path"] == "config"
    ]
    if len(original_configs) != 1:
        raise RuntimeError("two-host native source lost its sole configurator")
    original_xml = original_configs[0]
    # The generated INI quotes XML with JSON escaping, so validate the
    # actual source XML, then independently check the compiled INI.
    if (original_xml.count('hosts="challenger" names="eth0" />') != 1
            or original_xml.count('hosts="client" names="eth0" />') != 1
            or original_xml.count('hosts="server" names="eth0"') != 1
            or "192.0.2.100" in original_xml
            or model.status != "GENERATED_NOT_RUN"
            or "192.0.2.100/24" in model.ini_source
            or "challenger" not in model.ini_source
            or "server" not in model.ini_source):
        raise RuntimeError("two-host source configured a fake or missing static address")
    ned = augment_two_host_native_ned(model.ned_source)
    ned_path = case / model.ned_path
    ned_path.parent.mkdir(parents=True, exist_ok=True)
    ned_path.write_text(ned, encoding="utf-8")
    ini_path = case / "omnetpp.ini"
    source_ini = native_two_host_capture_ini(
        model.ini_source, guarded=guarded,
        requested_collision=requested_collision)
    if server_override is not None:
        if guarded or source_ini.count(
                '*.server.app[0].typename = "DhcpServer"') != 1:
            raise ValueError("checked server must replace exact upstream DhcpServer")
        source_ini = source_ini.replace(
            '*.server.app[0].typename = "DhcpServer"',
            '*.server.app[0].typename = "sim.observers.CheckedDhcpServer"')
    ini_path.write_text(source_ini, encoding="utf-8")
    output_dir = case / "results"
    output_dir.mkdir()
    ned_paths = [
        engine_root / "inet-4.7.0/examples", case,
        engine_root / "inet-4.7.0/src", output / "ned",
    ]
    command = build_engine_command(
        engine_root, case, output_dir,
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
        raise RuntimeError(key + ": actual two-host INET failed: "
                           + ("\n".join(failures[-10:]) if failures
                              else proc.stdout[-2000:]))
    v = VERSION_LINE.search(proc.stdout)
    loaded = INET_LIBRARY_LINE.search(proc.stdout)
    if (v is None or v.group(1) != "6.4.0" or loaded is None
            or Path(loaded.group(1)).resolve()
               != (engine_root / "inet-4.7.0/src/libINET.so").resolve()
            or str(library) not in proc.stdout):
        raise RuntimeError(key + ": real pinned engine/library not proven")
    scalars = list(output_dir.glob("*.sca"))
    if len(scalars) != 1:
        raise RuntimeError(key + ": missing one original native .sca")
    original_sca = read_bounded_regular_bytes(scalars[0], MAX_SCALAR_BYTES)
    network = model.network_type.rsplit(".", 1)[-1]
    observed = parse_two_host_native_scalars(original_sca, network=network)
    actual_pcaps = {x.name for x in output_dir.iterdir()
                    if x.suffix in (".pcap", ".pcapng")}
    expected_pcaps = {"dhcp-client.pcap", "dhcp-server.pcap",
                      "dhcp-challenger.pcap"}
    if actual_pcaps != expected_pcaps:
        raise RuntimeError(key + ": missing an original physical host PCAP")
    pcaps = {}
    for host in ("client", "server", "challenger"):
        path = output_dir / ("dhcp-" + host + ".pcap")
        raw = read_bounded_regular_bytes(path, MAX_BYTES)
        parsed = inspect_ethernet_dhcp_pcap(raw)
        if parsed["captureComplete"] is not True:
            raise RuntimeError(key + ": truncated original Ethernet PCAP")
        pcaps[host] = {
            "relativePath": "results/" + path.name,
            "originalPcapSha256": hashlib.sha256(raw).hexdigest(),
            "observations": parsed,
        }
    return {
        "scenario": key,
        "challengerIntent": ("CLAIM_OCCUPIED_OPTION_50" if requested_collision
                             else "REQUEST_NEXT_FREE_ADDRESS"),
        "sourceDocumentSha256": hashlib.sha256(
            json.dumps(doc, sort_keys=True).encode()).hexdigest(),
        "nativeNedSha256": digest(ned_path),
        "nativeIniSha256": digest(ini_path),
        "originalScaSha256": hashlib.sha256(original_sca).hexdigest(),
        "originalRunLogSha256": digest(log),
        "nativeObserverLibrarySha256": digest(library),
        "network": model.network_type,
        "firstHostModule": "client",
        "secondHostModule": "challenger",
        "physicalSwitchModule": "switch",
        "nativeHostScalars": observed,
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
        raise RuntimeError("two-host DHCP experiment requires exact clean HEAD")
    library = build_probe(engine_root, output, args.timeout + 50)
    upstream = _case(engine_root, output, inventory, library,
                     guarded=False, timeout=args.timeout)
    guarded = _case(engine_root, output, inventory, library,
                    guarded=True, timeout=args.timeout)
    if (upstream["sourceDocumentSha256"] != guarded["sourceDocumentSha256"]
            or upstream["nativeNedSha256"] != guarded["nativeNedSha256"]
            or upstream["nativeObserverLibrarySha256"] !=
               guarded["nativeObserverLibrarySha256"]
            or upstream["nativeIniSha256"] == guarded["nativeIniSha256"]
            or upstream["network"] != guarded["network"]):
        raise RuntimeError("two real-host experiment changed source/topology/library")
    def capture(case: dict, host: str) -> dict:
        return case["nativePcapByInterface"][host]["observations"]
    verified = verify_native_dhcp_two_physical_hosts(
        capture(upstream, "server"), capture(guarded, "server"),
        capture(upstream, "client"), capture(guarded, "client"),
        capture(upstream, "challenger"), capture(guarded, "challenger"),
        upstream["nativeHostScalars"], guarded["nativeHostScalars"],
    )
    # Positive *non-conflicting* second host control: both upstream and
    # research-guarded server must assign .101 after leasing .100 to owner.
    # This prevents a false fix that merely refuses every second client.
    legit_upstream = _case(
        engine_root, output, inventory, library, guarded=False,
        timeout=args.timeout, requested_collision=False)
    legit_guarded = _case(
        engine_root, output, inventory, library, guarded=True,
        timeout=args.timeout, requested_collision=False)
    for legal in (legit_upstream, legit_guarded):
        if (legal["sourceDocumentSha256"] != upstream["sourceDocumentSha256"]
                or legal["nativeNedSha256"] != upstream["nativeNedSha256"]
                or legal["network"] != upstream["network"]
                or legal["nativeObserverLibrarySha256"] !=
                   upstream["nativeObserverLibrarySha256"]
                or legal["nativeIniSha256"] in
                   {upstream["nativeIniSha256"], guarded["nativeIniSha256"]}):
            raise RuntimeError("legitimate second host changed source, topology or observer")
    if legit_upstream["nativeIniSha256"] == legit_guarded["nativeIniSha256"]:
        raise RuntimeError("legitimate source failed to distinguish server variants")
    positive = verify_native_dhcp_second_free_lease(
        capture(legit_upstream, "server"), capture(legit_guarded, "server"),
        capture(legit_upstream, "client"), capture(legit_guarded, "client"),
        capture(legit_upstream, "challenger"), capture(legit_guarded, "challenger"),
        legit_upstream["nativeHostScalars"], legit_guarded["nativeHostScalars"],
    )
    result = {
        "schemaVersion": 1,
        "suite": "research-only-two-physical-inet-hosts-dhcp-collision",
        "status": "PASS",
        "sourceCommit": head,
        "engineIdentitySha256": identity,
        "researchProbeCppSha256": digest(TWO_HOST_CPP),
        "researchProbeNedSha256": digest(TWO_HOST_NED),
        "researchClientCppSha256": digest(CLAIM_CPP),
        "researchClientNedSha256": digest(CLAIM_NED),
        "upstream": upstream,
        "guarded": guarded,
        "upstreamLegitimate": legit_upstream,
        "guardedLegitimate": legit_guarded,
        "verified": verified,
        "legitimateVerified": positive,
        "typedV3DhcpProductBinding": "NOT_SEMANTICALLY_BOUND",
    }
    (output / "suite-report.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "PASS", "sourceCommit": head,
        "twoIndependentInetHostsSameIpv4NativeProven": True,
        "researchGuardBlocksSecondHost": True,
        "upstreamAndGuardBothAssignSecondFreeIpv4": True,
        "productBindingAuthorized": False,
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
