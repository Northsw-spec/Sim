#!/usr/bin/env python3
"""Independent real INET IPv4 interface table proof before/after DHCP.

Research-only v1 NED/INI fixtures. Do not register a v3 DHCP adapter, and
never substitute application EV_INFO text for native IPv4InterfaceData.
Build one pinned C++ observer; run server and no-server control with the
same source fixture and exact engine binaries; verify native .sca records.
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
from sim.pcap_dhcp import (  # noqa: E402
    MAX_BYTES as MAX_DHCP_PCAP_BYTES, inspect_ethernet_dhcp_pcap,
    verify_dhcp_pcap_control,
)
from sim.verified_native_dhcp_pool import (  # noqa: E402
    verify_native_dhcp_requested_ip_pool_guard,
)
from sim.verified_native_dhcp_occupied import (  # noqa: E402
    verify_native_dhcp_occupied_address_guard,
)
from sim.verified_native_dhcp_ownership import (  # noqa: E402
    verify_native_dhcp_cross_mac_reboot_guard,
)
from sim.verified_native_dhcp_ciaddr import (  # noqa: E402
    verify_native_dhcp_cross_mac_ciaddr_guard,
)
from sim.verified_native_dhcp_interface_scalars import (  # noqa: E402
    MAX_SCALAR_BYTES, parse_dhcp_ipv4_native_scalars, verify_dhcp_ipv4_native_control,
)
from tools.run_v3_gate_vector_runtime import engine_identity  # noqa: E402
from tools.run_v3_dhcp_native import _check_fixture  # noqa: E402
from tools.run_scenario import (  # noqa: E402
    build_engine_command, VERSION_LINE, INET_LIBRARY_LINE,
)
from tools.typed_v3_dhcp_native_fixture import native_dhcp_document  # noqa: E402

CPP = ROOT / "sim/observers/cpp/DhcpInterfaceAddressProbe.cc"
NED = ROOT / "sim/observers/DhcpInterfaceAddressProbe.ned"
PATCH_CPP = ROOT / "sim/observers/cpp/Rfc2131DhcpClient.cc"
PATCH_NED = ROOT / "sim/observers/Rfc2131DhcpClient.ned"
POOL_SERVER_CPP = ROOT / "sim/observers/cpp/PoolGuardDhcpServer.cc"
POOL_SERVER_NED = ROOT / "sim/observers/PoolGuardDhcpServer.ned"
POOL_CLIENT_CPP = ROOT / "sim/observers/cpp/OutOfPoolDhcpClient.cc"
POOL_CLIENT_NED = ROOT / "sim/observers/OutOfPoolDhcpClient.ned"
COLLISION_CLIENT_CPP = ROOT / "sim/observers/cpp/LeaseCollisionDhcpClient.cc"
COLLISION_CLIENT_NED = ROOT / "sim/observers/LeaseCollisionDhcpClient.ned"
REBOOT_CLIENT_CPP = ROOT / "sim/observers/cpp/CrossMacRebootDhcpClient.cc"
REBOOT_CLIENT_NED = ROOT / "sim/observers/CrossMacRebootDhcpClient.ned"
CIADDR_CLIENT_CPP = ROOT / "sim/observers/cpp/CrossMacCiaddrDhcpClient.cc"
CIADDR_CLIENT_NED = ROOT / "sim/observers/CrossMacCiaddrDhcpClient.ned"
TWO_HOST_PROBE_CPP = ROOT / "sim/observers/cpp/DhcpTwoHostAddressProbe.cc"
TWO_HOST_PROBE_NED = ROOT / "sim/observers/DhcpTwoHostAddressProbe.ned"
TWO_HOST_CLIENT_CPP = ROOT / "sim/observers/cpp/InPoolClaimDhcpClient.cc"
TWO_HOST_CLIENT_NED = ROOT / "sim/observers/InPoolClaimDhcpClient.ned"
EXPIRY_OWNER_CPP = ROOT / "sim/observers/cpp/LeaseHoldOwnerDhcpClient.cc"
EXPIRY_OWNER_NED = ROOT / "sim/observers/LeaseHoldOwnerDhcpClient.ned"
EXPIRY_SERVER_CPP = ROOT / "sim/observers/cpp/LeaseReclaimDhcpServer.cc"
EXPIRY_SERVER_NED = ROOT / "sim/observers/LeaseReclaimDhcpServer.ned"
EXPIRY_PROBE_CPP = ROOT / "sim/observers/cpp/DhcpExpiryAddressProbe.cc"
EXPIRY_PROBE_NED = ROOT / "sim/observers/DhcpExpiryAddressProbe.ned"
TIMER_PROBE_CPP = ROOT / "sim/observers/cpp/DhcpTimerAddressProbe.cc"
TIMER_PROBE_NED = ROOT / "sim/observers/DhcpTimerAddressProbe.ned"
TIMER_SERVER_CPP = ROOT / "sim/observers/cpp/DhcpRenewalBlackholeServer.cc"
TIMER_SERVER_NED = ROOT / "sim/observers/DhcpRenewalBlackholeServer.ned"
CHECKED_SERVER_CPP = ROOT / "sim/observers/cpp/CheckedDhcpServer.cc"
CHECKED_SERVER_NED = ROOT / "sim/observers/CheckedDhcpServer.ned"
MAX_NATIVE_LOG = 4 * 1024 * 1024


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def augment_native_dhcp_ned(ned: str) -> str:
    """Only add a passive research witness to the exact generated NED form."""
    pkg = "package sim.generated;\n"
    section = "    connections:\n"
    if (ned.count(pkg) != 1 or ned.count(section) != 1
            or ned.count("client: StandardHost") != 1
            or ned.count("server: StandardHost") != 1
            or ned.count("server.ethg[0] <--> Eth100M <--> client.ethg[0];") != 1
            or "DhcpInterfaceAddressProbe" in ned):
        raise ValueError("unapproved native DHCP network structure for probe")
    ned = ned.replace(pkg, pkg + "\nimport sim.observers.DhcpInterfaceAddressProbe;\n")
    ned = ned.replace(
        section,
        "        dhcpAddressProbe: DhcpInterfaceAddressProbe {\n"
        "        }\n"
        + section,
    )
    return ned



def native_dhcp_research_capture_ini(
    source_ini: str, *, corrected_client: bool = False,
    out_of_pool_client: bool = False, guarded_server: bool = False,
    collision_client: bool = False,
    reboot_client: bool = False, ciaddr_client: bool = False,
) -> str:
    """Trusted native PCAP + explicit research variants, never v3 facts."""
    if (type(corrected_client) is not bool or type(out_of_pool_client) is not bool
            or type(guarded_server) is not bool
            or type(collision_client) is not bool
            or type(reboot_client) is not bool
            or type(ciaddr_client) is not bool):
        raise ValueError("native DHCP variants require explicit bool")
    if sum((corrected_client, out_of_pool_client,
            collision_client, reboot_client, ciaddr_client)) > 1:
        raise ValueError("research DHCP client variants are mutually exclusive")
    if (not isinstance(source_ini, str)
            or source_ini.count("[General]") != 1
            or source_ini.count("network = sim.generated.") != 1
            or "pcap" in source_ini.lower() or "fcsMode" in source_ini
            or "checksumMode" in source_ini):
        raise ValueError("unapproved source INI for native DHCP PCAP research")
    fields = []
    for owner in ("client", "server"):
        base = f"*.{owner}.eth[0]"
        fields.extend([
            # Pinned INET 4.7.0 defaults to declared-only IPv4/UDP
            # checksums, which its byte serializer explicitly rejects.
            # Only the trusted native recorder researcher may override.
            f'*.{owner}.fcsMode = "computed"',
            f'*.{owner}.ipv4.ip.checksumMode = "computed"',
            f'*.{owner}.udp.checksumMode = "computed"',
            f"{base}.recordPcap = true",
            f'{base}.pcapRecorder[0].fileFormat = "pcap"',
            f'{base}.pcapRecorder[0].dumpProtocols = "ethernetmac"',
            f'{base}.pcapRecorder[0].pcapFile = "' + '$' + f'{{resultdir}}/dhcp-{owner}.pcap"',
            f"{base}.pcapRecorder[0].alwaysFlush = true",
            f"{base}.pcapRecorder[0].verbose = false",
            f"{base}.pcapRecorder[0].timePrecision = 9",
        ])
    # OMNeT++ 6.4 picks the FIRST wildcard INI assignment. Never append
    # a duplicate typename, or the real upstream class silently remains.
    replacements = []
    if corrected_client:
        replacements.append((
            '*.client.app[0].typename = "DhcpClient"',
            '*.client.app[0].typename = "sim.observers.Rfc2131DhcpClient"'))
    if out_of_pool_client:
        replacements.append((
            '*.client.app[0].typename = "DhcpClient"',
            '*.client.app[0].typename = "sim.observers.OutOfPoolDhcpClient"'))
    if collision_client:
        replacements.append((
            '*.client.app[0].typename = "DhcpClient"',
            '*.client.app[0].typename = "sim.observers.LeaseCollisionDhcpClient"'))
    if reboot_client:
        replacements.append((
            '*.client.app[0].typename = "DhcpClient"',
            '*.client.app[0].typename = "sim.observers.CrossMacRebootDhcpClient"'))
    if ciaddr_client:
        replacements.append((
            '*.client.app[0].typename = "DhcpClient"',
            '*.client.app[0].typename = "sim.observers.CrossMacCiaddrDhcpClient"'))
    if guarded_server:
        replacements.append((
            '*.server.app[0].typename = "DhcpServer"',
            '*.server.app[0].typename = "sim.observers.PoolGuardDhcpServer"'))
    for original, replacement in replacements:
        if source_ini.count(original) != 1:
            raise ValueError("pinned research client/server requires exactly one original typename")
        source_ini = source_ini.replace(original, replacement)
    return source_ini.rstrip() + "\n" + "\n".join(fields) + "\n"

def build_probe(engine_root: Path, output: Path, timeout: int) -> Path:
    source = output / "compiled-source"
    library_root = output / "compiled-library"
    ned_root = output / "ned/sim/observers"
    source.mkdir(parents=True, exist_ok=False)
    library_root.mkdir(parents=True, exist_ok=False)
    ned_root.mkdir(parents=True, exist_ok=False)
    for cpp in (CPP, PATCH_CPP, POOL_SERVER_CPP, POOL_CLIENT_CPP,
                COLLISION_CLIENT_CPP, REBOOT_CLIENT_CPP, CIADDR_CLIENT_CPP,
                TWO_HOST_PROBE_CPP, TWO_HOST_CLIENT_CPP,
                EXPIRY_OWNER_CPP, EXPIRY_SERVER_CPP, EXPIRY_PROBE_CPP,
                TIMER_PROBE_CPP, TIMER_SERVER_CPP, CHECKED_SERVER_CPP):
        (source / cpp.name).write_bytes(cpp.read_bytes())
    for ned in (NED, PATCH_NED, POOL_SERVER_NED, POOL_CLIENT_NED,
                COLLISION_CLIENT_NED, REBOOT_CLIENT_NED, CIADDR_CLIENT_NED,
                TWO_HOST_PROBE_NED, TWO_HOST_CLIENT_NED,
                EXPIRY_OWNER_NED, EXPIRY_SERVER_NED, EXPIRY_PROBE_NED,
                TIMER_PROBE_NED, TIMER_SERVER_NED, CHECKED_SERVER_NED):
        (ned_root / ned.name).write_bytes(ned.read_bytes())
    command = (
        "cd " + shlex.quote(str(source)) + " && "
        + "opp_makemake -f -s -o SimDhcpIpv4Probe "
        + '-I "$INET_ROOT/src" -L "$INET_ROOT/out/gcc-release/src" -lINET '
        + "-P " + shlex.quote(str(source)) + " -O " + shlex.quote(str(library_root))
        + " && make MODE=release"
    )
    argv = [
        str(engine_root / "opp-env-venv/bin/opp_env"), "run", "-w",
        str(engine_root), "--init", "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build", "-c", command,
    ]
    result = subprocess.run(
        ["bash", "-lc",
         "source " + shlex.quote(str(engine_root / "activate.sh"))
         + " && " + shlex.join(argv)],
        cwd=engine_root, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=timeout,
    )
    (output / "native-compile.log").write_text(
        result.stdout[-200000:], encoding="utf-8",
    )
    libraries = list(library_root.rglob("libSimDhcpIpv4Probe.so"))
    if result.returncode or len(libraries) != 1:
        raise RuntimeError("native DHCP address observer build failed: "
                           + result.stdout[-3000:])
    return libraries[0].resolve()


def run_case(engine_root: Path, output: Path, inventory: dict,
             library: Path, *, no_server: bool, timeout: int,
             corrected_client: bool = False, out_of_pool_client: bool = False,
             guarded_server: bool = False,
             collision_client: bool = False,
             reboot_client: bool = False,
             ciaddr_client: bool = False) -> dict:
    if any(type(x) is not bool for x in
           (corrected_client, out_of_pool_client, guarded_server,
            collision_client, reboot_client, ciaddr_client)):
        raise ValueError("unapproved native DHCP client/server variants")
    if sum((corrected_client, out_of_pool_client,
            collision_client, reboot_client, ciaddr_client)) > 1:
        raise ValueError("mutually exclusive native DHCP client variants")
    if (out_of_pool_client or guarded_server or
            collision_client or reboot_client or ciaddr_client) and no_server:
        raise ValueError("pool attack variants cannot use delayed server control")
    key = (("cross-mac-ciaddr-guarded" if guarded_server else "cross-mac-ciaddr-upstream")
           if ciaddr_client else
           ("cross-mac-reboot-guarded" if guarded_server else "cross-mac-reboot-upstream")
           if reboot_client else
           ("lease-collision-guarded" if guarded_server else "lease-collision-upstream")
           if collision_client else
           ("out-of-pool-guarded" if guarded_server else "out-of-pool-upstream")
           if out_of_pool_client else
           ("guarded-valid-pool" if guarded_server else
            ("research-fixed-" if corrected_client else "upstream-") +
            ("negative-no-server" if no_server else "positive-dora")))
    case = output / key
    case.mkdir(parents=True, exist_ok=False)
    source = native_dhcp_document(unavailable_server=no_server)
    doc = validate_document(source, inventory)
    generated = compile_document(doc, inventory)
    _check_fixture(doc, generated, unavailable_server=no_server)
    ned_path = case / generated.ned_path
    ned_path.parent.mkdir(parents=True, exist_ok=True)
    rendered_ned = augment_native_dhcp_ned(generated.ned_source)
    ned_path.write_text(rendered_ned, encoding="utf-8")
    # Each source document generates a distinct network type name. Compare
    # their NED structures only after normalizing that generated identifier.
    structural_ned = re.sub(
        r"\bSimNetwork_[A-Za-z0-9_]+\b",
        "SimNetwork_normalized", rendered_ned,
    )
    ini_path = case / "omnetpp.ini"
    ini_path.write_text(
        native_dhcp_research_capture_ini(
            generated.ini_source, corrected_client=corrected_client,
            out_of_pool_client=out_of_pool_client,
            guarded_server=guarded_server,
            collision_client=collision_client,
            reboot_client=reboot_client,
            ciaddr_client=ciaddr_client),
        encoding="utf-8")
    results = case / "results"
    results.mkdir()
    ned_paths = [
        engine_root / "inet-4.7.0/examples",
        case, engine_root / "inet-4.7.0/src", output / "ned",
    ]
    cmd = build_engine_command(
        engine_root, case, results,
        [engine_root / "inet-4.7.0/src/libINET.so", library], ned_paths,
    )
    argv = [
        str(engine_root / "opp-env-venv/bin/opp_env"), "run", "-w",
        str(engine_root), "--init", "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build", "-c", cmd,
    ]
    proc = subprocess.run(
        ["bash", "-lc",
         "source " + shlex.quote(str(engine_root / "activate.sh"))
         + " && " + shlex.join(argv)],
        cwd=engine_root, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=timeout,
    )
    log = case / "run.log"
    log.write_text(proc.stdout[-MAX_NATIVE_LOG:], encoding="utf-8")
    if proc.returncode:
        # LD_DEBUG=libs appends large dynamic-loader shutdown traces.
        # Extract the real OMNeT++ failure instead of hiding it behind
        # irrelevant loader 'calling fini' records.
        errors = [line.strip() for line in proc.stdout.splitlines()
                  if "<!> Error:" in line or "Error:" in line
                  or "Assertion failed" in line]
        raise RuntimeError(
            key + ": real native engine failed (exit "
            + str(proc.returncode) + "): "
            + ("\n".join(errors[-10:]) if errors else proc.stdout[-1800:])
        )
    version = VERSION_LINE.search(proc.stdout)
    loaded = INET_LIBRARY_LINE.search(proc.stdout)
    if (version is None or version.group(1) != "6.4.0"
            or loaded is None
            or Path(loaded.group(1)).resolve()
               != (engine_root / "inet-4.7.0/src/libINET.so").resolve()
            or str(library) not in proc.stdout):
        raise RuntimeError(key + ": pinned engine or observer library not proven")
    sca = list(results.glob("*.sca"))
    if len(sca) != 1:
        raise RuntimeError(key + ": no single original .sca file")
    raw = read_bounded_regular_bytes(sca[0], MAX_SCALAR_BYTES)
    network = generated.network_type.rsplit(".", 1)[-1]
    observed = parse_dhcp_ipv4_native_scalars(raw, network=network)
    native_pcaps = {}
    actual_pcaps = {x.name for x in results.iterdir()
                    if x.suffix in (".pcap", ".pcapng")}
    if actual_pcaps != {"dhcp-client.pcap", "dhcp-server.pcap"}:
        raise RuntimeError(key + ": missing or unexpected native DHCP PCAPs")
    for owner in ("client", "server"):
        name = f"dhcp-{owner}.pcap"
        recorded = read_bounded_regular_bytes(results / name, MAX_DHCP_PCAP_BYTES)
        parsed = inspect_ethernet_dhcp_pcap(recorded)
        if not parsed["captureComplete"] or parsed["dhcpFrames"] < 1:
            raise RuntimeError(key + ": empty, truncated or non-DHCP native capture")
        native_pcaps[owner] = {
            "relativePath": "results/" + name,
            "originalPcapSha256": hashlib.sha256(recorded).hexdigest(),
            "observations": parsed,
        }
    return {
        "scenario": key,
        "clientVariant": ("CROSS_MAC_CIADDR_REBIND_SHAPED_RESEARCH"
                          if ciaddr_client else
                          ("CROSS_MAC_INIT_REBOOT_RESEARCH"
                          if reboot_client else
                          ("LEASE_COLLISION_SECOND_BOOTP_IDENTITY_RESEARCH"
                          if collision_client else
                          ("OUT_OF_POOL_OPTION_50_RESEARCH"
                          if out_of_pool_client else
                          ("RESEARCH_RFC2131_SELECTING_PATCH" if corrected_client
                           else "UPSTREAM_INET_4_7"))))),
        "serverVariant": ("RESEARCH_POOL_GUARDED" if guarded_server
                          else "UPSTREAM_INET_4_7"),
        "network": generated.network_type,
        "sourceDocumentSha256": hashlib.sha256(
            json.dumps(doc, sort_keys=True).encode()).hexdigest(),
        "nativeNedSha256": digest(ned_path),
        "structuralNedSha256": hashlib.sha256(
            structural_ned.encode("utf-8")).hexdigest(),
        "nativeIniSha256": digest(ini_path),
        "nativeObserverLibrarySha256": digest(library),
        "originalScaSha256": hashlib.sha256(raw).hexdigest(),
        "originalRunLogSha256": digest(log),
        "observed": observed,
        "nativeDhcpPcap": native_pcaps,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--inventory", type=Path,
                        default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--timeout", type=int, default=55)
    args = parser.parse_args()
    if not 10 <= args.timeout <= 90:
        parser.error("--timeout must be between 10 and 90")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    engine_root = args.engine_root.resolve()
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    identity = engine_identity(engine_root, inventory)
    head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=5,
    ).strip()
    if (not re.fullmatch(r"[a-f0-9]{40}", head)
            or subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=ROOT,
                text=True, timeout=5,
            ).strip()):
        raise RuntimeError("native DHCP address probe requires clean exact HEAD")
    library = build_probe(engine_root, output, args.timeout + 50)
    experiments = {}
    for variant, corrected in (
        ("upstream", False),
        ("researchFixed", True),
    ):
        positive = run_case(
            engine_root, output, inventory, library,
            no_server=False, timeout=args.timeout, corrected_client=corrected)
        negative = run_case(
            engine_root, output, inventory, library,
            no_server=True, timeout=args.timeout, corrected_client=corrected)
        if (positive["network"] == negative["network"]
                or positive["structuralNedSha256"]
                   != negative["structuralNedSha256"]
                or positive["nativeObserverLibrarySha256"]
                   != negative["nativeObserverLibrarySha256"]
                or positive["nativeIniSha256"] == negative["nativeIniSha256"]):
            raise RuntimeError(variant + ": native DHCP controls differ unexpectedly")
        verified = verify_dhcp_ipv4_native_control(
            positive["observed"], negative["observed"])
        byte_proofs = {}
        for owner in ("client", "server"):
            byte_proofs[owner] = verify_dhcp_pcap_control(
                positive["nativeDhcpPcap"][owner]["observations"],
                negative["nativeDhcpPcap"][owner]["observations"],
                corrected_research_client=corrected,
            )
        if (any(proof["rfc2131DoraConformant"] is not False
                or proof["rfc2131DiscoverToRequestXidContinuous"] is not corrected
                or proof["rfc2131FullComplianceProven"] is not False
                for proof in byte_proofs.values())
                or byte_proofs["client"] != byte_proofs["server"]):
            raise RuntimeError(variant + ": RFC2131 xid state concealed or captures disagree")
        for phase in ("positive", "negative"):
            case = positive if phase == "positive" else negative
            client_packets = case["nativeDhcpPcap"]["client"]["observations"]["observations"]
            server_packets = case["nativeDhcpPcap"]["server"]["observations"]["observations"]
            if (len(client_packets) != len(server_packets)
                    or [(x["messageType"], x["xid"], x["dhcpPayloadSha256"])
                        for x in client_packets] !=
                       [(x["messageType"], x["xid"], x["dhcpPayloadSha256"])
                        for x in server_packets]):
                raise RuntimeError(variant + ": native capture points disagree: " + phase)
        experiments[variant] = {
            "nativeInterfaceStateProof": verified,
            "originalDhcpByteEvidence": byte_proofs,
            "cases": [positive, negative],
        }
    upstream, corrected = experiments["upstream"], experiments["researchFixed"]
    for index in (0, 1):
        before, after = upstream["cases"][index], corrected["cases"][index]
        if (before["sourceDocumentSha256"] != after["sourceDocumentSha256"]
                or before["nativeNedSha256"] != after["nativeNedSha256"]
                or before["structuralNedSha256"] != after["structuralNedSha256"]
                or before["nativeObserverLibrarySha256"]
                   != after["nativeObserverLibrarySha256"]
                or before["nativeIniSha256"] == after["nativeIniSha256"]
                or before["observed"] != after["observed"]):
            raise RuntimeError("native DHCP research patch changed graph/source/address-state controls")
    before_byte = upstream["originalDhcpByteEvidence"]["client"]
    after_byte = corrected["originalDhcpByteEvidence"]["client"]
    if (before_byte["discoverOfferXid"] == before_byte["requestAckXid"]
            or after_byte["discoverOfferXid"] != after_byte["requestAckXid"]
            or before_byte["leaseAddress"] != after_byte["leaseAddress"]
            or before_byte["leaseSeconds"] != after_byte["leaseSeconds"]):
        raise RuntimeError("native research client did not repair the initial DHCP xid sequence")
    # Provenance-stable attack: same original graph and request-50 client,
    # only the native research DHCP server class is changed. The unpatched
    # pinned server must allocate forbidden .220; patched server must refuse
    # the offer and leave the client's real native IPv4 table unassigned.
    out_of_pool = run_case(
        engine_root, output, inventory, library, no_server=False,
        timeout=args.timeout, out_of_pool_client=True, guarded_server=False)
    guarded_pool = run_case(
        engine_root, output, inventory, library, no_server=False,
        timeout=args.timeout, out_of_pool_client=True, guarded_server=True)
    guarded_valid = run_case(
        engine_root, output, inventory, library, no_server=False,
        timeout=args.timeout, guarded_server=True)
    if (out_of_pool["sourceDocumentSha256"] != guarded_pool["sourceDocumentSha256"]
            or out_of_pool["nativeNedSha256"] != guarded_pool["nativeNedSha256"]
            or out_of_pool["structuralNedSha256"] != guarded_pool["structuralNedSha256"]
            or out_of_pool["nativeObserverLibrarySha256"]
               != guarded_pool["nativeObserverLibrarySha256"]
            or out_of_pool["nativeIniSha256"] == guarded_pool["nativeIniSha256"]
            or out_of_pool["observed"]["dhcpProbe.before.address"] != 0
            or guarded_pool["observed"]["dhcpProbe.before.address"] != 0):
        raise RuntimeError("native requested-address attack controls altered source/topology")
    pool_proofs = {}
    for owner in ("client", "server"):
        pool_proofs[owner] = verify_native_dhcp_requested_ip_pool_guard(
            out_of_pool["nativeDhcpPcap"][owner]["observations"],
            guarded_pool["nativeDhcpPcap"][owner]["observations"],
            out_of_pool["observed"], guarded_pool["observed"])
    if pool_proofs["client"] != pool_proofs["server"]:
        raise RuntimeError("original DHCP requested-address guard captures disagree")
    for case in (out_of_pool, guarded_pool, guarded_valid):
        client_packets = case["nativeDhcpPcap"]["client"]["observations"]["observations"]
        server_packets = case["nativeDhcpPcap"]["server"]["observations"]["observations"]
        if (len(client_packets) != len(server_packets)
                or [(x["messageType"], x["xid"], x["dhcpPayloadSha256"])
                    for x in client_packets] !=
                   [(x["messageType"], x["xid"], x["dhcpPayloadSha256"])
                    for x in server_packets]):
            raise RuntimeError("native pool request capture points disagree: " + case["scenario"])
    # The guarded server must not disturb a client that did not request
    # a forbidden address: exact native positive normal DHCP remains .100.
    if (guarded_valid["sourceDocumentSha256"]
            != upstream["cases"][0]["sourceDocumentSha256"]
            or guarded_valid["nativeNedSha256"]
               != upstream["cases"][0]["nativeNedSha256"]
            or guarded_valid["observed"] != upstream["cases"][0]["observed"]):
        raise RuntimeError("guarded server changed normal baseline source/address outcome")
    guard_normal_byte = verify_dhcp_pcap_control(
        guarded_valid["nativeDhcpPcap"]["client"]["observations"],
        upstream["cases"][1]["nativeDhcpPcap"]["client"]["observations"])
    if guard_normal_byte["leaseAddress"] != "192.0.2.100":
        raise RuntimeError("guarded server did not allocate within configured pool")

    # The first client owns .100 after ACK, *then* an independent BOOTP
    # chaddr requests .100. Upstream must reproduce a conflicting OFFER;
    # guarded server must suppress that offer, preserving the original lease.
    collision_upstream = run_case(
        engine_root, output, inventory, library, no_server=False,
        timeout=args.timeout, collision_client=True)
    collision_guarded = run_case(
        engine_root, output, inventory, library, no_server=False,
        timeout=args.timeout, collision_client=True, guarded_server=True)
    if (collision_upstream["sourceDocumentSha256"] !=
            collision_guarded["sourceDocumentSha256"]
            or collision_upstream["nativeNedSha256"] !=
               collision_guarded["nativeNedSha256"]
            or collision_upstream["structuralNedSha256"] !=
               collision_guarded["structuralNedSha256"]
            or collision_upstream["nativeObserverLibrarySha256"] !=
               collision_guarded["nativeObserverLibrarySha256"]
            or collision_upstream["nativeIniSha256"] ==
               collision_guarded["nativeIniSha256"]):
        raise RuntimeError("native lease collision attack altered source/topology")
    collision_proofs = {}
    for owner in ("client", "server"):
        collision_proofs[owner] = verify_native_dhcp_occupied_address_guard(
            collision_upstream["nativeDhcpPcap"][owner]["observations"],
            collision_guarded["nativeDhcpPcap"][owner]["observations"],
            collision_upstream["observed"], collision_guarded["observed"])
    if collision_proofs["client"] != collision_proofs["server"]:
        raise RuntimeError("native occupied lease capture owners disagree")
    for case in (collision_upstream, collision_guarded):
        a = case["nativeDhcpPcap"]["client"]["observations"]["observations"]
        b = case["nativeDhcpPcap"]["server"]["observations"]["observations"]
        if [(x["messageType"], x["xid"], x["dhcpPayloadSha256"]) for x in a] != [
                (x["messageType"], x["xid"], x["dhcpPayloadSha256"]) for x in b]:
            raise RuntimeError("native occupied lease recorder mismatch")

    # The pinned upstream INIT-REBOOT path does not check the BOOTP
    # chaddr against the original lease owner. Both runs share source,
    # physical packet recorder points, compiled observer and topology.
    reboot_upstream = run_case(
        engine_root, output, inventory, library, no_server=False,
        timeout=args.timeout, reboot_client=True)
    reboot_guarded = run_case(
        engine_root, output, inventory, library, no_server=False,
        timeout=args.timeout, reboot_client=True, guarded_server=True)
    if (reboot_upstream["sourceDocumentSha256"] !=
            reboot_guarded["sourceDocumentSha256"]
            or reboot_upstream["nativeNedSha256"] !=
               reboot_guarded["nativeNedSha256"]
            or reboot_upstream["structuralNedSha256"] !=
               reboot_guarded["structuralNedSha256"]
            or reboot_upstream["nativeObserverLibrarySha256"] !=
               reboot_guarded["nativeObserverLibrarySha256"]
            or reboot_upstream["nativeIniSha256"] ==
               reboot_guarded["nativeIniSha256"]):
        raise RuntimeError("cross-MAC INIT-REBOOT altered source/topology")
    reboot_proofs = {}
    for owner in ("client", "server"):
        reboot_proofs[owner] = verify_native_dhcp_cross_mac_reboot_guard(
            reboot_upstream["nativeDhcpPcap"][owner]["observations"],
            reboot_guarded["nativeDhcpPcap"][owner]["observations"],
            reboot_upstream["observed"], reboot_guarded["observed"])
    if reboot_proofs["client"] != reboot_proofs["server"]:
        raise RuntimeError("cross-MAC INIT-REBOOT capture owners disagree")
    for case in (reboot_upstream, reboot_guarded):
        a = case["nativeDhcpPcap"]["client"]["observations"]["observations"]
        b = case["nativeDhcpPcap"]["server"]["observations"]["observations"]
        if [(x["messageType"], x["xid"], x["dhcpPayloadSha256"]) for x in a] != [
                (x["messageType"], x["xid"], x["dhcpPayloadSha256"]) for x in b]:
            raise RuntimeError("cross-MAC INIT-REBOOT recorder mismatch")

    # The nonzero ciaddr branch is distinct from INIT-REBOOT and in the
    # pinned upstream accepts any request for an occupied ciaddr, without
    # comparing BOOTP chaddr to the recorded owner. Exercise it with the
    # same source graph, original two Ethernet PCAP capture locations and
    # compiled native observer. This is REBIND-shaped, not T1/T2 proof.
    ciaddr_upstream = run_case(
        engine_root, output, inventory, library, no_server=False,
        timeout=args.timeout, ciaddr_client=True)
    ciaddr_guarded = run_case(
        engine_root, output, inventory, library, no_server=False,
        timeout=args.timeout, ciaddr_client=True, guarded_server=True)
    if (ciaddr_upstream["sourceDocumentSha256"] !=
            ciaddr_guarded["sourceDocumentSha256"]
            or ciaddr_upstream["nativeNedSha256"] !=
               ciaddr_guarded["nativeNedSha256"]
            or ciaddr_upstream["structuralNedSha256"] !=
               ciaddr_guarded["structuralNedSha256"]
            or ciaddr_upstream["nativeObserverLibrarySha256"] !=
               ciaddr_guarded["nativeObserverLibrarySha256"]
            or ciaddr_upstream["nativeIniSha256"] ==
               ciaddr_guarded["nativeIniSha256"]):
        raise RuntimeError("native cross-MAC ciaddr research changed source/topology")
    ciaddr_proofs = {}
    for owner in ("client", "server"):
        ciaddr_proofs[owner] = verify_native_dhcp_cross_mac_ciaddr_guard(
            ciaddr_upstream["nativeDhcpPcap"][owner]["observations"],
            ciaddr_guarded["nativeDhcpPcap"][owner]["observations"],
            ciaddr_upstream["observed"], ciaddr_guarded["observed"])
    if ciaddr_proofs["client"] != ciaddr_proofs["server"]:
        raise RuntimeError("native cross-MAC ciaddr capture owners disagree")
    for case in (ciaddr_upstream, ciaddr_guarded):
        a = case["nativeDhcpPcap"]["client"]["observations"]["observations"]
        b = case["nativeDhcpPcap"]["server"]["observations"]["observations"]
        if [(x["messageType"], x["xid"], x["dhcpPayloadSha256"]) for x in a] != [
                (x["messageType"], x["xid"], x["dhcpPayloadSha256"]) for x in b]:
            raise RuntimeError("native cross-MAC ciaddr recorder mismatch")

    report = {
        "schemaVersion": 3,
        "suite": "pinned-native-dhcp-rfc2131-selecting-research",
        "status": "PASS",
        "sourceCommit": head,
        "engineIdentitySha256": identity,
        "observerCppSha256": digest(CPP),
        "observerNedSha256": digest(NED),
        "researchClientCppSha256": digest(PATCH_CPP),
        "researchClientNedSha256": digest(PATCH_NED),
        "researchPoolServerCppSha256": digest(POOL_SERVER_CPP),
        "researchPoolServerNedSha256": digest(POOL_SERVER_NED),
        "researchOutOfPoolClientCppSha256": digest(POOL_CLIENT_CPP),
        "researchOutOfPoolClientNedSha256": digest(POOL_CLIENT_NED),
        "researchCollisionClientCppSha256": digest(COLLISION_CLIENT_CPP),
        "researchCollisionClientNedSha256": digest(COLLISION_CLIENT_NED),
        "researchCrossMacRebootCppSha256": digest(REBOOT_CLIENT_CPP),
        "researchCrossMacRebootNedSha256": digest(REBOOT_CLIENT_NED),
        "researchCrossMacCiaddrCppSha256": digest(CIADDR_CLIENT_CPP),
        "researchCrossMacCiaddrNedSha256": digest(CIADDR_CLIENT_NED),
        "experiments": experiments,
        "outOfPoolServerAttackResearch": {
            "verification": pool_proofs,
            "upstreamServer": out_of_pool,
            "guardedServer": guarded_pool,
            "guardedServerValidPool": guarded_valid,
            "guardedValidPoolByteEvidence": guard_normal_byte,
        },
        "occupiedLeaseCollisionResearch": {
            "verification": collision_proofs,
            "upstreamServer": collision_upstream,
            "guardedServer": collision_guarded,
        },
        "crossMacInitRebootOwnershipResearch": {
            "verification": reboot_proofs,
            "upstreamServer": reboot_upstream,
            "guardedServer": reboot_guarded,
        },
        "crossMacCiaddrOwnershipResearch": {
            "verification": ciaddr_proofs,
            "upstreamServer": ciaddr_upstream,
            "guardedServer": ciaddr_guarded,
        },
        "researchClientInitialXidContinuityVerified": True,
        "rfc2131FullDhcpComplianceProven": False,
        "productUpstreamClientStillDiverges": True,
        "productDhcpRuntimeStatus": "NOT_SEMANTICALLY_BOUND",
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8")
    print(json.dumps({"status": "PASS", "positiveClientIpv4": "192.0.2.100",
                      "negativeClientIpv4": "UNASSIGNED",
                      "nativeDhcpPcapBytesVerified": True,
                      "researchClientInitialXidContinuityVerified": True,
                      "outOfPoolNativeServerGuardVerified": True,
                      "occupiedLeaseOfferGuardNativeVerified": True,
                      "crossMacInitRebootGuardNativeVerified": True,
                      "crossMacCiaddrGuardNativeVerified": True,
                      "rfc2131FullDhcpComplianceProven": False,
                      "sourceCommit": head}, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
