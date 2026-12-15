#!/usr/bin/env python3
"""Verify same-state notifications against the restored pinned product INET binary."""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from collections import Counter
from pathlib import Path

from three_router_ospf_acceptance import (
    ROOT, ping_expectations, recovery_cases, transit_network, verify_adjacencies,
    verify_repeated_reconnects, verify_routes,
)

from sim.compiler import compile_document
from sim.evidence_io import hash_regular_run_files
from sim.processes import locked_opp_env_launch
from tools import run_scenario
from tools.verify_evidence import sha256, verify_evidence

INVENTORY = ROOT / "capabilities/inet-4.7.0.json"
SOURCE = ROOT / "tests/native/OspfCarrierProbe.cc"
HOOK = "libOspfCarrierProbe.so"
IPV4_SOURCE = ROOT / "tests/native/Ipv4NetmaskIdempotent.cc"
IPV4_PATCH = ROOT / "tools/inet-4.7.0-ipv4-netmask-idempotence.patch"
CONFIGURATOR_PATCH = ROOT / "tools/inet-4.7.0-ipv4-configurator-idempotence.patch"
PREFIX = "SIM_OSPF_CARRIER_V1\t"
SCHEDULE = (
    ("42.25", "1"), ("43.25", "1"), ("49.25", "0"), ("52.25", "0"),
    ("60.25", "0"), ("105.25", "1"), ("106.25", "1"), ("113.25", "0"),
    ("114.25", "0"), ("146.25", "1"), ("151.25", "1"),
)
TIMES = (35, 80, 103, 112, 145)
REPLIES = (True, False, True, False, True)


def verify_candidate_patch(engine):
    """Prove the bundled sources equal the exact zero-fuzz pinned patches."""
    route_source = engine / "inet-4.7.0/src/inet/networklayer/ipv4/Ipv4RoutingTable.cc"
    config_source = engine / "inet-4.7.0/src/inet/networklayer/configurator/ipv4/Ipv4NetworkConfigurator.cc"
    route_pristine = "1ab623654711cb8c869e79e710cf229f9ce96b8afc4c5e9e10c65f6740ef003f"
    config_pristine = "1bf2a88043864ee0937c2cf1b0f2bf4d832d3b52ebe29b7232e44c1df12fffe0"

    def apply_or_reverse(source, patch_path, relative, pristine_hash):
        current_hash = sha256(source)
        with TemporaryDirectory(prefix="sim-ipv4-patch-") as temp:
            target = Path(temp) / relative
            target.parent.mkdir(parents=True)
            target.write_bytes(source.read_bytes())
            patched = current_hash != pristine_hash
            command = ["patch", "--batch", "--fuzz=0", "-p1", "--no-backup-if-mismatch"]
            if patched:
                command.append("--reverse")
            command += ["-i", str(patch_path)]
            result = subprocess.run(command, cwd=temp, check=False, timeout=15,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if result.returncode:
                raise RuntimeError(
                    f"pinned INET patch rejected (exit={result.returncode}): "
                    f"stdout={result.stdout!r}; stderr={result.stderr!r}; "
                    f"sourceSha256={current_hash}; patchSha256={sha256(patch_path)}"
                )
            if not target.is_file():
                raise RuntimeError("patch command did not produce the expected INET source file")
            result_source = target.read_text(encoding="utf-8")
            if patched and sha256(target) != pristine_hash:
                raise RuntimeError("reversing the product patch did not recover exact upstream source")
            return (source.read_text(encoding="utf-8") if patched else result_source)

    patched = apply_or_reverse(route_source, IPV4_PATCH,
                               Path("src/inet/networklayer/ipv4/Ipv4RoutingTable.cc"), route_pristine)
    patched_configurator = apply_or_reverse(
        config_source, CONFIGURATOR_PATCH,
        Path("src/inet/networklayer/configurator/ipv4/Ipv4NetworkConfigurator.cc"),
        config_pristine,
    )
    candidate = IPV4_SOURCE.read_text(encoding="utf-8")
    prefix = "void Ipv4RoutingTable::updateNetmaskRoutes()\n{\n"
    def method(text):
        if text.count(prefix) != 1:
            raise RuntimeError("Missing or repeated pinned IPv4 method")
        return text.split(prefix, 1)[1].split("\n}\n", 1)[0]
    if method(patched) != method(candidate):
        raise RuntimeError("Candidate implementation diverges from exact INET source patch")
    if "if (!contains(node->routingTableNetworkInterfaces, networkInterface))" not in patched_configurator:
        raise RuntimeError("IPv4 configurator patch does not guard duplicate active interfaces")
    return {"upstreamIpv4SourceSha256": route_pristine,
            "candidateIpv4PatchSha256": sha256(IPV4_PATCH),
            "upstreamIpv4ConfiguratorSourceSha256": config_pristine,
            "candidateIpv4ConfiguratorPatchSha256": sha256(CONFIGURATOR_PATCH)}


def build(engine, out):
    out.mkdir()
    patch_provenance = verify_candidate_patch(engine)
    target = out / HOOK
    command = [
        "g++", "-std=c++17", "-O2", "-DNDEBUG=1", "-DOMNETPPLIBS_IMPORT", "-fPIC", "-shared",
        "-I", str(engine / "inet-4.7.0/src"), "-I", str(engine / "omnetpp-6.4.0/include"),
        str(SOURCE), "-L", str(engine / "inet-4.7.0/src"), "-L", str(engine / "omnetpp-6.4.0/lib"),
        "-lINET", "-loppsim", "-ldl",
        f"-Wl,-rpath,{engine / 'inet-4.7.0/src'}",
        f"-Wl,-rpath,{engine / 'omnetpp-6.4.0/lib'}", "-o", str(target),
    ]
    subprocess.run(command, check=True, timeout=90)
    shutil.copyfile(SOURCE, out / SOURCE.name)
    shutil.copyfile(IPV4_SOURCE, out / IPV4_SOURCE.name)
    shutil.copyfile(IPV4_PATCH, out / IPV4_PATCH.name)
    shutil.copyfile(CONFIGURATOR_PATCH, out / CONFIGURATOR_PATCH.name)
    (out / "build.json").write_text(json.dumps({
        "command": command,
        **patch_provenance,
        "candidateSourceSha256": sha256(IPV4_SOURCE),
        "compiler": subprocess.check_output(["g++", "--version"], text=True).splitlines()[0],
        "sourceSha256": sha256(SOURCE),
        "librarySha256": sha256(target),
        "inetSha256": sha256(engine / "inet-4.7.0/src/libINET.so"),
        "configuratorPatchSha256": sha256(CONFIGURATOR_PATCH),
        "productPatchSha256": sha256(ROOT / "tools/inet-4.7.0-ospfv2-carrier.patch"),
    }, indent=2))
    return out


NETMASK_NED = """import inet.node.inet.StandardHost;
import inet.node.ethernet.Eth1G;
import inet.networklayer.ipv4.RoutingTableRecorder;
import inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator;

simple Ipv4NetmaskProbe
{
    parameters:
        @class(inet::Ipv4NetmaskProbe);
}

network NetmaskTransitions
{
    submodules:
        subject: StandardHost;
        peer[2]: StandardHost;
        recorder: RoutingTableRecorder;
        configurator: Ipv4NetworkConfigurator;
        probe: Ipv4NetmaskProbe;
    connections:
        for i=0..1 {
            subject.ethg++ <--> Eth1G <--> peer[i].ethg++;
        }
}
"""
NETMASK_INI = """[General]
network = NetmaskTransitions
sim-time-limit = 2s
record-eventlog = true
**.ipv4.configurator.networkConfiguratorModule = "configurator"
**.subject.multicastForwarding = true
**.configurator.config = xml("<config><multicast-route hosts='subject' groups='239.1.1.1' children='eth0'/></config>")
"""
NETMASK_STEPS = (
    "initial eth0", "carrier-down eth1", "carrier-up eth0", "admin-down eth1",
    "admin-up-without-carrier eth1", "admin-up-with-carrier eth0",
    "host-mask eth1", "subnet-mask eth0", "metric-higher eth1",
    "metric-equal eth0", "same-carrier-mroute-events 0 0", "same-carrier eth0",
    "manual-after-return eth1",
)


def run_netmask_transitions(engine, out, probe_build, inet_library):
    """Run an independent two-interface routing test in the native kernel."""
    out.mkdir()
    (out / "NetmaskTransitions.ned").write_text(NETMASK_NED, encoding="utf-8")
    (out / "omnetpp.ini").write_text(NETMASK_INI, encoding="utf-8")
    native = run_scenario.build_engine_command(
        engine, out, out / "results", [inet_library, probe_build / HOOK],
        [out, engine / "inet-4.7.0/src"],
    )
    command = [
        str(engine / "opp-env-venv/bin/opp_env"), "run", "-w", str(engine),
        "--init", "--nixless-workspace", "--no-isolated", "inet-4.7.0", "omnetpp-6.4.0",
        "--no-build",
    ]
    launch = ["bash", "-lc", locked_opp_env_launch(engine / "activate.sh", command, native)]
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("LD_PRELOAD", None)
    with (out / "native.log").open("w") as stream:
        subprocess.run(launch, cwd=out, env=env, stdout=stream, stderr=subprocess.STDOUT,
                       check=True, timeout=30)
    match = re.findall(r"calling init: (.+/libINET\.so)$",
                       (out / "native.log").read_text(), re.MULTILINE)
    if match != [str(inet_library)]:
        raise ValueError(f"{out.name}: native loader selected unexpected INET libraries: {match}")
    (out / "launch.json").write_text(json.dumps({
        "command": launch, "inetSha256": sha256(inet_library),
        "probeSha256": sha256(probe_build / HOOK),
    }, indent=2) + "\n")
    (out / "manifest.json").write_text(json.dumps({
        "commitSha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "sha256ByPath": hash_regular_run_files(out),
    }, indent=2) + "\n")


def replay_netmask_transitions(out, expected_removals, *, commit=None):
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    if commit is not None and manifest.get("commitSha") != commit:
        raise ValueError(f"{out.name}: transition evidence belongs to a different source revision")
    if hash_regular_run_files(out) != manifest["sha256ByPath"]:
        raise ValueError(f"{out.name}: raw transition evidence hashes differ")
    prefix = "SIM_IPV4_NETMASK_V1 "
    rows = [line.removeprefix(prefix) for line in (out / "native.log").read_text().splitlines()
            if line.startswith(prefix)]
    if tuple(rows) != NETMASK_STEPS + (f"unaffected-removals {expected_removals}",):
        raise ValueError(f"{out.name}: unexpected native connected-route observations: {rows}")
    logs = list((out / "results").glob("*.rt"))
    if len(logs) != 1 or not logs[0].stat().st_size:
        raise ValueError(f"{out.name}: missing raw route history")
    removed = [line for line in logs[0].read_text().splitlines()
               if re.match(r"-R #\d+\s+1s\s+", line) and re.search(
                   r"\bNetmaskTransitions\.subject\s+<unspec>\s+192\.0\.2\.0/24\s+<unspec>\s+eth1\s*$",
                   line)]
    if len(removed) != expected_removals:
        raise ValueError(f"{out.name}: raw route history disagrees with native removal count")
    return {"bestRoutes": rows[:-1], "unaffectedRouteRemovals": expected_removals}


def worker(engine, output, mode, probe_build):
    """Use the production runner. Interpose only the native launch in this test process."""
    document = output / "input.json"
    document.write_text(json.dumps(recovery_cases(transit_network())[2]))
    rubric = output / "rubric.json"
    rubric.write_text(json.dumps(ping_expectations(REPLIES)))
    build_command = run_scenario.build_engine_command

    def instrument(engine_root, run, results, libraries, ned_paths):
        command = build_command(engine_root, run, results, libraries, ned_paths)
        for name in (HOOK, SOURCE.name, IPV4_SOURCE.name, IPV4_PATCH.name,
                     CONFIGURATOR_PATCH.name, "build.json"):
            shutil.copyfile(probe_build / name, run / name)
        marker = "&& LD_DEBUG=libs "
        if command.count(marker) != 1:
            raise RuntimeError("Carrier probe could not identify the native launch site")
        native_mode = mode
        libraries = str(run / HOOK)
        return command.replace(marker, marker + f"SIM_OSPF_CARRIER_PROBE={native_mode} "
                               + f"LD_PRELOAD={shlex.quote(libraries)} ", 1)

    if mode != "ordinary":
        run_scenario.build_engine_command = instrument
    sys.argv = [
        "run_scenario.py", str(document), str(rubric), "--engine-root", str(engine),
        "--inventory", str(INVENTORY), "--output", str(output), "--timeout", "45",
        "--record-eventlog",
    ]
    return run_scenario.main()


def read_probes(log, network, mode):
    rows = [line.removeprefix(PREFIX).split("\t") for line in log.splitlines()
            if line.startswith(PREFIX)]
    kinds = ("before", "received", "after") if mode == "inject" else ("before", "after")
    if len(rows) != len(SCHEDULE) * len(kinds):
        raise ValueError(f"{mode}: wrong number of native observations: {len(rows)}")
    probes = []
    registration = re.compile(
        r"^\[P1 0 " + re.escape(network)
        + r"\.Transit\.eth\[1\]\] Registering network interface, .* eth1 ID:(\d+) ",
        re.MULTILINE,
    )
    registered_ids = set(registration.findall(log))
    if len(registered_ids) != 1:
        raise ValueError("The kernel log did not identify one registered Transit eth1")
    port_id, = registered_ids
    prior_event = 0
    for offset, (time, carrier) in enumerate(SCHEDULE):
        batch = rows[offset * len(kinds):(offset + 1) * len(kinds)]
        first, last = batch[0], batch[-1]
        if len(first) != 18 or len(last) != 18:
            raise ValueError("Malformed native carrier snapshot")
        identity = first[1:10]
        if (identity[0] != time or not identity[1].isdigit() or int(identity[1]) <= prior_event
                or identity[2:4] != [network + ".Transit.ospf", network + ".Transit.eth1"]
                or not identity[4].isdigit() or int(identity[4]) < 0
                or identity[5:] != ["interfaceStateChanged", "F_CARRIER", carrier, "1"]
                or tuple(row[0] for row in batch) != kinds
                or any(row[1:10] != identity for row in batch)
                or ("received" in kinds and len(batch[1]) != 10)
                or port_id != identity[4]):
            raise ValueError("Carrier time, interface, signal or receipt did not match the test contract")
        prior_event = int(identity[1])
        if first[1:] != last[1:]:
            raise ValueError(f"Native state, IPv4 routes or OSPF activity changed at {time}")
        state, count, spf, router_lsa, network_lsa, ups, neighbors, routes = first[10:]
        if (state != ("3" if carrier == "1" else "0")
                or (carrier == "1" and (count != "1" or neighbors != "192.168.61.2,Full;"))
                or (carrier == "0" and ",Full;" in neighbors)
                or not routes or not all(n.isdigit() for n in (count, spf, router_lsa, network_lsa, ups))
                or min(int(spf), int(router_lsa), int(ups)) <= 0):
            raise ValueError(f"Carrier probe did not observe a settled OSPF profile at {time}")
        destination = "192.168.2.0/24,192.168.61.2,eth1,3,O;"
        if (destination in routes) != (carrier == "1"):
            raise ValueError("The actual Transit destination route does not match the settled carrier")
        probes.append(first[1:])
    return probes


def verify_kernel_schedule(elog, probes):
    receiver = re.findall(r"^MC id (\d+) c \S+ t \S+ pid 1 n Transit(?: |$)", elog, re.MULTILINE)
    if len(receiver) != 1:
        raise ValueError("Kernel evidence is missing the Transit module")
    ospf = re.findall(r"^MC id (\d+) c inet::ospfv2::Ospfv2 t \S+ pid "
                      + receiver[0] + r" n ospf(?: |$)", elog, re.MULTILINE)
    if len(ospf) != 1:
        raise ValueError("Kernel evidence is missing the OSPF receiver")
    messages = re.findall(r"^BS id (\d+) .* n ospf-same-carrier-probe sm " + ospf[0]
                          + r" st \S+ am " + ospf[0] + r" at (\S+) pe ", elog, re.MULTILINE)
    if [time for _, time in messages] != [time for time, _ in SCHEDULE]:
        raise ValueError("Kernel did not schedule exactly the required OSPF probe events")
    for (message, time), row in zip(messages, probes):
        if time != row[0] or not re.search(
            rf"^E # {row[1]} t {re.escape(time)} m {ospf[0]} ce \d+ msg {message}$",
            elog, re.MULTILINE,
        ):
            raise ValueError("Probe receipt does not match the native kernel event and module")


def route_activity(rt, probes, network):
    """Distinguish a changed OSPF route from observable connected-route churn."""
    events = {f"#{row[1]}": row[0] + "s" for row in probes}
    connected = {
        ("192.168.60.0/24", "<unspec>", "eth0"),
        ("192.168.61.0/24", "<unspec>", "eth1"),
        ("127.0.0.0/8", "<unspec>", "lo0"),
    }
    balanced = Counter()
    churn = []
    ordinary = []
    for line in rt.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[1] not in events:
            ordinary.append(re.sub(r"#\d+", "#", line))
            continue
        if len(fields) < 4 or fields[2] != events[fields[1]] or fields[3] != network + ".Transit":
            raise ValueError("Routing trace contains a change at the wrong event or node")
        if fields[0] in {"+R", "-R"} and tuple(fields[5:]) in connected:
            key = (fields[1], tuple(fields[5:]))
            balanced[key] += 1 if fields[0] == "+R" else -1
        elif fields[0] != "*I" or fields[4:] != ["eth1", "192.168.61.1"]:
            raise ValueError("Unexpected native route or interface change during carrier delivery")
        churn.append(fields)
    if any(balanced.values()):
        raise ValueError("Same-state delivery left an unbalanced connected route update")
    return ordinary, churn


def require_rejection(check, label):
    try:
        check()
    except ValueError:
        return label
    raise RuntimeError(f"Invalid native evidence passed: {label}")


def falsify(log, elog, rt, probes, network):
    receipt = next(line for line in log.splitlines() if line.startswith(PREFIX + "received\t"))
    after = next(line for line in log.splitlines() if line.startswith(PREFIX + "after\t"))

    def replace(line, index, value):
        fields = line.split("\t")
        fields[index] = value
        return "\t".join(fields)

    rejected = []
    for label, line, index, value in (
        ("wrong interface ID", receipt, 6, "9999"),
        ("wrong owner", receipt, 4, network + ".R1.ospf"),
        ("wrong signal", receipt, 7, "interfaceConfigChanged"),
        ("wrong time", receipt, 2, "42.26"),
        ("wrong OSPF state", after, 11, "0"),
        ("forged SPF count", after, 13, "9999"),
        ("wrong neighbor", after, 17, "192.168.61.2,Down;"),
        ("missing route snapshot", after, 18, ""),
    ):
        changed = log.replace(line, replace(line, index, value), 1)
        rejected.append(require_rejection(lambda: read_probes(changed, network, "inject"), label))
    for label, replacement in (("missing recipient", ""), ("duplicate receipt", receipt + "\n" + receipt)):
        changed = log.replace(receipt, replacement, 1)
        rejected.append(require_rejection(lambda: read_probes(changed, network, "inject"), label))
    bad_kernel = elog.replace(" n ospf-same-carrier-probe sm ", " n some-other-timer sm ", 1)
    rejected.append(require_rejection(lambda: verify_kernel_schedule(bad_kernel, probes),
                                      "missing native scheduler evidence"))
    route_line = next((line for line in rt.splitlines()
                       if len(line.split()) > 3 and line.startswith("-R")
                       and line.split()[1] == f"#{probes[0][1]}"), None)
    if route_line:
        changed = rt.replace(route_line, route_line.replace("<unspec>", "192.0.2.1"), 1)
        rejected.append(require_rejection(lambda: route_activity(changed, probes, network),
                                          "tampered routing operation"))
    else:
        event = probes[0]
        injected_route = (f"-R #{event[1]} {event[0]}s {network}.Transit 192.168.61.2 "
                          "192.168.61.0/24 <unspec> eth1\n")
        rejected.append(require_rejection(
            lambda: route_activity(rt + "\n" + injected_route, probes, network),
            "tampered routing operation",
        ))
    return rejected


def falsify_identity(path, engine, result):
    rejected = []
    with TemporaryDirectory(prefix="ospf-carrier-replay-", dir=path.parent.parent) as temp:
        # Keep the original artifacts immutable. Replace only the manifest in
        # this disposable sibling directory, with all native files hard-linked.
        target = Path(temp) / path.parent.name
        shutil.copytree(path.parent, target, copy_function=os.link)
        manifest = target / path.name
        manifest.unlink()
        for label, fields in (
            ("wrong pinned library", {"loadedInetLibrarySha256": "0" * 64}),
            ("wrong document identity", {"scenarioId": "foreign-document"}),
            ("wrong raw route digest", {"rawFilesSha256": {
                **result["rawFilesSha256"], next(
                    name for name in result["rawFilesSha256"] if name.endswith(".rt")
                ): "0" * 64,
            }}),
        ):
            manifest.write_text(json.dumps({**result, **fields}))
            rejected.append(require_rejection(
                lambda: verify_evidence(manifest, INVENTORY, engine), label
            ))
    return rejected


def replay(engine, output):
    """Recompute assertions from the existing verified archives and raw logs."""
    results = {}
    snapshots = {}
    route_traces = {}
    connected_churn = []
    rejected = []
    reference_document = recovery_cases(transit_network())[2]
    rubric = ping_expectations(REPLIES)
    generated = compile_document(reference_document, json.loads(INVENTORY.read_text()))
    network = generated.network_type.rsplit(".", 1)[-1]
    for mode in ("ordinary", "control", "inject"):
        path, = (output / mode).glob("scenario-*/manifest.json")
        verified = verify_evidence(path, INVENTORY, engine)
        result = json.loads(path.read_text())
        if (verified["manifestSha256"] != sha256(path)
                or result["status"] != "CUSTOM_ASSERTIONS_PASSED"
                or json.loads((path.parent / "document.json").read_text()) != reference_document
                or json.loads((path.parent / "expectations.json").read_text()) != rubric):
            raise ValueError("Wrong document, rubric or native outcome")
        log = (path.parent / "run.log").read_text()
        if sha256(path.parent / "run.log") != result["rawFilesSha256"]["run.log"]:
            raise ValueError("Native log changed during replay")
        if mode == "ordinary":
            if PREFIX in log or HOOK in result["command"]:
                raise ValueError("The ordinary engine run must have no test instrumentation")
        else:
            build_info = json.loads((path.parent / "build.json").read_text())
            library_hash = sha256(path.parent / HOOK)
            raw = result["rawFilesSha256"]
            if (f"SIM_OSPF_CARRIER_PROBE={mode} " not in result["command"]
                    or "LD_PRELOAD=" not in result["command"] or HOOK not in result["command"]
                    or not any("calling init:" in line and line.rstrip().endswith("/" + HOOK)
                               for line in log.splitlines())
                    or library_hash != sha256(output / "probe-build" / HOOK)
                    or library_hash != raw.get(HOOK) or library_hash != build_info["librarySha256"]
                    or sha256(SOURCE) != raw.get(SOURCE.name)
                    or sha256(CONFIGURATOR_PATCH) != raw.get(CONFIGURATOR_PATCH.name)
                    or sha256(CONFIGURATOR_PATCH) != build_info["candidateIpv4ConfiguratorPatchSha256"]
                    or sha256(SOURCE) != build_info["sourceSha256"]
                    or result["loadedInetLibrarySha256"] != build_info["inetSha256"]
                    or sha256(ROOT / "tools/inet-4.7.0-ospfv2-carrier.patch") != build_info["productPatchSha256"]):
                raise ValueError(f"{mode}: pinned test instrumentation was not authenticated")
            if (sha256(IPV4_SOURCE) != raw.get(IPV4_SOURCE.name)
                    or sha256(IPV4_PATCH) != raw.get(IPV4_PATCH.name)
                    or raw.get(IPV4_SOURCE.name) != build_info["candidateSourceSha256"]
                    or sha256(IPV4_PATCH) != build_info["candidateIpv4PatchSha256"]):
                raise ValueError("Product source-patch comparison was not authenticated")
            snapshots[mode] = read_probes(log, network, mode)
            elog = (path.parent / "results/sim-kernel.elog").read_text()
            verify_kernel_schedule(elog, snapshots[mode])
        route_log, = (path.parent / "results").glob("*.rt")
        route_text = route_log.read_text()
        trace, churn = route_activity(route_text, snapshots.get(mode, ()), network)
        route_traces[mode] = trace
        if mode == "inject":
            connected_churn = churn
            if any(row[0] in {"+R", "-R"} for row in churn):
                raise ValueError("Product engine churned unchanged connected routes after delivered same-state notifications")
            rejected = falsify(log, elog, route_text, snapshots[mode], network)
            rejected.extend(falsify_identity(path, engine, result))
        elif churn:
            raise ValueError("Unexpected route churn in carrier setter control")
        verify_routes(output, mode, result, list(REPLIES), TIMES)
        verify_adjacencies(output, mode, result, list(REPLIES), TIMES)
        verify_repeated_reconnects(result)
        results[mode] = {
            "runDirectory": path.parent.name,
            "documentId": reference_document["id"],
            "commitSha": result["commitSha"],
            "documentRevision": reference_document["revision"],
            "manifestSha256": verified["manifestSha256"],
            "inetSha256": result["loadedInetLibrarySha256"],
            "seed": result["seed"],
            "routes": result["routeTransitions"],
            "neighbors": result["neighborTransitions"],
            "assertions": result["assertions"],
        }
    if not route_traces["ordinary"] == route_traces["control"] == route_traces["inject"]:
        raise ValueError("Native routing history differs outside classified connected-route churn")
    if [row[0:1] + row[2:] for row in snapshots["control"]] != [
            row[0:1] + row[2:] for row in snapshots["inject"]]:
        raise ValueError("Observed state or protocol activity differs from matched control")
    if any(row[0] in {"+R", "-R"} for row in connected_churn):
        raise ValueError("Product engine churned unchanged connected routes after delivered same-state notifications")
    for key in ("routes", "neighbors", "assertions"):
        # Scalar source lines may move when instrumentation adds kernel events.
        def semantic(mode):
            values = results[mode][key]
            return [{k: v for k, v in item.items() if k != "sourceLine"} for item in values]
        if not semantic("ordinary") == semantic("control") == semantic("inject"):
            raise ValueError(f"Same-state notifications changed {key} versus the controls")
    return {"schemaVersion": 1, "runs": results, "received": len(SCHEDULE),
            "suppressedInSetterControl": len(SCHEDULE), "snapshots": snapshots["inject"],
            "ospfAssertions": "PASS",
            "wholeSignalIpv4Idempotence": "VERIFIED",
            "productIpv4ConnectedRouteIdempotence": "VERIFIED",
            "productIpv4ConfiguratorIdempotence": "VERIFIED",
            "connectedRouteChurn": connected_churn, "rejectedMutations": rejected}


def main():
    global INVENTORY
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    parser.add_argument("--replay", action="store_true")
    parser.add_argument("--preflight", action="store_true", help="Patch-validate and compile native probes before the full matrix")
    parser.add_argument("--worker", choices=("ordinary", "control", "inject"))
    parser.add_argument("--probe-build", type=Path)
    args = parser.parse_args()
    INVENTORY = args.inventory.resolve(strict=True)
    output, engine = args.output.resolve(), args.engine_root.resolve(strict=True)
    if args.preflight:
        if args.replay or args.worker:
            parser.error("--preflight cannot be combined with --replay or --worker")
        with TemporaryDirectory(prefix="ospf-native-preflight-") as temp:
            build(engine, Path(temp) / "probe-build")
        print("PASS: both exact zero-fuzz IPv4 patches verified and native probe compiled")
        return 0
    if args.worker:
        return worker(engine, output, args.worker, args.probe_build)
    if not args.replay:
        output.mkdir(parents=True, exist_ok=True)
        probe_build = build(engine, output / "probe-build")
        for mode in ("ordinary", "control", "inject"):
            destination = output / mode
            destination.mkdir()
            with (destination / "runner-output.log").open("w") as stream:
                subprocess.run([
                    sys.executable, __file__, "--engine-root", str(engine), "--output",
                    str(destination), "--worker", mode, "--probe-build", str(probe_build),
                ], stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=90)
        inet = engine / "inet-4.7.0/src/libINET.so"
        run_netmask_transitions(engine, output / "netmask-product", probe_build, inet)
    report = replay(engine, output)
    commit = report["runs"]["ordinary"]["commitSha"]
    report["netmaskTransitions"] = {
        "product": replay_netmask_transitions(output / "netmask-product", 0, commit=commit),
    }
    if not args.replay:
        (output / "carrier-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
