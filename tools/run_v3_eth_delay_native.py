#!/usr/bin/env python3
"""Real OMNeT++/INET Eth100M delay and authored-product native proof.

Compiles a native cDatarateChannel observer against the pinned engine and
runs an identical UDP Wi-Fi bridge twice. Only one generated *research* NED
channel assignment changes, never the editable product source document.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from copy import deepcopy
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.domain import validate_document  # noqa: E402
from tools.run_scenario import (  # noqa: E402
    build_engine_command, VERSION_LINE, INET_LIBRARY_LINE,
)
from tools.run_v3_gate_vector_runtime import engine_identity  # noqa: E402
from tools.typed_v3_infrastructure_fixture import (  # noqa: E402
    infrastructure_document, infrastructure_expectations,
)
from tools.run_v3_mixed_integration import _verified_case  # noqa: E402
from tools.verified_native_eth_delay import (  # noqa: E402
    MAX_SCA_BYTES, NEEDLE, CONTROL, ETH1G_NEEDLE, ETH1G_CONTROL, MODES,
    parse_native_eth_delay_scalars, replay_native_eth_delay_evidence,
    verify_native_eth_delay_pair,
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def augment_eth_delay_probe_ned(
    ned: str, mode: str, *, channel_type: str = "Eth100M",
) -> str:
    if mode not in MODES:
        raise ValueError("unapproved native Ethernet delay control")
    if channel_type not in {"Eth100M", "Eth1G"}:
        raise ValueError("unapproved native Ethernet channel type")
    needle, control = ((NEEDLE, CONTROL) if channel_type == "Eth100M"
                       else (ETH1G_NEEDLE, ETH1G_CONTROL))
    if (ned.count("package sim.generated;") != 1
            or ned.count("    connections:\n") != 1
            or ned.count(needle) != 1
            or "EthernetChannelDelayProbe" in ned):
        raise ValueError("untrusted compiled infrastructure NED layout")
    result = ned.replace(
        "package sim.generated;",
        "package sim.generated;\n\nimport sim.observers.EthernetChannelDelayProbe;",
    ).replace(
        "    connections:\n",
        "        delayProbe: EthernetChannelDelayProbe {\n"
        "        }\n"
        "    connections:\n",
    )
    if mode == "explicit-delay-5ms":
        result = result.replace(needle, control)
    return result


def build_native_probe(engine_root: Path, output: Path, timeout: int) -> Path:
    source = ROOT / "sim/observers/cpp/EthernetChannelDelayProbe.cc"
    ned = ROOT / "sim/observers/EthernetChannelDelayProbe.ned"
    source_root = output / "compiled-source"
    ned_root = output / "ned/sim/observers"
    library_root = output / "compiled-library"
    source_root.mkdir(parents=True, exist_ok=False)
    ned_root.mkdir(parents=True, exist_ok=False)
    library_root.mkdir(parents=True, exist_ok=False)
    (source_root / source.name).write_bytes(source.read_bytes())
    (ned_root / ned.name).write_bytes(ned.read_bytes())
    command = (
        "cd " + shlex.quote(str(source_root)) + " && "
        + "opp_makemake -f -s -o SimEthDelayProbe "
        + '-I "$INET_ROOT/src" -L "$INET_ROOT/out/gcc-release/src" -lINET '
        + "-P " + shlex.quote(str(source_root))
        + " -O " + shlex.quote(str(library_root))
        + " && make MODE=release"
    )
    opp_env = engine_root / "opp-env-venv/bin/opp_env"
    argv = [
        str(opp_env), "run", "-w", str(engine_root),
        "--init", "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build",
        "-c", command,
    ]
    launch = (
        "source " + shlex.quote(str(engine_root / "activate.sh"))
        + " && " + shlex.join(argv)
    )
    process = subprocess.run(
        ["bash", "-lc", launch], cwd=engine_root,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    (output / "native-compile.log").write_text(
        process.stdout[-200000:], encoding="utf-8",
    )
    libraries = list(library_root.rglob("libSimEthDelayProbe.so"))
    if process.returncode or len(libraries) != 1:
        raise RuntimeError("native Ethernet channel observer compilation failed: "
                           + process.stdout[-3000:])
    return libraries[0].resolve()


def run_eth_delay_case(
    engine_root: Path, output: Path, library: Path,
    source_document: dict, inventory: dict, mode: str, timeout: int,
    *, channel_type: str = "Eth100M",
) -> dict:
    if mode not in MODES:
        raise ValueError("unsupported native Ethernet delay case")
    target = output / mode
    target.mkdir(parents=True, exist_ok=False)
    generated = compile_document(
        validate_document(source_document, inventory), inventory,
    )
    if generated.status != "GENERATED_NOT_RUN":
        raise RuntimeError("native Ethernet research fixture did not compile")
    path = target / generated.ned_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        augment_eth_delay_probe_ned(
            generated.ned_source, mode, channel_type=channel_type,
        ),
        encoding="utf-8",
    )
    ini = target / "omnetpp.ini"
    ini.write_text(generated.ini_source, encoding="utf-8")
    result_dir = target / "results"
    result_dir.mkdir()
    ned_paths = [
        engine_root / "inet-4.7.0/examples",
        target, engine_root / "inet-4.7.0/src", output / "ned",
    ]
    command = build_engine_command(
        engine_root, target, result_dir,
        [engine_root / "inet-4.7.0/src/libINET.so", library], ned_paths,
    )
    argv = [
        str(engine_root / "opp-env-venv/bin/opp_env"),
        "run", "-w", str(engine_root), "--init",
        "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build", "-c", command,
    ]
    launch = (
        "source " + shlex.quote(str(engine_root / "activate.sh"))
        + " && " + shlex.join(argv)
    )
    process = subprocess.run(
        ["bash", "-lc", launch], cwd=engine_root,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    log = target / "run.log"
    log.write_text(process.stdout[-200000:], encoding="utf-8")
    if process.returncode:
        raise RuntimeError(mode + ": native Ethernet channel run failed: "
                           + process.stdout[-4500:])
    version = VERSION_LINE.search(process.stdout)
    inet = INET_LIBRARY_LINE.search(process.stdout)
    if (version is None or version.group(1) != "6.4.0"
            or inet is None or Path(inet.group(1)).resolve()
               != (engine_root / "inet-4.7.0/src/libINET.so").resolve()
            or str(library) not in process.stdout):
        raise RuntimeError(mode + ": pinned engine or native observer load not proven")
    scalar_files = list(result_dir.glob("*.sca"))
    if (len(scalar_files) != 1
            or scalar_files[0].stat().st_size > MAX_SCA_BYTES):
        raise RuntimeError(mode + ": unique bounded real .sca not available")
    if scalar_files[0].name != "General-#0.sca":
        raise RuntimeError(mode + ": unexpected native scalar result name")
    vector_file = result_dir / "General-#0.vec"
    index_file = result_dir / "General-#0.vci"
    if (not vector_file.is_file() or vector_file.is_symlink()
            or not index_file.is_file() or index_file.is_symlink()
            or vector_file.stat().st_size > 8 * 1024 * 1024
            or index_file.stat().st_size > 8 * 1024 * 1024):
        raise RuntimeError(mode + ": bounded native UDP packet vector/index unavailable")
    network = generated.network_type.rsplit(".", 1)[-1]
    observed = parse_native_eth_delay_scalars(
        scalar_files[0].read_bytes(), network=network,
    )
    return {
        "scenario": mode,
        "networkType": generated.network_type,
        "sourceNedSha256": digest(path),
        "sourceIniSha256": digest(ini),
        "rawNativeScaSha256": digest(scalar_files[0]),
        "rawNativeVecSha256": digest(vector_file),
        "rawNativeVciSha256": digest(index_file),
        "rawNativeLogSha256": digest(log),
        "probeLibrarySha256": digest(library),
        "observed": observed,
    }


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
        raise RuntimeError("native Ethernet delay research must use clean source HEAD")

    library = build_native_probe(engine_root, output, args.timeout + 50)
    document = infrastructure_document(ssid_mismatch=False)
    cases = [
        run_eth_delay_case(
            engine_root, output, library, document, inventory,
            mode=mode, timeout=args.timeout,
        )
        for mode in MODES
    ]
    if (len({item["networkType"] for item in cases}) != 1
            or cases[0]["sourceNedSha256"] == cases[1]["sourceNedSha256"]
            or cases[0]["sourceIniSha256"] != cases[1]["sourceIniSha256"]):
        raise RuntimeError("native Ethernet cases differ beyond the controlled NED delay")
    verified = verify_native_eth_delay_pair(
        *(item["observed"] for item in cases),
    )
    # A native NED edit alone is insufficient to grant a product adapter.
    # Prove independently that the *authored*, source-validated v3 document
    # now emits the same channel assignment AND reaches a real INET UDP sink.
    product = deepcopy(document)
    if (len(product["relations"]) != 1
            or product["relations"][0]["id"] != "ap-to-wired"
            or product["relations"][0]["properties"].get("channelParameters") != {}):
        raise RuntimeError("untrusted native Ethernet research source topology")
    product["relations"][0]["properties"]["channelParameters"] = {
        "delay": {"type": "duration", "value": "5ms"},
    }
    product_generated = compile_document(validate_document(product, inventory), inventory)
    if (product_generated.ned_source.count(CONTROL) != 1
            or product_generated.ned_source.count(NEEDLE) != 0
            or product_generated.status != "GENERATED_NOT_RUN"):
        raise RuntimeError("product v3 typed Eth100M delay did not emit native-verified NED")
    product_proof = _verified_case(
        "product-authored-eth100m-delay-5ms",
        product, infrastructure_expectations(),
        output=output, engine_root=engine_root,
        inventory_path=args.inventory.resolve(), timeout=args.timeout,
    )
    if (product_proof.get("status") != "CUSTOM_ASSERTIONS_PASSED"
            or product_proof.get("commitSha") != commit
            or not product_proof.get("workingTreeClean")):
        raise RuntimeError("authored v3 Eth100M delay has no same-commit real INET delivery proof")
    report = {
        "schemaVersion": 1,
        "suite": "native-ethernet-channel-delay-control",
        "status": "PASS",
        "sourceCommit": commit,
        "omnetppVersion": "6.4.0",
        "inetVersion": "4.7.0",
        "engineIdentitySha256": identity,
        "observerSourceSha256": digest(
            ROOT / "sim/observers/cpp/EthernetChannelDelayProbe.cc",
        ),
        "observerNedSha256": digest(
            ROOT / "sim/observers/EthernetChannelDelayProbe.ned",
        ),
        "verification": verified,
        "cases": cases,
        "productAuthoredNativeIntegration": product_proof,
        "limitations": [
            "The two compiled C++ channel measurements use a research-only NED edit; product-authored v3 is a distinct, same-commit native UDP execution.",
            "The product adapter admits only a typed Eth100M delay, not arbitrary Ethernet channel fields or other channel types.",
            "The observed 5ms channel setting and positive UDP reception do not establish measured per-packet latency or jitter.",
        ],
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    replayed = replay_native_eth_delay_evidence(output)
    if replayed["verification"] != verified:
        raise RuntimeError("self replay of original native Ethernet channel data failed")
    print(json.dumps({
        "status": "PASS",
        "cases": len(cases),
        "sourceCommit": commit,
        "verification": verified,
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
