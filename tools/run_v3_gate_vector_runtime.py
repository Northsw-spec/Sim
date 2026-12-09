#!/usr/bin/env python3
"""Two actual compiled INET gateSize() observations with a controlled delta.

Uses only the pinned OMNeT++ 6.4.0/INET 4.7.0 binary, a separately
compiled Sim-owned observer, and a known working infrastructure fixture.
Does not interpret NED default expressions as runtime counts.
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
from sim.engine_artifacts import engine_hash_is_pinned  # noqa: E402
from tools.run_scenario import (
    build_engine_command, VERSION_LINE, INET_LIBRARY_LINE,
)  # noqa: E402
from tools.typed_v3_infrastructure_fixture import infrastructure_document  # noqa: E402
from tools.verified_native_gate_counts import (  # noqa: E402
    MAX_NATIVE_SCALAR_BYTES, parse_native_gate_size_scalars,
    verify_native_gate_size_matrix,
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def engine_identity(engine_root: Path, inventory: dict) -> dict[str, str]:
    pins = inventory.get("engineArtifacts", {})
    paths = {
        "inetLibrary": engine_root / "inet-4.7.0/src/libINET.so",
        "oppRun": engine_root / pins.get("oppRunPath", "omnetpp-6.4.0/bin/opp_run"),
        "oppEnv": engine_root / pins.get("oppEnvPath", "opp-env-venv/bin/opp_env"),
        "activateScript": engine_root / "activate.sh",
    }
    hashes = {
        name: digest(path) if path.is_file() and not path.is_symlink() else None
        for name, path in paths.items()
    }
    expected = {
        "inetLibrary": "inetLibrarySha256",
        "oppRun": "oppRunSha256",
        "oppEnv": "oppEnvSha256",
        "activateScript": "activateScriptSha256",
    }
    if any(
        not hashes[name] or (
            hashes[name] != pins[expected[name]] if name in {"inetLibrary", "oppRun"}
            else not engine_hash_is_pinned(pins, expected[name], hashes[name])
        )
        for name in paths
    ):
        raise RuntimeError("native gate probe engine binary identity differs from pinned manifest")
    return dict(hashes)


def build_probe(engine_root: Path, output: Path, timeout: int) -> Path:
    source = ROOT / "sim/observers/cpp/GateVectorSizeProbe.cc"
    ned = ROOT / "sim/observers/GateVectorSizeProbe.ned"
    source_root = output / "compiled-source"
    ned_root = output / "ned"
    build_root = output / "compiled-library"
    source_root.mkdir(parents=True, exist_ok=False)
    (ned_root / "sim/observers").mkdir(parents=True, exist_ok=False)
    build_root.mkdir(parents=True, exist_ok=False)
    (source_root / source.name).write_bytes(source.read_bytes())
    (ned_root / "sim/observers" / ned.name).write_bytes(ned.read_bytes())
    command = (
        "cd " + shlex.quote(str(source_root)) + " && "
        + "opp_makemake -f -s -o SimGateVectorProbe "
        + '-I "$INET_ROOT/src" -L "$INET_ROOT/out/gcc-release/src" -lINET '
        + "-P " + shlex.quote(str(source_root))
        + " -O " + shlex.quote(str(build_root))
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
    run = subprocess.run(
        ["bash", "-lc", launch], cwd=engine_root,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    (output / "native-compile.log").write_text(run.stdout[-200000:], encoding="utf-8")
    libraries = list(build_root.rglob("libSimGateVectorProbe.so"))
    if run.returncode or len(libraries) != 1:
        raise RuntimeError("compiling native gateSize observer failed: "
                           + run.stdout[-2400:])
    return libraries[0].resolve()


GATE_MODES = (
    "explicit-1", "explicit-2", "instance-parameter-2", "gate-plusplus-1",
)


def augment_ned(ned: str, *, host_ethg_count: int) -> str:
    """Compatibility entrypoint for isolated explicit-gate fixture tests."""
    if host_ethg_count not in (1, 2):
        raise ValueError("unapproved native gateSize test count")
    return augment_ned_for_mode(ned, f"explicit-{host_ethg_count}")


def augment_ned_for_mode(ned: str, mode: str) -> str:
    """Apply one reviewed, bounded native sizing mechanism to the same network."""
    if mode not in GATE_MODES:
        raise ValueError("unreviewed native gate-size mode")
    package = "package sim.generated;"
    if (ned.count(package) != 1
            or ned.count("    connections:\n") != 1
            or "gateProbe: GateVectorSizeProbe" in ned):
        raise ValueError("untrusted infrastructure NED fixture structure")
    start = ned.find("        hostB: StandardHost {")
    if start < 0:
        raise ValueError("required pinned infrastructure hostB is absent")
    end = ned.find("\n        }", start)
    if end < 0:
        raise ValueError("hostB NED body was not terminated")
    end += len("\n        }")
    section = ned[start:end]
    if section.count("ethg[1];") != 1:
        raise ValueError("infrastructure fixture has no unique hostB ethg[1]")
    if mode in {"explicit-1", "explicit-2"}:
        count = 1 if mode == "explicit-1" else 2
        section = section.replace("ethg[1];", f"ethg[{count}];")
    else:
        gate_declaration = "            gates:\n                ethg[1];\n"
        if section.count(gate_declaration) != 1:
            raise ValueError("untrusted hostB explicit vector declaration")
        section = section.replace(gate_declaration, "")
    ned = ned[:start] + section + ned[end:]
    if mode == "gate-plusplus-1":
        endpoint = "hostB.ethg[0]"
        if ned.count(endpoint) != 1:
            raise ValueError("untrusted native Ethernet connection endpoint")
        ned = ned.replace(endpoint, "hostB.ethg++")
    ned = ned.replace(package,
                      package + "\n\nimport sim.observers.GateVectorSizeProbe;")
    ned = ned.replace(
        "    connections:\n",
        "        gateProbe: GateVectorSizeProbe {\n"
        "        }\n"
        "    connections allowunconnected:\n",
    )
    return ned


def run_case(
    engine_root: Path, output: Path, library: Path,
    document: dict, inventory: dict, mode: str, timeout: int,
) -> dict:
    if mode not in GATE_MODES:
        raise ValueError("unknown runtime NED gate-size mechanism")
    key = {
        "explicit-1": "baseline-explicit-ethg-1",
        "explicit-2": "controlled-explicit-ethg-2",
        "instance-parameter-2": "instance-parameter-ethg-2",
        "gate-plusplus-1": "autoexpanded-ethg-plusplus-1",
    }[mode]
    output = output / key
    output.mkdir(parents=True, exist_ok=False)
    generated = compile_document(validate_document(document, inventory), inventory)
    if generated.status != "GENERATED_NOT_RUN":
        raise RuntimeError("pinned infrastructure fixture did not compile")
    path = output / generated.ned_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(augment_ned_for_mode(generated.ned_source, mode),
                    encoding="utf-8")
    ini = output / "omnetpp.ini"
    ini_source = generated.ini_source
    if mode == "instance-parameter-2":
        if "*.hostB.numEthInterfaces" in ini_source:
            raise RuntimeError("native source already contains gate-size override")
        ini_source = ini_source.rstrip() + "\n*.hostB.numEthInterfaces = 2\n"
    ini.write_text(ini_source, encoding="utf-8")
    result_dir = output / "results"
    result_dir.mkdir()
    probe_root = output.parent / "ned"
    ned_paths = [
        engine_root / "inet-4.7.0/examples",
        output, engine_root / "inet-4.7.0/src", probe_root,
    ]
    command = build_engine_command(
        engine_root, output, result_dir,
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
    result = subprocess.run(
        ["bash", "-lc", launch], cwd=engine_root,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    log = output / "run.log"
    log.write_text(result.stdout[-200000:], encoding="utf-8")
    if result.returncode:
        raise RuntimeError(key + ": actual native engine failed: "
                           + result.stdout[-3000:])
    version = VERSION_LINE.search(result.stdout)
    loaded_inet = INET_LIBRARY_LINE.search(result.stdout)
    if (version is None or version.group(1) != "6.4.0"
            or loaded_inet is None
            or Path(loaded_inet.group(1)).resolve()
               != (engine_root / "inet-4.7.0/src/libINET.so").resolve()
            or str(library) not in result.stdout):
        raise RuntimeError(key + ": pinned OMNeT++/INET and observer load not proven")
    sca = list(result_dir.glob("*.sca"))
    if len(sca) != 1 or sca[0].stat().st_size > MAX_NATIVE_SCALAR_BYTES:
        raise RuntimeError(key + ": missing or oversized native .sca")
    network = generated.network_type.rsplit(".", 1)[-1]
    observed = parse_native_gate_size_scalars(
        sca[0].read_bytes(), network_name=network,
    )
    # EV_INFO output depends on OMNeT++ log settings and is not guaranteed.
    # The five original, owner-bound .sca records are the native proof;
    # never turn optional console messages into mandatory evidence.
    return {
        "scenario": key, "mode": mode, "networkType": generated.network_type,
        "sourceNedSha256": digest(path), "sourceIniSha256": digest(ini),
        "rawNativeScaSha256": digest(sca[0]), "rawNativeLogSha256": digest(log),
        "probeLibrarySha256": digest(library),
        "observed": observed,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, required=True)
    parser.add_argument("--inventory", type=Path,
                        default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    if not 10 <= args.timeout <= 90:
        parser.error("--timeout must be between 10 and 90 seconds")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    engine_root = args.engine_root.resolve()
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    identity = engine_identity(engine_root, inventory)
    source_commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=5,
    ).strip()
    if (not re.fullmatch(r"[a-f0-9]{40}", source_commit)
            or subprocess.check_output(
                ["git", "status", "--porcelain"], cwd=ROOT, text=True, timeout=5,
            ).strip()):
        raise RuntimeError("native gate probe must use a clean, exact source commit")
    library = build_probe(engine_root, output, args.timeout + 50)
    document = infrastructure_document(ssid_mismatch=False)
    results = [
        run_case(engine_root, output, library, document, inventory,
                 mode=mode, timeout=args.timeout)
        for mode in GATE_MODES
    ]
    if (len({item["networkType"] for item in results}) != 1
            or len({item["sourceNedSha256"] for item in results}) != 4
            or results[0]["sourceIniSha256"] != results[1]["sourceIniSha256"]
            or results[0]["sourceIniSha256"] != results[3]["sourceIniSha256"]
            or results[0]["sourceIniSha256"] == results[2]["sourceIniSha256"]):
        raise RuntimeError("native gate-size cases differ in uncontrolled NED/INI inputs")
    checked = verify_native_gate_size_matrix(
        *(item["observed"] for item in results)
    )
    report = {
        "schemaVersion": 1,
        "suite": "pinned-native-runtime-gate-vector-size-falsification",
        "status": "PASS",
        "omnetppVersion": "6.4.0", "inetVersion": "4.7.0",
        "sourceCommit": source_commit,
        "engineIdentitySha256": identity,
        "sourceProbeSha256": digest(ROOT / "sim/observers/cpp/GateVectorSizeProbe.cc"),
        "sourceProbeNedSha256": digest(ROOT / "sim/observers/GateVectorSizeProbe.ned"),
        "verification": checked,
        "cases": results,
        "limitations": [
            "Seven native gateSize/connected-pair scalars on four concrete instantiations only.",
            "Does not infer all NED vector sizes from source declarations.",
            "No new product adapter or protocol correctness is claimed.",
        ],
    }
    (output / "suite-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    print(json.dumps({"status": "PASS", "cases": len(results),
                      "report": str(output / "suite-report.json")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
