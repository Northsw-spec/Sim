#!/usr/bin/env python3
"""Run generated G2 NetworkDocuments through the installed real INET engine.

This is an integration verifier, not a simulator. It writes immutable run
directories and raw OMNeT++ files under work/; it never installs or builds
OMNeT++/INET.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.sca import parse_scalars  # noqa: E402


FIXTURES = {
    "direct-hosts": {"file": "direct-hosts.json", "expected": "success"},
    "switched-hosts": {"file": "switched-hosts.json", "expected": "success"},
    "missing-route": {"file": "missing-route.json", "expected": "no-route"},
}
VERSION_LINE = re.compile(r"^Version: (\d+\.\d+\.\d+), build: ([^,]+),", re.MULTILINE)
INET_LIBRARY_LINE = re.compile(r"calling init: ([^\n]*?/inet-4\.7\.0/src/libINET\.so)")


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def current_commit() -> str | None:
    try:
        result = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return result.stdout.strip()


def clean_state() -> bool | None:
    try:
        result = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return not result.stdout.strip()


def setting_value(scalars: list[dict[str, Any]], module_suffix: str, name: str) -> str | None:
    matches = [
        record["rawValue"] for record in scalars
        if record["name"] == name and record["module"].endswith(module_suffix)
    ]
    if len(matches) > 1:
        raise ValueError(f"ambiguous scalar {name!r} in module suffix {module_suffix!r}")
    return matches[0] if matches else None


def run_case(name: str, fixture: dict[str, Any], inventory: dict[str, Any], engine_root: Path, run_dir: Path) -> dict[str, Any]:
    source_path = ROOT / "tests" / "fixtures" / "g2" / fixture["file"]
    document = json.loads(source_path.read_text(encoding="utf-8"))
    generated = compile_document(document, inventory)
    generated_dir = run_dir / name
    ned_file = generated_dir / generated.ned_path
    ned_file.parent.mkdir(parents=True, exist_ok=True)
    ned_file.write_text(generated.ned_source, encoding="utf-8")
    (generated_dir / "omnetpp.ini").write_text(generated.ini_source, encoding="utf-8")
    (generated_dir / "document.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    results_dir = generated_dir / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    opp_env = engine_root / "opp-env-venv" / "bin" / "opp_env"
    library = engine_root / "inet-4.7.0" / "src" / "libINET.so"
    if not opp_env.is_file() or not library.is_file():
        raise RuntimeError(f"expected reusable --no-build engine files are missing under {engine_root}")
    quoted_generated = shlex.quote(str(generated_dir))
    quoted_results = shlex.quote(str(results_dir))
    command = (
        f"cd {quoted_generated} && LD_DEBUG=libs opp_run "
        f"-l \"$INET_ROOT/src/libINET.so\" "
        f"-n \"$INET_ROOT/examples:{quoted_generated}:$INET_ROOT/src\" "
        f"-f omnetpp.ini -u Cmdenv --result-dir={quoted_results}"
    )
    argv = [
        str(opp_env), "run", "-w", str(engine_root), "--init", "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build", "-c", command,
    ]
    env = os.environ.copy()
    env.setdefault("SIM_ENGINE_ROOT", str(engine_root))
    process = subprocess.run(argv, cwd=engine_root, env=env, capture_output=True, text=True)
    log_path = generated_dir / "run.log"
    log_path.write_text(process.stdout + process.stderr, encoding="utf-8")
    sca_files = sorted(results_dir.glob("*.sca"))
    if process.returncode != 0 or len(sca_files) != 1:
        return {
            "name": name,
            "expected": fixture["expected"],
            "status": "ENGINE_ERROR" if process.returncode else "OBSERVATION_MISSING",
            "exitCode": process.returncode,
            "log": str(log_path.relative_to(ROOT)),
            "rawFiles": {path.name: digest(path) for path in [log_path, *sca_files]},
        }

    scalars = parse_scalars(sca_files[0])
    host_ids = [module["id"] for module in document["modules"] if module["nedType"] == "inet.node.inet.StandardHost"]
    source_name = generated.module_names[host_ids[0]]
    sent = setting_value(scalars, f".{source_name}.app[0]", "Pings sent")
    loss = setting_value(scalars, f".{source_name}.app[0]", "ping loss rate (%)")
    received = setting_value(scalars, f".{source_name}.app[0]", "pingRxSeq:count")
    no_route = setting_value(scalars, f".{source_name}.ipv4.ip", "packetDropNoRouteFound:count")
    expected = fixture["expected"]
    if sent is None or loss is None:
        accepted = False
    elif expected == "success":
        accepted = int(sent) > 0 and float(loss) == 0.0 and received is not None and int(received) > 0
    else:
        accepted = int(sent) > 0 and float(loss) == 100.0 and no_route is not None and int(no_route) > 0

    log_text = log_path.read_text(encoding="utf-8", errors="replace")
    version_match = VERSION_LINE.search(log_text)
    library_match = INET_LIBRARY_LINE.search(log_text)
    raw_files = {path.name: digest(path) for path in [log_path, *sca_files, *sorted(results_dir.glob("*.vec")), *sorted(results_dir.glob("*.vci"))]}
    return {
        "name": name,
        "expected": expected,
        "status": "SCENARIO_VERIFIED" if accepted and process.returncode == 0 and version_match and library_match else "SCENARIO_REJECTED",
        "exitCode": process.returncode,
        "omnetppVersion": version_match.group(1) if version_match else None,
        "omnetppBuild": version_match.group(2) if version_match else None,
        "loadedInetLibrary": library_match.group(1) if library_match else None,
        "observed": {"pingsSent": sent, "pingLossPercent": loss, "pingRxSequenceCount": received, "noRouteDrops": no_route},
        "documentSha256": digest(source_path),
        "nedSha256": digest(ned_file),
        "iniSha256": digest(generated_dir / "omnetpp.ini"),
        "log": str(log_path.relative_to(ROOT)),
        "resultsDirectory": str(results_dir.relative_to(ROOT)),
        "rawFilesSha256": raw_files,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, default=Path(os.environ["SIM_ENGINE_ROOT"]) if os.environ.get("SIM_ENGINE_ROOT") else None)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities" / "inet-4.7.0.json")
    parser.add_argument("--output", type=Path, default=ROOT / "work")
    args = parser.parse_args()
    if args.engine_root is None:
        parser.error("--engine-root or SIM_ENGINE_ROOT is required")
    engine_root = args.engine_root.resolve()
    inventory = json.loads(args.inventory.read_text(encoding="utf-8"))
    args.output.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = args.output / f"g2-engine-{stamp}"
    suffix = 0
    while run_dir.exists():
        suffix += 1
        run_dir = args.output / f"g2-engine-{stamp}-{suffix}"
    run_dir.mkdir(parents=True)

    cases = [run_case(name, fixture, inventory, engine_root, run_dir) for name, fixture in FIXTURES.items()]
    manifest = {
        "schemaVersion": 1,
        "verificationLevel": "real-OMNeT++-INET-simulation",
        "simCommit": current_commit(),
        "simWorkingTreeClean": clean_state(),
        "inetVersionMetadata": inventory["inet"].get("versionFile"),
        "inetSourceCommitPrefix": inventory["inet"].get("sourceCommitPrefix"),
        "inetLibrarySha256": inventory["inet"].get("sharedLibrary", {}).get("sha256"),
        "engineRoot": str(engine_root),
        "cases": cases,
    }
    manifest_path = run_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"manifest": str(manifest_path), "cases": cases}, indent=2))
    return 0 if all(case["status"] == "SCENARIO_VERIFIED" for case in cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
