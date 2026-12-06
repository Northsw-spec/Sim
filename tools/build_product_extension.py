#!/usr/bin/env python3
"""Build a Sim-owned OMNeT++ extension into an isolated ignored work directory.

This utility compiles product code against an already installed OMNeT++/INET
workspace. It never builds or modifies either upstream project.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, default=Path(os.environ["SIM_ENGINE_ROOT"]) if os.environ.get("SIM_ENGINE_ROOT") else None)
    parser.add_argument("--output", type=Path, default=ROOT / "work")
    args = parser.parse_args(argv)
    if args.engine_root is None:
        parser.error("--engine-root or SIM_ENGINE_ROOT is required")

    engine_root = args.engine_root.resolve()
    inet_root = engine_root / "inet-4.7.0"
    opp_env = engine_root / "opp-env-venv" / "bin" / "opp_env"
    activate_script = engine_root / "activate.sh"
    library = inet_root / "src" / "libINET.so"
    source = ROOT / "sim" / "observers" / "cpp" / "StpResultRecorder.cc"
    ned_source = ROOT / "sim" / "observers" / "StpResultRecorder.ned"
    graph_header = source.with_name("ForwardingGraph.h")
    if not all(path.is_file() for path in (opp_env, activate_script, library, source, ned_source, graph_header)):
        parser.error("required existing engine or product extension files are missing; this command will not install or rebuild INET")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    build_root = args.output.resolve() / f"product-extension-stp-{stamp}"
    suffix = 0
    while build_root.exists():
        suffix += 1
        build_root = args.output.resolve() / f"product-extension-stp-{stamp}-{suffix}"
    source_root = build_root / "source"
    output_root = build_root / "build"
    ned_root = build_root / "ned"
    (source_root / "StpResultRecorder.cc").parent.mkdir(parents=True, exist_ok=True)
    (ned_root / "sim" / "observers").mkdir(parents=True, exist_ok=True)
    output_root.mkdir(parents=True)
    (source_root / "StpResultRecorder.cc").write_bytes(source.read_bytes())
    (source_root / graph_header.name).write_bytes(graph_header.read_bytes())
    (ned_root / "sim" / "observers" / "StpResultRecorder.ned").write_bytes(ned_source.read_bytes())

    q_source = shlex.quote(str(source_root))
    q_output = shlex.quote(str(output_root))
    build_command = (
        f"cd {q_source} && "
        f"opp_makemake -f -s -o SimStpObserver "
        f"-I \"$INET_ROOT/src\" -L \"$INET_ROOT/out/gcc-release/src\" -lINET "
        f"-P {q_source} -O {q_output} && make MODE=release"
    )
    argv = [
        str(opp_env), "run", "-w", str(engine_root), "--init", "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build", "-c", build_command,
    ]
    launch = f"source {shlex.quote(str(activate_script))} && {shlex.join(argv)}"
    process = subprocess.run(["bash", "-lc", launch], cwd=engine_root, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (build_root / "build.log").write_text(process.stdout, encoding="utf-8", errors="replace")
    libraries = sorted(output_root.rglob("libSimStpObserver.so"))
    if process.returncode != 0 or len(libraries) != 1:
        print(process.stdout, file=sys.stderr)
        print(f"extension build failed: exit={process.returncode}, libraries={len(libraries)}", file=sys.stderr)
        return 1
    extension_library = libraries[0]
    manifest: dict[str, Any] = {
        "schemaVersion": 1,
        "extensions": [{
            "name": "SimStpObserver",
            "nedTypes": ["sim.observers.StpResultRecorder"],
            "nedRoot": str(ned_root.resolve()),
            "library": str(extension_library.resolve()),
            "librarySha256": sha256(extension_library),
            "sourceSha256": {
                "StpResultRecorder.cc": sha256(source),
                "ForwardingGraph.h": sha256(graph_header),
                "StpResultRecorder.ned": sha256(ned_source),
            },
        }],
        "engine": {
            "omnetpp": "6.4.0",
            "inet": "4.7.0",
            "inetLibrarySha256": sha256(library),
        },
        "buildLog": str((build_root / "build.log").resolve()),
    }
    manifest_path = build_root / "extensions.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"manifest": str(manifest_path.resolve()), **manifest}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
