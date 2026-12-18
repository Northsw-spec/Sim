#!/usr/bin/env python3
"""Build a source-owned Sim C++ extension against installed pinned INET.

The product extension is an actual shared native OMNeT++ library. Source
files and the NED imports are copied from this repository into an isolated
build directory. The script never rebuilds or alters libINET.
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.processes import locked_opp_env_launch  # noqa: E402

HEADER = ROOT / "sim/observers/cpp/ForwardingGraph.h"
# Explicit source code sets. No user-defined build files or paths.
PRODUCT_EXTENSION_SOURCES = {
    "SimLiveScheduler": ("SimLiveScheduler",),
    "SimStpObserver": ("StpResultRecorder",),
    "SimCheckedDhcp": ("CheckedDhcpServer", "Rfc2131DhcpClient"),
    "SimDhcpv6": ("SimDhcpv6Information", "SimDhcpv6IaNa"),
    "SimDns": ("SimDns",),
}

# Compound and inherited ND NED declarations share the IA_NA native source.
EXTRA_NEDS = {"SimDhcpv6": ("SimIpv6NetworkLayer", "SimIpv6NeighbourDiscovery")}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, default=(
        Path(os.environ["SIM_ENGINE_ROOT"]) if os.environ.get("SIM_ENGINE_ROOT") else None))
    parser.add_argument("--output", type=Path, default=ROOT / "work")
    parser.add_argument("--extension", choices=sorted(PRODUCT_EXTENSION_SOURCES),
                        default="SimStpObserver")
    args = parser.parse_args(argv)
    if args.engine_root is None:
        parser.error("--engine-root or SIM_ENGINE_ROOT is required")

    engine_root = args.engine_root.resolve()
    inet_root = engine_root / "inet-4.7.0"
    opp_env = engine_root / "opp-env-venv" / "bin" / "opp_env"
    activate_script = engine_root / "activate.sh"
    library = inet_root / "src" / "libINET.so"
    live = args.extension == "SimLiveScheduler"
    source_directory = ROOT / ("sim/native" if live else "sim/observers/cpp")
    sources = tuple(source_directory / (name + ".cc")
                    for name in PRODUCT_EXTENSION_SOURCES[args.extension])
    ned_names = (*PRODUCT_EXTENSION_SOURCES[args.extension], *EXTRA_NEDS.get(args.extension, ()))
    neds = () if live else tuple(ROOT / "sim/observers" / (name + ".ned") for name in ned_names)
    required = (opp_env, activate_script, library, HEADER, *sources, *neds)
    if not all(path.is_file() and not path.is_symlink() for path in required):
        parser.error("required existing engine or product files are missing")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    suffix = {"SimStpObserver": "stp", "SimCheckedDhcp": "checked-dhcp",
              "SimLiveScheduler": "live", "SimDhcpv6": "dhcpv6", "SimDns": "dns"}[args.extension]
    build_root = args.output.resolve() / f"product-extension-{suffix}-{stamp}"
    index = 0
    while build_root.exists():
        index += 1
        build_root = args.output.resolve() / f"product-extension-{suffix}-{stamp}-{index}"
    source_root = build_root / "source"
    output_root = build_root / "build"
    ned_root = build_root / "ned"
    source_root.mkdir(parents=True)
    (ned_root / "sim" / "observers").mkdir(parents=True)
    output_root.mkdir()
    for path in (*sources, HEADER):
        (source_root / path.name).write_bytes(path.read_bytes())
    for path in neds:
        (ned_root / "sim" / "observers" / path.name).write_bytes(path.read_bytes())

    q_source = shlex.quote(str(source_root))
    q_output = shlex.quote(str(output_root))
    command = (
        f"cd {q_source} && "
        f"opp_makemake -f -s -o {args.extension} "
        '-I "$INET_ROOT/src" -L "$INET_ROOT/out/gcc-release/src" -lINET '
        f"-P {q_source} -O {q_output} && make MODE=release"
    )
    argv = [
        str(opp_env), "run", "-w", str(engine_root),
        "--init", "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build",
    ]
    launch = locked_opp_env_launch(activate_script, argv, command)
    process = subprocess.run(
        ["bash", "-lc", launch], cwd=engine_root, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=170, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    (build_root / "build.log").write_text(
        process.stdout, encoding="utf-8", errors="replace")
    matches = sorted(output_root.rglob("lib" + args.extension + ".so"))
    if process.returncode != 0 or len(matches) != 1:
        print(process.stdout[-12000:], file=sys.stderr)
        print(f"extension build failed: exit={process.returncode}, libraries={len(matches)}",
              file=sys.stderr)
        return 1
    binary = matches[0]
    source_sha = {path.name: sha256(path) for path in (*sources, *neds, HEADER)}
    manifest: dict[str, Any] = {
        "schemaVersion": 1,
        "extensions": [{
            "name": args.extension,
            "nedTypes": [
                "sim.observers." + name
                for name in (*PRODUCT_EXTENSION_SOURCES[args.extension], *EXTRA_NEDS.get(args.extension, ())) if not live
            ],
            "nedRoot": str(ned_root.resolve()),
            "library": str(binary.resolve()),
            "librarySha256": sha256(binary),
            "sourceSha256": source_sha,
        }],
        "engine": {
            "omnetpp": "6.4.0", "inet": "4.7.0",
            "inetLibrarySha256": sha256(library),
        },
        "buildLog": str((build_root / "build.log").resolve()),
    }
    manifest_path = build_root / "extensions.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8")
    print(json.dumps({"manifest": str(manifest_path.resolve()), **manifest},
                     indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
