#!/usr/bin/env python3
"""Reproduce the Sim INET 4.7.0 carrier correction from the original release objects."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM_LIB = "89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096"
UPSTREAM_SOURCE = "b5cbc416fea139730d71892d64b1f6f037410bbbba96ba44b2eb533d90b0d126"
OSPF_OBJECT = "inet/routing/ospfv2/Ospfv2.o"


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-root", type=Path, required=True,
                        help="original OMNeT++/INET build root with release object files")
    parser.add_argument("--python-runtime", type=Path, required=True,
                        help="original Python 3.12 runtime used to link OMNeT++")
    parser.add_argument("--output", type=Path, required=True, help="new directory for relinked files")
    args = parser.parse_args()
    build = args.build_root.resolve()
    inet = build / "inet-4.7.0"
    omnet = build / "omnetpp-6.4.0"
    source_root = inet / "src"
    upstream_source = source_root / "inet/routing/ospfv2/Ospfv2.cc"
    if digest(source_root / "libINET.so") != UPSTREAM_LIB or digest(upstream_source) != UPSTREAM_SOURCE:
        parser.error("build root does not match the original pinned INET binary and OSPF source")
    makefile = (source_root / "Makefile").read_text(encoding="utf-8")
    object_list = makefile.split("OBJS = \\", 1)[1].split("\n\n", 1)[0]
    names = re.findall(r"\$O/(\S+\.o)", object_list)
    if len(names) < 1000 or names.count(OSPF_OBJECT) != 1:
        parser.error("original release Makefile object list is incomplete")

    work = args.output.resolve()
    work.mkdir(parents=True, exist_ok=False)
    corrected = work / "Ospfv2.cc"
    subprocess.run(
        ["patch", "--fuzz=0", "--output", str(corrected), str(upstream_source),
         str(ROOT / "tools/inet-4.7.0-ospfv2-carrier.patch")],
        check=True,
    )
    corrected_object = work / "Ospfv2.o"
    compile_command = [
        "g++", "-c", "-std=c++17", "-O3", "-DNDEBUG=1", "-g1", "-ffp-contract=off",
        "-fPIC", "-fno-omit-frame-pointer", "-DOMNETPPLIBS_IMPORT", "-DINET_EXPORT",
        "-I.", f"-I{omnet}/include", f"-ffile-prefix-map={work}=inet/routing/ospfv2",
        "-o", str(corrected_object), str(corrected),
    ]
    subprocess.run(compile_command, cwd=source_root, check=True)
    release = inet / "out/gcc-release/src"
    objects = [str(corrected_object if name == OSPF_OBJECT else release / name) for name in names]
    host_libraries = build / "host-deps/usr/lib/x86_64-linux-gnu"
    library = work / "libINET.so"
    link_command = [
        "g++", "-shared", "-fPIC", "-o", str(library), *objects, "-Wl,--no-as-needed",
        "-Wl,--whole-archive", f"-L{host_libraries}", "-lavcodec", "-lavformat", "-lavutil",
        "-lswresample", "-lz3", "-fopenmp", "-Wl,--no-whole-archive", "-loppenvir", "-loppsim",
        "-lstdc++", "-lpython3.12", "-lpthread", "-ldl", "-lutil", "-lm",
        f"-L{args.python_runtime.resolve(strict=True)}/lib", f"-Wl,-rpath,{omnet}/lib", "-Wl,-rpath,.",
        f"-Wl,-rpath,{omnet}/tools/linux.x86_64/lib", "-Wl,--export-dynamic", f"-L{omnet}/lib",
    ]
    subprocess.run(link_command, cwd=source_root, check=True)
    build_manifest = {
        "schemaVersion": 1,
        "source": {
            "inetVersion": "4.7.0",
            "inetCommit": "dfe270b21f38856874e3ba50ef964bd557e4bb99",
            "upstreamLibrarySha256": UPSTREAM_LIB,
            "ospfSourceSha256": UPSTREAM_SOURCE,
            "ospfPatchSha256": digest(ROOT / "tools/inet-4.7.0-ospfv2-carrier.patch"),
            "patchedOspfSourceSha256": digest(corrected),
        },
        "compiler": subprocess.check_output(["g++", "--version"], text=True).splitlines()[0],
        "pythonRuntime": sys.version.splitlines()[0],
        "releaseObjectCount": len(names),
        "correctedOspfObjectSha256": digest(corrected_object),
        "compileCommand": compile_command,
        "linkCommand": link_command,
        "library": {"path": "libINET.so", "sha256": digest(library),
                    "sizeBytes": library.stat().st_size},
    }
    (work / "build-manifest.json").write_text(
        json.dumps(build_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"{digest(library)}  {library}")
    print(f"{digest(corrected)}  {corrected}")


if __name__ == "__main__":
    main()
