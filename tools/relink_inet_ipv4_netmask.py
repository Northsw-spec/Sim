#!/usr/bin/env python3
"""Relink the pinned Sim INET library with the IPv4 netmask delta update.

Requires the ORIGINAL complete release-object build tree, not the smaller
verified runtime archive in third_party/. Never changes the supplied build.
The output is a CANDIDATE until it has its own pinned manifest and native CI.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CURRENT_LIB_SHA256 = "f8f85c034f92573bb11b16035348009459ab866030cc021c975a589ed5da31a7"
CURRENT_SOURCE_SHA256 = "1ab623654711cb8c869e79e710cf229f9ce96b8afc4c5e9e10c65f6740ef003f"
CURRENT_CONFIGURATOR_SOURCE_SHA256 = "1bf2a88043864ee0937c2cf1b0f2bf4d832d3b52ebe29b7232e44c1df12fffe0"
PRISTINE_LIB_SHA256 = "89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096"
CANDIDATE_LIB_SHA256 = "4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0"
EXPECTED_GCC = "g++ (Debian 14.2.0-19) 14.2.0"
INET_SOURCE_COMMIT = "dfe270b21f38856874e3ba50ef964bd557e4bb99"
OMNETPP_SOURCE_COMMIT = "2cf25223fee7c2386f4c610f6fcb12d9585497ab"
OSPF_OBJECT = "inet/routing/ospfv2/Ospfv2.o"
OBJECT = "inet/networklayer/ipv4/Ipv4RoutingTable.o"
CONFIGURATOR_OBJECT = "inet/networklayer/configurator/ipv4/Ipv4NetworkConfigurator.o"
PATCH = ROOT / "tools/inet-4.7.0-ipv4-netmask-idempotence.patch"
CONFIGURATOR_PATCH = ROOT / "tools/inet-4.7.0-ipv4-configurator-idempotence.patch"


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_pristine_source(source: Path) -> None:
    if digest(source) != CURRENT_SOURCE_SHA256:
        raise ValueError("IPv4 input source is not the exact pinned INET 4.7.0 release source")


def require_pristine_configurator_source(source: Path) -> None:
    if digest(source) != CURRENT_CONFIGURATOR_SOURCE_SHA256:
        raise ValueError("IPv4 configurator input source is not the exact pinned INET 4.7.0 release source")


def require_isolated_output(build_root: Path, output: Path) -> None:
    """Never create candidate files inside the release build being verified."""
    if output == build_root or build_root in output.parents:
        raise ValueError("candidate output must be outside the supplied original build root")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-root", required=True, type=Path,
                        help="full original OMNeT++/INET release build, including .o files")
    parser.add_argument("--python-runtime", required=True, type=Path,
                        help="original Python 3.12 linker runtime")
    parser.add_argument("--output", required=True, type=Path,
                        help="new candidate output directory; must not exist")
    args = parser.parse_args()
    compiler = subprocess.check_output(["g++", "--version"], text=True).splitlines()[0]
    if compiler != EXPECTED_GCC:
        parser.error(f"compiler is not the pinned GCC build: expected {EXPECTED_GCC!r}, got {compiler!r}")
    build = args.build_root.resolve(strict=True)
    inet = build / "inet-4.7.0"
    omnet = build / "omnetpp-6.4.0"
    src = inet / "src"
    upstream = src / "inet/networklayer/ipv4/Ipv4RoutingTable.cc"
    upstream_configurator = src / "inet/networklayer/configurator/ipv4/Ipv4NetworkConfigurator.cc"
    original_lib = src / "libINET.so"
    if digest(original_lib) != PRISTINE_LIB_SHA256:
        parser.error("input library is not the original unpatched INET 4.7.0 release binary")
    if not upstream.is_file() or not upstream_configurator.is_file() or not PATCH.is_file() or not CONFIGURATOR_PATCH.is_file():
        parser.error("missing pinned IPv4 source or product patch")
    try:
        require_pristine_source(upstream)
        require_pristine_configurator_source(upstream_configurator)
        require_isolated_output(build, args.output.resolve())
    except ValueError as exc:
        parser.error(str(exc))
    makefile = (src / "Makefile").read_text(encoding="utf-8")
    marker = "OBJS = " + chr(92)
    if marker not in makefile:
        parser.error("could not find the original INET object list")
    object_list = makefile.split(marker, 1)[1].split("\n\n", 1)[0]
    names = re.findall(r"\$O/(\S+\.o)", object_list)
    if (len(names) < 1000 or OBJECT not in names or CONFIGURATOR_OBJECT not in names or OSPF_OBJECT not in names
            or len(names) != len(set(names))
            or any(Path(name).is_absolute() or ".." in Path(name).parts for name in names)):
        parser.error("original release object list is incomplete, unsafe or ambiguous")
    release = inet / "out/gcc-release/src"
    missing = [str(release / name) for name in names if not (release / name).is_file()]
    if missing:
        parser.error(f"original pinned release objects are missing ({len(missing)}); first: {missing[0]}")
    release_object_sha256 = [
        {"path": name, "sha256": digest(release / name)} for name in names
    ]

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    # Reproduce the shipping OSPF-corrected binary before trusting these
    # objects and linker inputs. An installed library alone proves neither.
    ospf_control = output / "ospf-control"
    subprocess.run([
        sys.executable, str(ROOT / "tools/relink_inet_ospfv2.py"),
        "--build-root", str(build), "--python-runtime", str(args.python_runtime),
        "--output", str(ospf_control),
    ], check=True)
    if digest(ospf_control / "libINET.so") != CURRENT_LIB_SHA256:
        parser.error("release objects and linker inputs failed to reproduce the pinned OSPF library")

    corrected = output / "Ipv4RoutingTable.cc"
    subprocess.run(["patch", "--fuzz=0", "--output", str(corrected),
                    str(upstream), str(PATCH)], check=True)
    compiled = output / "Ipv4RoutingTable.o"
    compile_route_command = [
        "g++", "-c", "-std=c++17", "-O3", "-DNDEBUG=1", "-g1",
        "-ffp-contract=off", "-fPIC", "-fno-omit-frame-pointer",
        "-DOMNETPPLIBS_IMPORT", "-DINET_EXPORT", "-I.",
        f"-I{omnet}/include", f"-ffile-prefix-map={output}=inet/networklayer/ipv4",
        "-o", str(compiled), str(corrected)
    ]
    subprocess.run(compile_route_command, cwd=src, check=True)

    corrected_configurator = output / "Ipv4NetworkConfigurator.cc"
    subprocess.run(["patch", "--fuzz=0", "--output", str(corrected_configurator),
                    str(upstream_configurator), str(CONFIGURATOR_PATCH)], check=True)
    compiled_configurator = output / "Ipv4NetworkConfigurator.o"
    compile_configurator_command = [
        "g++", "-c", "-std=c++17", "-O3", "-DNDEBUG=1", "-g1",
        "-ffp-contract=off", "-fPIC", "-fno-omit-frame-pointer",
        "-DOMNETPPLIBS_IMPORT", "-DINET_EXPORT", "-I.",
        f"-I{omnet}/include", f"-ffile-prefix-map={output}=inet/networklayer/configurator/ipv4",
        "-o", str(compiled_configurator), str(corrected_configurator)
    ]
    subprocess.run(compile_configurator_command, cwd=src, check=True)

    replacements = {OBJECT: compiled, CONFIGURATOR_OBJECT: compiled_configurator,
                    OSPF_OBJECT: ospf_control / "Ospfv2.o"}
    objects = [str(replacements.get(name, release / name)) for name in names]
    host_libraries = build / "host-deps/usr/lib/x86_64-linux-gnu"
    target = output / "libINET.so"
    link_command = [
        "g++", "-shared", "-fPIC", "-o", str(target), *objects, "-Wl,--no-as-needed",
        "-Wl,--whole-archive", f"-L{host_libraries}",
        "-lavcodec", "-lavformat", "-lavutil", "-lswresample", "-lz3",
        "-fopenmp", "-Wl,--no-whole-archive", "-loppenvir", "-loppsim",
        "-lstdc++", "-lpython3.12", "-lpthread", "-ldl", "-lutil", "-lm",
        f"-L{args.python_runtime.resolve(strict=True)}/lib",
        f"-Wl,-rpath,{omnet}/lib", "-Wl,-rpath,.",
        f"-Wl,-rpath,{omnet}/tools/linux.x86_64/lib",
        "-Wl,--export-dynamic", f"-L{omnet}/lib"
    ]
    subprocess.run(link_command, cwd=src, check=True)
    candidate_hash = digest(target)
    if candidate_hash != CANDIDATE_LIB_SHA256:
        parser.error(
            "relinked product candidate is not the independently reproduced binary: "
            f"expected {CANDIDATE_LIB_SHA256}, got {candidate_hash}"
        )
    linked_objects = []
    for name in names:
        object_path = replacements.get(name, release / name)
        linked_objects.append({
            "releaseObjectPath": name,
            "linkedObjectPath": (str(object_path.relative_to(output))
                                 if object_path.is_relative_to(output)
                                 else f"original-release/{name}"),
            "sha256": digest(object_path),
        })
    ospf_manifest = json.loads((ospf_control / "build-manifest.json").read_text(encoding="utf-8"))
    build_manifest = {
        "schemaVersion": 1,
        "product": "Sim pinned INET 4.7.0 IPv4 route-idempotence library",
        "source": {
            "inetVersion": "4.7.0", "inetCommit": INET_SOURCE_COMMIT,
            "omnetppVersion": "6.4.0", "omnetppCommit": OMNETPP_SOURCE_COMMIT,
            "pristineLibrarySha256": PRISTINE_LIB_SHA256,
            "routeSourceSha256": CURRENT_SOURCE_SHA256,
            "configuratorSourceSha256": CURRENT_CONFIGURATOR_SOURCE_SHA256,
            "patchedRouteSourceSha256": digest(corrected),
            "patchedConfiguratorSourceSha256": digest(corrected_configurator),
        },
        "patches": {
            "ospfCarrier": {
                "path": "tools/inet-4.7.0-ospfv2-carrier.patch",
                "sha256": ospf_manifest["source"]["ospfPatchSha256"],
                "upstreamSourceSha256": ospf_manifest["source"]["ospfSourceSha256"],
                "patchedSourceSha256": ospf_manifest["source"]["patchedOspfSourceSha256"],
            },
            "ipv4NetmaskRoutes": {
                "path": str(PATCH.relative_to(ROOT)),
                "sha256": digest(PATCH),
                "upstreamSourceSha256": CURRENT_SOURCE_SHA256,
                "patchedSourceSha256": digest(corrected),
            },
            "ipv4NetworkConfigurator": {
                "path": str(CONFIGURATOR_PATCH.relative_to(ROOT)),
                "sha256": digest(CONFIGURATOR_PATCH),
                "upstreamSourceSha256": CURRENT_CONFIGURATOR_SOURCE_SHA256,
                "patchedSourceSha256": digest(corrected_configurator),
            },
        },
        "compiler": compiler,
        "pythonRuntime": sys.version.splitlines()[0],
        "releaseObjectCount": len(names),
        "releaseObjects": release_object_sha256,
        "linkedObjects": linked_objects,
        "buildCommands": {
            "ospfControl": ospf_manifest,
            "compileIpv4RoutingTable": compile_route_command,
            "compileIpv4NetworkConfigurator": compile_configurator_command,
            "linkProductLibrary": link_command,
        },
        "controlLibrarySha256": digest(ospf_control / "libINET.so"),
        "candidateLibrary": {
            "path": "libINET.so", "sha256": candidate_hash,
            "sizeBytes": target.stat().st_size,
        },
    }
    build_manifest_path = output / "build-manifest.json"
    build_manifest_path.write_text(
        json.dumps(build_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"candidate libINET.so SHA-256: {digest(target)}")
    print(f"patched Ipv4RoutingTable.cc SHA-256: {digest(corrected)}")
    print(f"patched Ipv4NetworkConfigurator.cc SHA-256: {digest(corrected_configurator)}")
    print(f"source patch SHA-256: {digest(PATCH)}")
    print(f"configurator patch SHA-256: {digest(CONFIGURATOR_PATCH)}")
    print(f"release object count: {len(names)}")
    print(f"build-manifest SHA-256: {digest(build_manifest_path)}")
    print("CANDIDATE ONLY: do not update a shipping engine hash until native "
          "regressions, replay and full bundle reproducibility have passed.")


if __name__ == "__main__":
    main()
