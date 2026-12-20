#!/usr/bin/env python3
"""Verify Sim's pinned engine archive, build record and official upstream releases."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "third_party/sim_engine_linux_x86_64"
ENGINE_ARCHIVE_SHA256 = "caf2461099ea4d635221ab91a55e66b35cc5d62a0fdf57c119811567439d061b"
ENGINE_ARCHIVE_SIZE = 233607808
INET_LIBRARY_SHA256 = "4774436ce61c75faad390a42f1bd9c8ce769a776c914dd8b67385bfe436f49d0"
OPP_RUN_SHA256 = "ec6682b0d26f3756d4cc1a173bf972547f0822d03e2a56aca5754e764c731913"
BUILD_RECORD_SHA256 = "7892afa182253f427620ee4db056071540e9a7a00fea90ace1d24f45761f0082"

UPSTREAM = {
    "omnetpp": {
        "repository": "omnetpp/omnetpp",
        "tag": "omnetpp-6.4.0",
        "commit": "2cf25223fee7c2386f4c610f6fcb12d9585497ab",
        "version": "6.4.0",
        "asset": "omnetpp-6.4.0-linux-x86_64.tgz",
        "assetSha256": "2dd2cfbd388e50e843f5713716f065e878df7bb104b69f3435f740b37b21d459",
    },
    "inet": {
        "repository": "inet-framework/inet",
        "tag": "v4.7.0",
        "commit": "dfe270b21f38856874e3ba50ef964bd557e4bb99",
        "version": "4.7.0",
        "asset": "inet-4.7.0-src.tgz",
        "assetSha256": "0de338f8de6acafa054627ed879efb49137973316cddbc161f60968faa8e4878",
    },
}
EXPECTED_FILES = {
    "omnetpp-6.4.0/bin/opp_run": OPP_RUN_SHA256,
    "inet-4.7.0/src/libINET.so": INET_LIBRARY_SHA256,
}
BUILD_RECORD = "inet-4.7.0/ipv4-product-build-manifest.json"
MANIFEST_SHA256 = "08f402aec1f00a576ac71988062e193694ff746227f6d739663ebd22bf99f5ef"
REVIEWED_MAIN_MANIFEST_GIT_BLOB = "b844d7773fc90803d41fba04272ceacd161d10f3"
EXPECTED_RELINKED_OBJECTS = {
    "inet/networklayer/configurator/ipv4/Ipv4NetworkConfigurator.o":
        "47622aea385574654813a405c6456d87206608f70ef0c1ffeb488c2369095feb",
    "inet/networklayer/ipv4/Ipv4RoutingTable.o":
        "685a29d3444743b60f1ef1f1be52fbb5b38be57dbfb5587111728883beb8fd73",
    "inet/routing/ospfv2/Ospfv2.o":
        "459a2532a4ee3130857bbd5aebe9306cb08299c51acc3f6a22bccd00e7355e60",
}
EXPECTED_PATCHED_SOURCES = {
    "inet-4.7.0/src/inet/networklayer/ipv4/Ipv4RoutingTable.cc":
        "99e234d4ab0142ce61609263b9e99f2e7465fb48c0bc460665fa85a98ea83324",
    "inet-4.7.0/src/inet/networklayer/configurator/ipv4/Ipv4NetworkConfigurator.cc":
        "bf45351d387cb914655dbd0184567c20ebaa76313c6f9ce93e10e408907f4278",
    "inet-4.7.0/src/inet/routing/ospfv2/Ospfv2.cc":
        "c506bb263393fb647f3676698c09d3ac70f97a691b70ef5e22273c85b04dd4cd",
}


class AuditError(RuntimeError):
    pass


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise AuditError("duplicate JSON field: " + key)
        result[key] = value
    return result


def _read_json(path: Path, limit: int) -> dict[str, Any]:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            raise AuditError("missing, symlinked or over-sized JSON file: " + str(path))
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_pairs)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AuditError("could not read strict JSON file " + str(path)) from error
    if not isinstance(data, dict):
        raise AuditError("JSON root must be an object: " + str(path))
    return data


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _git_blob_sha1(path: Path) -> str:
    data = path.read_bytes()
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data, usedforsecurity=False).hexdigest()


def validate_manifest_contract(manifest: dict[str, Any]) -> dict[str, Any]:
    """Cross-check package hashes, upstream identities and rebuilt INET provenance."""
    manifest_path = PACKAGE / "manifest.json"
    if _sha256(manifest_path) != MANIFEST_SHA256:
        raise AuditError("engine manifest SHA-256 differs from the reviewed main-branch copy")
    if _git_blob_sha1(manifest_path) != REVIEWED_MAIN_MANIFEST_GIT_BLOB:
        raise AuditError("engine manifest differs from the version reviewed on the main branch")
    archive = manifest.get("archive")
    if (not isinstance(archive, dict) or archive.get("sha256") != ENGINE_ARCHIVE_SHA256
            or archive.get("sizeBytes") != ENGINE_ARCHIVE_SIZE):
        raise AuditError("engine archive digest/size differs from the independent Sim pin")
    checksum_file = PACKAGE / "SHA256SUMS"
    expected_sums = {
        item["path"]: item["sha256"]
        for item in archive.get("parts", [])
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    if len(expected_sums) != archive.get("partCount") or len(expected_sums) != 6:
        raise AuditError("engine archive part inventory is incomplete")
    if len(archive.get("parts", [])) != 6:
        raise AuditError("the reviewed engine bundle must contain exactly six archive parts")
    if not checksum_file.is_file() or checksum_file.is_symlink():
        raise AuditError("engine SHA256SUMS is missing or is a symlink")
    checksum_rows = {}
    for line in checksum_file.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  (chunks/engine\.tar\.xz\.part[0-9]{3})", line)
        if match is None or match.group(2) in checksum_rows:
            raise AuditError("engine SHA256SUMS contains malformed or duplicate rows")
        checksum_rows[match.group(2)] = match.group(1)
    if checksum_rows != expected_sums:
        raise AuditError("engine SHA256SUMS does not match the reviewed manifest parts")
    components = manifest.get("components")
    if not isinstance(components, dict):
        raise AuditError("engine component provenance is missing")
    for name, pin in UPSTREAM.items():
        component = components.get(name)
        if (not isinstance(component, dict) or component.get("version") != pin["version"]
                or component.get("sourceCommit") != pin["commit"]
                or component.get("sourceTag", pin["tag"]) != pin["tag"]):
            raise AuditError(name + " version/tag/commit does not match the reviewed upstream pin")
    digests = manifest.get("sha256")
    if (not isinstance(digests, dict) or digests.get("libINET.so") != INET_LIBRARY_SHA256
            or digests.get("opp_run") != OPP_RUN_SHA256):
        raise AuditError("critical compiled engine digest differs from the independent Sim pin")
    tree = manifest.get("tree")
    entries = tree.get("entries") if isinstance(tree, dict) else None
    if not isinstance(entries, list):
        raise AuditError("engine tree hash inventory is missing")
    by_path = {}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise AuditError("malformed file entry in engine hash inventory")
        if entry["path"] in by_path:
            raise AuditError("duplicate path in engine hash inventory")
        by_path[entry["path"]] = entry
    for path, digest in EXPECTED_FILES.items():
        entry = by_path.get(path)
        if not isinstance(entry, dict) or entry.get("type") != "file" or entry.get("sha256") != digest:
            raise AuditError("critical binary is not pinned in the archive file inventory: " + path)

    provenance = manifest.get("buildProvenance")
    if (not isinstance(provenance, dict) or provenance.get("path") != BUILD_RECORD
            or provenance.get("sha256") != BUILD_RECORD_SHA256
            or provenance.get("candidateLibrarySha256") != INET_LIBRARY_SHA256
            or provenance.get("compiler") != "g++ (Debian 14.2.0-19) 14.2.0"
            or provenance.get("releaseObjectCount") != 1684):
        raise AuditError("custom INET build record does not attest the pinned library/compiler/object count")
    build_entry = by_path.get(BUILD_RECORD)
    if (not isinstance(build_entry, dict) or build_entry.get("type") != "file"
            or build_entry.get("sha256") != BUILD_RECORD_SHA256):
        raise AuditError("custom INET build record is missing from the archived file inventory")

    inet = components["inet"]
    patch_records = {
        "ipv4NetmaskRoutesPatch": inet.get("ipv4NetmaskRoutesPatch"),
        "ipv4NetworkConfiguratorPatch": inet.get("ipv4NetworkConfiguratorPatch"),
        "localPatch": inet.get("localPatch"),
    }
    if any(not isinstance(patch, dict) for patch in patch_records.values()):
        raise AuditError("INET patch provenance is incomplete")
    if (patch_records["ipv4NetmaskRoutesPatch"].get("upstreamSourceSha256")
            != "1ab623654711cb8c869e79e710cf229f9ce96b8afc4c5e9e10c65f6740ef003f"
            or patch_records["ipv4NetworkConfiguratorPatch"].get("upstreamSourceSha256")
            != "1bf2a88043864ee0937c2cf1b0f2bf4d832d3b52ebe29b7232e44c1df12fffe0"
            or patch_records["localPatch"].get("upstreamLibrarySha256")
            != "89dc037f8cce599ac74d0e84b1f7ce5a212fd87e1de7278fc8906b82caf45096"):
        raise AuditError("patched INET inputs do not identify the reviewed upstream files/library")
    for key in ("ipv4NetmaskRoutesPatch", "ipv4NetworkConfiguratorPatch", "localPatch"):
        patch = inet.get(key)
        if not isinstance(patch, dict) or not re.fullmatch(r"[a-f0-9]{64}", patch.get("sha256", "")):
            raise AuditError("missing or malformed INET patch provenance: " + key)
        path = ROOT / patch.get("path", "")
        if not path.is_file() or path.is_symlink() or _sha256(path) != patch["sha256"]:
            raise AuditError("INET patch bytes differ from package provenance: " + key)
    declared_patched_sources = {
        inet["ipv4NetmaskRoutesPatch"]["patchedSourceSha256"]:
            "inet-4.7.0/src/inet/networklayer/ipv4/Ipv4RoutingTable.cc",
        inet["ipv4NetworkConfiguratorPatch"]["patchedSourceSha256"]:
            "inet-4.7.0/src/inet/networklayer/configurator/ipv4/Ipv4NetworkConfigurator.cc",
        "c506bb263393fb647f3676698c09d3ac70f97a691b70ef5e22273c85b04dd4cd":
            "inet-4.7.0/src/inet/routing/ospfv2/Ospfv2.cc",
    }
    if declared_patched_sources != {digest: path for path, digest in EXPECTED_PATCHED_SOURCES.items()}:
        raise AuditError("patched INET source hashes do not match the reviewed patch targets")
    for path, digest in EXPECTED_PATCHED_SOURCES.items():
        entry = by_path.get(path)
        if (not isinstance(entry, dict) or entry.get("type") != "file"
                or entry.get("sha256") != digest):
            raise AuditError("patched INET source hash is absent from the archive inventory: " + path)
    return {
        "engineArchiveSha256": ENGINE_ARCHIVE_SHA256,
        "engineArchiveSizeBytes": ENGINE_ARCHIVE_SIZE,
        "engineManifestSha256": MANIFEST_SHA256,
        "reviewedMainManifestGitBlob": REVIEWED_MAIN_MANIFEST_GIT_BLOB,
        "criticalBinaries": EXPECTED_FILES,
        "omnetppSourceCommit": UPSTREAM["omnetpp"]["commit"],
        "inetSourceCommit": UPSTREAM["inet"]["commit"],
        "inetBuildManifestSha256": BUILD_RECORD_SHA256,
        "inetCompiler": provenance["compiler"],
        "inetReleaseObjectCount": provenance["releaseObjectCount"],
    }


def _api_json(url: str) -> dict[str, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "Northsw-Sim-engine-provenance-audit",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("SIM_GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request(url, headers=headers)
    try:
        with urlopen(request, timeout=30) as response:
            if response.status != 200:
                raise AuditError("GitHub API returned HTTP " + str(response.status))
            data = json.loads(response.read(2 * 1024 * 1024 + 1), object_pairs_hook=_unique_pairs)
    except (OSError, URLError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AuditError("could not read official GitHub upstream metadata: " + url) from error
    if not isinstance(data, dict):
        raise AuditError("GitHub API response was not a JSON object")
    return data


def resolve_tag_commit(repository: str, tag: str, fetch: Callable[[str], dict[str, Any]] = _api_json) -> str:
    ref_url = f"https://api.github.com/repos/{repository}/git/ref/tags/{quote(tag, safe='')}"
    reference = fetch(ref_url)
    target = reference.get("object")
    for _ in range(5):
        if not isinstance(target, dict) or not isinstance(target.get("sha"), str):
            raise AuditError("upstream tag reference is malformed: " + repository + ":" + tag)
        if target.get("type") == "commit":
            return target["sha"]
        if target.get("type") != "tag":
            break
        tag_object = fetch(f"https://api.github.com/repos/{repository}/git/tags/{target['sha']}")
        target = tag_object.get("object")
    raise AuditError("upstream release tag did not resolve to a commit: " + repository + ":" + tag)


def verify_official_release(pin: dict[str, str], fetch: Callable[[str], dict[str, Any]] = _api_json) -> None:
    repository, tag = pin["repository"], pin["tag"]
    actual_commit = resolve_tag_commit(repository, tag, fetch)
    if actual_commit != pin["commit"]:
        raise AuditError("official upstream tag moved or changed: " + repository + ":" + tag)
    release = fetch(f"https://api.github.com/repos/{repository}/releases/tags/{quote(tag, safe='')}")
    if release.get("tag_name") != tag or release.get("draft") or release.get("prerelease"):
        raise AuditError("official upstream release is not the expected published release: " + repository)
    assets = release.get("assets")
    asset = next((item for item in assets if isinstance(item, dict) and item.get("name") == pin["asset"]),
                 None) if isinstance(assets, list) else None
    if not isinstance(asset, dict) or asset.get("digest") != "sha256:" + pin["assetSha256"]:
        raise AuditError("official upstream release asset digest differs: " + pin["asset"])


def verify_installed_engine(engine_root: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    engine_root = engine_root.resolve(strict=True)
    module = _load_restore_engine()
    tree = module.verify_installed_engine(engine_root, manifest)
    dependencies = module.check_dependencies(engine_root)
    module.verify_runtime(engine_root)
    for path, digest in EXPECTED_FILES.items():
        candidate = engine_root / path
        if _sha256(candidate) != digest:
            raise AuditError("installed engine binary SHA-256 mismatch: " + path)
    build_path = engine_root / BUILD_RECORD
    if _sha256(build_path) != BUILD_RECORD_SHA256:
        raise AuditError("installed INET build manifest hash mismatch")
    build = _read_json(build_path, 16 * 1024 * 1024)
    candidate = build.get("candidateLibrary")
    release_objects = build.get("releaseObjects", [])
    linked_objects = build.get("linkedObjects", [])
    if (not isinstance(candidate, dict) or candidate.get("path") != "libINET.so"
            or candidate.get("sha256") != INET_LIBRARY_SHA256
            or candidate.get("sizeBytes") != 221040064
            or build.get("compiler") != "g++ (Debian 14.2.0-19) 14.2.0"
            or build.get("releaseObjectCount") != 1684
            or not isinstance(release_objects, list) or len(release_objects) != 1684
            or not isinstance(linked_objects, list) or len(linked_objects) != 1684):
        raise AuditError("installed INET build record is incomplete or inconsistent")
    release = {}
    for item in release_objects:
        if (not isinstance(item, dict) or not isinstance(item.get("path"), str)
                or item["path"] in release or not re.fullmatch(r"[a-f0-9]{64}", item.get("sha256", ""))):
            raise AuditError("installed INET release-object hash record is malformed or duplicated")
        release[item["path"]] = item["sha256"]
    linked = {}
    for item in linked_objects:
        if (not isinstance(item, dict) or item.get("releaseObjectPath") not in release
                or item["releaseObjectPath"] in linked
                or not re.fullmatch(r"[a-f0-9]{64}", item.get("sha256", ""))):
            raise AuditError("installed INET link-object hash record is malformed or duplicated")
        linked[item["releaseObjectPath"]] = item["sha256"]
    if set(linked) != set(release):
        raise AuditError("INET link record does not cover every declared release object")
    changed = {path: digest for path, digest in linked.items() if release[path] != digest}
    if changed != EXPECTED_RELINKED_OBJECTS:
        raise AuditError("INET linked objects differ from upstream outside the three reviewed replacements")
    source = build.get("source")
    if (not isinstance(source, dict) or source.get("inetCommit") != UPSTREAM["inet"]["commit"]
            or source.get("omnetppCommit") != UPSTREAM["omnetpp"]["commit"]):
        raise AuditError("installed INET build record points to different upstream sources")
    return {"tree": tree, "resolvedDependencies": len(dependencies), "oppRun": "6.4.0",
            "inet": "4.7.0", "runtimeLoad": "PASS"}


def _load_restore_engine():
    import importlib.util

    restore_path = PACKAGE / "restore_engine.py"
    spec = importlib.util.spec_from_file_location("sim_restore_engine", restore_path)
    if spec is None or spec.loader is None:
        raise AuditError("could not load pinned engine verifier")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-upstream", action="store_true",
                        help="verify exact release tags and asset hashes using the official GitHub API")
    parser.add_argument("--engine-root", type=Path,
                        help="also hash, load and run the installed engine after full-tree verification")
    args = parser.parse_args(argv)
    try:
        manifest = _read_json(PACKAGE / "manifest.json", 16 * 1024 * 1024)
        summary = validate_manifest_contract(manifest)
        restore_engine = _load_restore_engine()
        with tempfile.TemporaryFile() as joined:
            restore_engine.verify_and_join(manifest, joined)
            members = restore_engine.inspect_archive(joined, manifest)
        summary["archiveMembersVerified"] = len(members)
        if args.verify_upstream:
            for name, pin in UPSTREAM.items():
                verify_official_release(pin)
            summary["officialUpstreamRefsAndReleaseDigests"] = "PASS"
        if args.engine_root is not None:
            summary["installed"] = verify_installed_engine(args.engine_root, manifest)
        print(json.dumps({"status": "ENGINE_PROVENANCE_VERIFIED", **summary}, sort_keys=True))
        return 0
    except (AuditError, OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
        print("audit_engine_provenance.py: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
