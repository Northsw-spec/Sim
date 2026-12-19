#!/usr/bin/env python3
"""Verify and restore the pinned OMNeT++/INET runtime from local or supplied chunks."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any


PACKAGE_ROOT = Path(__file__).resolve().parent
MAX_PART_BYTES = 40 * 1024 * 1024
COPY_BUFFER = 1024 * 1024


class RestoreError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(COPY_BUFFER):
            digest.update(chunk)
    return digest.hexdigest()


def safe_relative(value: str, label: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value or "\0" in value:
        raise RestoreError(f"invalid {label}: {value!r}")
    pieces = value.split("/")
    path = PurePosixPath(value)
    if path.is_absolute() or any(piece in {"", ".", ".."} for piece in pieces):
        raise RestoreError(f"unsafe {label}: {value!r}")
    return path


def load_manifest() -> dict[str, Any]:
    path = PACKAGE_ROOT / "manifest.json"
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RestoreError(f"cannot read manifest.json: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != 1:
        raise RestoreError("unsupported or malformed package manifest")
    return manifest


def verify_and_join(
    manifest: dict[str, Any], archive_file, *, chunks_dir: Path | None = None,
) -> dict[str, Any]:
    """Assemble only SHA-pinned parts from one explicitly chosen directory.

    No remote fetch or fallback to repository blobs is permitted when an
    external directory is selected. This separates engine provisioning from
    the immutable manifest, extraction and runtime verification contracts.
    """
    source = PACKAGE_ROOT / "chunks" if chunks_dir is None else Path(chunks_dir)
    if not source.is_absolute():
        raise RestoreError("engine chunks directory must be absolute")
    # Refuse symlink-based path substitution, including symlinked ancestors.
    if any(component.is_symlink() for component in (source, *source.parents)):
        raise RestoreError("engine chunks directory must not traverse symlinks")
    try:
        info = source.lstat()
    except OSError as error:
        raise RestoreError(f"engine chunks directory is missing: {error}") from error
    if not stat.S_ISDIR(info.st_mode):
        raise RestoreError("engine chunks directory is not a real directory")
    archive = manifest.get("archive")
    if not isinstance(archive, dict):
        raise RestoreError("manifest archive record is missing")
    parts = archive.get("parts")
    if not isinstance(parts, list) or not parts:
        raise RestoreError("manifest has no archive parts")
    if archive.get("partCount") != len(parts):
        raise RestoreError("archive part count does not match manifest")

    digest = hashlib.sha256()
    total = 0
    for expected in parts:
        if not isinstance(expected, dict):
            raise RestoreError("malformed archive part entry")
        relative = safe_relative(expected.get("path"), "archive part path")
        if len(relative.parts) != 2 or relative.parts[0] != "chunks":
            raise RestoreError(f"archive part must be stored under chunks/: {relative}")
        part = source / relative.name
        try:
            info = part.lstat()
        except OSError as error:
            raise RestoreError(f"missing archive part {relative}: {error}") from error
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_PART_BYTES:
            raise RestoreError(f"archive part is not a regular file <=40 MiB: {relative}")
        if info.st_size != expected.get("sizeBytes"):
            raise RestoreError(f"archive part size mismatch: {relative}")
        part_hash = sha256_file(part)
        if part_hash != expected.get("sha256"):
            raise RestoreError(f"archive part SHA-256 mismatch: {relative}")
        with part.open("rb") as stream:
            while chunk := stream.read(COPY_BUFFER):
                archive_file.write(chunk)
                digest.update(chunk)
                total += len(chunk)

    if total != archive.get("sizeBytes"):
        raise RestoreError("combined archive size does not match manifest")
    if digest.hexdigest() != archive.get("sha256"):
        raise RestoreError("combined archive SHA-256 mismatch")
    archive_file.flush()
    archive_file.seek(0)
    return archive


def normalize_link(member_path: PurePosixPath, target: str) -> PurePosixPath:
    if not target or target.startswith("/") or "\\" in target or "\0" in target:
        raise RestoreError(f"unsafe symlink target for {member_path}: {target!r}")
    stack = list(member_path.parent.parts)
    for component in target.split("/"):
        if component in {"", "."}:
            continue
        if component == "..":
            if not stack:
                raise RestoreError(f"symlink escapes engine root: {member_path} -> {target}")
            stack.pop()
        else:
            stack.append(component)
    return PurePosixPath(*stack)


def inspect_archive(archive_file, manifest: dict[str, Any]) -> list[tarfile.TarInfo]:
    tree = manifest.get("tree")
    entries = tree.get("entries") if isinstance(tree, dict) else None
    if not isinstance(entries, list):
        raise RestoreError("manifest extracted-file inventory is missing")
    expected: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise RestoreError("malformed extracted-file inventory entry")
        path = str(safe_relative(entry.get("path"), "manifest tree path"))
        if path in expected:
            raise RestoreError(f"duplicate path in manifest tree: {path}")
        expected[path] = entry

    archive_file.seek(0)
    try:
        with tarfile.open(fileobj=archive_file, mode="r:xz") as tar:
            members = tar.getmembers()
    except (tarfile.TarError, OSError, EOFError) as error:
        raise RestoreError(f"cannot read xz tar archive: {error}") from error

    seen: dict[str, tarfile.TarInfo] = {}
    symlinks: set[str] = set()
    for member in members:
        path = str(safe_relative(member.name.rstrip("/"), "tar member path"))
        if path in seen:
            raise RestoreError(f"duplicate path in archive: {path}")
        if member.isdir():
            kind = "directory"
        elif member.isfile():
            kind = "file"
        elif member.issym():
            kind = "symlink"
            normalize_link(PurePosixPath(path), member.linkname)
            symlinks.add(path)
        else:
            raise RestoreError(f"unsupported tar member type for {path}")
        declared = expected.get(path)
        if declared is None or declared.get("type") != kind:
            raise RestoreError(f"archive member differs from manifest: {path}")
        if member.mode & (stat.S_ISUID | stat.S_ISGID):
            raise RestoreError(f"setuid/setgid member is not allowed: {path}")
        if kind == "file" and member.size != declared.get("sizeBytes"):
            raise RestoreError(f"archive file size differs from manifest: {path}")
        if kind == "symlink" and member.linkname != declared.get("target"):
            raise RestoreError(f"archive symlink target differs from manifest: {path}")
        seen[path] = member

    if set(seen) != set(expected):
        missing = sorted(set(expected) - set(seen))[:5]
        extra = sorted(set(seen) - set(expected))[:5]
        raise RestoreError(f"archive inventory mismatch; missing={missing}, extra={extra}")
    for path in seen:
        components = PurePosixPath(path).parts
        for index in range(1, len(components)):
            parent = "/".join(components[:index])
            if parent in symlinks:
                raise RestoreError(f"archive places a member under a symlink: {path}")
    return members


def extract_verified(archive_file, members: list[tarfile.TarInfo], destination: Path,
                     manifest: dict[str, Any]) -> None:
    destination.mkdir(mode=0o755, parents=False, exist_ok=False)
    created_destination = True
    modes: list[tuple[Path, int, bool]] = []
    expected = {item["path"]: item for item in manifest["tree"]["entries"]}
    try:
        archive_file.seek(0)
        with tarfile.open(fileobj=archive_file, mode="r:xz") as tar:
            for member in sorted((item for item in members if item.isdir()), key=lambda item: (item.name.count("/"), item.name)):
                path = destination.joinpath(*PurePosixPath(member.name).parts)
                path.mkdir(mode=0o755, parents=True, exist_ok=True)
                modes.append((path, member.mode & 0o777, True))
            for member in (item for item in members if item.isfile()):
                path = destination.joinpath(*PurePosixPath(member.name).parts)
                if path.parent.is_symlink() or not path.parent.is_dir():
                    raise RestoreError(f"unsafe or missing parent directory for {member.name}")
                source = tar.extractfile(member)
                if source is None:
                    raise RestoreError(f"could not read regular file {member.name}")
                digest = hashlib.sha256()
                with source, path.open("xb") as output:
                    while chunk := source.read(COPY_BUFFER):
                        output.write(chunk)
                        digest.update(chunk)
                declared = expected.get(member.name)
                if declared is None or digest.hexdigest() != declared.get("sha256"):
                    raise RestoreError(f"extracted file SHA-256 mismatch: {member.name}")
                mode = member.mode & 0o777
                path.chmod(mode)
                modes.append((path, mode, False))
            for member in (item for item in members if item.issym()):
                path = destination.joinpath(*PurePosixPath(member.name).parts)
                path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                os.symlink(member.linkname, path)
        for path, mode, is_directory in sorted(modes, key=lambda item: len(item[0].parts), reverse=True):
            if is_directory:
                path.chmod(mode)

        for relative, item in expected.items():
            path = destination.joinpath(*PurePosixPath(relative).parts)
            info = path.lstat()
            if item["type"] == "file":
                if (not stat.S_ISREG(info.st_mode) or info.st_size != item["sizeBytes"]
                        or stat.S_IMODE(info.st_mode) != item["mode"] or sha256_file(path) != item["sha256"]):
                    raise RestoreError(f"restored file does not match manifest: {relative}")
            elif item["type"] == "directory":
                if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != item["mode"]:
                    raise RestoreError(f"restored directory does not match manifest: {relative}")
            elif item["type"] == "symlink":
                if not stat.S_ISLNK(info.st_mode) or os.readlink(path) != item["target"]:
                    raise RestoreError(f"restored symlink does not match manifest: {relative}")
            else:
                raise RestoreError(f"unknown manifest tree type: {item['type']!r}")
    except Exception:
        if created_destination:
            shutil.rmtree(destination, ignore_errors=True)
        raise


def canonical_engine_path(path: Path) -> Path:
    """Use one relocation identity without following caller-provided symlinks.

    Path.absolute() preserves '..'. Check the original spelling (including
    every ancestor before normalization) so a symlink followed by '..' cannot
    disappear from the security check. An existing real parent is required.
    """
    if not path.is_absolute():
        raise RestoreError("engine directory must be absolute")
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise RestoreError("engine path must not traverse symlinks")
    if not path.parent.is_dir():
        raise RestoreError(f"engine parent directory does not exist: {path.parent}")
    return path.resolve(strict=False)


def apply_relocations(engine_root: Path, manifest: dict[str, Any]) -> list[str]:
    engine_root = canonical_engine_path(engine_root)
    relocated: list[str] = []
    records = manifest.get("relocations", [])
    if not isinstance(records, list):
        raise RestoreError("manifest relocations must be a list")
    for record in records:
        if not isinstance(record, dict):
            raise RestoreError("unsupported relocation record")
        relative = safe_relative(record.get("path"), "relocation path")
        path = engine_root.joinpath(*relative.parts)
        if path.is_symlink() or not path.is_file():
            raise RestoreError(f"relocation target is missing or not a regular file: {relative}")
        token = record.get("token")
        count = record.get("expectedOccurrences")
        if not isinstance(token, str) or not token or not isinstance(count, int) or count < 1:
            raise RestoreError(f"malformed relocation record for {relative}")
        content = path.read_bytes()
        if content.count(token.encode("utf-8")) != count:
            raise RestoreError(f"relocation token count mismatch in {relative}")
        relocated_content = content.replace(token.encode("utf-8"), str(engine_root).encode("utf-8"))
        if record.get("kind") == "engine-root-token":
            path.write_bytes(relocated_content)
            relocated.append(str(relative))
        elif record.get("kind") == "prefix-replacement":
            prefix = record.get("prefix")
            if not isinstance(prefix, str) or not prefix:
                raise RestoreError(f"missing path prefix in relocation record for {relative}")
            if content.count(prefix.encode("utf-8")) != count:
                raise RestoreError(f"absolute-path occurrence count mismatch in {relative}")
            path.write_bytes(content.replace(prefix.encode("utf-8"), str(engine_root).encode("utf-8")))
            relocated.append(str(relative))
        elif record.get("kind") == "render-extension-manifest":
            output_relative = safe_relative(record.get("outputPath"), "relocation output path")
            output_path = engine_root.joinpath(*output_relative.parts)
            try:
                extension_manifest = json.loads(relocated_content.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise RestoreError(f"invalid bundled extension manifest template: {error}") from error
            if (not isinstance(extension_manifest, dict)
                    or extension_manifest.get("schemaVersion") != 1
                    or not isinstance(extension_manifest.get("extensions"), list)
                    or len(extension_manifest["extensions"]) != 1):
                raise RestoreError("bundled extension manifest template has an unsupported schema")
            extension_manifest["engine"] = {
                "omnetpp": manifest["components"]["omnetpp"]["version"],
                "inet": manifest["components"]["inet"]["version"],
                "inetLibrarySha256": manifest["sha256"]["libINET.so"],
            }
            for extension in extension_manifest["extensions"]:
                if not isinstance(extension, dict):
                    raise RestoreError("bundled extension manifest has a malformed extension entry")
                library = Path(extension.get("library", ""))
                try:
                    library_relative = library.resolve(strict=True).relative_to(engine_root.resolve())
                except (OSError, ValueError) as error:
                    raise RestoreError("bundled extension library path escapes or is missing from the engine") from error
                if (sha256_file(library) != extension.get("librarySha256")
                        or extension.get("librarySha256") != manifest["sha256"]["libSimStpObserver.so"]):
                    raise RestoreError("bundled Sim observer library hash differs from package manifest")
                source_paths = {
                    "StpResultRecorder.cc": "sim-extension/source/StpResultRecorder.cc",
                    "ForwardingGraph.h": "sim-extension/source/ForwardingGraph.h",
                    "StpResultRecorder.ned": "sim-extension/ned/sim/observers/StpResultRecorder.ned",
                }
                for source_name, expected_hash in manifest["components"]["simExtension"]["sourceSha256"].items():
                    if source_name not in source_paths:
                        raise RestoreError(f"unknown bundled extension source: {source_name}")
                    source = engine_root / source_paths[source_name]
                    if sha256_file(source) != expected_hash or extension.get("sourceSha256", {}).get(source_name) != expected_hash:
                        raise RestoreError(f"bundled extension source hash mismatch: {source_name}")
                ned_root = Path(extension.get("nedRoot", ""))
                if not ned_root.is_dir() or library_relative.as_posix() != "sim-extension/lib/libSimStpObserver.so":
                    raise RestoreError("bundled extension manifest paths do not match package layout")
            if output_path.exists() or output_path.is_symlink():
                raise RestoreError(f"extension manifest output already exists: {output_relative}")
            output_path.write_text(json.dumps(extension_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            output_path.chmod(0o644)
            relocated.append(str(output_relative))
        else:
            raise RestoreError(f"unsupported relocation kind for {relative}")
    return relocated


def verify_installed_engine(engine_root: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    """Independently hash *installed* engine files against the pinned archive.

    A local receipt or cached digest would be forgeable together with a
    modified binary. Reconstruct the original bytes of the explicitly
    relocated files and compare them with the immutable source tree hashes.
    This checks every declared entry AND rejects any undeclared filesystem
    object, except the one deterministic, separately checked output manifest.
    Engine runtime state must be stored outside the pinned installation tree.
    """
    if not engine_root.is_absolute():
        raise RestoreError("installed engine directory must be absolute")
    engine_root = canonical_engine_path(engine_root)
    try:
        root_info = engine_root.lstat()
    except OSError as error:
        raise RestoreError(f"installed engine directory is missing: {error}") from error
    if not stat.S_ISDIR(root_info.st_mode):
        raise RestoreError("installed engine root is not a directory")
    tree = manifest.get("tree")
    entries = tree.get("entries") if isinstance(tree, dict) else None
    if (not isinstance(entries, list) or not entries
            or len(entries) != tree.get("entryCount")):
        raise RestoreError("installed engine manifest has an invalid tree inventory")
    expected: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise RestoreError("malformed installed engine inventory entry")
        name = str(safe_relative(entry.get("path"), "installed engine path"))
        if name in expected or entry.get("type") not in {"directory", "file", "symlink"}:
            raise RestoreError(f"duplicate or invalid installed engine entry: {name}")
        expected[name] = entry
    relocations: dict[str, dict[str, Any]] = {}
    generated: list[dict[str, Any]] = []
    records = manifest.get("relocations", [])
    if not isinstance(records, list):
        raise RestoreError("malformed installed engine relocation list")
    for record in records:
        if not isinstance(record, dict):
            raise RestoreError("malformed installed engine relocation")
        name = str(safe_relative(record.get("path"), "relocation path"))
        if name in relocations or expected.get(name, {}).get("type") != "file":
            raise RestoreError(f"invalid or duplicate relocation source: {name}")
        kind = record.get("kind")
        if kind not in {"engine-root-token", "prefix-replacement", "render-extension-manifest"}:
            raise RestoreError(f"unknown installed engine relocation: {kind}")
        if (not isinstance(record.get("token"), str) or not record["token"]
                or type(record.get("expectedOccurrences")) is not int
                or record["expectedOccurrences"] < 1):
            raise RestoreError("invalid installed engine relocation identity")
        relocations[name] = record
        if kind == "render-extension-manifest":
            output_name = str(safe_relative(record.get("outputPath"), "generated manifest path"))
            if output_name in expected or any(
                    x.get("outputPath") == output_name for x in generated):
                raise RestoreError("duplicate or occupied generated engine manifest")
            generated.append(record)

    # All declared directories must be real before any file is opened:
    # opening a leaf before checking its parent risks following a substituted
    # directory symlink into an attacker-controlled path.
    for name, entry in expected.items():
        if entry["type"] != "directory":
            continue
        path = engine_root.joinpath(*PurePosixPath(name).parts)
        try:
            info = path.lstat()
        except OSError as error:
            raise RestoreError(f"installed engine directory missing: {name}") from error
        if (not stat.S_ISDIR(info.st_mode)
                or stat.S_IMODE(info.st_mode) != entry.get("mode")):
            raise RestoreError(f"installed engine directory differs: {name}")

    root_bytes = str(engine_root).encode("utf-8")
    files_checked = 0
    for name, entry in expected.items():
        if entry["type"] == "directory":
            continue
        path = engine_root.joinpath(*PurePosixPath(name).parts)
        try:
            info = path.lstat()
        except OSError as error:
            raise RestoreError(f"installed engine entry missing: {name}") from error
        if entry["type"] == "symlink":
            if (not stat.S_ISLNK(info.st_mode)
                    or os.readlink(path) != entry.get("target")):
                raise RestoreError(f"installed engine symlink differs: {name}")
            continue
        if (not stat.S_ISREG(info.st_mode)
                or stat.S_IMODE(info.st_mode) != entry.get("mode")):
            raise RestoreError(f"installed engine file type/mode differs: {name}")
        record = relocations.get(name)
        kind = record.get("kind") if record else None
        if kind in {"engine-root-token", "prefix-replacement"}:
            original = (record["token"] if kind == "engine-root-token"
                        else record.get("prefix"))
            if not isinstance(original, str) or not original:
                raise RestoreError(f"invalid relocation substitution for {name}")
            original_bytes = original.encode("utf-8")
            expected_size = (entry["sizeBytes"]
                             + record["expectedOccurrences"] * (
                                 len(root_bytes) - len(original_bytes)))
            if info.st_size != expected_size:
                raise RestoreError(f"installed relocated engine file size differs: {name}")
            content = path.read_bytes()
            if content.count(root_bytes) != record["expectedOccurrences"]:
                raise RestoreError(f"installed relocated engine token count differs: {name}")
            digest = hashlib.sha256(content.replace(root_bytes, original_bytes)).hexdigest()
        else:
            if info.st_size != entry.get("sizeBytes"):
                raise RestoreError(f"installed engine file size differs: {name}")
            digest = sha256_file(path)
        if digest != entry.get("sha256"):
            raise RestoreError(f"installed engine file SHA-256 differs: {name}")
        files_checked += 1

    for record in generated:
        source_name = record["path"]
        output_name = record["outputPath"]
        source = engine_root.joinpath(*PurePosixPath(source_name).parts)
        output = engine_root.joinpath(*PurePosixPath(output_name).parts)
        try:
            data = source.read_bytes()
            info = output.lstat()
        except OSError as error:
            raise RestoreError("generated engine extension manifest is missing") from error
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o644:
            raise RestoreError("generated engine extension manifest is not a regular file")
        token = record["token"].encode("utf-8")
        if data.count(token) != record["expectedOccurrences"]:
            raise RestoreError("generated engine extension template token mismatch")
        try:
            extension = json.loads(data.replace(token, root_bytes).decode("utf-8"))
            if (not isinstance(extension, dict)
                    or not isinstance(extension.get("extensions"), list)):
                raise ValueError("malformed extension template")
            extension["engine"] = {
                "omnetpp": manifest["components"]["omnetpp"]["version"],
                "inet": manifest["components"]["inet"]["version"],
                "inetLibrarySha256": manifest["sha256"]["libINET.so"],
            }
            rendered = (json.dumps(extension, indent=2, sort_keys=True) + "\n").encode("utf-8")
        except (UnicodeDecodeError, KeyError, TypeError, ValueError) as error:
            raise RestoreError("generated engine extension template cannot be verified") from error
        if info.st_size != len(rendered) or sha256_file(output) != hashlib.sha256(rendered).hexdigest():
            raise RestoreError("generated engine extension manifest differs from pinned template")
    # A passing file-hash inventory alone is insufficient: an added Python
    # module, .pth import hook, shared library or executable under an existing
    # directory could be loaded without changing a single declared hash.
    # Inventory all installed paths without following directory symlinks.
    # The only non-archive path is the deterministic, hash-checked manifest
    # rendered above from the pinned Sim observer template.
    allowed_paths = set(expected)
    allowed_paths.update(record["outputPath"] for record in generated)
    pending = [(engine_root, "")]
    inventoried = 0
    while pending:
        directory, prefix = pending.pop()
        try:
            with os.scandir(directory) as children:
                for child in children:
                    name = f"{prefix}/{child.name}" if prefix else child.name
                    if name not in allowed_paths:
                        raise RestoreError(f"undeclared installed engine entry: {name}")
                    inventoried += 1
                    if child.is_dir(follow_symlinks=False):
                        pending.append((Path(child.path), name))
        except OSError as error:
            raise RestoreError(
                f"cannot inventory installed engine directory {prefix or '.'}: {error}"
            ) from error
    if inventoried != len(allowed_paths):
        raise RestoreError("installed engine tree inventory is incomplete")
    return {"filesVerified": files_checked, "entriesVerified": len(expected),
            "pathsInventoried": inventoried,
            "relocationsVerified": len(relocations), "generatedManifestsVerified": len(generated)}


def check_dependencies(engine_root: Path) -> list[dict[str, Any]]:
    report: list[dict[str, Any]] = []
    env = os.environ.copy()
    env.pop("LD_LIBRARY_PATH", None)
    env["LD_LIBRARY_PATH"] = os.pathsep.join([
        str(engine_root / "omnetpp-6.4.0/lib"), str(engine_root / "inet-4.7.0/src"),
        str(engine_root / "runtime/python/lib"),
    ])
    targets = [
        engine_root / "omnetpp-6.4.0/bin/opp_run",
        engine_root / "inet-4.7.0/src/libINET.so",
        engine_root / "sim-extension/lib/libSimStpObserver.so",
    ]
    for target in targets:
        try:
            completed = subprocess.run(["ldd", str(target)], check=False, capture_output=True, text=True,
                                       timeout=30, env=env)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RestoreError(f"could not inspect system dependencies for {target.name}: {error}") from error
        output = completed.stdout + completed.stderr
        missing = [line.strip() for line in output.splitlines() if "not found" in line]
        report.append({"path": str(target.relative_to(engine_root)), "returnCode": completed.returncode,
                       "missing": missing, "output": output})
        if completed.returncode or missing:
            raise RestoreError(f"system dependencies are missing for {target.name}: {missing or output[-1000:]}")
        for line in output.splitlines():
            if "=>" not in line:
                continue
            soname, resolution = (part.strip() for part in line.split("=>", 1))
            if soname.startswith(("libopp", "libINET", "libpython3.12")):
                # ldd prints 'absolute path (0xADDR)'. Never split on the first
                # space: Linux paths can contain spaces and ampersands.
                # Parse the address suffix from the RIGHT and fail closed.
                match = re.fullmatch(r"(?P<path>/.+)\s+\(0x[0-9a-fA-F]+\)", resolution)
                if match is None:
                    raise RestoreError(f"unrecognized ldd resolution for {soname}: {resolution}")
                resolved_path = Path(match.group("path")).resolve()
                if not resolved_path.is_relative_to(engine_root.resolve()):
                    raise RestoreError(f"{soname} resolved outside restored engine: {resolved_path}")
    return report


def verify_runtime(engine_root: Path) -> None:
    activation = engine_root / "activate.sh"
    opp_env = engine_root / "opp-env-venv/bin/opp_env"
    command = (
        f"source {shlex_quote(str(activation))} && "
        f"{shlex_quote(str(opp_env))} run -w {shlex_quote(str(engine_root))} --init --nixless-workspace "
        "--no-isolated inet-4.7.0 omnetpp-6.4.0 --no-build -c 'opp_run -v'"
    )
    # The runtime check must leave the pinned installation byte-identical.
    # A caller running this tool directly does not inherit the launcher setting.
    runtime_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    for variable in ("LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME", "OPP_ENV_VERSION", "OMNETPP_ROOT", "INET_ROOT"):
        runtime_env.pop(variable, None)
    completed = subprocess.run(["bash", "-c", command], cwd=engine_root, capture_output=True,
                               text=True, timeout=90, env=runtime_env)
    output = completed.stdout + completed.stderr
    if completed.returncode or "Version: 6.4.0, build: 260506-2cf25223fe" not in output:
        raise RestoreError(f"opp_run runtime check failed (exit {completed.returncode}):\n{output[-3000:]}")

    env = runtime_env.copy()
    env.update({"SIM_ENGINE_ROOT": str(engine_root), "PYTHONHOME": str(engine_root / "runtime/python")})
    env["LD_LIBRARY_PATH"] = os.pathsep.join([
        str(engine_root / "omnetpp-6.4.0/lib"), str(engine_root / "inet-4.7.0/src"),
        str(engine_root / "runtime/python/lib"), env.get("LD_LIBRARY_PATH", ""),
    ]).rstrip(os.pathsep)
    python = engine_root / "runtime/python/bin/python3.12"
    for library in (engine_root / "inet-4.7.0/src/libINET.so",
                    engine_root / "sim-extension/lib/libSimStpObserver.so"):
        try:
            subprocess.run([str(python), "-c", "import ctypes,sys; ctypes.CDLL(sys.argv[1])", str(library)],
                           env=env, check=True, capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise RestoreError(f"could not load {library.name} with the restored engine: {error}") from error


def shlex_quote(value: str) -> str:
    import shlex
    return shlex.quote(value)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    location = parser.add_mutually_exclusive_group(required=True)
    location.add_argument("--destination", type=Path, help="new, nonexistent directory for the engine")
    location.add_argument("--verify-existing", type=Path, help="hash-check every declared entry of an installed engine without source chunks")
    parser.add_argument(
        "--chunks-dir", type=Path,
        help="optional pre-provisioned directory containing the exact six pinned engine.tar.xz.part* files; "
             "never downloads or falls back to repository blobs",
    )
    args = parser.parse_args(argv)
    if args.verify_existing is not None:
        if args.chunks_dir is not None:
            parser.error("--chunks-dir is only valid when restoring a new --destination")
        try:
            engine = canonical_engine_path(args.verify_existing.expanduser().absolute())
            verified = verify_installed_engine(engine, load_manifest())
            print(json.dumps({"status": "INSTALLED_ENGINE_VERIFIED",
                              "destination": str(engine), **verified}, sort_keys=True))
            return 0
        except (RestoreError, OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
            print(f"restore_engine.py: installed engine verification failed: {error}", file=sys.stderr)
            return 1
    try:
        destination = canonical_engine_path(args.destination.expanduser().absolute())
    except (RestoreError, OSError, RuntimeError) as error:
        print(f"restore_engine.py: {error}", file=sys.stderr)
        return 1
    if destination.exists() or destination.is_symlink():
        parser.error(f"destination already exists; refusing to overwrite it: {destination}")
    if not destination.parent.is_dir():
        parser.error(f"destination parent directory does not exist: {destination.parent}")

    created_destination = False
    try:
        manifest = load_manifest()
        with tempfile.TemporaryFile(dir=destination.parent) as archive_file:
            archive = verify_and_join(
                manifest, archive_file,
                chunks_dir=(args.chunks_dir.expanduser().absolute()
                            if args.chunks_dir is not None else None),
            )
            members = inspect_archive(archive_file, manifest)
            extract_verified(archive_file, members, destination, manifest)
            created_destination = True
        relocated_files = apply_relocations(destination, manifest)
        dependency_report = check_dependencies(destination)
        verify_runtime(destination)
        # A first-install PASS must also be reusable by the package launcher;
        # verify the final relocated tree, not just the pre-relocation archive.
        verify_installed_engine(destination, manifest)
        print(json.dumps({
            "status": "RESTORE_VERIFIED",
            "destination": str(destination),
            "archiveSha256": archive["sha256"],
            "archiveSizeBytes": archive["sizeBytes"],
            "filesVerified": len(manifest["tree"]["entries"]),
            "relocatedFiles": relocated_files,
            "dependencies": [{"path": item["path"], "missing": item["missing"]} for item in dependency_report],
            "runtime": "opp_run 6.4.0 and INET 4.7.0 loaded from this destination",
        }, indent=2))
        return 0
    except RestoreError as error:
        if created_destination and destination.exists():
            shutil.rmtree(destination, ignore_errors=True)
        print(f"restore_engine.py: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as error:
        if created_destination and destination.exists():
            shutil.rmtree(destination, ignore_errors=True)
        print(f"restore_engine.py: unexpected restore failure: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
