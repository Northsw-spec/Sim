"""Small stdout control protocol and durable, bounded runner manifests."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any

from .json_contract import loads_strict
from .evidence_io import read_bounded_regular_bytes

CONTROL_PROTOCOL = "sim.runner-control"
CONTROL_SCHEMA_VERSION = 1
MAX_CONTROL_BYTES = 16 * 1024
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
RUN_DIRECTORY_RE = re.compile(r"^scenario-[A-Za-z0-9_-]{1,80}-[0-9]{8}T[0-9]{6}Z(?:-[0-9]{1,6})?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RUN_STATUSES = frozenset({
    "SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED", "CUSTOM_ASSERTIONS_FAILED", "SCENARIO_REJECTED",
    "REPAIR_OUTCOME_PASSED", "REPAIR_OUTCOME_FAILED",
    "ENGINE_TESTED", "ENGINE_ERROR", "INVALID_MODEL", "TIMEOUT",
    "NOT_OBSERVABLE", "CANCELLED", "RESOURCE_LIMIT", "INTERRUPTED",
})
SUCCESS_STATUSES = frozenset({"SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED", "REPAIR_OUTCOME_PASSED", "ENGINE_TESTED"})
ASSERTION_FAILURE_STATUSES = frozenset({"SCENARIO_REJECTED", "CUSTOM_ASSERTIONS_FAILED", "REPAIR_OUTCOME_FAILED"})
VERIFIABLE_RUN_STATUSES = SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
CONTROL_FIELDS = frozenset({
    "protocol", "schemaVersion", "runDirectory", "manifestSha256", "status", "runnerExitCode",
})


def _validate_directory_name(value: Any) -> str:
    if not isinstance(value, str) or not RUN_DIRECTORY_RE.fullmatch(value):
        raise ValueError("runner control contains an invalid evidence-directory identifier")
    return value


def _check_exit(status: str, code: int) -> None:
    expected = 0 if status in SUCCESS_STATUSES else 130 if status == "CANCELLED" else 1
    if type(code) is not int or code != expected:
        raise ValueError("runner control exit code conflicts with terminal status")


def make_runner_control(
    run_directory: str,
    manifest_sha256: str,
    status: str,
    runner_exit_code: int,
) -> bytes:
    _validate_directory_name(run_directory)
    if not isinstance(manifest_sha256, str) or not SHA256_RE.fullmatch(manifest_sha256):
        raise ValueError("runner control requires a SHA-256 manifest digest")
    if not isinstance(status, str) or status not in RUN_STATUSES:
        raise ValueError("runner control contains an unknown terminal status")
    _check_exit(status, runner_exit_code)
    record = {
        "protocol": CONTROL_PROTOCOL,
        "schemaVersion": CONTROL_SCHEMA_VERSION,
        "runDirectory": run_directory,
        "manifestSha256": manifest_sha256,
        "status": status,
        "runnerExitCode": runner_exit_code,
    }
    raw = (json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    if len(raw) > MAX_CONTROL_BYTES:
        raise ValueError("runner control response exceeds its size limit")
    return raw


def parse_runner_control(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, bytes) or len(raw) > MAX_CONTROL_BYTES:
        raise ValueError("runner control response is missing or exceeds its size limit")
    try:
        record = loads_strict(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("runner control response is not valid UTF-8 JSON") from error
    if not isinstance(record, dict) or set(record) != CONTROL_FIELDS:
        raise ValueError("runner control response has an unsupported shape")
    if record["protocol"] != CONTROL_PROTOCOL or type(record["schemaVersion"]) is not int or record["schemaVersion"] != CONTROL_SCHEMA_VERSION:
        raise ValueError("runner control protocol version is unsupported")
    _validate_directory_name(record["runDirectory"])
    if not isinstance(record["manifestSha256"], str) or not SHA256_RE.fullmatch(record["manifestSha256"]):
        raise ValueError("runner control response has an invalid manifest digest")
    if not isinstance(record["status"], str) or record["status"] not in RUN_STATUSES:
        raise ValueError("runner control response has an unknown terminal status")
    _check_exit(record["status"], record["runnerExitCode"])
    return record


def read_runner_control_file(path: Path) -> dict[str, Any]:
    """Parse only bounded, no-follow regular-file bytes from a native runner.

    The process can exit between supervision polls. Never read unbounded
    stdout into memory or infer a verified status from an oversized file.
    """
    return parse_runner_control(read_bounded_regular_bytes(path, MAX_CONTROL_BYTES))


def evidence_directory_relative_to_output(manifest_path: Path, output_root: Path) -> str:
    """Record a verified run directory relative to the selected --output root.

    CLI callers may choose an absolute output folder *outside* the repository.
    Never assume that raw evidence lives below the source checkout. The report
    path is portable with the report directory and cannot traverse outside the
    selected output root.
    """
    if manifest_path.is_symlink() or manifest_path.name != "manifest.json":
        raise ValueError("evidence manifest must be a regular manifest.json")
    resolved_manifest = manifest_path.resolve(strict=True)
    if not resolved_manifest.is_file():
        raise ValueError("evidence manifest must be a file")
    root = output_root.resolve(strict=True)
    try:
        relative = resolved_manifest.parent.relative_to(root)
    except ValueError as error:
        raise ValueError("evidence directory is outside requested output root") from error
    if (len(relative.parts) != 3 or relative.parts[0] != "runs"
            or not RUN_DIRECTORY_RE.fullmatch(relative.parts[-1])):
        raise ValueError("unexpected evidence directory layout")
    return relative.as_posix()


def publish_manifest(run_directory: Path, manifest: dict[str, Any]) -> str:
    """Atomically publish a bounded manifest and return its exact byte digest."""
    if not isinstance(manifest, dict):
        raise ValueError("runner manifest must be an object")
    raw = (json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("runner manifest exceeds its 32 MiB persistence limit")

    directory_fd = os.open(
        run_directory,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    temporary_name = f".manifest.{secrets.token_hex(8)}.tmp"
    try:
        descriptor = os.open(
            temporary_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
            dir_fd=directory_fd,
        )
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, "manifest.json", src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    finally:
        try:
            os.unlink(temporary_name, dir_fd=directory_fd)
        except FileNotFoundError:
            pass
        os.close(directory_fd)
    return hashlib.sha256(raw).hexdigest()


def read_published_manifest(
    output_root: Path,
    run_directory: str,
    expected_sha256: str,
) -> tuple[Path, dict[str, Any]]:
    """Open a control-identified manifest without following links or trusting paths."""
    run_directory = _validate_directory_name(run_directory)
    if not isinstance(expected_sha256, str) or not SHA256_RE.fullmatch(expected_sha256):
        raise ValueError("expected manifest digest is malformed")
    root_fd = os.open(
        output_root,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        run_fd = os.open(
            run_directory,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=root_fd,
        )
    finally:
        os.close(root_fd)
    try:
        directory_metadata = os.fstat(run_fd)
        if not stat.S_ISDIR(directory_metadata.st_mode) or directory_metadata.st_mode & 0o022:
            raise ValueError("runner evidence directory is not a protected directory")
        manifest_fd = os.open(
            "manifest.json",
            os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=run_fd,
        )
        with os.fdopen(manifest_fd, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise ValueError("runner manifest is not a private regular file")
            if metadata.st_size > MAX_MANIFEST_BYTES:
                raise ValueError("runner manifest exceeds its 32 MiB persistence limit")
            raw = stream.read(metadata.st_size + 1)
            after = os.fstat(stream.fileno())
            named = os.stat("manifest.json", dir_fd=run_fd, follow_symlinks=False)
            if (len(raw) != metadata.st_size or not os.path.samestat(metadata, named)
                    or after.st_nlink != 1 or after.st_ctime_ns != metadata.st_ctime_ns
                    or after.st_size != metadata.st_size):
                raise ValueError("runner manifest changed during verification")
        if len(raw) > MAX_MANIFEST_BYTES or hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError("runner manifest is oversized or does not match the control digest")
        try:
            manifest = loads_strict(raw.decode("utf-8"), validate_complexity=False)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("runner manifest is not valid UTF-8 JSON") from error
        if not isinstance(manifest, dict):
            raise ValueError("runner manifest must contain an object")
        return output_root / run_directory / "manifest.json", manifest
    finally:
        os.close(run_fd)
