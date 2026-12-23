#!/usr/bin/env python3
"""Reproduce the full real OMNeT++/INET scenario matrix and independently replay raw evidence.

This tool does no simulation itself. It reuses the already installed, pinned
engine and the only canonical scenario runner. Nothing is installed or rebuilt
unless --allow-extension-build explicitly permits required product extension builds.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.verify_evidence import verify_evidence, EvidenceVerificationError  # noqa: E402
from sim.runner_protocol import parse_runner_control, read_published_manifest  # noqa: E402
from sim.model_binding import executable_ned_types_for_document  # noqa: E402
from sim.evidence_io import read_bounded_regular_bytes  # noqa: E402
from sim.engine_artifacts import PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION  # noqa: E402

SCENARIOS = json.loads((ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))["scenarios"]


def _git_commit() -> str:
    commit = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    if subprocess.check_output(["git", "-C", str(ROOT), "status", "--porcelain"], text=True).strip():
        raise RuntimeError("run matrix requires a clean source checkout so the evidence is attributable")
    return commit


def _save_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    temporary = path.with_suffix(".tmp")
    with temporary.open("x", encoding="utf-8") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _build_extension(
    engine: Path, output: Path, timeout: int, extension_name: str = "SimStpObserver",
) -> Path:
    argv = [
        sys.executable, str(ROOT / "tools/build_product_extension.py"),
        "--extension", extension_name,
        "--engine-root", str(engine), "--output", str(output),
    ]
    completed = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    if completed.returncode:
        raise RuntimeError(
            f"{extension_name} extension build failed: " + completed.stderr[-2000:])
    result = json.loads(completed.stdout)
    manifest = Path(result["manifest"])
    if not manifest.is_file():
        raise RuntimeError(f"{extension_name} extension manifest was not produced")
    return manifest


def _required_extension_names(scenario: dict[str, Any], inventory: dict[str, Any]) -> set[str]:
    """Resolve native product libraries from the same NED types as the runner."""
    product_modules = {
        item["type"]: item for item in inventory.get("productModules", [])
        if isinstance(item, dict) and isinstance(item.get("type"), str)
    }
    names: set[str] = set()
    for field in ("document", "repairDocument"):
        relative = scenario.get(field)
        if relative is None:
            continue
        if not isinstance(relative, str) or not relative:
            raise ValueError(f"scenario {scenario.get('id')!r} has an invalid {field}")
        path = ROOT / relative
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"scenario {scenario.get('id')!r} is missing {field}")
        document = json.loads(path.read_text(encoding="utf-8"))
        for ned_type in executable_ned_types_for_document(document):
            product = product_modules.get(ned_type)
            if product is None:
                continue
            extension = product.get("extension")
            if not isinstance(extension, str) or not extension:
                raise ValueError(
                    f"product NED type {ned_type!r} has no registered extension")
            names.add(extension)
    return names


def _build_extensions(
    engine: Path, output: Path, timeout: int, names: set[str],
) -> Path:
    if not names:
        raise ValueError("at least one product extension is required")
    output.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    engine_identity = None
    for name in sorted(names):
        manifest_path = _build_extension(engine, output, timeout, name)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (type(manifest.get("schemaVersion")) is not int
                or manifest.get("schemaVersion") != PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION
                or not isinstance(manifest.get("extensions"), list)
                or not isinstance(manifest.get("engine"), dict)):
            raise ValueError(f"{name} extension manifest has an unsupported shape")
        if engine_identity is None:
            engine_identity = manifest["engine"]
        elif engine_identity != manifest["engine"]:
            raise ValueError("product extensions were built against different engines")
        records.extend(manifest["extensions"])
    combined_path = output / "combined-extensions.json"
    _save_json_atomic(combined_path, {
        "schemaVersion": PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION,
        "extensions": records,
        "engine": engine_identity,
    })
    return combined_path


def _behavior_delta(before: list[dict[str, Any]], after: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Require at least one shared native scalar to change after a repair."""
    key_fields = ("moduleId", "moduleSuffix", "scalar")
    def index(rows: list[dict[str, Any]]) -> dict[tuple[Any, ...], dict[str, Any]]:
        return {tuple(row.get(field) for field in key_fields): row for row in rows
                if isinstance(row, dict)}
    left, right = index(before), index(after)
    changes = []
    for key in sorted(left.keys() & right.keys(), key=repr):
        old, new = left[key], right[key]
        if old.get("actual") != new.get("actual"):
            changes.append({
                "moduleId": str(key[0]), "moduleSuffix": str(key[1] or ""),
                "scalar": str(key[2]), "before": str(old.get("actual")),
                "after": str(new.get("actual")),
            })
    return changes


def _failure_log_excerpt(log_text: str) -> str:
    lines = [line.strip() for line in log_text.splitlines()]
    markers = ("error", "fatal", "exception", "assert", "failed", "aborted", "not found", "cannot")
    diagnostics = [
        line for line in lines
        if any(marker in line.lower() for marker in markers)
        and "calling fini:" not in line.lower()
        and "calling init:" not in line.lower()
    ]
    if diagnostics:
        return "\n".join(diagnostics[-20:])[-2500:]
    return "\n".join((*lines[:10], "…", *lines[-10:]))[-2500:]


def _run_document(
    *, document: Path, expectations: Path, engine: Path,
    inventory: Path, output: Path, commit: str, timeout: int,
    deadline: float, extension_manifest: Path | None, repair: bool,
) -> dict[str, Any]:
    remaining = deadline - time.monotonic()
    if remaining <= 1:
        return {"status": "TIME_BUDGET_EXCEEDED", "verified": False,
                "reason": "suite elapsed-time budget was exhausted"}
    engine_timeout = min(timeout, max(1, int(remaining) - 1))
    runner_timeout = min(remaining, float(engine_timeout + 45))
    prior_run_names = {item.name for item in output.iterdir()
                       if item.is_dir() and not item.is_symlink()}
    argv = [
        sys.executable, str(ROOT / "tools/run_scenario.py"), str(document), str(expectations),
        "--engine-root", str(engine), "--inventory", str(inventory),
        "--output", str(output), "--timeout", str(engine_timeout),
    ]
    if extension_manifest is not None:
        argv.extend(["--extensions", str(extension_manifest)])
    try:
        completed = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True,
                                   timeout=runner_timeout)
        control = parse_runner_control(completed.stdout.encode("utf-8"))
        if control["runnerExitCode"] != completed.returncode:
            raise EvidenceVerificationError("runner process exit code differs from its control response")
        run_dir = output / control["runDirectory"]
        if (run_dir.name in prior_run_names or run_dir.is_symlink() or not run_dir.is_dir()
                or run_dir.resolve().parent != output.resolve()):
            raise EvidenceVerificationError("runner supplied a nonfresh or out-of-output evidence directory")
        result: dict[str, Any] = {
            "status": "NOT_OBSERVABLE", "verified": False,
            "runDirectory": str(run_dir.resolve()),
            "manifestPath": str(run_dir.resolve() / "manifest.json"),
        }
        if completed.returncode:
            reason = completed.stderr[-2500:]
            if not reason:
                try:
                    log_text = read_bounded_regular_bytes(
                        run_dir / "run.log", 16 * 1024 * 1024,
                    ).decode("utf-8", errors="replace")
                    reason = _failure_log_excerpt(log_text)
                except (OSError, ValueError, RuntimeError) as error:
                    reason = f"native run log unavailable ({type(error).__name__}: {error})"
                if not reason:
                    reason = "native run log is empty"
            result.update(status="RUNNER_FAILED", runnerClaim=control["status"],
                          reason=reason or "scenario runner rejected the run")
            return result
        manifest_path, manifest = read_published_manifest(
            output, control["runDirectory"], control["manifestSha256"]
        )
        if manifest.get("status") != control["status"]:
            raise EvidenceVerificationError("runner control status differs from the published manifest")
        verified = verify_evidence(manifest_path, inventory, engine)
        expected_status = "REPAIR_OUTCOME_PASSED" if repair else "SCENARIO_VERIFIED"
        if verified.get("status") != expected_status or verified.get("commitSha") != commit:
            raise RuntimeError("verified scenario does not match the requested status and clean source")
        result.update(status=expected_status, verified=True,
                      rawFiles=verified["rawFiles"], assertions=verified["assertions"],
                      assertionResults=manifest.get("assertions", []),
                      seed=verified["seed"], manifestPath=str(manifest_path.resolve()))
        if repair:
            result["repairConstraints"] = manifest.get("repairConstraints")
            if not isinstance(result["repairConstraints"], dict) or not result["repairConstraints"].get("constraintsChecked"):
                raise EvidenceVerificationError("repair passed without independently replayed structural constraints")
        return result
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.TimeoutExpired,
            EvidenceVerificationError, RuntimeError) as error:
        return {"status": "NOT_OBSERVABLE", "verified": False,
                "reason": f"{type(error).__name__}: {error}"}


def run_matrix(engine: Path, inventory: Path, output: Path, chosen: list[str], timeout: int,
               allow_extension_build: bool, max_total_seconds: int) -> dict[str, Any]:
    commit = _git_commit()
    if not engine.is_dir() or not (engine / "inet-4.7.0/src/libINET.so").is_file():
        raise RuntimeError("pinned existing OMNeT++/INET engine is missing; no tests were run")
    inventory_data = json.loads(inventory.read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in SCENARIOS}
    unexpected = set(chosen) - set(by_id)
    if unexpected:
        raise ValueError(f"unknown scenarios: {sorted(unexpected)}")
    output.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    started = time.monotonic()
    deadline = started + max_total_seconds
    required_extensions_by_case = {
        case: _required_extension_names(by_id[case], inventory_data)
        for case in chosen
    }
    required_extension_names = set().union(*required_extensions_by_case.values())
    extension_manifest: Path | None = None
    if required_extension_names and allow_extension_build:
        extension_manifest = _build_extensions(
            engine, output / "extensions", min(180, max_total_seconds),
            required_extension_names,
        )
    for case in chosen:
        scenario = by_id[case]
        record: dict[str, Any] = {"id": case, "status": "NOT_RUN", "verified": False}
        case_extensions = required_extensions_by_case[case]
        if case_extensions and extension_manifest is None:
            record.update(
                status="EXTENSION_BUILD_REQUIRED",
                reason="run with --allow-extension-build to compile: "
                + ", ".join(sorted(case_extensions)),
            )
            records.append(record)
            continue
        case_extension_manifest = extension_manifest if case_extensions else None
        base_result = _run_document(
            document=ROOT / scenario["document"],
            expectations=ROOT / scenario["expectations"], engine=engine,
            inventory=inventory, output=output, commit=commit, timeout=timeout,
            deadline=deadline, extension_manifest=case_extension_manifest, repair=False,
        )
        record.update({key: value for key, value in base_result.items()
                       if key != "assertionResults"})
        if base_result.get("verified") and scenario.get("repairDocument"):
            repair_result = _run_document(
                document=ROOT / scenario["repairDocument"],
                expectations=ROOT / scenario["repairExpectations"], engine=engine,
                inventory=inventory, output=output, commit=commit, timeout=timeout,
                deadline=deadline, extension_manifest=case_extension_manifest, repair=True,
            )
            deltas = _behavior_delta(base_result.get("assertionResults", []),
                                     repair_result.get("assertionResults", []))
            repair_result.pop("assertionResults", None)
            repair_result["behaviorDelta"] = deltas
            if repair_result.get("verified") and not deltas:
                repair_result.update(status="REPAIR_NO_BEHAVIOR_CHANGE", verified=False,
                                     reason="native scalars did not change between baseline and repair")
            record["repair"] = repair_result
        elif scenario.get("repairDocument"):
            record["repair"] = {"status": "NOT_RUN", "verified": False,
                                 "reason": "baseline scenario did not pass its native assertions"}
        records.append(record)
        print(f"{case}: {record['status']}", flush=True)
        if not record.get("verified"):
            details = {key: record[key] for key in ("runnerClaim", "reason") if key in record}
            if details:
                print(f"{case} details: {json.dumps(details, ensure_ascii=False)}", flush=True)
        if "repair" in record:
            print(f"{case} repair: {record['repair']['status']}", flush=True)
            if not record["repair"].get("verified"):
                details = {
                    key: record["repair"][key]
                    for key in ("runnerClaim", "reason") if key in record["repair"]
                }
                if details:
                    print(
                        f"{case} repair details: {json.dumps(details, ensure_ascii=False)}",
                        flush=True,
                    )
    repairs_requested = sum(bool(by_id[case].get("repairDocument")) for case in chosen)
    repairs_verified = sum(bool(item.get("repair", {}).get("verified")) for item in records)
    return {
        "schemaVersion": 1, "sourceCommit": commit, "startedAtUtc": datetime.now(timezone.utc).isoformat(),
        "engineRoot": str(engine), "inetVersion": inventory_data["inet"]["version"],
        "cases": records, "requested": len(chosen), "verified": sum(item["verified"] for item in records),
        "repairsRequested": repairs_requested, "repairsVerified": repairs_verified,
        "status": "PASS" if (records and all(item["verified"] for item in records)
                               and repairs_verified == repairs_requested) else "FAIL",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-root", type=Path, default=Path(os.environ["SIM_ENGINE_ROOT"]) if os.environ.get("SIM_ENGINE_ROOT") else None)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities/inet-4.7.0.json")
    parser.add_argument("--output", type=Path, default=ROOT / "work" / "independent-engine-matrix")
    parser.add_argument("--cases", nargs="+", choices=[item["id"] for item in SCENARIOS])
    parser.add_argument("--timeout", type=int, default=45)
    parser.add_argument("--max-total-seconds", type=int, default=600)
    parser.add_argument("--allow-extension-build", action="store_true")
    args = parser.parse_args(argv)
    if args.engine_root is None:
        parser.error("--engine-root or SIM_ENGINE_ROOT is required")
    if args.timeout < 1 or args.max_total_seconds < 1:
        parser.error("timeouts must be positive")
    try:
        result = run_matrix(args.engine_root.resolve(), args.inventory.resolve(), args.output.resolve(),
                            args.cases or [item["id"] for item in SCENARIOS],
                            args.timeout, args.allow_extension_build, args.max_total_seconds)
        _save_json_atomic(args.output.resolve() / "suite-index.json", result)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Engine matrix refused: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"index": str(args.output.resolve() / "suite-index.json"),
                      "status": result["status"], "verified": result["verified"],
                      "requested": result["requested"]}, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
