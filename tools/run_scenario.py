#!/usr/bin/env python3
"""Compile a neutral NetworkDocument and verify assertions against real INET scalars.

This command orchestrates OMNeT++ only. It never simulates network behavior in
Python and never installs or builds the selected engine.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.compiler import compile_document  # noqa: E402
from sim.sca import parse_scalars  # noqa: E402

VERSION_LINE = re.compile(r"^Version: (\d+\.\d+\.\d+), build: ([^,]+),", re.MULTILINE)
INET_LIBRARY_LINE = re.compile(r"calling init: ([^\n]*?/inet-4\.7\.0/src/libINET\.so)")
LIBRARY_INIT_LINE = re.compile(r"calling init: ([^\n]+)")
OPERATORS = {"=", "!=", ">", ">=", "<", "<="}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _compare(actual: str, operator: str, expected: Any) -> bool:
    if operator not in OPERATORS:
        raise ValueError(f"unsupported assertion operator: {operator}")
    if operator in {"=", "!="}:
        same = actual == str(expected)
        return same if operator == "=" else not same
    try:
        left, right = Decimal(actual), Decimal(str(expected))
    except InvalidOperation:
        return False
    return {
        ">": left > right,
        ">=": left >= right,
        "<": left < right,
        "<=": left <= right,
    }[operator]


def _assertions(
    expectations: dict[str, Any], document: dict[str, Any], module_names: dict[str, str], scalars: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    results = []
    for index, assertion in enumerate(expectations.get("assertions", [])):
        module_id = assertion.get("moduleId")
        module_suffix = assertion.get("moduleSuffix", "")
        scalar_name = assertion.get("scalar")
        operator = assertion.get("operator")
        expected = assertion.get("value")
        if module_id not in module_names or not isinstance(module_suffix, str) or not isinstance(scalar_name, str):
            raise ValueError(f"invalid assertion shape at index {index}")
        suffix = f".{module_names[module_id]}" + (f".{module_suffix}" if module_suffix else "")
        matches = [
            item for item in scalars
            if item["module"].endswith(suffix) and item["name"] == scalar_name
        ]
        actual = matches[0]["rawValue"] if len(matches) == 1 else None
        passed = actual is not None and _compare(actual, operator, expected)
        results.append({
            "moduleId": module_id,
            "moduleSuffix": module_suffix,
            "scalar": scalar_name,
            "operator": operator,
            "expected": expected,
            "actual": actual,
            "matches": len(matches),
            "sourceLine": matches[0]["line"] if len(matches) == 1 else None,
            "passed": passed,
        })
    return results


def _stop_process_group(process: subprocess.Popen[str]) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=5)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("document", type=Path)
    parser.add_argument("expectations", type=Path)
    parser.add_argument("--engine-root", type=Path, default=Path(os.environ["SIM_ENGINE_ROOT"]) if os.environ.get("SIM_ENGINE_ROOT") else None)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities" / "inet-4.7.0.json")
    parser.add_argument("--extensions", type=Path, help="Build manifest for product-owned NED/C++ extensions.")
    parser.add_argument("--output", type=Path, default=ROOT / "work")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--cancel-file", type=Path, help="Stop the active OMNeT++ process group when this file appears.")
    args = parser.parse_args()
    if args.engine_root is None:
        parser.error("--engine-root or SIM_ENGINE_ROOT is required")
    if args.timeout < 1:
        parser.error("--timeout must be positive")

    document_path = args.document.resolve()
    expectations_path = args.expectations.resolve()
    inventory_path = args.inventory.resolve()
    engine_root = args.engine_root.resolve()
    document = json.loads(document_path.read_text(encoding="utf-8"))
    expectations = json.loads(expectations_path.read_text(encoding="utf-8"))
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    if expectations.get("schemaVersion") != 1 or not isinstance(expectations.get("assertions"), list):
        parser.error("expectations must use schemaVersion 1 and contain an assertions array")

    library = engine_root / "inet-4.7.0" / "src" / "libINET.so"
    opp_env = engine_root / "opp-env-venv" / "bin" / "opp_env"
    activate_script = engine_root / "activate.sh"
    if not library.is_file() or not opp_env.is_file() or not activate_script.is_file():
        parser.error("the selected OMNeT++/INET installation is incomplete; this command will not install it")

    upstream_types = {item["type"] for item in inventory.get("declarations", [])}
    product_modules = {item["type"]: item for item in inventory.get("productModules", [])}
    requested_types = {item.get("nedType") for item in document.get("modules", []) if isinstance(item, dict)}
    required_product_types = requested_types - upstream_types
    extensions: list[dict[str, Any]] = []
    if args.extensions:
        extension_path = args.extensions.resolve()
        extension_data = json.loads(extension_path.read_text(encoding="utf-8"))
        if extension_data.get("schemaVersion") != 1 or not isinstance(extension_data.get("extensions"), list):
            parser.error("extension manifest must use schemaVersion 1 and contain an extensions array")
        build_engine = extension_data.get("engine", {})
        if (
            build_engine.get("omnetpp") != "6.4.0"
            or build_engine.get("inet") != inventory.get("inet", {}).get("version")
            or build_engine.get("inetLibrarySha256") != sha256(library)
        ):
            parser.error("product extension was not built against the selected OMNeT++/INET libraries")
        for item in extension_data["extensions"]:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not isinstance(item.get("nedTypes"), list):
                parser.error("invalid product extension entry")
            if any(not isinstance(ned_type, str) or ned_type not in product_modules for ned_type in item["nedTypes"]):
                parser.error("extension manifest contains a NED type that is not a registered product module")
            extension_library = Path(item.get("library", "")).resolve()
            ned_root = Path(item.get("nedRoot", "")).resolve()
            if not extension_library.is_file() or not ned_root.is_dir():
                parser.error(f"product extension {item['name']!r} is missing its library or NED root")
            expected_hash = item.get("librarySha256")
            if not isinstance(expected_hash, str) or sha256(extension_library) != expected_hash:
                parser.error(f"product extension {item['name']!r} library hash does not match its build manifest")
            if item["name"] not in {product_modules[ned_type].get("extension") for ned_type in item["nedTypes"]}:
                parser.error(f"product extension {item['name']!r} does not match the registered product binding")
            source_hashes = item.get("sourceSha256", {})
            for ned_type in item["nedTypes"]:
                product = product_modules[ned_type]
                ned_file = ned_root / (ned_type.replace(".", "/") + ".ned")
                cpp_file = ROOT / product["cppSource"]
                if (
                    not ned_file.is_file()
                    or sha256(ned_file) != product.get("nedSourceSha256")
                    or sha256(cpp_file) != product.get("cppSourceSha256")
                    or source_hashes.get(Path(product["nedSource"]).name) != product.get("nedSourceSha256")
                    or source_hashes.get(Path(product["cppSource"]).name) != product.get("cppSourceSha256")
                ):
                    parser.error(f"product extension {item['name']!r} source hashes do not match the registered product binding")
            extensions.append({**item, "library": str(extension_library), "nedRoot": str(ned_root)})
    supplied_product_types = {ned_type for item in extensions for ned_type in item["nedTypes"]}
    if required_product_types - supplied_product_types:
        parser.error("the document uses product modules without a matching compiled extension: " + ", ".join(sorted(required_product_types - supplied_product_types)))
    selected_extensions = [item for item in extensions if set(item["nedTypes"]) & required_product_types]

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output_root = args.output.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    generated = compile_document(document, inventory)
    label = re.sub(r"[^A-Za-z0-9_-]+", "-", str(document.get("id", "network"))).strip("-_")[:40] or "network"
    run_root = output_root / f"scenario-{label}-{stamp}"
    suffix = 0
    while run_root.exists():
        suffix += 1
        run_root = output_root / f"scenario-{label}-{stamp}-{suffix}"
    run_root.mkdir()

    ned_file = run_root / generated.ned_path
    ned_file.parent.mkdir(parents=True, exist_ok=True)
    ned_file.write_text(generated.ned_source, encoding="utf-8")
    ini_file = run_root / "omnetpp.ini"
    ini_file.write_text(generated.ini_source, encoding="utf-8")
    (run_root / "document.json").write_text(json.dumps(document, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    (run_root / "expectations.json").write_text(json.dumps(expectations, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    result_dir = run_root / "results"
    result_dir.mkdir()

    q_generated = shlex.quote(str(run_root))
    q_results = shlex.quote(str(result_dir))
    libraries = [library, *(Path(item["library"]) for item in selected_extensions)]
    ned_paths = [engine_root / "inet-4.7.0" / "examples", run_root, engine_root / "inet-4.7.0" / "src"]
    ned_paths.extend(Path(item["nedRoot"]) for item in selected_extensions)
    command = (
        f"cd {q_generated} && LD_DEBUG=libs opp_run "
        + " ".join(f"-l {shlex.quote(str(item))}" for item in libraries)
        + f" -n {shlex.quote(':'.join(str(item) for item in ned_paths))} "
        + f"-f omnetpp.ini -u Cmdenv --result-dir={q_results}"
    )
    argv = [
        str(opp_env), "run", "-w", str(engine_root), "--init", "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build", "-c", command,
    ]
    cancelled = False
    timed_out = False
    try:
        launch = f"source {shlex.quote(str(activate_script))} && {shlex.join(argv)}"
        process = subprocess.Popen(["bash", "-lc", launch], cwd=engine_root, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        started = datetime.now(timezone.utc)
        while True:
            if args.cancel_file and args.cancel_file.exists():
                cancelled = True
                _stop_process_group(process)
                break
            elapsed = (datetime.now(timezone.utc) - started).total_seconds()
            remaining = args.timeout - elapsed
            if remaining <= 0:
                timed_out = True
                _stop_process_group(process)
                break
            try:
                log_text, _ = process.communicate(timeout=min(0.5, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
        if cancelled or timed_out:
            log_text, _ = process.communicate()
        exit_code = process.returncode
    except OSError as error:
        log_text, exit_code, timed_out = str(error), None, False
    log_path = run_root / "run.log"
    log_path.write_text(log_text, encoding="utf-8", errors="replace")

    sca_files = sorted(result_dir.glob("*.sca"))
    scalars = parse_scalars(sca_files[0]) if len(sca_files) == 1 else []
    assertions = _assertions(expectations, document, generated.module_names, scalars) if scalars else []
    version_match = VERSION_LINE.search(log_text)
    library_match = INET_LIBRARY_LINE.search(log_text)
    initialized_libraries = {str(Path(match).resolve()) for match in LIBRARY_INIT_LINE.findall(log_text)}
    loaded_extensions = [item for item in selected_extensions if str(Path(item["library"]).resolve()) in initialized_libraries]
    log_assertions = []
    for fragment in expectations.get("logContains", []):
        if not isinstance(fragment, str) or not fragment:
            raise ValueError("logContains entries must be non-empty strings")
        log_assertions.append({"contains": fragment, "passed": fragment in log_text})
    all_files = sorted(path for path in run_root.rglob("*") if path.is_file() and path.name != "manifest.json")
    engine_identity_ok = (
        version_match is not None
        and library_match is not None and Path(library_match.group(1)).resolve() == library.resolve()
        and len(loaded_extensions) == len(selected_extensions)
    )
    has_assertions = bool(assertions) or bool(log_assertions)
    assertions_passed = all(item["passed"] for item in assertions) and all(item["passed"] for item in log_assertions)
    if cancelled:
        status = "CANCELLED"
    elif timed_out:
        status = "TIMEOUT"
    elif exit_code != 0:
        status = "ENGINE_ERROR"
    elif not engine_identity_ok or len(sca_files) != 1 or not scalars:
        status = "NOT_OBSERVABLE"
    elif has_assertions:
        status = "SCENARIO_VERIFIED" if assertions_passed else "SCENARIO_REJECTED"
    else:
        status = "ENGINE_TESTED"
    manifest = {
        "schemaVersion": 1,
        "status": status,
        "verificationLevel": "real-OMNeT++-INET-simulation",
        "engineRoot": str(engine_root),
        "omnetppVersion": version_match.group(1) if version_match else None,
        "omnetppBuild": version_match.group(2).strip() if version_match else None,
        "inetVersionMetadata": inventory.get("inet", {}).get("versionFile"),
        "inetLibrary": str(library.resolve()),
        "inetLibrarySha256": sha256(library),
        "loadedInetLibrary": library_match.group(1) if library_match else None,
        "productModules": sorted(required_product_types),
        "productExtensions": [
            {"name": item["name"], "library": item["library"], "librarySha256": item["librarySha256"], "sourceSha256": item.get("sourceSha256", {}), "nedRoot": item["nedRoot"], "loaded": item in loaded_extensions}
            for item in selected_extensions
        ],
        "timedOut": timed_out,
        "cancelled": cancelled,
        "exitCode": exit_code,
        "documentSha256": sha256(document_path),
        "expectationsSha256": sha256(expectations_path),
        "nedSha256": sha256(ned_file),
        "iniSha256": sha256(ini_file),
        "assertions": assertions,
        "logAssertions": log_assertions,
        "scalars": scalars,
        "rawFilesSha256": {str(path.relative_to(run_root)): sha256(path) for path in all_files},
    }
    (run_root / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"runDirectory": str(run_root), **manifest}, indent=2, ensure_ascii=False))
    return 130 if cancelled else (0 if status in {"SCENARIO_VERIFIED", "ENGINE_TESTED"} else 1)


if __name__ == "__main__":
    raise SystemExit(main())
