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
import resource
import shlex
import signal
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Read product modules from source, never workspace bytecode; otherwise a
# Git-ignored .pyc could replace a clean module before provenance is evaluated.
# Also avoid creating new ignored caches.
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True
sys.pycache_prefix = os.devnull

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.assess import classify_assertion_result, evaluate_assertions, evaluate_log_assertions, validate_expectations  # noqa: E402
from sim.compiler import (  # noqa: E402
    OUTPUT_VECTOR_BUFFER_BYTES,
    OUTPUT_VECTOR_MEMORY_LIMIT_BYTES,
    compile_document,
)
from sim.domain import document_seed  # noqa: E402
from sim.model_binding import executable_ned_types_for_document  # noqa: E402
from sim.scenario_provenance import EVIDENCE_SOURCE_FILES, bind_scenario_sources, bind_verified_status  # noqa: E402
from sim.runner_protocol import SUCCESS_STATUSES, make_runner_control, publish_manifest  # noqa: E402
from sim.processes import locked_opp_env_launch, terminate_process_group  # noqa: E402
from sim.repair import validate_repair_candidate  # noqa: E402
from sim.engine_memory import MemorySeries  # noqa: E402
from sim.storage_quota import regular_tree_bytes  # noqa: E402
from sim.evidence_io import hash_regular_run_files, read_bounded_regular_bytes  # noqa: E402
from sim.json_contract import loads_strict  # noqa: E402
from sim.verified_isolated_probe import (  # noqa: E402
    MAX_PROBE_SOURCE_BYTES, validate_probe_source_binding,
)
from sim.engine_artifacts import engine_hash_is_pinned  # noqa: E402
from sim.source_provenance import source_provenance  # noqa: E402
from sim.sca import expectations_require_packet_activity, inspect_result_set, parse_archived_scalars  # noqa: E402
from sim.pcap import verify_pcap_capture_set  # noqa: E402
from sim.pcap_wifi import verify_native_wifi_captures  # noqa: E402

VERSION_LINE = re.compile(r"^Version: (\d+\.\d+\.\d+), build: ([^,]+),", re.MULTILINE)
INET_LIBRARY_LINE = re.compile(r"calling init: ([^\n]*?/inet-4\.7\.0/src/libINET\.so)")
from sim.live_network import profile
from sim.live_control import MAX_JOURNAL, SCHEDULER, parse_snapshot, verify_completed_journal

LIBRARY_INIT_LINE = re.compile(r"calling init: ([^\n]+)")
VERIFIER_VERSION = "r0-5"
MAX_ENGINE_LOG_BYTES = 16 * 1024 * 1024
MAX_ENGINE_FILE_BYTES = 256 * 1024 * 1024
MAX_ENGINE_ADDRESS_SPACE_BYTES = 4 * 1024 * 1024 * 1024


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def build_engine_command(
    engine_root: Path,
    generated_root: Path,
    result_root: Path,
    libraries: list[Path],
    ned_paths: list[Path],
) -> str:
    """Use the pinned executable by absolute path so PATH cannot substitute a fake engine."""
    opp_run = engine_root / "omnetpp-6.4.0" / "bin" / "opp_run"
    command = f"cd {shlex.quote(str(generated_root))} && LD_DEBUG=libs {shlex.quote(str(opp_run))} "
    command += " ".join(f"-l {shlex.quote(str(item))}" for item in libraries)
    command += f" -n {shlex.quote(':'.join(str(item) for item in ned_paths))} "
    command += f"-f omnetpp.ini -u Cmdenv --result-dir={shlex.quote(str(result_root))}"
    return command


def _set_runner_limits(timeout_seconds: int) -> None:
    cpu_seconds = max(60, timeout_seconds + 30)
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_ENGINE_FILE_BYTES, MAX_ENGINE_FILE_BYTES))
    resource.setrlimit(resource.RLIMIT_AS, (MAX_ENGINE_ADDRESS_SPACE_BYTES, MAX_ENGINE_ADDRESS_SPACE_BYTES))


def _save_process_group(path: Path, pgid: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".engine-pgid-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(f"{pgid}\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _stop_process_group(process: subprocess.Popen[str]) -> None:
    terminate_process_group(process, grace=5.0)


def _write_process_group_or_reap(process: subprocess.Popen[str], path: Path) -> None:
    """Never abandon a launched detached native engine on a failed PID journal.

    The app's parent process cannot infer this PGID if publication fails;
    cleanup therefore belongs to the spawning runner itself.
    """
    try:
        _save_process_group(path, process.pid)
    except BaseException:
        _stop_process_group(process)
        raise


def engine_run_exceeds_storage_limit(run_root: Path) -> bool:
    """Check native output quota without following symlinks.

    Call during execution AND after the process has terminated. A child
    may complete between supervision polls and write oversized evidence
    before its first poll is observed. Only bytes at or below the cap
    may be eligible for a successful native run.
    """
    return regular_tree_bytes(run_root, limit=MAX_ENGINE_FILE_BYTES) > MAX_ENGINE_FILE_BYTES


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("document", type=Path)
    parser.add_argument("expectations", type=Path)
    parser.add_argument("--engine-root", type=Path, default=Path(os.environ["SIM_ENGINE_ROOT"]) if os.environ.get("SIM_ENGINE_ROOT") else None)
    parser.add_argument("--inventory", type=Path, default=ROOT / "capabilities" / "inet-4.7.0.json")
    parser.add_argument("--extensions", type=Path, help="Build manifest for product-owned NED/C++ extensions.")
    parser.add_argument("--output", type=Path, default=ROOT / "work")
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--run-id", help="Owning product run ID; included in evidence for independent run-bound replay.")
    parser.add_argument("--record-eventlog", action="store_true",
                        help="Private explicit-probe recording, bounded kernel eventlog.")
    parser.add_argument("--record-pcap", action="store_true",
                        help="Opt-in bounded Ethernet PCAP from exact INET interface modules.")
    parser.add_argument("--probe-source-document", type=Path,
                        help="Original canonical source document for a private isolated probe.")
    parser.add_argument("--probe-source-binding", type=Path,
                        help="Typed transformation receipt for a private isolated probe.")
    parser.add_argument("--record-wifi-pcap", action="store_true",
                        help="Runner-owned bounded native IEEE 802.11 PCAP from exact station and AP modules.")
    parser.add_argument("--live-scheduler", type=Path)
    parser.add_argument("--live-channel", type=Path)
    parser.add_argument("--cancel-file", type=Path, help="Stop the active OMNeT++ process group when this file appears.")
    parser.add_argument("--process-pgid-file", type=Path, help="Write the active engine process-group ID for the owning run manager.")
    args = parser.parse_args()
    if args.engine_root is None:
        parser.error("--engine-root or SIM_ENGINE_ROOT is required")
    if not 1 <= args.timeout <= 86_400:
        parser.error("--timeout must be from 1 to 86400 seconds")
    if args.run_id is not None and not re.fullmatch(r"[a-f0-9]{32}", args.run_id):
        parser.error("--run-id must be a 32-character lowercase hexadecimal product run ID")
    if args.record_pcap and not args.record_eventlog:
        parser.error("--record-pcap requires explicit --record-eventlog")
    if bool(args.probe_source_document) != bool(args.probe_source_binding):
        parser.error("probe source document and transformation receipt must be supplied together")
    if args.probe_source_document and not args.record_eventlog:
        parser.error("source-bound probes require explicit --record-eventlog")

    if bool(args.live_scheduler) != bool(args.live_channel):
        parser.error("live scheduler and private channel must be supplied together")
    _set_runner_limits(args.timeout)

    document_path = args.document.resolve()
    expectations_path = args.expectations.resolve()
    inventory_path = args.inventory.resolve()
    engine_root = args.engine_root.resolve()
    try:
        source_document_bytes = read_bounded_regular_bytes(document_path, MAX_ENGINE_FILE_BYTES)
        source_expectations_bytes = read_bounded_regular_bytes(expectations_path, MAX_ENGINE_FILE_BYTES)
        document = loads_strict(source_document_bytes.decode("utf-8"))
        expectations = loads_strict(source_expectations_bytes.decode("utf-8"))
        if not isinstance(document, dict) or not isinstance(expectations, dict):
            raise ValueError("scenario inputs must be JSON objects")
    except (OSError, ValueError) as error:
        parser.error(f"invalid scenario inputs: {error}")
    source_document_sha = hashlib.sha256(source_document_bytes).hexdigest()
    source_expectations_sha = hashlib.sha256(source_expectations_bytes).hexdigest()
    scenario_binding = bind_scenario_sources(
        document.get("id"), source_document_sha, source_expectations_sha, root=ROOT
    )
    inventory = loads_strict(inventory_path.read_text(encoding="utf-8"), validate_complexity=False)
    initial_sources = {name: sha256(ROOT / name) for name in EVIDENCE_SOURCE_FILES}
    probe_source_binding = None
    probe_source_bytes = None
    if args.probe_source_document:
        try:
            probe_source_bytes = read_bounded_regular_bytes(
                args.probe_source_document, MAX_PROBE_SOURCE_BYTES)
            probe_binding_bytes = read_bounded_regular_bytes(
                args.probe_source_binding, 128 * 1024)
            probe_source_document = loads_strict(probe_source_bytes)
            probe_source_binding = loads_strict(probe_binding_bytes)
            validate_probe_source_binding(
                probe_source_document, document, inventory, probe_source_binding)
            if (probe_source_binding.get("pcapCaptureRequested") is not args.record_pcap
                    or probe_source_binding.get("kernelEventlogRequested") is not args.record_eventlog):
                raise ValueError("probe receipt differs from native capture options")
        except (OSError, ValueError, TypeError) as error:
            parser.error("invalid source-bound probe archive: " + str(error))
    repair_constraints = None
    if scenario_binding is not None and scenario_binding.get("mode") == "REPAIR":
        catalog = json.loads((ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))
        definition = next(s for s in catalog["scenarios"] if s["id"] == scenario_binding["catalogId"])
        repair_constraints = validate_repair_candidate(
            definition, document, root=ROOT, inventory=inventory,
        )
    try:
        validate_expectations(expectations)
    except ValueError as error:
        parser.error(str(error))

    library = engine_root / "inet-4.7.0" / "src" / "libINET.so"
    engine_pin = inventory.get("engineArtifacts", {})
    opp_run_relative = engine_pin.get("oppRunPath", "omnetpp-6.4.0/bin/opp_run")
    opp_run = engine_root / opp_run_relative
    opp_env = engine_root / engine_pin.get("oppEnvPath", "opp-env-venv/bin/opp_env")
    activate_script = engine_root / "activate.sh"
    if not library.is_file() or not opp_run.is_file() or not opp_env.is_file() or not activate_script.is_file():
        parser.error("the selected OMNeT++/INET installation is incomplete; this command will not install it")
    if not engine_pin or sha256(library) != engine_pin.get("inetLibrarySha256"):
        parser.error("the selected INET library does not match the pinned engine artifact")
    if sha256(opp_run) != engine_pin.get("oppRunSha256"):
        parser.error("the selected opp_run executable does not match the pinned engine artifact")
    if not engine_hash_is_pinned(engine_pin, "oppEnvSha256", sha256(opp_env)):
        parser.error("the selected opp_env launcher does not match the pinned engine artifact")
    if not engine_hash_is_pinned(engine_pin, "activateScriptSha256", sha256(activate_script)):
        parser.error("the selected activate.sh does not match the pinned engine artifact")

    upstream_types = {item["type"] for item in inventory.get("declarations", [])}
    product_modules = {item["type"]: item for item in inventory.get("productModules", [])}
    requested_types = executable_ned_types_for_document(document)
    required_product_types = requested_types - upstream_types
    extensions: list[dict[str, Any]] = []
    extension_data: dict[str, Any] | None = None
    if args.extensions:
        extension_path = args.extensions.resolve()
        extension_bytes = read_bounded_regular_bytes(extension_path, MAX_ENGINE_FILE_BYTES)
        extension_data = loads_strict(extension_bytes.decode("utf-8"))
        if (not isinstance(extension_data, dict) or type(extension_data.get("schemaVersion")) is not int
                or extension_data["schemaVersion"] != 1 or not isinstance(extension_data.get("extensions"), list)):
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
            graph_header = ROOT / "sim/observers/cpp/ForwardingGraph.h"
            if (not graph_header.is_file() or
                source_hashes.get(graph_header.name) != sha256(graph_header)):
                parser.error("product extension graph dependency hash differs from current source")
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
    generated = compile_document(document, inventory,
                                 record_eventlog=args.record_eventlog,
                                 record_pcap=args.record_pcap,
                                 record_wifi_pcap=args.record_wifi_pcap)
    unknown = {row["moduleId"] for row in expectations["assertions"]} - set(generated.module_names)
    if unknown:
        parser.error(f"assertions reference modules missing from the compiled model: {sorted(unknown)}")
    label = re.sub(r"[^A-Za-z0-9_-]+", "-", str(document.get("id", "network"))).strip("-_")[:40] or "network"
    # mkdir is the reservation. Concurrent CLI launches can share both the
    # document name and the second-resolution timestamp.
    for suffix in range(1_000_000):
        tail = f"-{suffix}" if suffix else ""
        run_root = output_root / f"scenario-{label}-{stamp}{tail}"
        try:
            run_root.mkdir(mode=0o700)
        except FileExistsError:
            continue
        break
    else:
        parser.error("no available run directory for this scenario and timestamp")
    source_document_archive = run_root / "source-document.json"
    source_expectations_archive = run_root / "source-expectations.json"
    source_document_archive.write_bytes(source_document_bytes)
    source_expectations_archive.write_bytes(source_expectations_bytes)
    probe_source_archive = None
    if probe_source_bytes is not None:
        probe_source_archive = run_root / "probe-source-document.json"
        probe_source_archive.write_bytes(probe_source_bytes)

    archived_extension_manifest = None
    if args.extensions:
        archived_extension_manifest = run_root / "extension-manifest.json"
        archived_extension_manifest.write_bytes(extension_bytes)
    for extension_index, item in enumerate(selected_extensions):
        archive_root = run_root / "extensions" / f"{extension_index}-{item['name']}"
        archive_root.mkdir(parents=True, exist_ok=True)
        archive_ned_root = run_root
        archived_library = archive_root / Path(item["library"]).name
        shutil.copyfile(item["library"], archived_library)
        for ned_type in item["nedTypes"]:
            relative_ned = Path(ned_type.replace(".", "/") + ".ned")
            source_ned = Path(item["nedRoot"]) / relative_ned
            destination_ned = archive_ned_root / relative_ned
            destination_ned.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source_ned, destination_ned)
        if sha256(archived_library) != item["librarySha256"]:
            raise RuntimeError(f"archived product extension {item['name']!r} failed its SHA-256 check")
        item["library"] = str(archived_library.resolve())
        item["nedRoot"] = str(archive_ned_root.resolve())

    ned_file = run_root / generated.ned_path
    ned_file.parent.mkdir(parents=True, exist_ok=True)
    ned_file.write_text(generated.ned_source, encoding="utf-8")
    ini_file = run_root / "omnetpp.ini"
    ini_file.write_text(generated.ini_source, encoding="utf-8")
    compile_manifest_file = run_root / "compile-manifest.json"
    compile_manifest_file.write_bytes(generated.compile_manifest_bytes)
    # Pin the exact compiler inputs and outputs before launching the engine.
    def input_digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    compile_manifest_sha = input_digest(generated.compile_manifest_bytes)
    input_hashes = {
        "source-document.json": source_document_sha,
        "source-expectations.json": source_expectations_sha,
        "compile-manifest.json": compile_manifest_sha,
        generated.ned_path: input_digest(generated.ned_source.encode("utf-8")),
        "omnetpp.ini": input_digest(generated.ini_source.encode("utf-8")),
    }
    for name, value in (("document.json", document), ("expectations.json", expectations)):
        encoded = (json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        (run_root / name).write_bytes(encoded)
        input_hashes[name] = input_digest(encoded)
    if probe_source_archive is not None:
        input_hashes["probe-source-document.json"] = input_digest(probe_source_bytes)
    if archived_extension_manifest is not None:
        input_hashes["extension-manifest.json"] = input_digest(extension_bytes)
    result_dir = run_root / "results"
    result_dir.mkdir()

    libraries = [library, *(Path(item["library"]) for item in selected_extensions)]
    ned_paths = [engine_root / "inet-4.7.0" / "examples", run_root, engine_root / "inet-4.7.0" / "src"]
    ned_paths.extend(path for path in (Path(item["nedRoot"]) for item in selected_extensions) if path not in ned_paths)
    live_library = None
    live_channel = None
    if args.live_scheduler:
        live_channel = args.live_channel.resolve(strict=True)
        if (document.get("schemaVersion") != 3 or args.live_channel.is_symlink()
                or not live_channel.is_dir() or live_channel.stat().st_mode & 0o077):
            parser.error("live control requires a canonical v3 document and private channel")
        build = json.loads(read_bounded_regular_bytes(args.live_scheduler, 16384))
        built, = build["extensions"]
        source = ROOT / "sim/native/SimLiveScheduler.cc"
        binary = Path(built["library"])
        if (build["engine"].get("inetLibrarySha256") != sha256(library)
                or build["engine"].get("omnetpp") != "6.4.0"
                or built["name"] != SCHEDULER or built["nedTypes"]
                or built["sourceSha256"].get(source.name) != sha256(source)
                or binary.is_symlink() or built["librarySha256"] != sha256(binary)):
            parser.error("live scheduler build does not match the pinned source and engine")
        live_library = run_root / "libSimLiveScheduler.so"
        shutil.copyfile(binary, live_library)
        if sha256(live_library) != built["librarySha256"]:
            raise RuntimeError("live scheduler changed while being archived")
        libraries.append(live_library)
    command = build_engine_command(engine_root, run_root, result_dir, libraries, ned_paths)
    if live_channel:
        network = profile(document, generated, live_channel.parent.name)
        names = " ".join(path.split(".")[-1] for path in network["nodes"])
        command = ("export SIM_LIVE_BINDING=" + shlex.quote(network["binding"])
                   + " SIM_LIVE_NODES=" + shlex.quote(names) + " SIM_LIVE_CHANNEL=" + shlex.quote(str(live_channel))
                   + " && " + command + f" --scheduler-class={SCHEDULER}")
    argv = [
        str(opp_env), "run", "-w", str(engine_root), "--init", "--nixless-workspace", "--no-isolated",
        "inet-4.7.0", "omnetpp-6.4.0", "--no-build",
    ]
    cancelled = False
    timed_out = False
    resource_limited = False
    log_truncated = False
    log_text = ""
    process_group_written = False
    memory_series = MemorySeries()
    process: subprocess.Popen[str] | None = None
    try:
        launch = locked_opp_env_launch(activate_script, argv, command)
        with tempfile.TemporaryFile() as output_stream:
            process = subprocess.Popen(
                [sys.executable, "-m", "sim.processes", "--profile", "engine",
                 "--timeout", str(args.timeout), "--", "bash", "-lc", launch],
                cwd=engine_root, stdout=output_stream, stderr=subprocess.STDOUT,
                start_new_session=True,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1",
                     "PYTHONPATH": os.pathsep.join(
                         item for item in (str(ROOT), os.environ.get("PYTHONPATH", "")) if item
                     )},
            )
            if args.process_pgid_file:
                _write_process_group_or_reap(process, args.process_pgid_file)
                process_group_written = True
            started = time.monotonic()
            next_memory_sample = 0.0
            while process.poll() is None:
                if time.monotonic() >= next_memory_sample:
                    memory_series.observe(process.pid)
                    next_memory_sample = time.monotonic() + 0.5
                if args.cancel_file and args.cancel_file.exists():
                    cancelled = True
                    _stop_process_group(process)
                    break
                elapsed = time.monotonic() - started
                remaining = args.timeout - elapsed
                if remaining <= 0:
                    timed_out = True
                    _stop_process_group(process)
                    break
                # The temporary stdout file is outside run_root. Enforce
                # its separate limit while the engine is still producing data.
                if os.fstat(output_stream.fileno()).st_size > MAX_ENGINE_LOG_BYTES:
                    log_truncated = True
                    resource_limited = True
                    _stop_process_group(process)
                    break
                if engine_run_exceeds_storage_limit(run_root):
                    resource_limited = True
                    _stop_process_group(process)
                    break
                time.sleep(min(0.1, remaining))
            if process.poll() is None:
                _stop_process_group(process)
            exit_code = process.wait()
            output_stream.seek(0, os.SEEK_END)
            output_size = output_stream.tell()
            if output_size > MAX_ENGINE_LOG_BYTES:
                log_truncated = True
                resource_limited = True
            output_stream.seek(0)
            log_bytes = output_stream.read(MAX_ENGINE_LOG_BYTES)
            if log_truncated:
                prefix = f"[engine log exceeded {MAX_ENGINE_LOG_BYTES} bytes; run rejected]\n".encode()
                log_bytes = prefix + log_bytes[:MAX_ENGINE_LOG_BYTES - len(prefix)]
            log_text = log_bytes.decode("utf-8", errors="replace")
            # U+FFFD may expand invalid input to three UTF-8 bytes.
            encoded = log_text.encode("utf-8")
            if len(encoded) > MAX_ENGINE_LOG_BYTES:
                resource_limited = log_truncated = True
                log_text = encoded[:MAX_ENGINE_LOG_BYTES].decode("utf-8", errors="ignore")
    except OSError as error:
        log_text, exit_code, timed_out = str(error), None, False
    finally:
        # A detached OMNeT++ group must not survive early runner errors
        # (including failed PID publication, log or quota I/O).
        if process is not None and process.poll() is None:
            _stop_process_group(process)
        if process_group_written and args.process_pgid_file:
            args.process_pgid_file.unlink(missing_ok=True)
    log_path = run_root / "run.log"
    with log_path.open("x", encoding="utf-8", errors="replace") as log_stream:
        log_stream.write(log_text)
    input_hashes["run.log"] = input_digest(log_text.encode("utf-8", errors="replace"))
    # Final, independently enforced quota boundary. The native process
    # can exit before the supervision loop checks its output at all;
    # include the persisted log before any success status is possible.
    if engine_run_exceeds_storage_limit(run_root):
        resource_limited = True

    live_evidence = None
    live_error = None
    if live_channel:
        try:
            journal = read_bounded_regular_bytes(live_channel / "native-control.tsv", MAX_JOURNAL)
            with (run_root / "native-control.tsv").open("xb") as archive:
                archive.write(journal)
            input_hashes["native-control.tsv"] = input_digest(journal)
            last = parse_snapshot(journal.splitlines()[-1], network)
            if last["state"] == "CANCELLED" and exit_code == 0:
                cancelled = True
            if exit_code == 0 and not cancelled and not timed_out and not resource_limited:
                live_evidence = {
                    "scheduler": SCHEDULER, "runId": live_channel.parent.name,
                    "librarySha256": sha256(live_library),
                    **verify_completed_journal(journal, network),
                }
        except (OSError, ValueError, IndexError) as error:
            live_error = str(error)

    # Inspect the complete raw archive before parsing native output:
    # independent verification rejects links and special files, and the
    # runner must not read them first through a .sca/.vec/.pcap parser.
    raw_artifact_error = None
    try:
        raw_hashes = hash_regular_run_files(run_root)
        for name, expected in input_hashes.items():
            if raw_hashes.get(name) != expected:
                raise ValueError("engine input missing or changed during execution: " + name)
        if any(sha256(ROOT / name) != expected for name, expected in initial_sources.items()):
            raise ValueError("evidence source changed during execution")
    except (OSError, ValueError, RuntimeError) as error:
        raw_hashes = {}
        raw_artifact_error = str(error)

    sca_files = sorted(result_dir.glob("*.sca")) if raw_artifact_error is None else []
    scalars = []
    vector_observation = None
    result_set_error = None
    try:
        if raw_artifact_error is not None:
            raise ValueError("unsafe native raw evidence: " + raw_artifact_error)
        scalar_path, _vector_path, _index_path, vector_observation = inspect_result_set(result_dir)
        if len(sca_files) != 1 or scalar_path != sca_files[0]:
            raise ValueError("scalar result path does not match the validated result set")
        scalar_name = scalar_path.relative_to(run_root).as_posix()
        scalars = parse_archived_scalars(scalar_path, raw_hashes.get(scalar_name, ""))
        if not scalars:
            raise ValueError("scalar result contains no observations")
        if expectations_require_packet_activity(expectations) and vector_observation["positivePacketSamples"] == 0:
            raise ValueError("scenario rubric requires traffic but vector output has no packet activity")
    except (OSError, ValueError, UnicodeError) as error:
        vector_observation = None
        result_set_error = str(error)
    assertions = evaluate_assertions(expectations, generated.module_names, scalars)
    version_match = VERSION_LINE.search(log_text)
    library_match = INET_LIBRARY_LINE.search(log_text)
    initialized_libraries = {str(Path(match).resolve()) for match in LIBRARY_INIT_LINE.findall(log_text)}
    loaded_extensions = [item for item in selected_extensions if str(Path(item["library"]).resolve()) in initialized_libraries]
    if live_library and str(live_library) not in initialized_libraries:
        live_error = "native scheduler load could not be verified"
    log_assertions = evaluate_log_assertions(expectations, log_text)
    pcap_observations = []
    pcap_error = None
    if args.record_pcap and raw_artifact_error is None:
        try:
            pcap_observations = verify_pcap_capture_set(
                run_root, generated.pcap_captures, raw_hashes,
                allowed_wifi_paths=tuple(
                    item["relativePath"] for item in generated.wifi_pcap_captures))
        except (ValueError, OSError, UnicodeError) as error:
            pcap_error = str(error)
    elif args.record_pcap:
        pcap_error = "unsafe native raw evidence inventory"
    wifi_pcap_observations = []
    wifi_pcap_error = None
    if args.record_wifi_pcap and raw_artifact_error is None:
        try:
            wifi_pcap_observations = verify_native_wifi_captures(
                run_root, generated.wifi_pcap_captures, raw_hashes)
        except (ValueError, OSError, UnicodeError) as error:
            wifi_pcap_error = str(error)
    elif args.record_wifi_pcap:
        wifi_pcap_error = "unsafe native raw evidence inventory"
    engine_identity_ok = (
        version_match is not None
        and version_match.group(1) == engine_pin.get("omnetppVersion")
        and version_match.group(2).strip() == engine_pin.get("omnetppBuild")
        and library_match is not None and Path(library_match.group(1)).resolve() == library.resolve()
        and sha256(library) == engine_pin.get("inetLibrarySha256")
        and sha256(opp_run) == engine_pin.get("oppRunSha256")
        and engine_hash_is_pinned(engine_pin, "oppEnvSha256", sha256(opp_env))
        and engine_hash_is_pinned(engine_pin, "activateScriptSha256", sha256(activate_script))
        and len(loaded_extensions) == len(selected_extensions)
    )
    provenance = source_provenance(ROOT)
    if cancelled:
        status = "CANCELLED"
    elif timed_out:
        status = "TIMEOUT"
    elif resource_limited:
        status = "RESOURCE_LIMIT"
    elif exit_code != 0:
        status = "ENGINE_ERROR"
    elif raw_artifact_error is not None:
        status = "NOT_OBSERVABLE"
    elif wifi_pcap_error is not None or pcap_error is not None or live_error is not None:
        status = "NOT_OBSERVABLE"
    elif not engine_identity_ok or not provenance["sourceStateVerified"] or len(sca_files) != 1 or not scalars or vector_observation is None:
        status = "NOT_OBSERVABLE"
    else:
        status = bind_verified_status(
            classify_assertion_result(expectations, assertions, log_assertions), scenario_binding
        )
    archived_document_path = run_root / "document.json"
    archived_expectations_path = run_root / "expectations.json"
    document_sha = input_hashes[archived_document_path.name]
    expectations_sha = input_hashes[archived_expectations_path.name]
    scenario_definition_sha = hashlib.sha256(f"{document_sha}:{expectations_sha}".encode("ascii")).hexdigest()
    engine_identity = {
        "inetLibrarySha256": sha256(library),
        "omnetppBuild": engine_pin.get("omnetppBuild"),
        "omnetppVersion": engine_pin.get("omnetppVersion"),
        "oppEnvSha256": sha256(opp_env),
        "oppRunSha256": sha256(opp_run),
        "activateScriptSha256": sha256(activate_script),
    }
    engine_identity_sha = hashlib.sha256(json.dumps(engine_identity, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    timestamp_utc = datetime.now(timezone.utc).isoformat()
    manifest = {
        "schemaVersion": 3,
        "verifierVersion": VERIFIER_VERSION,
        **({"runId": args.run_id} if args.run_id is not None else {}),
        "status": status,
        "runStatus": status,
        **({"liveControl": live_evidence, "liveControlError": live_error} if live_channel else {}),
        "verificationLevel": "real-OMNeT++-INET-simulation",
        "kernelEventlogRequested": args.record_eventlog,
        "pcapCaptureRequested": args.record_pcap,
        "permitEmptyEthernetRecorderOutput": False,
        "pcapCaptures": list(generated.pcap_captures),
        "wifiPcapCaptureRequested": args.record_wifi_pcap,
        "wifiPcapCaptures": list(generated.wifi_pcap_captures),
        "wifiPcapObservations": wifi_pcap_observations,
        "wifiPcapError": wifi_pcap_error,
        "pcapObservations": pcap_observations,
        "pcapError": pcap_error,
        **provenance,
        "simCommit": provenance["commitSha"],
        "timestampUtc": timestamp_utc,
        "sourceSha256": initial_sources,
        "seed": document_seed(document),
        "scenarioId": document.get("id"),
        "scenarioBinding": scenario_binding,
        **({"repairConstraints": repair_constraints}
           if repair_constraints is not None else {}),
        "documentRevision": document.get("revision"),
        "scenarioDefinitionSha256": scenario_definition_sha,
        "expectedSha256": expectations_sha,
        "command": launch,
        "engineRoot": str(engine_root),
        "engineIdentitySha256": engine_identity_sha,
        "omnetppVersion": version_match.group(1) if version_match else None,
        "omnetppBuild": version_match.group(2).strip() if version_match else None,
        "inetVersionMetadata": inventory.get("inet", {}).get("versionFile"),
        "inetSourceCommit": inventory.get("inet", {}).get("sourceCommit"),
        "inetLibrary": str(library.resolve()),
        "inetLibrarySha256": sha256(library),
        "loadedInetLibrary": library_match.group(1) if library_match else None,
        "loadedInetLibrarySha256": sha256(library) if library_match else None,
        "oppRun": str(opp_run.resolve()),
        "oppRunSha256": sha256(opp_run),
        "oppEnv": str(opp_env.resolve()),
        "oppEnvSha256": sha256(opp_env),
        "activateScript": str(activate_script.resolve()),
        "activateScriptSha256": sha256(activate_script),
        "productModules": sorted(required_product_types),
        "productExtensions": [
            {
                "name": item["name"],
                "library": str(Path(item["library"]).relative_to(run_root)),
                "librarySha256": item["librarySha256"],
                "sourceSha256": item.get("sourceSha256", {}),
                "nedRoot": str(Path(item["nedRoot"]).relative_to(run_root)),
                "loaded": item in loaded_extensions,
            }
            for item in selected_extensions
        ],
        "extensionManifestSha256": input_hashes.get("extension-manifest.json"),
        "timedOut": timed_out,
        "cancelled": cancelled,
        "resourceLimited": resource_limited,
        "rawArtifactError": raw_artifact_error,
        "logTruncated": log_truncated,
        "resourceLimits": {
            "cpuSeconds": args.timeout + 5,
            "addressSpaceBytes": MAX_ENGINE_ADDRESS_SPACE_BYTES,
            "perFileBytes": MAX_ENGINE_FILE_BYTES,
            "totalRunBytes": MAX_ENGINE_FILE_BYTES,
            "logBytes": MAX_ENGINE_LOG_BYTES,
            "outputVectorBufferBytes": OUTPUT_VECTOR_BUFFER_BYTES,
            "outputVectorsMemoryLimitBytes": OUTPUT_VECTOR_MEMORY_LIMIT_BYTES,
        },
        "memoryDiagnostics": memory_series.report(),
        "allocationFailureLogged": "std::bad_alloc" in log_text or "ENOMEM" in log_text,
        "exitCode": exit_code,
        "documentSha256": document_sha,
        "expectationsSha256": expectations_sha,
        "sourceDocumentSha256": source_document_sha,
        "sourceExpectationsSha256": source_expectations_sha,
        "nedSha256": input_hashes[generated.ned_path],
        "networkNedSha256": input_hashes[generated.ned_path],
        "iniSha256": input_hashes["omnetpp.ini"],
        "configIniSha256": input_hashes["omnetpp.ini"],
        "compileManifestSha256": compile_manifest_sha,
        "assertions": assertions,
        "assertionResults": assertions,
        "logAssertions": log_assertions,
        # One canonical copy of the raw .sca-derived scalar records.
        # The independent verifier rereads .sca bytes rather than trusting
        # duplicated JSON aliases in multi-hundred-host engine manifests.
        "scalars": scalars,
        "vectorObservation": vector_observation,
        "resultSetError": result_set_error,
        "rawFilesSha256": raw_hashes,
        **({
            "probeSourceBinding": probe_source_binding,
            "probeSourceDocumentSha256": input_hashes["probe-source-document.json"],
        } if probe_source_archive is not None else {}),
    }
    manifest_sha256 = publish_manifest(run_root, manifest)
    runner_exit_code = 130 if cancelled else (0 if status in SUCCESS_STATUSES else 1)
    sys.stdout.buffer.write(make_runner_control(run_root.name, manifest_sha256, status, runner_exit_code))
    sys.stdout.buffer.flush()
    return runner_exit_code


if __name__ == "__main__":
    raise SystemExit(main())
