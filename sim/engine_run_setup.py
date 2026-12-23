"""Engine identity checks and immutable run-input preparation."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .app_config import INVENTORY_PATH, ROOT
from .assess import validate_expectations
from .domain import validate_document
from .engine_artifacts import (
    PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION,
    engine_hash_is_pinned,
)
from .evidence_io import read_bounded_regular_bytes
from .json_contract import loads_strict, same_json_value
from .model_binding import (
    EXTRA_NEDS, PRODUCT_EXTENSION_SOURCES, executable_ned_types_for_document,
)
from .repair import validate_repair_candidate
from .run_lifecycle import PROCESS_RUN_ROOT_ENV


class EngineRunSetupMixin:
    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()

    def _find_cached_extension(self, extension_name: str) -> Path | None:
        """Find a previous build only when source and the pinned engine match.

        Product extension builds use timestamped directories so prior run
        evidence can keep its archived copy. Reuse an existing compatible
        build after service restart instead of adding another identical
        directory on every launch.
        """
        names = PRODUCT_EXTENSION_SOURCES.get(extension_name)
        if names is None:
            return None
        live = extension_name == "SimLiveScheduler"
        source_directory = ROOT / ("sim/native" if live else "sim/observers/cpp")
        source_paths = [source_directory / (name + ".cc") for name in names]
        ned_names = () if live else (*names, *EXTRA_NEDS.get(extension_name, ()))
        ned_paths = [ROOT / "sim/observers" / (name + ".ned") for name in ned_names]
        graph_header = ROOT / "sim/observers/cpp/ForwardingGraph.h"
        source_paths.extend(ned_paths)
        source_paths.append(graph_header)
        try:
            if any(path.is_symlink() or not path.is_file() for path in source_paths):
                return None
            source_hashes = {
                path.name: self._sha256_file(path) for path in source_paths
            }
            inet = self.inventory["inet"]
            engine_pin = self.inventory["engineArtifacts"]
            engine_info = self.engine_info()
            if (not engine_info["available"]
                    or not engine_info["engineArtifactsMatchInventory"]):
                return None
        except (KeyError, OSError, TypeError, ValueError):
            return None

        actual_artifacts = engine_info["engineArtifactHashes"]
        engine_sha = actual_artifacts["libINET.so"]
        if not isinstance(engine_sha, str):
            return None

        expected_ned_types = ([] if live else [
            "sim.observers." + name for name in ned_names
        ])
        expected_engine = {
            "omnetpp": engine_pin.get("omnetppVersion"),
            "omnetppBuild": engine_pin.get("omnetppBuild"),
            "inet": inet.get("version"),
            "inetLibrarySha256": engine_sha,
            "oppRunSha256": actual_artifacts["opp_run"],
            "oppEnvSha256": actual_artifacts["opp_env"],
            "activateScriptSha256": actual_artifacts["activate.sh"],
        }
        pattern = f"product-extension-{extension_name}-*/extensions.json"
        for manifest_path in sorted(
            self.extensions_root.glob(pattern), key=lambda path: path.as_posix(), reverse=True,
        ):
            root = manifest_path.parent
            try:
                if root.is_symlink() or manifest_path.is_symlink():
                    continue
                data = loads_strict(read_bounded_regular_bytes(
                    manifest_path, self.MAX_RUNNER_OUTPUT_BYTES,
                ))
                if (not isinstance(data, dict)
                        or type(data.get("schemaVersion")) is not int
                        or data["schemaVersion"] != PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION
                        or not same_json_value(data.get("engine"), expected_engine)):
                    continue
                built, = data.get("extensions", ())
                if (not isinstance(built, dict)
                        or built.get("name") != extension_name
                        or not same_json_value(built.get("nedTypes"), expected_ned_types)
                        or not same_json_value(built.get("sourceSha256"), source_hashes)
                        or not isinstance(built.get("library"), str)
                        or not isinstance(built.get("nedRoot"), str)
                        or not isinstance(built.get("librarySha256"), str)):
                    continue
                cache_root = root.resolve(strict=True)
                library_path = Path(built["library"])
                ned_root = Path(built["nedRoot"])
                if library_path.is_symlink() or ned_root.is_symlink():
                    continue
                library_path = library_path.resolve(strict=True)
                ned_root = ned_root.resolve(strict=True)
                library_path.relative_to(cache_root)
                ned_root.relative_to(cache_root)
                if (not library_path.is_file() or not ned_root.is_dir()
                        or self._sha256_file(library_path) != built["librarySha256"]):
                    continue
                if any(
                    (ned_root / "sim/observers" / (name + ".ned")).is_symlink()
                    or not (ned_root / "sim/observers" / (name + ".ned")).is_file()
                    or self._sha256_file(ned_root / "sim/observers" / (name + ".ned"))
                    != source_hashes[name + ".ned"]
                    for name in ned_names
                ):
                    continue
                return manifest_path
            except (KeyError, OSError, TypeError, ValueError, UnicodeError):
                continue
        return None

    def engine_info(self) -> dict[str, Any]:
        inet_root = self.engine_root / "inet-4.7.0"
        library = inet_root / self.inventory["inet"]["sharedLibrary"]["path"]
        pin = self.inventory.get("engineArtifacts", {})
        opp_run = self.engine_root / pin.get("oppRunPath", "omnetpp-6.4.0/bin/opp_run")
        opp_env = self.engine_root / pin.get("oppEnvPath", "opp-env-venv/bin/opp_env")
        activation = self.engine_root / "activate.sh"
        import hashlib

        artifact_specs = {
            "libINET.so": (library, "inetLibrarySha256"),
            "opp_run": (opp_run, "oppRunSha256"),
            "opp_env": (opp_env, "oppEnvSha256"),
            "activate.sh": (activation, "activateScriptSha256"),
        }
        artifact_hashes: dict[str, str | None] = {}
        for name, (path, _) in artifact_specs.items():
            actual_hash = None
            if path.is_file():
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(block)
                actual_hash = digest.hexdigest()
            artifact_hashes[name] = actual_hash
        actual = artifact_hashes["libINET.so"]
        artifacts_match = bool(pin) and all(
            isinstance(artifact_hashes[name], str)
            and engine_hash_is_pinned(pin, key, artifact_hashes[name])
            for name, (_, key) in artifact_specs.items()
        )
        library_inventory_hash = self.inventory.get("inet", {}).get("sharedLibrary", {}).get("sha256")
        available = all(path.is_file() for path, _ in artifact_specs.values()) and os.access(opp_run, os.X_OK)
        return {
            "available": available,
            "verifiedLibraryHash": actual == library_inventory_hash,
            "engineArtifactsMatchInventory": artifacts_match and actual == library_inventory_hash,
            "engineArtifactHashes": artifact_hashes,
            "engineRoot": str(self.engine_root),
            "omnetpp": "6.4.0",
            "inet": self.inventory.get("inet", {}).get("version"),
            "inetVersionMetadata": self.inventory.get("inet", {}).get("versionFile"),
            "inetLibrary": str(library),
            "inetLibrarySha256": actual,
            "libraryHashMatchesInventory": actual == library_inventory_hash,
        }

    def _ensure_extension(self, extension_name: str, run_id: str, cancel_file: Path) -> Path:
        if type(extension_name) is not str or extension_name not in PRODUCT_EXTENSION_SOURCES:
            raise RuntimeError(f"no builder is registered for product extension {extension_name!r}")
        if cancel_file.exists() or self._shutting_down.is_set():
            raise InterruptedError("run cancelled before preparing the product extension")
        with self.lock:
            existing = self.extensions.get(extension_name)
        if existing:
            cached = self._find_cached_extension(extension_name)
            if cached is not None:
                with self.lock:
                    self.extensions[extension_name] = cached
                return cached
            with self.lock:
                if self.extensions.get(extension_name) == existing:
                    self.extensions.pop(extension_name, None)
        cached = self._find_cached_extension(extension_name)
        if cached is not None:
            with self.lock:
                self.extensions[extension_name] = cached
            return cached
        while not self.extension_lock.acquire(timeout=0.1):
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled while waiting to prepare the product extension")
        try:
            with self.lock:
                existing = self.extensions.get(extension_name)
            if existing:
                cached = self._find_cached_extension(extension_name)
                if cached is not None:
                    with self.lock:
                        self.extensions[extension_name] = cached
                    return cached
                with self.lock:
                    if self.extensions.get(extension_name) == existing:
                        self.extensions.pop(extension_name, None)
            cached = self._find_cached_extension(extension_name)
            if cached is not None:
                with self.lock:
                    self.extensions[extension_name] = cached
                return cached
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled before building the product extension")
            command = [sys.executable, str(ROOT / "tools" / "build_product_extension.py"),
                       "--extension", extension_name,
                       "--engine-root", str(self.engine_root),
                       "--output", str(self.extensions_root)]
            run_root = Path(self.runs[run_id]["runDirectory"])
            stdout_path = run_root / "extension-builder.stdout"
            stderr_path = run_root / "extension-builder.stderr"
            started = time.monotonic()
            with stdout_path.open("wb") as stdout_stream, stderr_path.open("wb") as stderr_stream:
                process = subprocess.Popen(
                    [sys.executable, "-m", "sim.processes", "--profile", "preparation",
                     "--", *command],
                    cwd=ROOT, stdout=stdout_stream, stderr=stderr_stream,
                    start_new_session=True,
                    env={**os.environ, PROCESS_RUN_ROOT_ENV: str(run_root)},
                )
                try:
                    with self.lock:
                        self.runs[run_id].update({"process": process, "processKind": "preparation", "processGroupId": process.pid})
                        self._persist_run(self.runs[run_id])
                    while True:
                        finished = process.poll() is not None
                        if cancel_file.exists() or self._shutting_down.is_set():
                            raise InterruptedError("run cancelled while preparing the product extension")
                        if time.monotonic() - started > 180:
                            raise RuntimeError("product extension build timed out")
                        if stdout_path.stat().st_size > self.MAX_RUNNER_OUTPUT_BYTES or stderr_path.stat().st_size > self.MAX_RUNNER_OUTPUT_BYTES:
                            raise RuntimeError("product extension builder output exceeded its limit")
                        run_bytes = self._run_storage_bytes(run_root, limit=self.MAX_RUN_BYTES)
                        if (run_bytes > self.MAX_RUN_BYTES
                                or run_bytes + self._run_storage_bytes(
                                    self.extensions_root,
                                    limit=max(0, self.MAX_RUN_BYTES - run_bytes),
                                ) > self.MAX_RUN_BYTES):
                            raise RuntimeError("run storage quota exceeded during extension preparation")
                        if finished:
                            break
                        time.sleep(0.1)
                    with self.lock:
                        self.runs[run_id].update({"process": None, "processKind": None, "processGroupId": None})
                        self._persist_run(self.runs[run_id])
                finally:
                    # An interrupted journal, quota check or unexpected I/O
                    # failure must never leave the native extension compiler
                    # running after this owning worker abandons preparation.
                    if process.poll() is None:
                        self._terminate_process_group(process, grace=1.0)
                    with self.lock:
                        if self.runs[run_id].get("process") is process:
                            self.runs[run_id].update({
                                "process": None, "processKind": None,
                                "processGroupId": None,
                            })
            if cancel_file.exists() or self._shutting_down.is_set():
                raise InterruptedError("run cancelled while preparing the product extension")
            if process.returncode != 0:
                error = self._tail_text(stderr_path, 3000)
                raise RuntimeError("product extension build failed: " + error)
            try:
                data = json.loads(read_bounded_regular_bytes(
                    stdout_path, self.MAX_RUNNER_OUTPUT_BYTES).decode("utf-8"))
                path = Path(data["manifest"]).resolve()
            except (ValueError, UnicodeError, OSError, KeyError, TypeError) as error:
                # A UTF-8 error or bounded file-read failure is a builder
                # execution failure, never an invalid network document.
                raise RuntimeError(
                    "product extension builder did not return a valid manifest"
                ) from error
            if not path.is_file() or path.parent.parent.resolve() != self.extensions_root.resolve():
                raise RuntimeError("product extension manifest is outside the configured application work directory")
            verified = self._find_cached_extension(extension_name)
            if verified != path:
                raise RuntimeError("product extension builder output is not bound to the pinned engine and source")
            with self.lock:
                self.extensions[extension_name] = path
            return path
        finally:
            self.extension_lock.release()

    def _extension_manifest_for(self, document: dict[str, Any], run_id: str, cancel_file: Path) -> Path | None:
        used = executable_ned_types_for_document(document)
        products = {item["type"]: item for item in self.inventory.get("productModules", [])}
        extensions = {products[model].get("extension") for model in used if model in products}
        if not extensions:
            return None
        if len(extensions) != 1:
            raise RuntimeError("one run cannot combine product extensions until their compatibility is explicitly verified")
        return self._ensure_extension(next(iter(extensions)), run_id, cancel_file)

    @staticmethod
    def _tail_text(path: Path, limit: int = 4000) -> str:
        try:
            with path.open("rb") as stream:
                stream.seek(0, os.SEEK_END)
                size = stream.tell()
                stream.seek(max(0, size - limit))
                return stream.read(limit).decode("utf-8", errors="replace")
        except OSError:
            return ""

    def _materialize_run_inputs(self, request: dict[str, Any], run_root: Path) -> tuple[dict[str, Any], Path, Path]:
        """Snapshot the *actual* workspace and trusted rubric before launching the engine.

        Reference runs use the immutable catalogue fixture. Student runs compile
        their modified document and compare against a separate repair rubric.
        """
        scenario_id = request.get("scenarioId")
        if scenario_id:
            scenario = next((entry for entry in self.scenarios if entry["id"] == scenario_id), None)
            if scenario is None:
                raise ValueError("unknown training scenario")
            repair = "document" in request
            if repair and not scenario.get("repairExpectations"):
                raise ValueError("this scenario does not have a supported repair rubric")
            expected_name = scenario["repairExpectations"] if repair else scenario["expectations"]
            expectations = json.loads((ROOT / expected_name).read_text(encoding="utf-8"))
            source_document = request["document"] if repair else json.loads((ROOT / scenario["document"]).read_text(encoding="utf-8"))
        else:
            source_document = request["document"]
            expectations = request.get("expectations", {"schemaVersion": 1, "assertions": []})
        document = validate_document(source_document, self.inventory)
        if scenario_id and repair:
            validate_repair_candidate(scenario, document, root=ROOT, inventory=self.inventory)
        validate_expectations(expectations)
        document_path = run_root / "document.json"
        expectations_path = run_root / "expectations.json"
        with document_path.open("x", encoding="utf-8") as output:
            json.dump(document, output, ensure_ascii=False, indent=2)
            output.write("\n")
        with expectations_path.open("x", encoding="utf-8") as output:
            json.dump(expectations, output, ensure_ascii=False, indent=2)
            output.write("\n")
        return document, document_path, expectations_path
