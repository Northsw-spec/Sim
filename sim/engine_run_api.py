"""Run admission and source-bound probe orchestration."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import threading
import uuid
from typing import Any

from .app_config import ROOT
from .app_routes import _require_product_v3
from .assess import validate_expectations
from .compiler import compile_document
from .domain import DocumentError, validate_document
from .icmp_probes import prepare_icmp_probe
from .live_network import profile
from .link_fault_probes import prepare_link_fault_probe
from .repair import validate_repair_candidate
from .run_lifecycle import now_utc
from .verified_isolated_probe import MAX_PROBE_SOURCE_BYTES, validate_probe_source_binding


class EngineRunApiMixin:
    def start_link_fault_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        candidate, metadata = prepare_link_fault_probe(payload, self.inventory)
        # Reuse the one existing preflight compiler and INET worker; never a
        # legacy/Python transport emulator. An accepted run is not evidence.
        binding = {key: metadata[key] for key in (
            "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
            "linkId", "sourcePortId", "targetPortId", "downAt", "restoreAt",
            "temporaryScenarioManagerAdded", "originalNetworkModified",
            "physicalTransitionObserved", "packetLossObserved", "recoveryVerified",
            "claim")}
        run = self.start_run({"document": candidate},
                             source_binding={"kind": "LINK_FAULT", **binding},
                             record_eventlog=True, probe_source_document=payload["document"])
        return {**run, **metadata}

    def start_icmp_probe(self, payload: dict[str, Any]) -> dict[str, Any]:
        candidate, metadata = prepare_icmp_probe(payload, self.inventory)
        # Existing source-only compile and runner resource limits apply.
        binding = {key: metadata[key] for key in (
            "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
            "probeSourceId", "probeSourceInterfaceId", "probeSourceIPv4",
            "probeDestinationIPv4", "excludedExistingTrafficFacts", "ttlApplied",
            "packetPathObservable", "claim")}
        run = self.start_run({"document": candidate},
                             source_binding={"kind": "ICMP", **binding},
                             record_eventlog=True,
                             record_pcap=metadata["captureEthernetPcapRequested"],
                             probe_source_document=payload["document"])
        return {**run, **metadata}

    def start_run(self, request: dict[str, Any],
                  *, source_binding: dict[str, Any] | None = None,
                  record_eventlog: bool = False,
                  record_pcap: bool = False,
                  probe_source_document: dict[str, Any] | None = None) -> dict[str, Any]:
        if type(record_eventlog) is not bool:
            raise ValueError("only a private explicit probe can request kernel event logging")
        if type(record_pcap) is not bool:
            raise ValueError("PCAP capture request must be a boolean")
        if record_pcap and (not record_eventlog or source_binding is None
                            or source_binding.get("kind") != "ICMP"):
            raise ValueError("PCAP capture reserved for explicit source-bound ICMP probes")
        if record_eventlog and (source_binding is None or
            source_binding.get("kind") not in {"ICMP", "LINK_FAULT"}):
            raise ValueError("kernel eventlog reserved for source-bound isolated probes")
        if not isinstance(request, dict) or set(request) - {"scenarioId", "document", "expectations", "interactive"}:
            raise ValueError("unsupported simulation request fields")
        interactive = request.get("interactive", False)
        if type(interactive) is not bool or interactive and (
            set(request) - {"document", "expectations", "interactive"} or "document" not in request
        ):
            raise ValueError("live control requires an explicit workspace document")
        has_scenario, has_document = "scenarioId" in request, "document" in request
        if not (has_scenario or has_document):
            raise ValueError("provide scenarioId, a document, or both for a repair")
        if has_scenario:
            if not isinstance(request["scenarioId"], str):
                raise ValueError("scenarioId must be a string")
            scenario = next((item for item in self.scenarios if item["id"] == request["scenarioId"]), None)
            if scenario is None:
                raise ValueError("unknown training scenario")
            if "expectations" in request:
                raise ValueError("catalogue rubrics cannot be supplied by a client")
            if has_document and not scenario.get("repairExpectations"):
                raise ValueError("scenario lacks a validated repair rubric")
        # The public routes already require v3; enforce the same invariant on
        # direct AppState calls before v3 validation, compilation or run-storage
        # allocation. Catalogue references and repair candidates also use their
        # declared v3 sources and retain separate source/oracle provenance.
        if has_document:
            _require_product_v3(request["document"])
        # Reject malformed models and unbound versioned protocol facts BEFORE allocating
        # run storage, starting a worker, or launching an expensive external engine.
        # This source-only compilation is not evidence that the protocol works.
        if has_document:
            requested_document = validate_document(request["document"], self.inventory)
        elif "expectations" in request:
            raise ValueError("custom expectations require a document")
        else:
            requested_document = validate_document(
                json.loads((ROOT / scenario["document"]).read_text(encoding="utf-8")), self.inventory
            )
        probe_source_bytes = None
        probe_binding = None
        if source_binding is None:
            if probe_source_document is not None:
                raise ValueError("probe source archive requires a private source binding")
        else:
            if not isinstance(source_binding, dict) or not isinstance(probe_source_document, dict):
                raise ValueError("private source-bound runs require the original NetworkDocument")
            probe_binding = {
                **copy.deepcopy(source_binding),
                "kernelEventlogRequested": record_eventlog,
                "pcapCaptureRequested": record_pcap,
            }
            source_pair = validate_probe_source_binding(
                probe_source_document, requested_document, self.inventory, probe_binding)
            probe_source_bytes = (json.dumps(
                source_pair["sourceDocument"], sort_keys=True, ensure_ascii=False,
                separators=(",", ":"), allow_nan=False,
            ) + "\n").encode("utf-8")
            if len(probe_source_bytes) > MAX_PROBE_SOURCE_BYTES:
                raise ValueError("probe source document exceeds its bounded archive limit")
            probe_binding_bytes = (json.dumps(
                probe_binding, sort_keys=True, ensure_ascii=False,
                separators=(",", ":"), allow_nan=False,
            ) + "\n").encode("utf-8")
        if interactive and requested_document["schemaVersion"] != 3:
            raise ValueError("live control requires a canonical v3 document")
        generated = compile_document(requested_document, self.inventory,
                                     record_pcap=record_pcap)
        if has_scenario and has_document:
            validate_repair_candidate(scenario, requested_document, root=ROOT, inventory=self.inventory)
        if has_scenario:
            rubric = scenario["repairExpectations"] if has_document else scenario["expectations"]
            expected = json.loads((ROOT / rubric).read_text(encoding="utf-8"))
        else:
            expected = request.get("expectations", {"schemaVersion": 1, "assertions": []})
        validate_expectations(expected)
        unknown = {item["moduleId"] for item in expected["assertions"]} - set(generated.module_names)
        if unknown:
            raise DocumentError("INVALID_ASSERTION_TARGET",
                                f"rubric references absent device IDs: {sorted(unknown)}")
        evaluation_mode = "REPAIR" if has_scenario and has_document else "REFERENCE" if has_scenario else "CUSTOM_RUN"
        with self.lock:
            if self._shutting_down.is_set() or self._closing_for_last_tab:
                raise RuntimeError("run manager is shutting down")
            active_count = self._active_run_count()
            if active_count >= self.MAX_ACTIVE_RUNS:
                raise RuntimeError("run capacity reached; wait for an active run to finish")
            if len(self.runs) >= self.MAX_TOTAL_RUNS:
                raise RuntimeError("run count capacity reached; remove unreferenced evidence before starting another run")
            if self._total_run_storage_bytes() + (active_count + 1) * self.MAX_RUN_BYTES + self.MAX_RUN_METADATA_BYTES > self.MAX_TOTAL_RUN_BYTES:
                raise RuntimeError("run storage capacity reached; remove unreferenced evidence before starting another run")
            run_id = uuid.uuid4().hex
            run_root = self.runs_root / run_id
            run_root.mkdir(mode=0o700)
            try:
                if probe_source_bytes is not None:
                    for name, data in (
                        ("probe-source-document.json", probe_source_bytes),
                        ("probe-source-binding.json", probe_binding_bytes),
                    ):
                        descriptor = os.open(
                            run_root / name,
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL
                            | getattr(os, "O_NOFOLLOW", 0),
                            0o600,
                        )
                        with os.fdopen(descriptor, "wb") as stream:
                            stream.write(data)
                            stream.flush()
                            os.fsync(stream.fileno())
            except BaseException:
                if run_root.is_dir() and not run_root.is_symlink() and shutil.rmtree.avoids_symlink_attacks:
                    shutil.rmtree(run_root)
                raise
            record = {"id": run_id, "status": "QUEUED", "evaluationMode": evaluation_mode, "scenarioId": request.get("scenarioId"), "createdAt": now_utc(), "updatedAt": now_utc(), "runDirectory": str(run_root)}
            if interactive:
                (run_root / "live").mkdir(mode=0o700)
                record.update(interactive=True, liveProfile=profile(requested_document, generated, run_id), liveDocumentRevision=requested_document["revision"],
                              liveDocumentSha256=hashlib.sha256(json.dumps(
                                  requested_document, sort_keys=True, ensure_ascii=False
                              ).encode()).hexdigest())
            if probe_binding is not None:
                # The UI cannot submit a run sourceBinding directly. Persist
                # only the receipt already rederived from the archived source.
                record["sourceBinding"] = copy.deepcopy(probe_binding)
            self.runs[run_id] = record
            try:
                self._persist_run(record)
            except BaseException:
                # A failed first journal write must never leave a QUEUED run
                # with no worker. It would otherwise consume capacity and
                # reappear as an orphan after a service restart. The directory
                # was created exclusively for this unaccepted run.
                self.runs.pop(run_id, None)
                try:
                    if run_root.is_dir() and not run_root.is_symlink() and shutil.rmtree.avoids_symlink_attacks:
                        shutil.rmtree(run_root)
                except OSError:
                    # Preserve the original storage error; recovery already
                    # treats any remaining malformed journal as interrupted.
                    pass
                raise
            # Preserve the three-argument worker contract for ordinary
            # runs; only explicit, source-bound probes need the opt-in flag.
            worker_args = (run_id, copy.deepcopy(request), run_root)
            if record_eventlog:
                worker_args += (True,)
            if record_pcap:
                worker_args += (True,)
            worker = threading.Thread(target=self._run_worker, args=worker_args,
                                      name=f"sim-run-{run_id[:8]}", daemon=False)
            self.workers[run_id] = worker
            accepted_response = {key: value for key, value in record.items() if key != "process"}
            if interactive:
                accepted_response["controlToken"] = self._live_token(run_id)
            try:
                # A worker must be startable before it becomes visible to
                # shutdown, which joins the registered threads.
                worker.start()
            except RuntimeError as error:
                try:
                    self._update_run(run_id, status="ENGINE_ERROR", finishedAt=now_utc(),
                                     error=f"worker could not start: {error}")
                except (OSError, RuntimeError) as journal_error:
                    # Recovery will treat the last durable QUEUED record as
                    # interrupted. Release capacity in the running service.
                    self.runs[run_id].update(
                        status="ENGINE_ERROR", finishedAt=now_utc(), updatedAt=now_utc(),
                        error=f"worker could not start: {error}; run journal could not be finalized: {journal_error}",
                    )
                finally:
                    self.workers.pop(run_id, None)
                raise
        return accepted_response
