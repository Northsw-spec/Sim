"""Independent source-bound native observation read service.

All responses must derive from verified original OMNeT++/INET evidence.
The enclosing AppState provides per-run synchronization and the same journal.
No HTTP access control, run transitions or simulation engine is defined here.
"""
from __future__ import annotations

import copy
import hashlib
import re
from pathlib import Path
from typing import Any

from .compiler import compile_document
from .evidence_io import read_bounded_regular_bytes
from .json_contract import canonical_json_sha256, loads_strict, same_json_value
from .kernel_cable_hops import parse_declared_kernel_hops, MAX_KERNEL_ELOG_BYTES
from .observed_timeline import observed_packet_vectors, MAX_TIMELINE_VECTOR_BYTES
from .pcap import (
    verify_pcap_capture_set, compare_two_ethernet_arp_capture_points,
    compare_declared_cable_arp_capture_bytes, select_exact_pcap_probe_source,
)
from .pcap_arp import unique_arp_header_candidates
from .pcap_icmp import (
    unique_echo_header_candidates, compare_declared_cable_icmp_echo_capture_bytes,
)
from .runner_protocol import ASSERTION_FAILURE_STATUSES, SUCCESS_STATUSES
from .sca import MAX_SCA_BYTES
from .verified_arp_observation import summarize_verified_arp_counters
from .verified_icmp_reply import summarize_verified_ping_app
from .verified_isolated_probe import match_probe_bindings, validate_isolated_probe_source
from tools.verify_evidence import EvidenceVerificationError, verify_evidence

INVENTORY_PATH = Path(__file__).resolve().parents[1] / "capabilities" / "inet-4.7.0.json"


class RunObservationsMixin:
    """Fail closed on unverified, incomplete, unbound or altered run evidence."""

    def _verified_manifest_snapshot(
        self, manifest_path: Path, expected_status: str,
    ) -> tuple[dict[str, Any], bytes, dict[str, Any]]:
        """One protocol-neutral verified read gate for every observation API.

        The exact manifest bytes must match the independent verifier's
        recorded digest. Callers still separately bind their run identity,
        document, and chosen raw scalar/vector/kernel evidence.
        """
        verified = verify_evidence(manifest_path, INVENTORY_PATH, self.engine_root)
        if not verified.get("verified") or verified.get("status") != expected_status:
            raise ValueError("the independent verifier rejected this engine run")
        raw = read_bounded_regular_bytes(manifest_path, 32 * 1024 * 1024)
        if hashlib.sha256(raw).hexdigest() != verified.get("manifestSha256"):
            raise ValueError("evidence manifest changed after independent verification")
        manifest = loads_strict(raw, validate_complexity=False)
        if not isinstance(manifest, dict):
            raise ValueError("verified evidence manifest is not a JSON object")
        return verified, raw, manifest

    def observed_run_cable_hops(self, run_id: str) -> dict[str, Any]:
        """Only independently verified, SHA-bound kernel sends on exact v3 cables."""
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise KeyError("run was not found")
        with self._run_operation(run_id):
            with self.lock:
                record = self.runs.get(run_id)
                if record is None:
                    raise KeyError("run was not found")
                binding = record.get("sourceBinding")
                if (record.get("status") not in SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
                        or run_id in self.workers
                        or not isinstance(binding, dict)
                        or binding.get("kind") not in {"ICMP", "LINK_FAULT"}
                        or binding.get("kernelEventlogRequested") is not True):
                    raise RuntimeError("no finished isolated probe with verified kernel eventlog")
                manifest_value = record.get("manifestPath")
                status = record["status"]
                source_sha256 = binding.get("sourceDocumentSha256")
            if not isinstance(source_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", source_sha256):
                raise RuntimeError("isolated probe has no verified source content SHA-256")
            if not isinstance(manifest_value, str):
                raise RuntimeError("verified kernel evidence manifest is missing")
            run_root = self.runs_root / run_id
            evidence_root = run_root / "engine-evidence"
            manifest_path = Path(manifest_value)
            if (run_root.is_symlink() or evidence_root.is_symlink()
                    or manifest_path.parent.is_symlink() or manifest_path.is_symlink()
                    or manifest_path.name != "manifest.json" or not manifest_path.is_file()
                    or not manifest_path.resolve().is_relative_to(evidence_root.resolve())):
                raise RuntimeError("kernel evidence manifest is outside the protected run")
            try:
                verified, raw, meta = self._verified_manifest_snapshot(manifest_path, status)
                if meta.get("kernelEventlogRequested") is not True:
                    raise ValueError("archived INET kernel eventlog was not requested")
                binding = match_probe_bindings(meta.get("probeSourceBinding"), binding)
                source_path = manifest_path.parent / "document.json"
                eventlog = manifest_path.parent / "results" / "sim-kernel.elog"
                if (source_path.is_symlink() or eventlog.is_symlink()
                        or eventlog.parent.is_symlink() or not source_path.is_file()
                        or not eventlog.is_file()
                        or eventlog.stat().st_size > MAX_KERNEL_ELOG_BYTES):
                    raise ValueError("kernel eventlog or compiled source document is unavailable")
                hashes = meta.get("rawFilesSha256", {})
                def verify_bytes(file: Path, label: str, expected_hash: str | None,
                                 max_bytes: int) -> bytes:
                    if not isinstance(expected_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_hash):
                        raise ValueError(label + " has no valid raw-file hash")
                    data = read_bounded_regular_bytes(file, max_bytes)
                    if hashlib.sha256(data).hexdigest() != expected_hash:
                        raise ValueError(label + " differs from the verified engine run")
                    return data
                source_bytes = verify_bytes(source_path,"document",
                                            hashes.get("document.json"), 32*1024*1024)
                eventlog_bytes = verify_bytes(eventlog,"eventlog",
                                              hashes.get("results/sim-kernel.elog"),MAX_KERNEL_ELOG_BYTES)
                source = loads_strict(source_bytes)
                if (source["schemaVersion"] != 3
                        or source["id"] != binding["sourceDocumentId"]
                        or not same_json_value(source["revision"], binding["sourceRevision"])):
                    raise ValueError("kernel eventlog no longer matches the probe source identity")
                observations = parse_declared_kernel_hops(eventlog_bytes, source, self.inventory)
            except (EvidenceVerificationError, OSError, ValueError, KeyError, TypeError) as error:
                raise RuntimeError("kernel cable evidence not independently verifiable: "+str(error)) from error
            return {
                "runId":run_id, "status":status,
                "sourceDocumentId":source["id"], "sourceRevision":source["revision"],
                "sourceDocumentSha256":source_sha256,
                "manifestSha256":hashlib.sha256(raw).hexdigest(),
                "engineCommit":verified["commitSha"],
                **observations,
            }

    def _observed_isolated_icmp_probe(self, run_id: str, summarizer) -> dict[str, Any]:
        """Shared hash-verified input boundary for independent read-side claims.

        Only an independently verified terminal engine run with exact candidate
        document and .sca hashes can produce this response. The run's source
        binding must be a locally created isolated ICMP probe, never user-supplied.
        """
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise KeyError("run was not found")
        with self._run_operation(run_id):
            with self.lock:
                record = self.runs.get(run_id)
                if record is None:
                    raise KeyError("run was not found")
                binding = copy.deepcopy(record.get("sourceBinding"))
                if (record.get("status") not in SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
                        or run_id in self.workers or not isinstance(binding, dict)
                        or binding.get("kind") != "ICMP"
                        or binding.get("kernelEventlogRequested") is not True):
                    raise RuntimeError("no finished isolated ICMP run with verified INET evidence")
                manifest_value = record.get("manifestPath")
                status = record["status"]
            source_sha = binding.get("sourceDocumentSha256")
            if not isinstance(source_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", source_sha):
                raise RuntimeError("isolated ICMP source content hash is unavailable")
            if not isinstance(manifest_value, str):
                raise RuntimeError("verified ICMP evidence manifest is missing")
            run_root = self.runs_root / run_id
            evidence_root = run_root / "engine-evidence"
            manifest_path = Path(manifest_value)
            if (run_root.is_symlink() or evidence_root.is_symlink()
                    or manifest_path.parent.is_symlink() or manifest_path.is_symlink()
                    or manifest_path.name != "manifest.json" or not manifest_path.is_file()
                    or not manifest_path.resolve().is_relative_to(evidence_root.resolve())):
                raise RuntimeError("ICMP evidence manifest is outside the protected run")
            try:
                verified, raw, evidence = self._verified_manifest_snapshot(manifest_path, status)
                binding = match_probe_bindings(evidence.get("probeSourceBinding"), binding)
                hashes = evidence.get("rawFilesSha256", {})
                source_path = manifest_path.parent / "document.json"
                results = manifest_path.parent / "results"
                if (source_path.is_symlink() or not source_path.is_file()
                        or results.is_symlink() or not results.is_dir()):
                    raise ValueError("ICMP document or result directory is unavailable")
                sca_files = list(results.glob("*.sca"))
                if len(sca_files) != 1 or sca_files[0].is_symlink():
                    raise ValueError("ICMP evidence needs exactly one regular native scalar file")
                scalar_path = sca_files[0]
                scalar_name = scalar_path.relative_to(manifest_path.parent).as_posix()
                def verified_bytes(file: Path, label: str, expected: str | None,
                                   max_bytes: int) -> bytes:
                    if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
                        raise ValueError(label + " has no raw-file checksum")
                    data = read_bounded_regular_bytes(file, max_bytes)
                    if hashlib.sha256(data).hexdigest() != expected:
                        raise ValueError(label + " differs from the verified engine manifest")
                    return data
                source_bytes = verified_bytes(source_path,"document",
                                              hashes.get("document.json"),32*1024*1024)
                scalar_bytes = verified_bytes(scalar_path,"scalars",
                                              hashes.get(scalar_name),MAX_SCA_BYTES)
                source = loads_strict(source_bytes)
                result = summarizer(source, self.inventory, binding, scalar_bytes)
            except (EvidenceVerificationError, OSError, ValueError, KeyError, TypeError) as error:
                raise RuntimeError(
                    "isolated probe observations not independently verifiable: " + str(error)
                ) from error
            return {
                "runId":run_id, "status":status,
                "sourceDocumentId":source["id"], "sourceRevision":source["revision"],
                "sourceDocumentSha256":source_sha,
                "manifestSha256":hashlib.sha256(raw).hexdigest(),
                "scalarSha256":hashlib.sha256(scalar_bytes).hexdigest(),
                "engineCommit":verified["commitSha"],
                **result,
            }

    def observed_icmp_replies(self, run_id: str) -> dict[str, Any]:
        """Source-bound native PingApp counters; unrelated ARP failures cannot veto them."""
        return self._observed_isolated_icmp_probe(run_id, summarize_verified_ping_app)

    def observed_arp_counters(self, run_id: str) -> dict[str, Any]:
        """Independent source-bound native INET ARP counters, not protocol sessions."""
        return self._observed_isolated_icmp_probe(run_id, summarize_verified_arp_counters)

    def observed_ethernet_pcap(self, run_id: str) -> dict[str, Any]:
        """Hash-verified per-interface Ethernet PCAP bytes, never a reconstructed journey."""
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}",run_id):
            raise KeyError("run was not found")
        with self._run_operation(run_id):
            with self.lock:
                record=self.runs.get(run_id)
                if record is None:
                    raise KeyError("run was not found")
                binding=copy.deepcopy(record.get("sourceBinding"))
                if (record.get("status") not in SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
                        or run_id in self.workers or not isinstance(binding,dict)
                        or binding.get("kind")!="ICMP"
                        or binding.get("kernelEventlogRequested") is not True
                        or binding.get("pcapCaptureRequested") is not True):
                    raise RuntimeError("no finished opt-in ICMP run with native PCAP evidence")
                manifest_value=record.get("manifestPath")
                status=record["status"]
            if not isinstance(manifest_value,str):
                raise RuntimeError("PCAP evidence manifest is missing")
            run_root=self.runs_root/run_id
            evidence_root=run_root/"engine-evidence"
            manifest_path=Path(manifest_value)
            if (run_root.is_symlink() or evidence_root.is_symlink()
                    or manifest_path.parent.is_symlink()
                    or manifest_path.is_symlink() or manifest_path.name!="manifest.json"
                    or not manifest_path.is_file()
                    or not manifest_path.resolve().is_relative_to(evidence_root.resolve())):
                raise RuntimeError("PCAP evidence manifest is outside the protected run")
            try:
                verified,raw,manifest=self._verified_manifest_snapshot(
                    manifest_path,status)
                if manifest.get("pcapCaptureRequested") is not True:
                    raise ValueError("the independently verified run never requested PCAP")
                binding = match_probe_bindings(manifest.get("probeSourceBinding"), binding)
                document_path=manifest_path.parent/"document.json"
                if document_path.is_symlink():
                    raise ValueError("PCAP source document is symlinked")
                document_bytes=read_bounded_regular_bytes(document_path,32*1024*1024)
                hashes=manifest.get("rawFilesSha256",{})
                if hashlib.sha256(document_bytes).hexdigest()!=hashes.get("document.json"):
                    raise ValueError("PCAP source document does not match the engine archive")
                document=loads_strict(document_bytes)
                if (document["schemaVersion"]!=3
                        or document["id"]!=binding.get("sourceDocumentId")
                        or not same_json_value(document["revision"], binding.get("sourceRevision"))):
                    raise ValueError("PCAP document differs from the original probe binding")
                # Bind immutable source interface/IP, unique ICMP fact and
                # destination before attributing any native PCAP observation.
                validate_isolated_probe_source(document,self.inventory,binding)
                compiled=compile_document(document,self.inventory,
                                          record_eventlog=True,record_pcap=True)
                if not same_json_value(manifest.get("pcapCaptures"),
                                       list(compiled.pcap_captures)):
                    raise ValueError("PCAP capture modules differ from compiled source")
                observations=verify_pcap_capture_set(
                    manifest_path.parent,compiled.pcap_captures,hashes)
                if not same_json_value(observations, manifest.get("pcapObservations")):
                    raise ValueError("PCAP data differ from independently replayed archive")
                source_capture=select_exact_pcap_probe_source(
                    observations,binding.get("probeSourceId"),
                    binding.get("probeSourceInterfaceId"))
                source_echo=unique_echo_header_candidates(source_capture["icmpEcho"])
                source_arp=unique_arp_header_candidates(source_capture)
                cable_echo=compare_declared_cable_icmp_echo_capture_bytes(observations,document)
            except (EvidenceVerificationError,OSError,ValueError,TypeError,KeyError) as error:
                raise RuntimeError("native Ethernet PCAP is not verifiable: "+str(error)) from error
            return {
                "runId":run_id,"status":status,
                "claim":"REAL_INET_ETHERNET_ARP_CAPTURE_BYTES_ONLY",
                "sourceDocumentId":document["id"],
                "sourceRevision":document["revision"],
                "sourceDocumentSha256":binding["sourceDocumentSha256"],
                "manifestSha256":hashlib.sha256(raw).hexdigest(),
                "engineCommit":verified["commitSha"],
                "captures":observations,
                "sourceIcmpModuleId":binding["probeSourceId"],
                "sourceIcmpPortId":binding["probeSourceInterfaceId"],
                "sourceIcmpEchoCandidates":source_echo,
                "sourceArpHeaderCandidates":source_arp,
                "declaredCableIcmpEchoBytes":cable_echo,
                "identicalArpFrameBytes":compare_two_ethernet_arp_capture_points(observations,document),
                "declaredCableArpFrameBytes":compare_declared_cable_arp_capture_bytes(observations,document),
                "requestReplyPaired":False,
                "packetPathVerified":False,
                "neighborMappingVerified":False,
                "deliveredAtDestinationVerified":False,
            }

    def observed_run_timeline(self, run_id: str) -> dict[str, Any]:
        """Source-bound, independently verified packet-signal readings only."""
        return self._observed_results(run_id, control=False)

    def observed_control_ports(self, run_id: str) -> dict[str, Any]:
        return self._observed_results(run_id, control=True)

    def _observed_results(self, run_id: str, *, control: bool) -> dict[str, Any]:
        if not isinstance(run_id, str) or not re.fullmatch(r"[a-f0-9]{32}", run_id):
            raise KeyError("run was not found")
        with self._run_operation(run_id):
            with self.lock:
                record = self.runs.get(run_id)
                if record is None:
                    raise KeyError("run was not found")
                if (record.get("status") not in SUCCESS_STATUSES | ASSERTION_FAILURE_STATUSES
                        or run_id in self.workers):
                    raise RuntimeError("run has no independently verified completed engine evidence")
                manifest_value = record.get("manifestPath")
            if not isinstance(manifest_value, str):
                raise RuntimeError("verified evidence manifest is missing")
            manifest_path = Path(manifest_value)
            run_root = self.runs_root / run_id
            evidence_root = run_root / "engine-evidence"
            if (run_root.is_symlink() or evidence_root.is_symlink()
                    or manifest_path.parent.is_symlink()
                    or manifest_path.name != "manifest.json" or manifest_path.is_symlink()
                    or not manifest_path.is_file()
                    or not manifest_path.resolve().is_relative_to(evidence_root.resolve())):
                raise RuntimeError("manifest is outside the protected run evidence")
            try:
                verified, raw, evidence = self._verified_manifest_snapshot(manifest_path, record["status"])
                if evidence.get("runId") != run_id:
                    raise ValueError("observation evidence belongs to a different run")
                results = manifest_path.parent / "results"
                if results.is_symlink() or not results.is_dir():
                    raise ValueError("verified results directory is unavailable")
                if control:
                    from .control_observations import control_scalars
                    return control_scalars(run_id, results, evidence, raw)
                vector_paths = list(results.glob("*.vec"))
                if len(vector_paths) != 1 or vector_paths[0].is_symlink():
                    raise ValueError("verified result set does not have one regular vector")
                vector_path = vector_paths[0]
                if vector_path.stat().st_size > MAX_TIMELINE_VECTOR_BYTES:
                    raise ValueError("vector exceeds interactive replay limit")
                name = vector_path.relative_to(manifest_path.parent).as_posix()
                expected_digest = evidence.get("rawFilesSha256", {}).get(name)
                if not isinstance(expected_digest, str):
                    raise ValueError("vector file has no evidence manifest digest")
                # Parse only the exact immutable bytes whose SHA-256 is
                # checked, not a path reopened after that check (TOCTOU).
                vector_bytes = read_bounded_regular_bytes(vector_path,MAX_TIMELINE_VECTOR_BYTES)
                if hashlib.sha256(vector_bytes).hexdigest() != expected_digest:
                    raise ValueError("raw vector hash differs from archived engine evidence")
                observations = observed_packet_vectors(vector_bytes)
                # Same parsed-JSON identity as the workspace validation
                # receipt, separately from the pretty-printed archive hash.
                source_raw = read_bounded_regular_bytes(
                    manifest_path.parent / "document.json", 32 * 1024 * 1024)
                if hashlib.sha256(source_raw).hexdigest() != evidence.get("documentSha256"):
                    raise ValueError("observation source document changed")
                source_sha = canonical_json_sha256(loads_strict(source_raw))
            except (EvidenceVerificationError, OSError, ValueError, KeyError, TypeError) as error:
                raise RuntimeError("engine evidence is not currently verifiable: " + str(error)) from error
            return {
                "runId": run_id, "status": record["status"],
                "manifestSha256": hashlib.sha256(raw).hexdigest(),
                "documentSha256": evidence.get("documentSha256"),
                "sourceDocumentSha256": source_sha,
                "engineCommit": verified["commitSha"],
                **observations,
            }
