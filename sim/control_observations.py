"""Read SimControlPort counters only from a replay-verified run snapshot."""
import hashlib
import json
import math
from pathlib import Path
from typing import Any

from .evidence_io import read_bounded_regular_bytes
from .json_contract import loads_strict
from .sca import MAX_SCA_BYTES, parse_scalars_bytes


def control_scalars(run_id: str, results: Path, evidence: dict[str, Any],
                    manifest: bytes) -> dict[str, Any]:
    if evidence.get("runId") != run_id:
        raise ValueError("control evidence belongs to a different run")
    if "sim.observers.SimControlPort" not in evidence.get("productModules", []):
        raise ValueError("no native control ports in this run")
    paths = list(results.glob("*.sca"))
    if len(paths) != 1 or paths[0].is_symlink():
        raise ValueError("expected one regular scalar file")
    path = paths[0]
    raw = read_bounded_regular_bytes(path, MAX_SCA_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    name = path.relative_to(results.parent).as_posix()
    if digest != evidence["rawFilesSha256"].get(name):
        raise ValueError("control scalar evidence changed")
    fields = {"controlProtocol", "controlTx", "controlRx", "controlTimeouts",
              "controlPeerSystem", "controlPeerPort", "controlPartnerKey",
              "controlCollecting", "controlMaster", "controlElections",
              "controlLastElection"}
    ports: dict[str, dict[str, float]] = {}
    for item in parse_scalars_bytes(raw):
        key = item["name"]
        if key not in fields:
            continue
        row = ports.setdefault(item["module"], {})
        number = float(item["rawValue"])
        if key in row or not math.isfinite(number):
            raise ValueError("invalid control scalar")
        row[key] = number
    if not ports or any(row.keys() != fields for row in ports.values()):
        raise ValueError("incomplete native control counters")
    # The archived pretty-printed document hash and the compact source
    # identity used by project validation are deliberately distinct.
    source_raw = read_bounded_regular_bytes(results.parent / "document.json", 32 * 1024 * 1024)
    if hashlib.sha256(source_raw).hexdigest() != evidence.get("documentSha256"):
        raise ValueError("control source document changed")
    source = loads_strict(source_raw)
    source_sha = hashlib.sha256(json.dumps(
        source, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")).hexdigest()
    return {"runId": run_id, "ports": ports, "scalarSha256": digest,
            "sourceDocumentSha256": source_sha,
            "manifestSha256": hashlib.sha256(manifest).hexdigest(),
            "documentSha256": evidence["documentSha256"]}
