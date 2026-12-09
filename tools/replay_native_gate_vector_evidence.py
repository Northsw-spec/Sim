#!/usr/bin/env python3
"""Independent offline replay of four native OMNeT++ gate-size raw cases.

Reads the original archived NED, INI, scalar, compiler-output and probe
files, verifies their SHA-256 against the publisher's record, and derives
the gate-size result again from the native .sca bytes. This is NOT a second
OMNeT++ execution and cannot substitute for the engine-runner provenance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.verified_native_gate_counts import (
    MAX_NATIVE_SCALAR_BYTES, parse_native_gate_size_scalars,
    verify_native_gate_size_matrix,
)

MAX_REPORT_BYTES = 192 * 1024
MAX_NED_BYTES = 256 * 1024
MAX_INI_BYTES = 256 * 1024
MAX_LIBRARY_BYTES = 16 * 1024 * 1024
MAX_LOG_BYTES = 256 * 1024
SHA = re.compile(r"[0-9a-f]{64}\Z")
NETWORK = re.compile(r"sim\.generated\.(SimNetwork_[A-Za-z0-9_]+)\Z")
CASES = (
    ("explicit-1", "baseline-explicit-ethg-1"),
    ("explicit-2", "controlled-explicit-ethg-2"),
    ("instance-parameter-2", "instance-parameter-ethg-2"),
    ("gate-plusplus-1", "autoexpanded-ethg-plusplus-1"),
)
HOST_BASE = (
    "        hostB: StandardHost {\n"
    "            parameters:\n"
    "                numApps = 1;\n"
    "            gates:\n"
    "                ethg[1];\n"
    "        }"
)
HOST_TWO = HOST_BASE.replace("ethg[1];", "ethg[2];")
HOST_UNSIZED = HOST_BASE.replace("            gates:\n                ethg[1];\n", "")


def _regular(root: Path, relative: str, limit: int) -> bytes:
    if (not relative or relative.startswith("/")
            or any(bit in {".", "..", ""} for bit in relative.split("/"))):
        raise ValueError("invalid bounded evidence relative path")
    path = root
    for bit in relative.split("/"):
        path = path / bit
        if path.is_symlink():
            raise ValueError("symlink not allowed in raw gate evidence")
    if not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("required regular gate proof file missing: " + relative)
    if path.stat().st_size > limit:
        raise ValueError("oversized gate proof raw file: " + relative)
    data = path.read_bytes()
    if len(data) > limit:
        raise ValueError("gate proof file changed during bounded read")
    return data


def _digest(data: bytes, claimed: Any, label: str) -> None:
    if (not isinstance(claimed, str) or not SHA.fullmatch(claimed)
            or hashlib.sha256(data).hexdigest() != claimed):
        raise ValueError("raw SHA-256 mismatch: " + label)


def _normal_ned(source: str, mode: str) -> str:
    """Undo exactly one bounded source mutation to the explicit-one baseline."""
    if mode == "explicit-1":
        return source
    if mode == "explicit-2":
        original, replacement = HOST_TWO, HOST_BASE
    else:
        original, replacement = HOST_UNSIZED, HOST_BASE
    if source.count(original) != 1:
        raise ValueError(mode + ": untrusted original hostB gate declaration")
    normal = source.replace(original, replacement)
    if mode == "gate-plusplus-1":
        if normal.count("hostB.ethg++") != 1:
            raise ValueError("native gate++ endpoint was not original")
        normal = normal.replace("hostB.ethg++", "hostB.ethg[0]")
    return normal


def replay_native_gate_vector_evidence(root: Path) -> dict[str, Any]:
    if not root.is_dir() or root.is_symlink():
        raise ValueError("original native gate evidence directory missing or symlinked")
    report_bytes = _regular(root, "suite-report.json", MAX_REPORT_BYTES)
    try:
        report = json.loads(report_bytes)
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError("invalid original native gate report") from error
    if (not isinstance(report, dict)
            or report.get("schemaVersion") != 1 or report.get("status") != "PASS"
            or report.get("suite") != "pinned-native-runtime-gate-vector-size-falsification"
            or not re.fullmatch(r"[a-f0-9]{40}", str(report.get("sourceCommit", "")))
            or report.get("omnetppVersion") != "6.4.0"
            or report.get("inetVersion") != "4.7.0"):
        raise ValueError("untrusted native gate evidence report envelope")
    cases = report.get("cases")
    if not isinstance(cases, list) or len(cases) != len(CASES):
        raise ValueError("incomplete original native gate-size case list")

    source = _regular(root, "compiled-source/GateVectorSizeProbe.cc", MAX_NED_BYTES)
    ned = _regular(root, "ned/sim/observers/GateVectorSizeProbe.ned", MAX_NED_BYTES)
    library = _regular(
        root, "compiled-library/gcc-release/libSimGateVectorProbe.so",
        MAX_LIBRARY_BYTES,
    )
    _digest(source, report.get("sourceProbeSha256"), "native observer source")
    _digest(ned, report.get("sourceProbeNedSha256"), "native observer NED")
    checked: list[dict[str, Any]] = []
    normalized_neds: list[bytes] = []
    raw_inis: list[bytes] = []
    native_scalars: list[dict[str, int]] = []
    net_type: str | None = None

    for (mode, dirname), case in zip(CASES, cases):
        if (not isinstance(case, dict) or case.get("mode") != mode
                or case.get("scenario") != dirname
                or case.get("probeLibrarySha256") != hashlib.sha256(library).hexdigest()):
            raise ValueError("native gate case identity or C++ library hash differs")
        name = case.get("networkType")
        match = NETWORK.fullmatch(name) if isinstance(name, str) else None
        if match is None or (net_type is not None and name != net_type):
            raise ValueError("native gate cases have different or unsafe network types")
        net_type = name
        raw_ned = _regular(
            root, dirname + "/sim/generated/" + match.group(1) + ".ned",
            MAX_NED_BYTES,
        )
        raw_ini = _regular(root, dirname + "/omnetpp.ini", MAX_INI_BYTES)
        raw_sca = _regular(
            root, dirname + "/results/General-#0.sca", MAX_NATIVE_SCALAR_BYTES,
        )
        raw_log = _regular(root, dirname + "/run.log", MAX_LOG_BYTES)
        for label, raw, claim in (
            ("NED", raw_ned, "sourceNedSha256"),
            ("INI", raw_ini, "sourceIniSha256"),
            ("native scalar", raw_sca, "rawNativeScaSha256"),
            ("native log", raw_log, "rawNativeLogSha256"),
        ):
            _digest(raw, case.get(claim), mode + " " + label)
        try:
            source_text = raw_ned.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("invalid generated native NED source") from error
        if (source_text.count("gateProbe: GateVectorSizeProbe") != 1
                or source_text.count("connections allowunconnected:") != 1
                or source_text.count("hostB: StandardHost") != 1
                or source_text.count("accessPoint.ethg[0]") != 1):
            raise ValueError(mode + ": native NED observer/cable fixture drift")
        normalized_neds.append(_normal_ned(source_text, mode).encode("utf-8"))
        raw_inis.append(raw_ini)
        replayed = parse_native_gate_size_scalars(
            raw_sca, network_name=match.group(1),
        )
        if replayed != case.get("observed"):
            raise ValueError(mode + ": claimed observations differ from raw .sca")
        native_scalars.append(replayed)
        checked.append({
            "mode": mode,
            "originalNativeScaSha256": hashlib.sha256(raw_sca).hexdigest(),
            "observed": replayed,
        })
    if len(set(normalized_neds)) != 1:
        raise ValueError("native gate cases contain uncontrolled NED source differences")
    baseline_ini = raw_inis[0]
    if (raw_inis[1] != baseline_ini or raw_inis[3] != baseline_ini
            or b"*.hostB.numEthInterfaces" in baseline_ini
            or raw_inis[2] != baseline_ini.rstrip() + b"\n*.hostB.numEthInterfaces = 2\n"):
        raise ValueError("native gate cases contain uncontrolled INI changes")
    verified = verify_native_gate_size_matrix(*native_scalars)
    if verified != report.get("verification"):
        raise ValueError("published native gate-size matrix is not independently replayable")
    return {
        "status": "INDEPENDENT_NATIVE_GATE_RAW_REPLAY_PASS",
        "sourceCommit": report["sourceCommit"],
        "rawPublisherReportSha256": hashlib.sha256(report_bytes).hexdigest(),
        "cases": checked,
        "verification": verified,
        "limitations": [
            "Offline replay checks original file hashes, scoped fixture mutations and actual recorded native scalar bytes.",
            "Only the pinned engine execution itself validates module instantiation and library loading; replay does not rerun OMNeT++.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = replay_native_gate_vector_evidence(args.evidence_root.resolve())
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, "native gate-size replay refused: " + str(error) + "\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
