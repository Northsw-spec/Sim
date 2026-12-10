#!/usr/bin/env python3
"""Independent raw .vec/.vci ETV replay of packet-by-packet UDP sink latency.

Not a second engine execution. The original, hash-bound two-case native
Ethernet instance proof must pass first. A separate product-authored replay
is enforced by replay_v3_eth_delay.py in the same pinned CI workflow.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sim.sca import inspect_vector_results  # noqa: E402
from tools.verified_native_eth_delay import (  # noqa: E402
    MAX_REPORT_BYTES, MAX_SCA_BYTES, MODES, NETWORK, _regular, _check_digest,
    parse_native_eth_delay_scalars, replay_native_eth_delay_evidence,
)
from tools.verified_native_eth_packet_delay import (  # noqa: E402
    MAX_VEC_BYTES, parse_udp_end_to_end_vector, compare_udp_end_to_end_vectors,
)


def replay_native_packet_latency(root: Path) -> dict:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("native packet latency evidence root is absent or symlinked")
    primary = replay_native_eth_delay_evidence(root)
    report = json.loads(_regular(root, "suite-report.json", MAX_REPORT_BYTES))
    cases = report["cases"]
    if len(cases) != 2 or [item.get("scenario") for item in cases] != list(MODES):
        raise ValueError("native packet latency case identities disagree")
    summaries = []
    hashes = {}
    for mode, item in zip(MODES, cases):
        full_type = item.get("networkType")
        match = NETWORK.fullmatch(full_type) if isinstance(full_type, str) else None
        if match is None:
            raise ValueError("invalid native packet latency network")
        network = match.group(1)
        prefix = mode + "/results/General-#0"
        vec_name, vci_name = prefix + ".vec", prefix + ".vci"
        vec_bytes = _regular(root, vec_name, MAX_VEC_BYTES)
        vci_bytes = _regular(root, vci_name, MAX_VEC_BYTES)
        _check_digest(vec_bytes, item.get("rawNativeVecSha256"))
        _check_digest(vci_bytes, item.get("rawNativeVciSha256"))
        # Reuse the repository's complete, bounded vector/index consistency
        # validator. A self-rehashed but structurally fabricated index fails.
        inspect_vector_results(root / vec_name, root / vci_name)
        sca_bytes = _regular(root, prefix + ".sca", MAX_SCA_BYTES)
        observed = parse_native_eth_delay_scalars(sca_bytes, network=network)
        if observed != item.get("observed"):
            raise ValueError("native UDP ETV case contradicts original .sca scalars")
        summaries.append(parse_udp_end_to_end_vector(
            vec_bytes, network=network,
            expected_received=observed["nativePacketsReceived"],
        ))
        hashes[mode] = {
            "vectorSha256": hashlib.sha256(vec_bytes).hexdigest(),
            "vectorIndexSha256": hashlib.sha256(vci_bytes).hexdigest(),
        }
    verified = compare_udp_end_to_end_vectors(*summaries)
    return {
        "status": "INDEPENDENT_NATIVE_UDP_PACKET_LATENCY_REPLAY_PASS",
        "sourceCommit": primary["sourceCommit"],
        "channelType": report.get("channelType", "Eth100M"),
        "originalVectors": hashes,
        "verification": verified,
        "limitations": [
            "The original .vec/.vci observations are replayed, not re-executed.",
            "This is application end-to-end latency over Wi-Fi bridge and Ethernet, not isolated physical cable transit.",
            "No claim of packet-path causality or jitter isolation outside this pinned source topology.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = replay_native_packet_latency(args.evidence_root)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, "independent UDP packet latency replay refused: " + str(error) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
