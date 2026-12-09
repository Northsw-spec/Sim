"""Adversarial offline replay tests with synthetic (NOT native) file fixtures."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from tools.run_v3_gate_vector_runtime import augment_ned_for_mode
from tools.replay_native_gate_vector_evidence import (
    CASES, replay_native_gate_vector_evidence,
)
from tools.verified_native_gate_counts import (
    GATE_NAMES, verify_native_gate_size_matrix,
)

NED = '''package sim.generated;
network SimNetwork_nativeproof
{
    submodules:
        accessPoint: AccessPoint {
            gates:
                ethg[1];
        }
        hostB: StandardHost {
            parameters:
                numApps = 1;
            gates:
                ethg[1];
        }
    connections:
        accessPoint.ethg[0] <--> hostB.ethg[0];
}
'''
NETWORK = "sim.generated.SimNetwork_nativeproof"
INI = b"[General]\nnetwork = sim.generated.SimNetwork_nativeproof\n"
BASE = ("1", "0", "1", "1", "1", "1", "0")
TWO = ("2", "0", "1", "1", "1", "1", "1")


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def put(root: Path, relative: str, data: bytes) -> bytes:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


def fake_sca(values: tuple[str, ...]) -> bytes:
    return (
        "version 3\nrun General-0\n"
        + "".join(
            f"scalar SimNetwork_nativeproof.gateProbe {name} {value}\n"
            for name, value in zip(GATE_NAMES, values)
        )
    ).encode()


def fixture(root: Path) -> None:
    code = put(root, "compiled-source/GateVectorSizeProbe.cc", b"synthetic NOT native\n")
    ned = put(root, "ned/sim/observers/GateVectorSizeProbe.ned", b"synthetic\n")
    library = put(root, "compiled-library/gcc-release/libSimGateVectorProbe.so",
                  b"synthetic not an ELF file\n")
    cases = []
    scalars = []
    for mode, directory in CASES:
        count = TWO if mode in {"explicit-2", "instance-parameter-2"} else BASE
        source = put(
            root, directory + "/sim/generated/SimNetwork_nativeproof.ned",
            augment_ned_for_mode(NED, mode).encode(),
        )
        ini = put(
            root, directory + "/omnetpp.ini",
            INI + b"*.hostB.numEthInterfaces = 2\n"
            if mode == "instance-parameter-2" else INI,
        )
        sca = put(root, directory + "/results/General-#0.sca", fake_sca(count))
        log = put(root, directory + "/run.log", b"synthetic log\n")
        observed = {key: int(value) for key, value in zip(GATE_NAMES, count)}
        scalars.append(observed)
        cases.append({
            "scenario": directory, "mode": mode,
            "networkType": NETWORK,
            "sourceNedSha256": sha(source),
            "sourceIniSha256": sha(ini),
            "rawNativeScaSha256": sha(sca),
            "rawNativeLogSha256": sha(log),
            "probeLibrarySha256": sha(library),
            "observed": observed,
        })
    report = {
        "schemaVersion": 1,
        "suite": "pinned-native-runtime-gate-vector-size-falsification",
        "status": "PASS",
        "sourceCommit": "a" * 40,
        "omnetppVersion": "6.4.0", "inetVersion": "4.7.0",
        "sourceProbeSha256": sha(code),
        "sourceProbeNedSha256": sha(ned),
        "verification": verify_native_gate_size_matrix(*scalars),
        "cases": cases,
    }
    put(root, "suite-report.json", (json.dumps(report, sort_keys=True) + "\n").encode())


class GateVectorRawReplayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        fixture(self.root)

    def test_exact_raw_file_hashes_and_gate_matrix_replay(self):
        result = replay_native_gate_vector_evidence(self.root)
        self.assertEqual(result["status"], "INDEPENDENT_NATIVE_GATE_RAW_REPLAY_PASS")
        self.assertEqual(len(result["cases"]), 4)
        self.assertEqual(result["verification"]["gateIncrementOneObserved"][
            "probe.hostB.ethg.connectedPairs"], 1)

    def test_reject_modified_scalar_and_false_owner(self):
        original = self.root / CASES[3][1] / "results/General-#0.sca"
        original.write_bytes(original.read_bytes().replace(
            b"probe.hostB.ethg 1", b"probe.hostB.ethg 2",
        ))
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            replay_native_gate_vector_evidence(self.root)

    def test_reject_ned_source_mutation_even_if_hash_is_recalculated(self):
        target = self.root / CASES[3][1] / "sim/generated/SimNetwork_nativeproof.ned"
        target.write_bytes(target.read_bytes().replace(
            b"hostB.ethg++", b"hostB.ethg[0]",
        ))
        report = json.loads((self.root / "suite-report.json").read_text())
        report["cases"][3]["sourceNedSha256"] = sha(target.read_bytes())
        put(self.root, "suite-report.json",
            (json.dumps(report, sort_keys=True) + "\n").encode())
        with self.assertRaisesRegex(ValueError, "gate\\+\\+ endpoint"):
            replay_native_gate_vector_evidence(self.root)

    def test_reject_uncontrolled_ini_override(self):
        path = self.root / CASES[1][1] / "omnetpp.ini"
        path.write_bytes(INI + b"*.hostB.numEthInterfaces = 2\n")
        report = json.loads((self.root / "suite-report.json").read_text())
        report["cases"][1]["sourceIniSha256"] = sha(path.read_bytes())
        put(self.root, "suite-report.json",
            (json.dumps(report, sort_keys=True) + "\n").encode())
        with self.assertRaisesRegex(ValueError, "uncontrolled INI changes"):
            replay_native_gate_vector_evidence(self.root)

    def test_reject_fake_report_claim_after_raw_validation(self):
        report = json.loads((self.root / "suite-report.json").read_text())
        report["cases"][2]["observed"]["probe.hostB.ethg"] = 99
        put(self.root, "suite-report.json",
            (json.dumps(report, sort_keys=True) + "\n").encode())
        with self.assertRaisesRegex(ValueError, "claimed observations differ"):
            replay_native_gate_vector_evidence(self.root)

    def test_reject_synthetic_duplicate_and_missing_case(self):
        report = json.loads((self.root / "suite-report.json").read_text())
        report["cases"][1]["mode"] = report["cases"][0]["mode"]
        put(self.root, "suite-report.json",
            (json.dumps(report, sort_keys=True) + "\n").encode())
        with self.assertRaisesRegex(ValueError, "case identity"):
            replay_native_gate_vector_evidence(self.root)

    def test_reject_missing_symlinked_and_oversized_raw_files(self):
        path = self.root / CASES[0][1] / "results/General-#0.sca"
        path.unlink()
        with self.assertRaisesRegex(ValueError, "required regular"):
            replay_native_gate_vector_evidence(self.root)
        path.symlink_to(self.root / CASES[1][1] / "results/General-#0.sca")
        with self.assertRaisesRegex(ValueError, "symlink"):
            replay_native_gate_vector_evidence(self.root)

    def test_reject_corrupt_probe_library_even_if_scalars_look_right(self):
        path = (self.root / "compiled-library/gcc-release"
                / "libSimGateVectorProbe.so")
        path.write_bytes(b"fake replacement\n")
        with self.assertRaisesRegex(ValueError, "C\\+\\+ library hash"):
            replay_native_gate_vector_evidence(self.root)


if __name__ == "__main__":
    unittest.main()
