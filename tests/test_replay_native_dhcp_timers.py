"""Adversarial SOURCE-ONLY raw T1/T2 replay; never native proof."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from sim.compiler import compile_document
from sim.domain import validate_document
from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap
from sim.verified_native_dhcp_timers import (
    parse_native_dhcp_timer_scalars, verify_native_dhcp_t1_t2,
)
from tools.replay_native_dhcp_timers_evidence import (
    SOURCE_KEYS, _load_report, replay_native_t1_t2_raw_evidence,
)
from tools.run_native_dhcp_timers_probe import (
    timers_capture_ini, timers_source_ned,
)
from tools.typed_v3_dhcp_timers_fixture import native_dhcp_timers_document
from test_pcap_dhcp import pcap
from test_verified_native_dhcp_timers import initial_and_timers, timer_scalars

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
COMMIT = "e" * 40
ENGINE = {
    "inetLibrary": "a" * 64, "oppRun": "b" * 64,
    "oppEnv": "c" * 64, "activateScript": "d" * 64,
}


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def bytes_pcap(frames, *, blackhole=False):
    data = bytearray(pcap(*frames))
    offset = 24
    for i, frame in enumerate(frames):
        if i >= 4:
            struct.pack_into(
                "<I", data, offset,
                26 if (blackhole and i >= 5 or len(frames) == 5) else 15)
        offset += 16 + len(frame)
    return bytes(data)


def fixture(root: Path) -> dict:
    doc = validate_document(native_dhcp_timers_document(), INV)
    model = compile_document(doc, INV)
    source_ned = timers_source_ned(model.ned_source).encode()
    original, renew, ack, rebind = initial_and_timers()
    lib = root / "compiled-library/libSimDhcpIpv4Probe.so"
    lib.parent.mkdir(parents=True)
    lib.write_bytes(b"SYNTHETIC-ONLY-NOT-A-NATIVE-ENGINE-BINARY")
    cases, decoded = {}, {}
    for key, blackhole, label in (
        ("upstream", False, "upstream-t1-ack"),
        ("guarded", True, "unanswered-t1-t2"),
    ):
        case = root / label
        (case / model.ned_path).parent.mkdir(parents=True)
        (case / model.ned_path).write_bytes(source_ned)
        ini = timers_capture_ini(model.ini_source, blackhole=blackhole).encode()
        (case / "omnetpp.ini").write_bytes(ini)
        log = b"SYNTHETIC-UNIT-TEST-ONLY\n"
        (case / "run.log").write_bytes(log)
        results = case / "results"
        results.mkdir()
        state = timer_scalars()
        scalar_bytes = "".join(
            f"scalar {model.network_type.rsplit('.',1)[-1]}.dhcpTimerAddressProbe "
            f"{k} {v}\n" for k,v in state.items()).encode()
        (results / "fixture.sca").write_bytes(scalar_bytes)
        full = original + (renew, rebind if blackhole else ack)
        dormant = original + ((rebind,) if blackhole else ())
        wire = {
            "server": bytes_pcap(full, blackhole=blackhole),
            "client": bytes_pcap(full, blackhole=blackhole),
            "challenger": bytes_pcap(dormant, blackhole=blackhole),
        }
        pcs = {}
        for host, buffer in wire.items():
            name = "dhcp-" + host + ".pcap"
            (results / name).write_bytes(buffer)
            pcs[host] = {
                "relativePath": "results/" + name,
                "originalPcapSha256": digest(buffer),
                "observations": inspect_ethernet_dhcp_pcap(buffer),
            }
        cases[key] = {
            "scenario": label,
            "renewalRepliesIntentionallyDropped": blackhole,
            "sourceDocumentSha256": digest(json.dumps(
                doc, sort_keys=True).encode()),
            "nativeNedSha256": digest(source_ned),
            "nativeIniSha256": digest(ini),
            "originalScaSha256": digest(scalar_bytes),
            "originalRunLogSha256": digest(log),
            "nativeObserverLibrarySha256": digest(lib.read_bytes()),
            "network": model.network_type,
            "firstHostModule": "client",
            "secondHostModule": "challenger",
            "physicalSwitchModule": "switch",
            "nativeHostScalars": parse_native_dhcp_timer_scalars(
                scalar_bytes, network=model.network_type.rsplit(".",1)[-1]),
            "nativePcapByInterface": pcs,
        }
        decoded[key] = (pcs, state)
    a, b = decoded["upstream"], decoded["guarded"]
    outcome = verify_native_dhcp_t1_t2(
        a[0]["server"]["observations"], b[0]["server"]["observations"],
        a[0]["client"]["observations"], b[0]["client"]["observations"],
        a[0]["challenger"]["observations"], b[0]["challenger"]["observations"],
        a[1], b[1],
    )
    report = {
        "schemaVersion": 1,
        "suite": "research-only-unmodified-native-client-t1-t2",
        "status": "PASS",
        "sourceCommit": COMMIT,
        "engineIdentitySha256": ENGINE,
        "typedV3DhcpProductBinding": "NOT_SEMANTICALLY_BOUND",
        "upstream": cases["upstream"], "guarded": cases["guarded"],
        "verified": outcome,
    }
    for key, path in SOURCE_KEYS.items():
        report[key] = digest(path.read_bytes())
    (root / "suite-report.json").write_text(json.dumps(report))
    return report


class RawNativeTimerReplaySourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.report = fixture(self.root)

    def verify(self):
        return replay_native_t1_t2_raw_evidence(
            self.root, INV, expected_commit=COMMIT,
            expected_engine_identity=ENGINE)

    def save(self, altered):
        (self.root / "suite-report.json").write_text(json.dumps(altered))

    def test_synthetic_fixture_only_checks_replay_logic(self):
        outcome = self.verify()
        self.assertEqual(outcome["status"], "RAW_NATIVE_DHCP_T1_T2_REPLAY_VERIFIED")
        self.assertEqual(outcome["originalPhysicalHostPcapFilesReparsed"], 6)
        self.assertTrue(outcome["normalClientT1UnicastAckObserved"])
        self.assertTrue(outcome["unansweredClientT2BroadcastObserved"])
        self.assertFalse(outcome["productBindingAuthorized"])

    def test_raw_t1_client_pcap_modified(self):
        path = self.root / "upstream-t1-ack/results/dhcp-client.pcap"
        path.write_bytes(path.read_bytes() + b"\x00")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.verify()

    def test_raw_t2_client_pcap_modified(self):
        path = self.root / "unanswered-t1-t2/results/dhcp-challenger.pcap"
        path.write_bytes(path.read_bytes() + b"\x00")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.verify()

    def test_original_native_scalar_modified(self):
        path = self.root / "unanswered-t1-t2/results/fixture.sca"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.verify()

    def test_rehashed_altered_ned_still_cannot_change_network(self):
        path = next((self.root / "upstream-t1-ack").rglob("*.ned"))
        path.write_bytes(path.read_bytes() + b"// bypass\n")
        report = _load_report(self.root)
        report["upstream"]["nativeNedSha256"] = digest(path.read_bytes())
        self.save(report)
        with self.assertRaisesRegex(ValueError, "NED differs"):
            self.verify()

    def test_rehashed_altered_ini_cannot_switch_original_client(self):
        path = self.root / "unanswered-t1-t2/omnetpp.ini"
        path.write_bytes(path.read_bytes()
                         + b'\n*.client.app[0].typename = "CustomClient"\n')
        report = _load_report(self.root)
        report["guarded"]["nativeIniSha256"] = digest(path.read_bytes())
        self.save(report)
        with self.assertRaisesRegex(ValueError, "INI differs"):
            self.verify()

    def test_cached_ipv4_interface_result_cannot_replace_raw_sca(self):
        report = _load_report(self.root)
        report["guarded"]["nativeHostScalars"][
            "dhcpTimers.t2.client.address"] = 0
        self.save(report)
        with self.assertRaisesRegex(ValueError, "cached"):
            self.verify()

    def test_cached_packet_claim_cannot_replace_raw_pcap(self):
        report = _load_report(self.root)
        report["guarded"]["nativePcapByInterface"]["server"][
            "observations"]["observations"][5]["destinationIPv4"] = "192.0.2.1"
        self.save(report)
        with self.assertRaisesRegex(ValueError, "original packet bytes changed"):
            self.verify()

    def test_cached_positive_outcome_must_match_raw_recompute(self):
        report = _load_report(self.root)
        report["verified"]["t2AfterLostAckBroadcast"] = False
        self.save(report)
        with self.assertRaisesRegex(ValueError, "raw replay contradicted"):
            self.verify()

    def test_wrong_source_commit_and_engine_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "source/engine/status"):
            replay_native_t1_t2_raw_evidence(
                self.root, INV, expected_commit="f" * 40,
                expected_engine_identity=ENGINE)
        with self.assertRaisesRegex(ValueError, "source/four engine"):
            replay_native_t1_t2_raw_evidence(
                self.root, INV, expected_commit=COMMIT,
                expected_engine_identity={"oppRun": "0"*64})

    def test_source_server_cpp_provenance_mismatch_fails(self):
        report = _load_report(self.root)
        report["researchServerCppSha256"] = "f" * 64
        self.save(report)
        with self.assertRaisesRegex(ValueError, "source observer hash"):
            self.verify()

    def test_duplicate_keys_cannot_override_report(self):
        (self.root / "suite-report.json").write_text(
            '{"schemaVersion":1,"schemaVersion":1}')
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
