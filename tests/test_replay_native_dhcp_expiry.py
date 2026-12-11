"""Adversarial SOURCE-ONLY expiry raw-replay test. No native claims."""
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
from sim.verified_native_dhcp_expiry import (
    parse_expiry_native_scalars, verify_native_dhcp_expired_lease_reclamation,
)
from tools.replay_native_dhcp_expiry_evidence import (
    SOURCE_KEYS, _load_report, replay_expired_native_lease,
)
from tools.run_native_dhcp_expiry_probe import (
    expiry_capture_ini, expiry_source_ned,
)
from tools.typed_v3_dhcp_expiry_fixture import native_dhcp_expiry_document
from test_pcap_dhcp import pcap
from test_verified_native_dhcp_expiry import native_like_frames, expiry_scalars

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
COMMIT = "e" * 40
ENGINE = {
    "inetLibrary": "a" * 64, "oppRun": "b" * 64,
    "oppEnv": "c" * 64, "activateScript": "d" * 64,
}


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def bytes_pcap(frames, *, after_four=False):
    data = bytearray(pcap(*frames))
    offset = 24
    for i, frame in enumerate(frames):
        if after_four and i >= 4:
            struct.pack_into("<I", data, offset, 31)
        offset += 16 + len(frame)
    return bytes(data)


def fixture(root: Path) -> dict:
    doc = validate_document(native_dhcp_expiry_document(), INV)
    model = compile_document(doc, INV)
    source_ned = expiry_source_ned(model.ned_source).encode()
    original, alternate = native_like_frames()
    lib = root / "compiled-library/libSimDhcpIpv4Probe.so"
    lib.parent.mkdir(parents=True)
    lib.write_bytes(b"SYNTHETIC-SOURCE-ONLY-TEST-NOT-INET-NATIVE")
    cases = {}
    decoded = {}
    for key, reclaim, label in (
        ("upstream", False, "upstream-expired"),
        ("guarded", True, "research-reclaimed"),
    ):
        case = root / label
        (case / model.ned_path).parent.mkdir(parents=True)
        (case / model.ned_path).write_bytes(source_ned)
        ini = expiry_capture_ini(model.ini_source, reclaim=reclaim).encode()
        (case / "omnetpp.ini").write_bytes(ini)
        log = b"SYNTHETIC-TEST-LOG\n"
        (case / "run.log").write_bytes(log)
        results = case / "results"
        results.mkdir()
        state = expiry_scalars(reclaimed=reclaim)
        scalar_bytes = "".join(
            f"scalar {model.network_type.rsplit('.',1)[-1]}.dhcpExpiryAddressProbe "
            f"{k} {v}\n" for k,v in state.items()).encode()
        (results / "fixture.sca").write_bytes(scalar_bytes)
        wire = {
            "server": bytes_pcap(
                original + (alternate if reclaim else alternate[:1]),
                after_four=True),
            # The real shared-switch native recorder sees both client
            # identities on each host NIC. Preserve all frames for replay.
            "client": bytes_pcap(
                original + (alternate if reclaim else alternate[:1]),
                after_four=True),
            "challenger": bytes_pcap(
                original + (alternate if reclaim else alternate[:1]),
                after_four=True),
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
            "leaseReclamationEnabled": reclaim,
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
            "nativeHostScalars": parse_expiry_native_scalars(
                scalar_bytes, network=model.network_type.rsplit(".",1)[-1]),
            "nativePcapByInterface": pcs,
        }
        decoded[key] = (pcs, state)
    a, b = decoded["upstream"], decoded["guarded"]
    outcome = verify_native_dhcp_expired_lease_reclamation(
        a[0]["server"]["observations"], b[0]["server"]["observations"],
        a[0]["client"]["observations"], b[0]["client"]["observations"],
        a[0]["challenger"]["observations"], b[0]["challenger"]["observations"],
        a[1], b[1],
    )
    report = {
        "schemaVersion": 1,
        "suite": "research-only-two-inet-hosts-one-slot-lease-expiry",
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


class RawNativeExpiryReplayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.report = fixture(self.root)

    def verify(self):
        return replay_expired_native_lease(
            self.root, INV, expected_commit=COMMIT,
            expected_engine_identity=ENGINE)

    def save(self, altered):
        (self.root / "suite-report.json").write_text(json.dumps(altered))

    def test_synthetic_fixture_only_checks_replay_parser(self):
        result = self.verify()
        self.assertEqual(result["status"], "RAW_NATIVE_DHCP_ONE_SLOT_EXPIRY_REPLAY_VERIFIED")
        self.assertEqual(result["originalPhysicalHostPcapFilesReparsed"], 6)
        self.assertFalse(result["normalClientRenewalT1T2Proven"])
        self.assertFalse(result["productBindingAuthorized"])

    def test_tampering_with_original_second_client_pcap_fails(self):
        file = self.root / "research-reclaimed/results/dhcp-challenger.pcap"
        file.write_bytes(file.read_bytes() + b"\x00")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.verify()

    def test_tampering_with_original_ipv4_scalar_fails(self):
        file = self.root / "research-reclaimed/results/fixture.sca"
        file.write_bytes(file.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.verify()

    def test_rehashed_source_changed_ned_fails(self):
        file = next((self.root / "upstream-expired").rglob("*.ned"))
        file.write_bytes(file.read_bytes() + b"// ATTACK")
        report = _load_report(self.root)
        report["upstream"]["nativeNedSha256"] = digest(file.read_bytes())
        self.save(report)
        with self.assertRaisesRegex(ValueError, "NED differs"):
            self.verify()

    def test_rehashed_source_changed_ini_fails(self):
        file = self.root / "research-reclaimed/omnetpp.ini"
        file.write_bytes(file.read_bytes() + b'\n*.server.app[0].typename = "DhcpServer"\n')
        report = _load_report(self.root)
        report["guarded"]["nativeIniSha256"] = digest(file.read_bytes())
        self.save(report)
        with self.assertRaisesRegex(ValueError, "INI differs"):
            self.verify()

    def test_forged_cached_native_lease_state_fails(self):
        report = _load_report(self.root)
        report["guarded"]["nativeHostScalars"][
            "dhcpExpiry.after.challenger.address"] = 0
        self.save(report)
        with self.assertRaisesRegex(ValueError, "cached expired"):
            self.verify()

    def test_forged_parsed_dhcp_pcap_with_old_sha_fails(self):
        report = _load_report(self.root)
        report["guarded"]["nativePcapByInterface"]["server"][
            "observations"]["observations"][7]["yiaddr"] = "192.0.2.101"
        self.save(report)
        with self.assertRaisesRegex(ValueError, "original packet bytes changed"):
            self.verify()

    def test_forged_final_pass_summary_fails(self):
        report = _load_report(self.root)
        report["verified"]["researchNextHostIpv4"] = "UNASSIGNED"
        self.save(report)
        with self.assertRaisesRegex(ValueError, "raw replay contradicted"):
            self.verify()

    def test_malformed_engine_or_wrong_source_commit_fails(self):
        with self.assertRaisesRegex(ValueError, "source/four engine"):
            replay_expired_native_lease(
                self.root, INV, expected_commit=COMMIT,
                expected_engine_identity={"oppRun": "0" * 64})
        with self.assertRaisesRegex(ValueError, "source/engine/status"):
            replay_expired_native_lease(
                self.root, INV, expected_commit="f" * 40,
                expected_engine_identity=ENGINE)

    def test_source_code_hash_changed_in_summary_fails(self):
        report = _load_report(self.root)
        report["researchServerCppSha256"] = "f" * 64
        self.save(report)
        with self.assertRaisesRegex(ValueError, "source observer hash"):
            self.verify()

    def test_duplicate_json_key_is_not_trusted(self):
        (self.root / "suite-report.json").write_text(
            '{"schemaVersion":1,"schemaVersion":1}')
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
