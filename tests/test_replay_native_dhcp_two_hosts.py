"""Source-only adversarial raw-evidence replay tests; NOT native proof."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import tempfile
import unittest

from sim.compiler import compile_document
from sim.domain import validate_document
from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap
from sim.verified_native_dhcp_two_hosts import (
    ADDRESS, parse_two_host_native_scalars, verify_native_dhcp_two_physical_hosts,
    verify_native_dhcp_second_free_lease,
)
from tools.replay_native_dhcp_two_host_evidence import (
    _load_report, _owned_bytes, replay_two_host_raw_evidence,
)
from tools.run_native_dhcp_two_host_probe import (
    augment_two_host_native_ned, native_two_host_capture_ini,
)
from tools.typed_v3_dhcp_two_host_fixture import native_two_host_dhcp_document
from test_pcap_dhcp import pcap
from test_verified_native_dhcp_two_hosts import (
    fixtures, scalars, free_lease_frames,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
COMMIT = "b" * 40
ENGINE = {
    "inetLibrary": "a" * 64,
    "oppRun": "b" * 64,
    "oppEnv": "c" * 64,
    "activateScript": "d" * 64,
}


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def shifted_pcap(frames, *, split_after_four: bool = False) -> bytes:
    raw = bytearray(pcap(*frames))
    offset = 24
    for i, frame in enumerate(frames):
        if split_after_four and i >= 4:
            struct.pack_into("<I", raw, offset, 2)
        offset += 16 + len(frame)
    return bytes(raw)


def fixture(root: Path) -> dict:
    doc = validate_document(native_two_host_dhcp_document(), INV)
    model = compile_document(doc, INV)
    first, second = fixtures()
    binary = root / "compiled-library" / "libSimDhcpIpv4Probe.so"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"SYNTHETIC-SOURCE-ONLY-TEST-NOT-NATIVE")
    cases = {}
    decoded = {}
    for key, guarded, legitimate, label in (
        ("upstream", False, False, "upstream-server"),
        ("guarded", True, False, "guarded-server"),
        ("upstreamLegitimate", False, True, "upstream-legitimate"),
        ("guardedLegitimate", True, True, "guarded-legitimate"),
    ):
        location = root / label
        (location / model.ned_path).parent.mkdir(parents=True, exist_ok=True)
        ned = augment_two_host_native_ned(model.ned_source).encode()
        (location / model.ned_path).write_bytes(ned)
        ini = native_two_host_capture_ini(
            model.ini_source, guarded=guarded,
            requested_collision=not legitimate).encode()
        (location / "omnetpp.ini").write_bytes(ini)
        log = b"SYNTHETIC-UNIT-TEST-LOG\n"
        (location / "run.log").write_bytes(log)
        results = location / "results"
        results.mkdir()
        source_scalars = scalars(guarded=guarded, legitimate=legitimate)
        sca = "".join(
            f"scalar {model.network_type.rsplit('.', 1)[-1]}.dhcpTwoHostAddressProbe "
            f"{name} {value}\n"
            for name, value in source_scalars.items()).encode()
        sca_file = results / "simulated.sca"
        sca_file.write_bytes(sca)
        legal_first, legal_second = free_lease_frames()
        initial, successor = (
            (legal_first, legal_second) if legitimate
            else (first, second[:1] if guarded else second)
        )
        self_pcaps = {
            "server": shifted_pcap(initial + successor, split_after_four=True),
            "client": shifted_pcap(initial),
            "challenger": shifted_pcap(successor),
        }
        pcs = {}
        for host, raw in self_pcaps.items():
            name = "dhcp-" + host + ".pcap"
            (results / name).write_bytes(raw)
            pcs[host] = {
                "relativePath": "results/" + name,
                "originalPcapSha256": sha(raw),
                "observations": inspect_ethernet_dhcp_pcap(raw),
            }
        cases[key] = {
            "scenario": label,
            "challengerIntent": ("REQUEST_NEXT_FREE_ADDRESS" if legitimate
                                 else "CLAIM_OCCUPIED_OPTION_50"),
            "sourceDocumentSha256": sha(json.dumps(doc, sort_keys=True).encode()),
            "nativeNedSha256": sha(ned),
            "nativeIniSha256": sha(ini),
            "originalScaSha256": sha(sca),
            "originalRunLogSha256": sha(log),
            "nativeObserverLibrarySha256": sha(binary.read_bytes()),
            "network": model.network_type,
            "firstHostModule": "client",
            "secondHostModule": "challenger",
            "physicalSwitchModule": "switch",
            "nativeHostScalars": parse_two_host_native_scalars(
                sca, network=model.network_type.rsplit(".", 1)[-1]),
            "nativePcapByInterface": pcs,
        }
        decoded[key] = (pcs, source_scalars)
    a, b = decoded["upstream"], decoded["guarded"]
    proof = verify_native_dhcp_two_physical_hosts(
        a[0]["server"]["observations"], b[0]["server"]["observations"],
        a[0]["client"]["observations"], b[0]["client"]["observations"],
        a[0]["challenger"]["observations"], b[0]["challenger"]["observations"],
        a[1], b[1],
    )
    c, d = decoded["upstreamLegitimate"], decoded["guardedLegitimate"]
    legitimate_proof = verify_native_dhcp_second_free_lease(
        c[0]["server"]["observations"], d[0]["server"]["observations"],
        c[0]["client"]["observations"], d[0]["client"]["observations"],
        c[0]["challenger"]["observations"], d[0]["challenger"]["observations"],
        c[1], d[1],
    )
    report = {
        "schemaVersion": 1,
        "suite": "research-only-two-physical-inet-hosts-dhcp-collision",
        "status": "PASS",
        "sourceCommit": COMMIT,
        "engineIdentitySha256": ENGINE,
        "typedV3DhcpProductBinding": "NOT_SEMANTICALLY_BOUND",
        "upstream": cases["upstream"],
        "guarded": cases["guarded"],
        "upstreamLegitimate": cases["upstreamLegitimate"],
        "guardedLegitimate": cases["guardedLegitimate"],
        "verified": proof,
        "legitimateVerified": legitimate_proof,
    }
    (root / "suite-report.json").write_text(json.dumps(report), encoding="utf-8")
    return report


class RawTwoHostReplaySourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.report = fixture(self.root)

    def verify(self):
        return replay_two_host_raw_evidence(
            self.root, INV, expected_commit=COMMIT,
            expected_engine_identity=ENGINE)

    def test_synthetic_fixture_only_checks_replay_logic(self):
        result = self.verify()
        self.assertEqual(result["status"], "RAW_TWO_NATIVE_DHCP_HOSTS_REPLAY_VERIFIED")
        self.assertEqual(result["originalPhysicalHostPcapFilesReparsed"], 12)
        self.assertEqual(result["originalNativeInterfaceScalarFilesReparsed"], 4)
        self.assertEqual(result["guardedNormalSecondHostIpv4"], "192.0.2.101")
        self.assertFalse(result["productBindingAuthorized"])

    def test_legitimate_second_host_raw_pcap_tampering_is_rejected(self):
        path = self.root / "guarded-legitimate/results/dhcp-challenger.pcap"
        path.write_bytes(path.read_bytes() + b"\x00")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.verify()

    def test_cached_legitimate_second_host_lease_claim_is_rejected(self):
        report = _load_report(self.root)
        report["guardedLegitimate"]["nativeHostScalars"][
            "dhcpTwoHost.after.challenger.address"] = 0
        (self.root / "suite-report.json").write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "cached native"):
            self.verify()

    def test_rehashed_legitimate_second_host_ini_mutation_is_rejected(self):
        path = self.root / "upstream-legitimate/omnetpp.ini"
        path.write_bytes(path.read_bytes() + b'\n*.challenger.app[0].typename = "Disabled"\n')
        report = _load_report(self.root)
        report["upstreamLegitimate"]["nativeIniSha256"] = sha(path.read_bytes())
        (self.root / "suite-report.json").write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "INI differs"):
            self.verify()

    def test_missing_legitimate_challenger_native_evidence_is_rejected(self):
        (self.root / "upstream-legitimate/results/dhcp-challenger.pcap").unlink()
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.verify()

    def test_forged_legitimate_summary_is_rejected(self):
        report = _load_report(self.root)
        report["legitimateVerified"]["guardedSecondIpv4"] = ADDRESS
        (self.root / "suite-report.json").write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "free-lease replay"):
            self.verify()

    def test_pcap_hash_change_is_not_silently_trusted(self):
        path = self.root / "upstream-server/results/dhcp-challenger.pcap"
        path.write_bytes(path.read_bytes() + b"\x00")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.verify()

    def test_sca_change_is_not_silently_trusted(self):
        path = self.root / "guarded-server/results/simulated.sca"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.verify()

    def test_rehashed_wrong_ned_still_cannot_change_source_model(self):
        path = next((self.root / "guarded-server").rglob("*.ned"))
        path.write_bytes(path.read_bytes() + b"// ATTACK\n")
        report = _load_report(self.root)
        report["guarded"]["nativeNedSha256"] = sha(path.read_bytes())
        (self.root / "suite-report.json").write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "NED differs"):
            self.verify()

    def test_rehashed_wrong_ini_still_cannot_change_client_module(self):
        path = self.root / "upstream-server/omnetpp.ini"
        path.write_bytes(path.read_bytes() + b"\n**.app[0].typename = \"DhcpClient\"\n")
        report = _load_report(self.root)
        report["upstream"]["nativeIniSha256"] = sha(path.read_bytes())
        (self.root / "suite-report.json").write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "INI differs"):
            self.verify()

    def test_duplicate_json_key_is_rejected(self):
        (self.root / "suite-report.json").write_text(
            '{"schemaVersion":1,"schemaVersion":1}')
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            self.verify()

    def test_cached_ipv4_claim_cannot_replace_original_sca(self):
        report = _load_report(self.root)
        report["upstream"]["nativeHostScalars"][
            "dhcpTwoHost.after.challenger.address"] = 0
        (self.root / "suite-report.json").write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "cached native"):
            self.verify()

    def test_cached_packet_claim_cannot_replace_raw_capture(self):
        report = _load_report(self.root)
        report["guarded"]["nativePcapByInterface"]["server"][
            "observations"]["observations"][4]["requestedIPv4"] = "192.0.2.101"
        (self.root / "suite-report.json").write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "redecoded native"):
            self.verify()

    def test_wrong_expected_source_and_engine_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "source/engine"):
            replay_two_host_raw_evidence(
                self.root, INV, expected_commit="c" * 40,
                expected_engine_identity=ENGINE)
        with self.assertRaisesRegex(ValueError, "source/engine"):
            replay_two_host_raw_evidence(
                self.root, INV, expected_commit=COMMIT,
                expected_engine_identity={**ENGINE, "oppRun": "f" * 64})

    def test_original_sha_reader_rejects_replaced_bytes(self):
        path = self.root / "binary.txt"
        path.write_bytes(b"expected")
        self.assertEqual(_owned_bytes(path, sha(b"expected"), 100), b"expected")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            _owned_bytes(path, sha(b"changed"), 100)


if __name__ == "__main__":
    unittest.main()
