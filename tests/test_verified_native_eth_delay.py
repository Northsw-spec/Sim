"""Adversarial offline Eth100M delay proof tests; synthetic cases are NOT native."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.run_v3_eth_delay_native import augment_eth_delay_probe_ned
from tools.verified_native_eth_delay import (
    NEEDLE, CONTROL, ETH1G_NEEDLE, ETH1G_CONTROL, MODES, PROBE_NAMES, parse_native_eth_delay_scalars,
    replay_native_eth_delay_evidence, replay_product_authored_eth_delay_evidence,
    verify_native_eth_delay_pair,
)

NETWORK = "SimNetwork_proof"
BASE_NED = """package sim.generated;
import sim.observers.EthernetChannelDelayProbe;
network SimNetwork_proof
{
    submodules:
        accessPoint: AccessPoint {
            gates:
                ethg[1];
        }
        hostB: StandardHost {
            gates:
                ethg[1];
        }
        delayProbe: EthernetChannelDelayProbe {
        }
    connections:
        accessPoint.ethg[0] <--> Eth100M <--> hostB.ethg[0];
}
"""
BASE_DELAY = 0.00000005
CONTROL_DELAY = 0.005


def sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def write(root: Path, relative: str, data: bytes) -> bytes:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


def observation(delay: float, received: int = 8) -> dict:
    return {
        "probe.ap.ethg0.delaySeconds": delay,
        "probe.ap.ethg0.datarateBps": 100000000.0,
        "probe.hostB.ethg0.delaySeconds": delay,
        "probe.hostB.ethg0.datarateBps": 100000000.0,
        "nativePacketsReceived": received,
    }


def raw_sca(delay: float, received: int = 8) -> bytes:
    metrics = observation(delay, received)
    source = "version 3\nrun General-0\n"
    source += "".join(
        f"scalar {NETWORK}.delayProbe {name} {metrics[name]}\n"
        for name in PROBE_NAMES
    )
    source += (
        f"scalar {NETWORK}.hostB.app[0] packetReceived:count {received}\n"
    )
    return source.encode("ascii")


def fixture(root: Path) -> None:
    source = write(root, "compiled-source/EthernetChannelDelayProbe.cc", b"synthetic NOT native\n")
    ned = write(root, "ned/sim/observers/EthernetChannelDelayProbe.ned", b"synthetic\n")
    library = write(
        root, "compiled-library/gcc-release/libSimEthDelayProbe.so",
        b"synthetic NOT ELF\n",
    )
    cases = []
    for mode, delay in zip(MODES, (BASE_DELAY, CONTROL_DELAY)):
        source_ned = (
            BASE_NED if mode == "baseline"
            else BASE_NED.replace(NEEDLE, CONTROL)
        )
        generated_ned = write(
            root, mode + "/sim/generated/" + NETWORK + ".ned",
            source_ned.encode("utf-8"),
        )
        ini = write(root, mode + "/omnetpp.ini", b"[General]\nnetwork = sim.generated.SimNetwork_proof\n")
        sca = write(root, mode + "/results/General-#0.sca", raw_sca(delay))
        log = write(root, mode + "/run.log", b"synthetic log\n")
        cases.append({
            "scenario": mode,
            "networkType": "sim.generated." + NETWORK,
            "sourceNedSha256": sha(generated_ned),
            "sourceIniSha256": sha(ini),
            "rawNativeScaSha256": sha(sca),
            "rawNativeLogSha256": sha(log),
            "probeLibrarySha256": sha(library),
            "observed": observation(delay),
        })
    report = {
        "schemaVersion": 1,
        "suite": "native-ethernet-channel-delay-control",
        "status": "PASS",
        "sourceCommit": "a" * 40,
        "omnetppVersion": "6.4.0", "inetVersion": "4.7.0",
        "observerSourceSha256": sha(source),
        "observerNedSha256": sha(ned),
        "cases": cases,
        "verification": verify_native_eth_delay_pair(
            observation(BASE_DELAY), observation(CONTROL_DELAY),
        ),
    }
    write(root, "suite-report.json", (json.dumps(report, sort_keys=True) + "\n").encode())


def update_report(root: Path, mode: str, field: str, new_sha: str) -> None:
    path = root / "suite-report.json"
    value = json.loads(path.read_text())
    for item in value["cases"]:
        if item["scenario"] == mode:
            item[field] = new_sha
    path.write_text(json.dumps(value, sort_keys=True) + "\n")



def fixture_1g(root: Path) -> None:
    """Synthetic 1Gbps records only: never reported as a native run."""
    fixture(root)
    report_path = root / "suite-report.json"
    report = json.loads(report_path.read_text())
    report["channelType"] = "Eth1G"
    for item in report["cases"]:
        mode = item["scenario"]
        ned = root / mode / "sim/generated" / (NETWORK + ".ned")
        original = ned.read_text(encoding="utf-8")
        if original.count("Eth100M") != 1:
            raise AssertionError("synthetic 1G fixture has ambiguous NED")
        ned.write_text(original.replace("Eth100M", "Eth1G"), encoding="utf-8")
        item["sourceNedSha256"] = sha(ned.read_bytes())

        sca = root / mode / "results/General-#0.sca"
        raw = sca.read_bytes()
        if raw.count(b"100000000.0") != 2:
            raise AssertionError("synthetic 1G fixture has ambiguous rate data")
        sca.write_bytes(raw.replace(b"100000000.0", b"1000000000.0"))
        item["rawNativeScaSha256"] = sha(sca.read_bytes())
        for scalar in ("probe.ap.ethg0.datarateBps",
                       "probe.hostB.ethg0.datarateBps"):
            item["observed"][scalar] = 1_000_000_000.0
    report["verification"] = verify_native_eth_delay_pair(
        *(case["observed"] for case in report["cases"]), channel_type="Eth1G",
    )
    report_path.write_text(json.dumps(report, sort_keys=True) + "\n")



def synthetic_authored_product_case(root: Path) -> dict:
    """Bounded synthetic fixture: its mocked verifier is NOT native evidence."""
    from tools.typed_v3_infrastructure_fixture import (
        infrastructure_document, infrastructure_expectations,
    )
    label = "product-authored-eth1g-delay-5ms"
    document = infrastructure_document(ssid_mismatch=False)
    document["relations"][0]["properties"]["channelType"] = (
        "inet.node.ethernet.Eth1G"
    )
    document["relations"][0]["properties"]["channelParameters"] = {
        "delay": {"type": "duration", "value": "5ms"},
    }
    rubric = infrastructure_expectations()
    doc_bytes = (json.dumps(document, sort_keys=True) + "\\n").encode()
    exp_bytes = (json.dumps(rubric, sort_keys=True) + "\\n").encode()
    write(root, label + "/document.json", doc_bytes)
    write(root, label + "/expectations.json", exp_bytes)
    folder = label + "/scenario-v3-infra-ssid-matched-fixture"
    write(root, folder + "/source-document.json", doc_bytes)
    write(root, folder + "/source-expectations.json", exp_bytes)
    manifest = {
        "status": "CUSTOM_ASSERTIONS_PASSED",
        "commitSha": "a" * 40,
        "workingTreeClean": True,
        "scenarioId": document["id"],
        "seed": 17,
        "rawFilesSha256": {"run.log": "b" * 64},
        "assertions": [{"synthetic": True}],
        "sourceDocumentSha256": sha(doc_bytes),
        "sourceExpectationsSha256": sha(exp_bytes),
    }
    manifest_raw = (json.dumps(manifest, sort_keys=True) + "\\n").encode()
    write(root, folder + "/manifest.json", manifest_raw)
    verified = {
        "verified": True,
        "status": "CUSTOM_ASSERTIONS_PASSED",
        "commitSha": "a" * 40,
        "manifestSha256": sha(manifest_raw),
    }
    report_path = root / "suite-report.json"
    report = json.loads(report_path.read_text())
    report["productAuthoredNativeIntegration"] = {
        "id": label,
        "documentId": document["id"],
        "status": manifest["status"],
        "commitSha": manifest["commitSha"],
        "seed": manifest["seed"],
        "assertions": manifest["assertions"],
        "workingTreeClean": True,
        "manifestSha256": sha(manifest_raw),
        "rawFilesSha256": manifest["rawFilesSha256"],
        "independentReplay": verified,
    }
    report_path.write_text(json.dumps(report, sort_keys=True) + "\\n")
    return verified


class NativeEthDelaySourceTests(unittest.TestCase):
    def test_exact_native_ned_insertion_has_only_one_controlled_channel_delta(self):
        bare = BASE_NED.replace(
            "import sim.observers.EthernetChannelDelayProbe;\n", ""
        ).replace(
            "        delayProbe: EthernetChannelDelayProbe {\n        }\n", ""
        )
        baseline = augment_eth_delay_probe_ned(bare, "baseline")
        delayed = augment_eth_delay_probe_ned(bare, "explicit-delay-5ms")
        self.assertEqual(delayed, baseline.replace(NEEDLE, CONTROL))
        self.assertIn(NEEDLE, baseline)
        self.assertNotIn(CONTROL, baseline)
        self.assertEqual(delayed.count("delayProbe: EthernetChannelDelayProbe"), 1)
        for malformed in ("arbitrary", "", "explicit-delay-1ms"):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                augment_eth_delay_probe_ned(bare, malformed)
        with self.assertRaises(ValueError):
            augment_eth_delay_probe_ned(bare + bare, "baseline")

    def test_source_data_is_not_forged_by_parser(self):
        self.assertEqual(
            parse_native_eth_delay_scalars(raw_sca(BASE_DELAY), network=NETWORK),
            observation(BASE_DELAY),
        )
        self.assertEqual(
            parse_native_eth_delay_scalars(raw_sca(CONTROL_DELAY), network=NETWORK),
            observation(CONTROL_DELAY),
        )

    def test_reject_duplicate_missing_wrong_owner_and_nonfinite_observations(self):
        baseline = raw_sca(BASE_DELAY)
        variants = (
            baseline + b"scalar SimNetwork_proof.delayProbe probe.ap.ethg0.delaySeconds 5e-8\n",
            baseline.replace(b"probe.ap.ethg0.delaySeconds", b"probe.ap.ethg0.fakeValue"),
            baseline.replace(b"SimNetwork_proof.delayProbe", b"SimNetwork_another.delayProbe", 1),
            baseline.replace(b"5e-08", b"nan", 1),
            baseline.replace(b"100000000.0", b"-1.0", 1),
            baseline.replace(b"packetReceived:count 8", b"packetReceived:count 4.5"),
            baseline.replace(b"packetReceived:count 8", b"packetReceived:count -1"),
        )
        for raw in variants:
            with self.subTest(raw=raw[-100:]), self.assertRaises(ValueError):
                parse_native_eth_delay_scalars(raw, network=NETWORK)

    def test_native_delay_matrix_rejects_missing_delivery_and_wrong_rate(self):
        for manipulated in (
            {**observation(CONTROL_DELAY), "nativePacketsReceived": 0},
            {**observation(CONTROL_DELAY), "probe.ap.ethg0.datarateBps": 1_000_000_000.0},
            {**observation(CONTROL_DELAY), "probe.hostB.ethg0.delaySeconds": 0.01},
            {**observation(CONTROL_DELAY), "probe.ap.ethg0.delaySeconds": BASE_DELAY},
            {**observation(CONTROL_DELAY), "extra": 1},
        ):
            with self.subTest(manipulated=manipulated), self.assertRaises(ValueError):
                verify_native_eth_delay_pair(observation(BASE_DELAY), manipulated)

    def test_independent_sha_bound_original_raw_replay(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture(root)
            result = replay_native_eth_delay_evidence(root)
            self.assertEqual(result["status"], "INDEPENDENT_NATIVE_ETH_DELAY_REPLAY_PASS")
            self.assertEqual(result["verification"]["perDirectionDelayIncreaseSeconds"],
                             CONTROL_DELAY - BASE_DELAY)

    def test_mutated_raw_sca_rejected_before_claimed_report(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture(root)
            path = root / "explicit-delay-5ms/results/General-#0.sca"
            path.write_bytes(path.read_bytes().replace(b"0.005", b"0.05"))
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                replay_native_eth_delay_evidence(root)

    def test_mutated_report_claim_cannot_override_original_native_scalars(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture(root)
            path = root / "suite-report.json"
            report = json.loads(path.read_text())
            report["cases"][1]["observed"]["probe.ap.ethg0.delaySeconds"] = 0.04
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "claimed scalars differ"):
                replay_native_eth_delay_evidence(root)

    def test_rehashed_fabricated_ned_override_still_fails_normalized_delta(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture(root)
            path = root / "explicit-delay-5ms/sim/generated/SimNetwork_proof.ned"
            path.write_text(path.read_text().replace("5ms", "10ms"))
            update_report(root, "explicit-delay-5ms", "sourceNedSha256", sha(path.read_bytes()))
            with self.assertRaisesRegex(ValueError, "observer or channel source differs"):
                replay_native_eth_delay_evidence(root)

    def test_rehashed_hidden_extra_ned_mutation_still_fails_whole_source_delta(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture(root)
            path = root / "explicit-delay-5ms/sim/generated/SimNetwork_proof.ned"
            path.write_text(path.read_text() + "\n// hidden unauthorized source change\n")
            update_report(root, "explicit-delay-5ms", "sourceNedSha256", sha(path.read_bytes()))
            with self.assertRaisesRegex(ValueError, "cases differ beyond one"):
                replay_native_eth_delay_evidence(root)

    def test_library_symlink_and_wrong_ini_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture(root)
            target = root / "compiled-library/gcc-release/libSimEthDelayProbe.so"
            target.unlink()
            target.symlink_to(root / "compiled-source/EthernetChannelDelayProbe.cc")
            with self.assertRaisesRegex(ValueError, "symlink"):
                replay_native_eth_delay_evidence(root)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture(root)
            target = root / "explicit-delay-5ms/omnetpp.ini"
            target.write_bytes(target.read_bytes() + b"*.hostB.numApps = 2\n")
            update_report(root, "explicit-delay-5ms", "sourceIniSha256", sha(target.read_bytes()))
            with self.assertRaisesRegex(ValueError, "cases differ beyond one"):
                replay_native_eth_delay_evidence(root)


    def test_eth1g_research_only_controlled_ned_delta(self):
        bare = BASE_NED.replace("Eth100M", "Eth1G").replace(
            "import sim.observers.EthernetChannelDelayProbe;\n", ""
        ).replace(
            "        delayProbe: EthernetChannelDelayProbe {\n        }\n", ""
        )
        original = augment_eth_delay_probe_ned(
            bare, "baseline", channel_type="Eth1G",
        )
        controlled = augment_eth_delay_probe_ned(
            bare, "explicit-delay-5ms", channel_type="Eth1G",
        )
        self.assertIn(ETH1G_NEEDLE, original)
        self.assertEqual(controlled, original.replace(ETH1G_NEEDLE, ETH1G_CONTROL))
        with self.assertRaisesRegex(ValueError, "unapproved native Ethernet channel type"):
            augment_eth_delay_probe_ned(bare, "baseline", channel_type="Eth10M")

    def test_eth1g_synthetic_source_bound_replay_and_rate(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture_1g(root)
            result = replay_native_eth_delay_evidence(root)
            self.assertEqual(result["status"], "INDEPENDENT_NATIVE_ETH_DELAY_REPLAY_PASS")
            self.assertEqual(result["verification"]["realEthernetDatarateBps"], 1_000_000_000)
            self.assertAlmostEqual(
                result["verification"]["perDirectionDelayIncreaseSeconds"],
                CONTROL_DELAY - BASE_DELAY,
            )

    def test_eth1g_wrong_rate_rejected_despite_rehashing_original_raw_sca(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture_1g(root)
            sca = root / "baseline/results/General-#0.sca"
            original = sca.read_bytes()
            sca.write_bytes(original.replace(b"1000000000.0", b"100000000.0", 1))
            report_path = root / "suite-report.json"
            report = json.loads(report_path.read_text())
            report["cases"][0]["rawNativeScaSha256"] = sha(sca.read_bytes())
            report["cases"][0]["observed"]["probe.ap.ethg0.datarateBps"] = 100_000_000.0
            report_path.write_text(json.dumps(report, sort_keys=True) + "\n")
            with self.assertRaisesRegex(ValueError, "native Eth1G data rate differs"):
                replay_native_eth_delay_evidence(root)

    def test_unknown_channel_claim_refused_even_when_raw_cases_are_valid(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture_1g(root)
            report_path = root / "suite-report.json"
            report = json.loads(report_path.read_text())
            report["channelType"] = "Eth10M"
            report_path.write_text(json.dumps(report, sort_keys=True) + "\n")
            with self.assertRaisesRegex(ValueError, "unapproved native Ethernet channel profile"):
                replay_native_eth_delay_evidence(root)


    def test_authored_eth1g_case_is_independently_replayed_not_just_claimed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture_1g(root)
            verified = synthetic_authored_product_case(root)
            with patch("tools.verify_evidence.verify_evidence", return_value=verified) as replay:
                output = replay_product_authored_eth_delay_evidence(
                    root, channel_type="Eth1G", engine_root=root,
                    inventory_path=Path("capabilities/inet-4.7.0.json"),
                )
            self.assertEqual(
                output["status"], "INDEPENDENT_PRODUCT_AUTHORED_ETH_DELAY_REPLAY_PASS",
            )
            replay.assert_called_once()

    def test_authored_eth1g_replay_rejects_missing_and_forged_product_claim(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture_1g(root)
            with self.assertRaisesRegex(ValueError, "missing independently verified"):
                replay_product_authored_eth_delay_evidence(
                    root, channel_type="Eth1G", engine_root=root,
                    inventory_path=Path("capabilities/inet-4.7.0.json"),
                )
            synthetic_authored_product_case(root)
            path = root / "suite-report.json"
            report = json.loads(path.read_text())
            report["productAuthoredNativeIntegration"]["manifestSha256"] = "0" * 64
            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "original manifest claim differs"):
                replay_product_authored_eth_delay_evidence(
                    root, channel_type="Eth1G", engine_root=root,
                    inventory_path=Path("capabilities/inet-4.7.0.json"),
                )

    def test_authored_eth1g_replay_rejects_changed_source_even_if_rehashed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture_1g(root)
            synthetic_authored_product_case(root)
            path = root / "product-authored-eth1g-delay-5ms/document.json"
            source = json.loads(path.read_text())
            source["relations"][0]["properties"]["channelParameters"]["delay"]["value"] = "10ms"
            path.write_text(json.dumps(source))
            # The replay compares the original source against the pinned
            # authored document regardless of the self-reported SHA.
            with self.assertRaisesRegex(ValueError, "source and scenario archive differ"):
                replay_product_authored_eth_delay_evidence(
                    root, channel_type="Eth1G", engine_root=root,
                    inventory_path=Path("capabilities/inet-4.7.0.json"),
                )

    def test_authored_eth1g_replay_rejects_replayed_manifest_mismatch(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture_1g(root)
            verified = synthetic_authored_product_case(root)
            altered = dict(verified)
            altered["manifestSha256"] = "f" * 64
            with patch("tools.verify_evidence.verify_evidence", return_value=altered):
                with self.assertRaisesRegex(ValueError, "differs from independent raw"):
                    replay_product_authored_eth_delay_evidence(
                        root, channel_type="Eth1G", engine_root=root,
                        inventory_path=Path("capabilities/inet-4.7.0.json"),
                    )

    def test_authored_eth1g_replay_rejects_symlinked_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture_1g(root)
            synthetic_authored_product_case(root)
            path = (root / "product-authored-eth1g-delay-5ms"
                    / "scenario-v3-infra-ssid-matched-fixture/manifest.json")
            raw = path.read_bytes()
            redirect = write(root, "attacker.json", raw)
            self.assertEqual(redirect, raw)
            path.unlink()
            path.symlink_to(root / "attacker.json")
            with self.assertRaisesRegex(ValueError, "symlink"):
                replay_product_authored_eth_delay_evidence(
                    root, channel_type="Eth1G", engine_root=root,
                    inventory_path=Path("capabilities/inet-4.7.0.json"),
                )


if __name__ == "__main__":
    unittest.main()
