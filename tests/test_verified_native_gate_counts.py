"""Reject forged, missing, duplicated or nonintegral native gate scalars."""
from __future__ import annotations

import unittest

from tools.verified_native_gate_counts import (
    GATE_NAMES, parse_native_gate_size_scalars, verify_native_gate_size_control,
    verify_native_gate_size_matrix,
)

NETWORK = "SimNetwork_nativeproof"


def sample(count: int = 1) -> bytes:
    values = (count, 0, 1, 1, 1, 1, count - 1)
    return (
        'version 3\nrun General-0\n'
        + "".join(
            f"scalar {NETWORK}.gateProbe {key} {value}\n"
            for key, value in zip(GATE_NAMES, values)
        )
    ).encode()


class NativeGateCountEvidenceTests(unittest.TestCase):
    def test_exact_seven_original_native_scalars_and_two_run_control(self):
        a = parse_native_gate_size_scalars(sample(), network_name=NETWORK)
        b = parse_native_gate_size_scalars(sample(2), network_name=NETWORK)
        proof = verify_native_gate_size_control(a, b)
        self.assertEqual(proof["changedGate"], "probe.hostB.ethg")
        self.assertEqual(proof["baseObserved"]["probe.hostB.ethg"], 1)
        self.assertEqual(proof["enlargedObserved"]["probe.hostB.ethg"], 2)
        self.assertEqual(proof["baseObserved"]["probe.hostB.ethg.connectedPairs"], 1)
        self.assertEqual(proof["enlargedObserved"]["probe.hostB.ethg.unconnectedPairs"], 1)

    def test_missing_duplicate_wrong_owner_and_fraction_rejected(self):
        original = sample()
        cases = (
            original.replace(b"scalar " + NETWORK.encode() + b".gateProbe "
                             + GATE_NAMES[0].encode() + b" 1\n", b""),
            original + original.splitlines()[2] + b"\n",
            original.replace(b".gateProbe ", b".fakeProbe "),
            original.replace(b"probe.hostB.ethg 1", b"probe.hostB.ethg 1.0"),
            original.replace(b"probe.hostB.ethg 1", b"probe.hostB.ethg -1"),
            original.replace(b"probe.hostB.ethg 1", b"probe.hostB.ethg nan"),
            original.replace(b"probe.hostB.ethg 1", b"probe.hostB.ethg 257"),
        )
        for payload in cases:
            with self.subTest(payload=payload[-80:]), self.assertRaises(ValueError):
                parse_native_gate_size_scalars(payload, network_name=NETWORK)

    def test_failure_on_control_with_no_real_delta_or_unexpected_delta(self):
        base = parse_native_gate_size_scalars(sample(), network_name=NETWORK)
        enlarged = parse_native_gate_size_scalars(sample(2), network_name=NETWORK)
        for changed in (
            dict(base),
            {**enlarged, "probe.hostA.radioIn": 2},
            {**enlarged, "probe.accessPoint.ethg": 2},
            {**enlarged, "probe.hostB.pppg": 1},
            {**enlarged, "probe.hostB.ethg.connectedPairs": 0},
            {**enlarged, "probe.hostB.ethg.unconnectedPairs": 0},
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                verify_native_gate_size_control(base, changed)

    def test_four_case_control_rejects_spoofed_parameter_and_gate_increment(self):
        one = parse_native_gate_size_scalars(sample(), network_name=NETWORK)
        two = parse_native_gate_size_scalars(sample(2), network_name=NETWORK)
        report = verify_native_gate_size_matrix(one, two, dict(two), dict(one))
        self.assertEqual(
            report["status"],
            "FOUR_NATIVE_GATE_SIZE_AND_CONNECTION_CASES_VERIFIED",
        )
        self.assertEqual(report["parameterTwoObserved"]["probe.hostB.ethg"], 2)
        self.assertEqual(report["gateIncrementOneObserved"]["probe.hostB.ethg"], 1)
        for kwargs in (
            (one, two, one, one),
            (one, two, two, two),
            (one, two, {**two, "probe.hostB.ethg.unconnectedPairs": 0}, one),
            (one, two, two, {**one, "probe.hostB.ethg.connectedPairs": 0}),
            (one, two, two, {**one, "probe.hostB.ethg": True}),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                verify_native_gate_size_matrix(*kwargs)

    def test_no_int_coercion_and_no_reused_network_path(self):
        a = parse_native_gate_size_scalars(sample(), network_name=NETWORK)
        b = parse_native_gate_size_scalars(sample(2), network_name=NETWORK)
        with self.assertRaises(ValueError):
            verify_native_gate_size_control(a, {**b, "probe.hostB.ethg": True})
        for malformed in ("../escape", "", "WrongNetwork", "SimNetwork_bad/path"):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                parse_native_gate_size_scalars(sample(), network_name=malformed)

    def test_malformed_scalars_and_excess_bytes_fail_closed(self):
        for bad in (
            b"scalar x y\n" + sample(),
            b"scalar x y z extra\n" + sample(),
            b"scalar \"unterminated\n" + sample(),
            sample() + b"\xff",
            b"x" * (2 * 1024 * 1024 + 1),
        ):
            with self.subTest(size=len(bad)), self.assertRaises(ValueError):
                parse_native_gate_size_scalars(bad, network_name=NETWORK)


if __name__ == "__main__":
    unittest.main()
