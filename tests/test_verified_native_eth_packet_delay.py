"""Adversarial tests for native ETV packet-delay replay (synthetic only)."""
from __future__ import annotations

from decimal import Decimal
import unittest

from tools.verified_native_eth_packet_delay import (
    PACKETS_EXPECTED, parse_udp_end_to_end_vector,
    compare_udp_end_to_end_vectors,
)

NETWORK = "SimNetwork_packet_latency_test"
BASE = Decimal("0.000094503426")
CONTROL = Decimal("0.005094453426")


def vectors(delay: Decimal, *, source_shift: Decimal = Decimal(0)) -> bytes:
    lines = ["version 3"]
    entries = (
        (1, "hostA.app[0]", "packetSent:vector(packetBytes)"),
        (2, "hostB.app[0]", "packetReceived:vector(packetBytes)"),
        (3, "hostB.app[0]", "endToEndDelay:vector"),
        (4, "hostB.app[0]", "rcvdPkSeqNo:vector"),
    )
    for identifier, module, signal in entries:
        lines.append(f"vector {identifier} {NETWORK}.{module} {signal} ETV")
    for index in range(PACKETS_EXPECTED):
        send = Decimal(5) + Decimal(index) / 4 + source_shift
        received = send + delay
        event = 100 + 10 * index
        lines.extend((
            f"1 {event} {send} 100",
            f"2 {event + 5} {received} 100",
            f"3 {event + 5} {received} {delay}",
            f"4 {event + 5} {received} {index}",
        ))
    return ("\n".join(lines) + "\n").encode()


def parse(raw: bytes) -> list:
    return parse_udp_end_to_end_vector(
        raw, network=NETWORK, expected_received=PACKETS_EXPECTED,
    )


class NativeEthPacketLatencyTests(unittest.TestCase):
    def test_all_36_matched_source_sent_and_sink_latency_samples(self):
        observed = compare_udp_end_to_end_vectors(parse(vectors(BASE)), parse(vectors(CONTROL)))
        self.assertEqual(observed["pairedSequenceCount"], 36)
        self.assertEqual(observed["firstSequence"], 0)
        self.assertEqual(observed["lastSequence"], 35)
        self.assertAlmostEqual(observed["meanIncreaseSeconds"], 0.00499995)
        self.assertFalse(observed["singleCableTransitTimeMeasured"])

    def test_reject_forged_receiver_count(self):
        with self.assertRaisesRegex(ValueError, "packet count"):
            parse_udp_end_to_end_vector(
                vectors(BASE), network=NETWORK, expected_received=35,
            )

    def test_reject_missing_or_repeated_sequence(self):
        source = vectors(BASE).decode().splitlines()
        source = [line for line in source if not line.startswith("4 105 ")]
        with self.assertRaisesRegex(ValueError, "packet count"):
            parse(("\n".join(source) + "\n").encode())
        source = vectors(BASE).decode().splitlines()
        target = next(i for i, line in enumerate(source) if line.startswith("4 115 "))
        source[target] = source[target].rsplit(" ", 1)[0] + " 0"
        with self.assertRaisesRegex(ValueError, "sequence"):
            parse(("\n".join(source) + "\n").encode())

    def test_reject_cross_signal_event_time_fabrication(self):
        source = vectors(BASE).decode().splitlines()
        target = next(i for i, line in enumerate(source) if line.startswith("3 105 "))
        source[target] = source[target].replace("3 105 ", "3 106 ", 1)
        with self.assertRaisesRegex(ValueError, "event does not align"):
            parse(("\n".join(source) + "\n").encode())

    def test_reject_modified_packet_latency_without_updated_rx_time(self):
        altered = vectors(CONTROL).replace(b"0.005094453426", b"0.006094453426", 1)
        with self.assertRaisesRegex(ValueError, "timing inconsistent|event does not align"):
            parse(altered)

    def test_reject_rephased_source_schedule_between_native_cases(self):
        with self.assertRaisesRegex(ValueError, "source packet time changed"):
            compare_udp_end_to_end_vectors(
                parse(vectors(BASE)),
                parse(vectors(CONTROL, source_shift=Decimal("0.001"))),
            )

    def test_reject_valid_individual_samples_with_wrong_controlled_delta(self):
        with self.assertRaisesRegex(ValueError, "difference disagrees"):
            compare_udp_end_to_end_vectors(
                parse(vectors(BASE)),
                parse(vectors(Decimal("0.006094453426"))),
            )

    def test_reject_wrong_signal_owner_or_nonfinite_lifetime(self):
        changed = vectors(BASE).replace(
            b".hostB.app[0] endToEndDelay:vector",
            b".hostA.app[0] endToEndDelay:vector",
        )
        with self.assertRaisesRegex(ValueError, "wrong owner"):
            parse(changed)
        changed = vectors(BASE).replace(b"0.000094503426", b"nan", 1)
        with self.assertRaisesRegex(ValueError, "nonfinite"):
            parse(changed)

    def test_reject_duplicate_declaration_or_unexpected_packet_bytes(self):
        original = vectors(BASE)
        declaration = (
            f"vector 5 {NETWORK}.hostB.app[0] endToEndDelay:vector ETV\n"
        ).encode()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse(original + declaration)
        mutated = original.replace(b" 100\n", b" 99\n", 1)
        with self.assertRaisesRegex(ValueError, "packet size"):
            parse(mutated)


if __name__ == "__main__":
    unittest.main()
