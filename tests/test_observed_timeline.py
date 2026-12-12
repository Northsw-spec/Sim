"""Vector observations are traceable raw signal samples, never packet hops."""
from __future__ import annotations
import tempfile
import unittest
from pathlib import Path
from sim.observed_timeline import observed_packet_vectors, MAX_VISIBLE_SAMPLES
from sim.sca import is_packet_vector_signal


class ObservedTimelineTests(unittest.TestCase):
    def write(self, text):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        path=Path(self.temp.name)/"run.vec"
        path.write_text(text,encoding="utf-8")
        return path

    def test_real_vector_records_are_sorted_and_not_claimed_as_hops(self):
        path=self.write(
            "version 3\n"
            'vector 1 "net.host-a.app[0]" "pingTxSeq:vector" ETV\n'
            'vector 2 "net.switch-a.ethg[0]" "rxPkOk:vector(packetBytes)" ETV\n'
            "1 5 0.250 1\n"
            "2 4 0.100 64\n"
            "1 8 0.500 2\n"
            'vector 3 "net.random" "temperature:vector" ETV\n'
            "3 10 0.600 90\n"
        )
        result=observed_packet_vectors(path)
        self.assertEqual(result["claim"],"ENGINE_VECTOR_OBSERVATION_ONLY")
        self.assertFalse(result["packetHopObserved"])
        self.assertFalse(result["portToPortBinding"])
        self.assertEqual(result["matchingSamples"],3)
        self.assertEqual([x["engineModule"] for x in result["observations"]],
                         ["net.switch-a.ethg[0]","net.host-a.app[0]","net.host-a.app[0]"])
        self.assertEqual([x["simTimeSeconds"] for x in result["observations"]],
                         ["0.100","0.250","0.500"])
        self.assertEqual(result["observations"][0]["rawValue"],"64")
        self.assertEqual(result["observations"][0]["eventNumber"],4)
        self.assertFalse(result["truncated"])

    def test_verified_byte_snapshot_does_not_follow_later_file_replacement(self):
        path=self.write(
            "version 3\nvector 1 net.host pingTxSeq:vector ETV\n1 2 0.125 1\n")
        verified_bytes=path.read_bytes()
        path.write_text(
            "version 3\nvector 1 net.host pingTxSeq:vector ETV\n1 2 0.125 999\n",
            encoding="utf-8")
        self.assertEqual(observed_packet_vectors(verified_bytes)["observations"][0]["rawValue"],"1")
        self.assertEqual(observed_packet_vectors(path)["observations"][0]["rawValue"],"999")
        with self.assertRaises((UnicodeError, ValueError)):
            observed_packet_vectors(bytes([255]))
        with self.assertRaisesRegex(ValueError,"exceeds"):
            from sim.observed_timeline import MAX_TIMELINE_VECTOR_BYTES
            observed_packet_vectors(b"x"*(MAX_TIMELINE_VECTOR_BYTES+1))

    def test_native_inet_arp_packet_byte_vectors_are_real_signal_samples_only(self):
        # Exact vector declaration names observed in pinned INET 4.7.0 raw .vec.
        raw=("version 3\n"
             "vector 39 SimNetwork_123456789abc.host_a.ipv4.arp arpRequestSent:vector(packetBytes) ETV\n"
             "vector 40 SimNetwork_123456789abc.host_b.ipv4.arp arpReplySent:vector(packetBytes) ETV\n"
             "vector 41 SimNetwork_123456789abc.host_a otherStatistic:vector ETV\n"
             "39 3 1.0000 28\n"
             "40 8 1.0010 28\n"
             "41 9 2.0000 100\n")
        path=self.write(raw)
        result=observed_packet_vectors(path)
        self.assertEqual(result["matchingSamples"],2)
        self.assertEqual([x["signal"] for x in result["observations"]],
                         ["arpRequestSent:vector(packetBytes)",
                          "arpReplySent:vector(packetBytes)"])
        self.assertEqual([x["simTimeSeconds"] for x in result["observations"]],
                         ["1.0000","1.0010"])
        self.assertEqual([x["rawValue"] for x in result["observations"]],
                         ["28","28"])
        self.assertFalse(result["packetHopObserved"])
        self.assertFalse(result["portToPortBinding"])
        self.assertFalse(result["packetDeliveryVerifiedByTimeline"])
        self.assertFalse(is_packet_vector_signal("temperature:vector"))
        self.assertFalse(is_packet_vector_signal("arpResolutionInitiated:count"))
        self.assertTrue(is_packet_vector_signal("arpRequestSent:vector(packetBytes)"))

    def test_bounded_replay_discloses_truncation(self):
        # .vec may group vectors rather than samples chronologically.
        # A late-listed but earlier-timestamped real sample must be retained.
        path=self.write("version 3\nvector 1 n txPk:vector ETV\n"+
                        "".join(f"1 {i+1} {i/10+1} 64\n"
                                for i in range(MAX_VISIBLE_SAMPLES+1))+
                        "1 999 0.000 80\n")
        result=observed_packet_vectors(path)
        self.assertEqual(len(result["observations"]),MAX_VISIBLE_SAMPLES)
        self.assertEqual(result["matchingSamples"],MAX_VISIBLE_SAMPLES+2)
        self.assertEqual(result["observations"][0]["simTimeSeconds"],"0.000")
        self.assertEqual(result["observations"][0]["eventNumber"],999)
        self.assertTrue(result["truncated"])

    def test_invalid_or_nonfinite_packet_samples_fail_closed(self):
        for body in ("1 1 not-a-time 4\n","1 1 NaN 4\n",
                     "1 1 0.1 Infinity\n", "1 1 -0.5 5\n",
                     "1 -5 0.1 2\n", "1 1 0.1\n"):
            with self.subTest(body=body):
                path=self.write("version 3\nvector 1 a txPk:vector ETV\n"+body)
                with self.assertRaises(ValueError):
                    observed_packet_vectors(path)

    def test_no_packet_signals_does_not_invent_packet_activity(self):
        path=self.write("version 3\nvector 1 host otherTelemetry:vector ETV\n1 9 2.5 17\n")
        result=observed_packet_vectors(path)
        self.assertEqual(result["observations"],[])
        self.assertEqual(result["matchingSamples"],0)


if __name__=="__main__":
    unittest.main()
