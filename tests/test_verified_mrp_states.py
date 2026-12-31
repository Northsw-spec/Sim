"""Synthetic parser regressions for independently replayed MRP state vectors."""
from __future__ import annotations

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sim.verified_mrp_states import _manager_vectors, verify_mrp_states
from tools.typed_v3_mrp_fixture import mrp_document


def vector(recovery=True):
    module = "SimNetwork_0123456789ab.SwitchA.mrp"
    lines = ["version 2", f'vector 1 {module} "ringState:vector" TV',
             f'vector 2 {module} "ringPort1State:vector" TV',
             f'vector 3 {module} "ringPort2State:vector" TV',
             'vector 4 SimNetwork_0123456789ab.HHosta.app[0] "pingRxSeq:vector" TV',
             "4 3 1", "4 7 2", "4 12 3", "1 0 0", "1 1 1", "2 0 0", "2 1 1", "3 0 0"]
    if recovery:
        lines += ["1 6 0", "1 11 1", "3 1 0", "3 6 1", "3 11 0"]
    else:
        lines += ["3 1 0"]
    return ("\n".join(lines) + "\n").encode()


class MrpReplayTests(unittest.TestCase):
    def test_replays_hash_bound_states_and_rejects_tampering(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "results").mkdir()
            path = root / "results/run.vec"
            raw = vector()
            path.write_bytes(raw)
            manifest = {"rawFilesSha256": {"results/run.vec": hashlib.sha256(raw).hexdigest()}}
            evidence = verify_mrp_states(root, manifest, mrp_document())
            self.assertEqual(evidence["samples"]["9"]["ringState"], 0)
            self.assertEqual(evidence["samples"]["14"]["ringState"], 1)
            self.assertEqual(evidence["pingRepliesByPhase"]["interruption"], 1)
            path.write_bytes(raw + b"\n")
            with self.assertRaisesRegex(ValueError, "manifest"):
                verify_mrp_states(root, manifest, mrp_document())

    def test_control_cannot_pass_as_recovery(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "results").mkdir()
            raw = vector(False)
            (root / "results/run.vec").write_bytes(raw)
            manifest = {"rawFilesSha256": {"results/run.vec": hashlib.sha256(raw).hexdigest()}}
            verify_mrp_states(root, manifest, mrp_document(broken=False))
            with self.assertRaisesRegex(ValueError, "expected ring"):
                verify_mrp_states(root, manifest, mrp_document())

    def test_missing_replies_during_interruption_do_not_prove_recovery(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "results").mkdir()
            raw = vector().replace(b"4 7 2", b"4 4 2")
            (root / "results/run.vec").write_bytes(raw)
            manifest = {"rawFilesSha256": {"results/run.vec": hashlib.sha256(raw).hexdigest()}}
            with self.assertRaisesRegex(ValueError, "missing in an MRP proof phase"):
                verify_mrp_states(root, manifest, mrp_document())

    def test_missing_duplicate_and_nonmonotonic_vectors_fail(self):
        raw = vector()
        for bad in (raw.replace(b"1 11 1", b"1 0.5 1"),
                    raw.replace(b"3 11 0", b"3 11 nan"),
                    raw.replace(b"ringPort2State:vector", b"other:vector"),
                    raw + b'vector 5 SimNetwork_0123456789ab.SwitchA.mrp "ringState:vector" TV\n'):
            with self.subTest(bad=bad[-60:]), self.assertRaises(ValueError):
                _manager_vectors(bad)


if __name__ == "__main__":
    unittest.main()
