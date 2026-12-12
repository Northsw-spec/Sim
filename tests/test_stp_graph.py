"""Compile and execute the same C++ forwarding graph used by the INET observer.

No simulator is emulated: this verifies only the independent graph algorithm.
The product extension still requires an actual OMNeT++/INET build and motor run.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ForwardingGraphTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("g++"), "g++ is needed for the real C++ graph test")
    def test_disconnected_cycles_parallel_edges_and_large_chain(self):
        with tempfile.TemporaryDirectory() as output:
            executable = Path(output) / "forwarding-graph-test"
            subprocess.run(
                ["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-pedantic",
                 str(ROOT / "tests/cpp/test_forwarding_graph.cc"), "-o", str(executable)],
                check=True, capture_output=True, text=True, timeout=45,
            )
            subprocess.run([str(executable)], check=True, capture_output=True, text=True, timeout=15)


if __name__ == "__main__":
    unittest.main()

