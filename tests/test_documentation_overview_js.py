"""Run source-only adaptive-layout tests in Node without importing an engine."""
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

@unittest.skipUnless(shutil.which("node"),"Node runtime not available")
class DocumentationOverviewGeometryTests(unittest.TestCase):
    def test_deterministic_geometry_different_network_sizes(self):
        result=subprocess.run(
            ["node",str(ROOT/"tests/documentation_overview_test.mjs")],
            cwd=ROOT,timeout=40,capture_output=True,text=True,check=False)
        self.assertEqual(result.returncode,0,
                         "Node geometry regression failed:\n"+result.stdout+"\n"+result.stderr)
        self.assertEqual(result.stdout.count("PASS "),5)

if __name__=="__main__":unittest.main()
