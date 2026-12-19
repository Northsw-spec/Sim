from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from sim.app import AppState
from sim.runner_protocol import RUN_STATUSES, SUCCESS_STATUSES


ROOT = Path(__file__).resolve().parents[1]


class RunStatusContractTests(unittest.TestCase):
    def test_backend_runner_and_frontend_share_terminal_statuses(self):
        source = (ROOT / "webapp/legacy/sim-native-workbench.js").read_text(encoding="utf-8")
        match = re.search(r"const terminal=new Set\((\[[^;]+\])\);", source, re.S)
        self.assertIsNotNone(match)
        frontend_statuses = set(re.findall(r'"([A-Z0-9_]+)"', match.group(1)))
        self.assertTrue(frontend_statuses.issubset(RUN_STATUSES))
        self.assertTrue(SUCCESS_STATUSES.issubset(frontend_statuses))
        self.assertEqual(AppState.TERMINAL_RUN_STATUSES, RUN_STATUSES)
        self.assertEqual(SUCCESS_STATUSES, {
            "SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED", "REPAIR_OUTCOME_PASSED", "ENGINE_TESTED",
        })


if __name__ == "__main__":
    unittest.main()
