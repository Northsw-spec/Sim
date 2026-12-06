"""Protocol-neutral diagnosis must not overstate observed causal evidence."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.diagnostics import analyze_controlled_intervention
from sim.domain import DocumentError
from tools.run_typed_v2_integration import _base_two_router

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def record(value):
    engine={"commitSha":"a"*40,"seed":1701,"inetLibrarySha256":"b"*64,"oppRunSha256":"c"*64}
    return {**engine,"status":"CUSTOM_ASSERTIONS_PASSED",
            "assertions":[{"scalar":"ping loss rate (%)","actual":str(value)}],
            "independentReplay":{**engine,"verified":True,"status":"CUSTOM_ASSERTIONS_PASSED"}}


class CausalComparisonTests(unittest.TestCase):
    def cases(self):
        positive=_base_two_router()
        missing=copy.deepcopy(positive);missing["id"]="same-document"
        missing["staticRoutes"]=[r for r in missing["staticRoutes"]
                                if r["id"]!="router-a-right-net"]
        noop=copy.deepcopy(missing)
        for setting in noop["inetOverrides"]["settings"]:
            if setting["path"]=="app[0].startTime":
                setting["value"]={"type":"duration","value":"2s"};break
        repaired=copy.deepcopy(missing)
        repair=next(r for r in positive["staticRoutes"] if r["id"]=="router-a-right-net")
        repaired["staticRoutes"].append(copy.deepcopy(repair))
        return missing,noop,repaired

    def test_controlled_one_fact_change_is_association_not_proven_cause(self):
        cases=self.cases()
        result=analyze_controlled_intervention(*cases,record(100),record(100),
                                                record(0),INV,"ping loss rate (%)")
        self.assertEqual(result["classification"],"CONTROLLED_ASSOCIATION")
        self.assertFalse(result["causalityProven"])
        self.assertEqual(len(result["interventionFactChanges"]),1)

    def test_real_runner_nests_pinned_binary_hashes_under_engine(self):
        cases=self.cases()
        inputs=[record(100),record(100),record(0)]
        for run in inputs:
            run["engine"]={field:run.pop(field) for field in ("inetLibrarySha256","oppRunSha256")}
        result=analyze_controlled_intervention(*cases,*inputs,INV,"ping loss rate (%)")
        self.assertEqual(result["classification"],"CONTROLLED_ASSOCIATION")

    def test_replay_rejects_tampered_nested_engine_hash(self):
        cases=self.cases()
        inputs=[record(100),record(100),record(0)]
        for run in inputs:
            run["engine"]={field:run.pop(field) for field in ("inetLibrarySha256","oppRunSha256")}
        inputs[2]["engine"]["inetLibrarySha256"]="0"*64
        with self.assertRaisesRegex(DocumentError,"EVIDENCE_UNVERIFIED"):
            analyze_controlled_intervention(*cases,*inputs,INV,"ping loss rate (%)")

    def test_unreplayed_case_cannot_claim_evidence(self):
        cases=self.cases()
        unverified=record(0)
        unverified["independentReplay"]["verified"]=False
        with self.assertRaisesRegex(DocumentError,"EVIDENCE_UNVERIFIED"):
            analyze_controlled_intervention(*cases,record(100),record(100),
                                            unverified,INV,"ping loss rate (%)")

    def test_multiple_changes_or_negative_control_effect_is_inconclusive(self):
        cases=list(self.cases())
        cases[2]["staticRoutes"].append({
            "id":"other-route","deviceId":"host-a","destination":"198.51.100.0/24",
            "nextHop":"192.168.1.2",
        })
        result=analyze_controlled_intervention(*cases,record(100),record(75),
                                                record(0),INV,"ping loss rate (%)")
        self.assertEqual(result["classification"],"INCONCLUSIVE")
        self.assertFalse(result["causalityProven"])


if __name__=="__main__":
    unittest.main()
