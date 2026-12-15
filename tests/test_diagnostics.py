"""Protocol-neutral diagnosis must not overstate observed causal evidence."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.diagnostics import analyze_controlled_intervention
from sim.domain import DocumentError
from sim.json_contract import canonical_json_sha256
from tools.typed_v3_ospf_fixture import typed_ospf_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def record(value, source=None):
    engine={"commitSha":"a"*40,"seed":17,"inetLibrarySha256":"b"*64,"oppRunSha256":"c"*64}
    assertions=[{"scalar":"ping loss rate (%)","actual":str(value)}]
    manifest=canonical_json_sha256([source, assertions])
    return {**engine,"status":"CUSTOM_ASSERTIONS_PASSED","manifestSha256":manifest,
            "assertions":assertions,
            "independentReplay":{**engine,"verified":True,"status":"CUSTOM_ASSERTIONS_PASSED",
                                 "manifestSha256":manifest,
                                 "sourceDocumentContentSha256":canonical_json_sha256(source),
                                 "assertionResultsSha256":canonical_json_sha256(assertions)}}


def records(cases, values=(100, 100, 0)):
    return [record(value, source) for source, value in zip(cases, values)]


class CausalComparisonTests(unittest.TestCase):
    def cases(self):
        positive=typed_ospf_document()
        missing=copy.deepcopy(positive);missing["id"]="same-document"
        missing["facts"]=[f for f in missing["facts"]
                          if f["id"]!="default-host-a"]
        noop=copy.deepcopy(missing)
        for setting in noop["inetOverrides"]["settings"]:
            if setting["path"]=="app[0].startTime":
                setting["value"]={"type":"duration","value":"2s"};break
        repaired=copy.deepcopy(missing)
        repair=next(f for f in positive["facts"] if f["id"]=="default-host-a")
        repaired["facts"].append(copy.deepcopy(repair))
        return missing,noop,repaired

    def test_legacy_sources_are_not_silently_migrated_for_diagnosis(self):
        for version in (1, 2):
            source = {"schemaVersion": version}
            with self.subTest(version=version), self.assertRaisesRegex(
                DocumentError, "UNSUPPORTED_SCHEMA",
            ):
                analyze_controlled_intervention(
                    source, source, source, record(100), record(100), record(0),
                    INV, "ping loss rate (%)",
                )

    def test_controlled_one_fact_change_is_association_not_proven_cause(self):
        cases=self.cases()
        result=analyze_controlled_intervention(*cases,*records(cases),
                                                INV,"ping loss rate (%)")
        self.assertEqual(result["classification"],"CONTROLLED_ASSOCIATION")
        self.assertFalse(result["causalityProven"])
        self.assertEqual(len(result["interventionFactChanges"]),1)

    def test_real_runner_nests_pinned_binary_hashes_under_engine(self):
        cases=self.cases()
        inputs=records(cases)
        for run in inputs:
            run["engine"]={field:run.pop(field) for field in ("inetLibrarySha256","oppRunSha256")}
        result=analyze_controlled_intervention(*cases,*inputs,INV,"ping loss rate (%)")
        self.assertEqual(result["classification"],"CONTROLLED_ASSOCIATION")

    def test_replay_rejects_tampered_nested_engine_hash(self):
        cases=self.cases()
        inputs=records(cases)
        for run in inputs:
            run["engine"]={field:run.pop(field) for field in ("inetLibrarySha256","oppRunSha256")}
        inputs[2]["engine"]["inetLibrarySha256"]="0"*64
        with self.assertRaisesRegex(DocumentError,"EVIDENCE_UNVERIFIED"):
            analyze_controlled_intervention(*cases,*inputs,INV,"ping loss rate (%)")

    def test_unreplayed_case_cannot_claim_evidence(self):
        cases=self.cases()
        inputs=records(cases)
        inputs[2]["independentReplay"]["verified"]=False
        with self.assertRaisesRegex(DocumentError,"EVIDENCE_UNVERIFIED"):
            analyze_controlled_intervention(*cases,*inputs,INV,"ping loss rate (%)")

    def test_replay_for_same_id_and_seed_but_wrong_source_is_rejected(self):
        cases=self.cases()
        inputs=records(cases)
        inputs[2]=copy.deepcopy(inputs[0])
        with self.assertRaisesRegex(DocumentError,"EVIDENCE_UNVERIFIED"):
            analyze_controlled_intervention(*cases,*inputs,INV,"ping loss rate (%)")

    def test_changed_observation_or_manifest_cannot_reuse_replay(self):
        cases=self.cases()
        for change in ("assertions", "manifestSha256", "sourceDigest"):
            inputs=records(cases)
            if change == "assertions":
                inputs[2]["assertions"][0]["actual"]="42"
            elif change == "manifestSha256":
                inputs[2]["manifestSha256"]="0"*64
            else:
                del inputs[2]["independentReplay"]["sourceDocumentContentSha256"]
            with self.subTest(change=change), self.assertRaisesRegex(DocumentError,"EVIDENCE_UNVERIFIED"):
                analyze_controlled_intervention(*cases,*inputs,INV,"ping loss rate (%)")

    def test_multiple_changes_or_negative_control_effect_is_inconclusive(self):
        cases=list(self.cases())
        cases[2]["facts"].append({
            "id":"other-route","kind":"network.ipv4.static-route","kindVersion":1,
            "ownerId":"host-a",
            "data":{"destination":"198.51.100.0/24","nextHop":"192.168.1.2"},
            "references":[],
        })
        result=analyze_controlled_intervention(*cases,*records(cases,(100,75,0)),
                                                INV,"ping loss rate (%)")
        self.assertEqual(result["classification"],"INCONCLUSIVE")
        self.assertFalse(result["causalityProven"])


if __name__=="__main__":
    unittest.main()
