import assert from "node:assert/strict";
import {readFileSync} from "node:fs";

import {canAssessRepair, hasV3RepairPolicy, scenarioStatusLabel} from "../webapp/legacy/sim-training.js";

assert.equal(scenarioStatusLabel("ENGINE_REVALIDATION_REQUIRED"),
  "Kräver en ny INET-referenskörning");
assert.equal(scenarioStatusLabel("SCENARIO_VERIFIED"),"Okänd katalogstatus");

const catalogue = JSON.parse(readFileSync(new URL("../capabilities/scenarios.json", import.meta.url)));
const repairable = catalogue.scenarios.filter(item => item.repairPolicy);
const expected = new Set([
  "missing-route",
  "vlan-two-switch-bad-tag",
  "ospfv2-area-mismatch",
  "rstp-disabled-loop-control",
  "rstp-mixed-interface",
]);

assert.deepEqual(new Set(repairable.map(item => item.id)), expected);
for (const item of repairable) {
  assert.equal(item.repairPolicy.schemaVersion, 2, item.id);
  assert.equal(hasV3RepairPolicy(item), true, item.id);
  assert.equal(canAssessRepair(item, {id: item.id}, true, false), true, item.id);
  assert.equal(canAssessRepair(item, {id: item.id}, false, false), false, item.id);
  assert.equal(canAssessRepair(item, {id: "another-case"}, true, false), false, item.id);
  assert.equal(canAssessRepair(item, {id: item.id}, true, true), false, item.id);
}

const unsupported = {...repairable[0], repairPolicy: {schemaVersion: 1}};
assert.equal(hasV3RepairPolicy(unsupported), false);
assert.equal(canAssessRepair(unsupported, {id: unsupported.id}, true, false), false);
const missingOracle = {...repairable[0], repairExpectations: null};
assert.equal(hasV3RepairPolicy(missingOracle), false);
assert.equal(canAssessRepair(missingOracle, {id: missingOracle.id}, true, false), false);
console.log("PASS five catalogue v3 repair gates and negative controls");
