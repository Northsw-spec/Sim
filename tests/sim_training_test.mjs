import assert from "node:assert/strict";
import {readFileSync} from "node:fs";

import {canAssessRepair, hasValidLearningPath, hasV3RepairPolicy, scenarioHints, scenarioLearningSummary, scenarioStatusLabel} from "../webapp/legacy/sim-training.js";

assert.equal(scenarioStatusLabel("REFERENCE_SCENARIO"),
  "Referensscenario · kör för aktuellt utfall");
assert.equal(scenarioStatusLabel("ENGINE_REVALIDATION_REQUIRED"),"Okänd katalogstatus");
assert.equal(scenarioStatusLabel("SCENARIO_VERIFIED"),"Okänd katalogstatus");

const catalogue = JSON.parse(readFileSync(new URL("../capabilities/scenarios.json", import.meta.url)));
const learningPath = catalogue.learningPath;
assert.ok(catalogue.scenarios.every(item => item.status === "REFERENCE_SCENARIO"));
assert.ok(!JSON.stringify(catalogue.scenarios).includes("ENGINE_REVALIDATION_REQUIRED"));
assert.ok(catalogue.scenarios.every(item => scenarioHints(item).length === 3));
assert.deepEqual(scenarioHints({hints: ["Kontrollera länken.", "Jämför adresser."]}),
  ["Kontrollera länken.", "Jämför adresser."]);
assert.deepEqual(scenarioHints({}), []);
assert.deepEqual(scenarioHints({hints: ["säker text", 7]}), []);
assert.equal(hasValidLearningPath(learningPath, catalogue.scenarios), true);
assert.equal(learningPath.lessons.length, catalogue.scenarios.length);
assert.deepEqual(learningPath.lessons.map(lesson => lesson.order),
  Array.from({length: learningPath.lessons.length}, (_, index) => index + 1));
const firstLesson = scenarioLearningSummary(learningPath,
  catalogue.scenarios.find(item => item.id === "direct-hosts"), catalogue.scenarios);
assert.deepEqual(firstLesson, {
  title: "Lärstig för nätverksgrunder",
  order: 1,
  total: 56,
  module: "Ethernet och lokal IPv4",
  objective: "Följ ARP-upplösning och ICMP Echo på samma Ethernet-länk och avgör om en gateway behövs.",
  prerequisites: [],
  nextTitle: "Värdar genom en Ethernet-switch",
});
const duplicatedOrder = JSON.parse(JSON.stringify(learningPath));
duplicatedOrder.lessons[1].order = 1;
assert.equal(hasValidLearningPath(duplicatedOrder, catalogue.scenarios), false);
const unknownScenario = JSON.parse(JSON.stringify(learningPath));
unknownScenario.lessons[0].scenarioId = "missing-scenario";
assert.equal(hasValidLearningPath(unknownScenario, catalogue.scenarios), false);
const forwardPrerequisite = JSON.parse(JSON.stringify(learningPath));
forwardPrerequisite.lessons[0].prerequisiteIds = ["switched-hosts"];
assert.equal(hasValidLearningPath(forwardPrerequisite, catalogue.scenarios), false);
const repairable = catalogue.scenarios.filter(item => item.repairPolicy);
const expected = new Set([
  "missing-route",
  "bfd-peer-silent",
  "vlan-two-switch-bad-tag",
  "ospfv2-area-mismatch",
  "rstp-disabled-loop-control",
  "rstp-mixed-interface",
  "dhcpv4-late-server",
  "dhcpv4-scope-exhausted",
  "ipv4-wrong-next-hop",
  "ipv4-route-prefix-too-specific",
  "ipv4-route-wrong-egress-interface",
  "ipv4-more-specific-route-blackhole",
  "ipv4-router-gateway-address-mismatch",
  "ipv4-wrong-default-gateway",
  "dns-record-mismatch",
  "ipv4-missing-return-route",
  "dns-wrong-a-record",
  "dns-query-name-mismatch",
  "vlan-trunk-allowed-list-mismatch",
  "ospfv2-network-type-mismatch",
  "nat-missing-static-map",
  "ipv4-wrong-subnet-address",
  "ipv4-wrong-prefix-length",
  "ipv4-egress-acl-block",
  "ipv4-physical-link-interrupted",
  "wireless-client-wrong-channel",
  "switch-vlan-ingress-filter",
  "switch-trunk-egress-filter",
  "ipv4-router-missing-return-route",
  "ipv4-router-default-route-missing",
  "ipv4-static-routing-loop",
  "ipv4-router-wrong-destination-network",
  "ipv4-router-return-wrong-next-hop",
  "ipv4-router-transit-address-mismatch",
  "switch-trunk-link-interrupted",
  "switch-client-link-interrupted",
  "ipv4-router-transit-link-interrupted",
  "ipv6-routed-forward-route-missing",
  "ipv6-routed-return-route-missing",
  "ipv6-routed-wrong-destination-prefix",
  "ipv6-routed-wrong-return-prefix",
  "ipv4-host-default-gateway-missing",
  "ipv4-router-default-next-hop-wrong",
  "ipv4-stale-route-overrides-default",
  "ripv2-peer-interface-disabled",
  "dhcpv6-ia-na-no-advertise",
  "dhcpv6-lease-renewal-fails",
  "dhcpv6-dns-information-not-requested",
  "ntp-server-silent",
  "ipfix-missing-template",
  "vxlan-vni-mismatch",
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
console.log("PASS 56-step training path and 51 catalogue v3 repair gates");
