"use strict";
/* Display the evidence level without inventing simulator observations.
 * ENGINE_TESTED means successful native construction, never packet delivery.
 */
(() => {
  const passed = new Set([
    "SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED", "REPAIR_OUTCOME_PASSED"
  ]);
  const failed = new Set([
    "CUSTOM_ASSERTIONS_FAILED", "REPAIR_OUTCOME_FAILED", "SCENARIO_REJECTED",
    "ENGINE_ERROR", "INVALID_MODEL", "TIMEOUT", "NOT_OBSERVABLE",
    "CANCELLED", "RESOURCE_LIMIT", "INTERRUPTED"
  ]);
  function describe(status, manifest) {
    const assertions = Array.isArray(manifest?.assertions) ? manifest.assertions : [];
    if (status === "ENGINE_TESTED") {
      return {
        level: "CONSTRUCTION_ONLY",
        text: "OMNeT++/INET kördes, men ingen verifierad paketleverans eller beteendeassertion finns."
      };
    }
    if (passed.has(status)) {
      if (!assertions.length || !assertions.every(a => a && a.passed === true)) {
        return {
          level: "BEHAVIOR_EVIDENCE_MISSING",
          text: "Körstatus anger verifiering men svaret saknar en fullständig uppsättning godkända assertioner."
        };
      }
      return {
        level: "ASSERTIONS_PASSED",
        text: assertions.length + " beteendeassertioner godkända. Begränsat till just dessa observerade krav."
      };
    }
    if (failed.has(status)) {
      return {level: "NOT_VERIFIED", text: "Körningen gav inget godkänt beteendebevis."};
    }
    return {level: "NOT_VERIFIED", text: "Inget verifierat nätverksbeteende har ännu rapporterats."};
  }
  globalThis.SimRunProof = Object.freeze({describe});
})();
