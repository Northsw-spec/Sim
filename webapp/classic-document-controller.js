/* Atomic v1/v2 document candidate commits with stale-response protection. */
(() => {
  "use strict";

  function createClassicDocumentController({
    state, validateCandidate, isV2, markDirty, renderAll, toast, clone,
  }) {
  async function commitDocumentCandidate(candidate, intendedLayout = state.viewLayout) {
    const original = state.document;
    const epoch = state.workspaceEpoch;
    const sourceFingerprint = JSON.stringify(original);
    const beforeLayout = JSON.stringify(state.viewLayout);
    const verified = await validateCandidate(candidate, intendedLayout);
    if (state.workspaceEpoch !== epoch || original !== state.document ||
        JSON.stringify(state.document) !== sourceFingerprint) {
      throw new Error("Projektet eller nätverket ändrades medan valideringen pågick. Uppdateringen har inte tillämpats.");
    }
    state.document = verified.document;
    // Preserve presentation-only drag/zoom that happened during network validation.
    if (JSON.stringify(state.viewLayout) === beforeLayout) {
      state.viewLayout = verified.viewLayout;
    } else {
      const ids = new Set((isV2(verified.document) ? verified.document.devices : verified.document.modules).map((item) => item.id));
      const positions = Object.fromEntries(
        Object.entries(state.viewLayout.positions || {}).filter(([id]) => ids.has(id)));
      // Source validation may complete after a presentation-only drag.
      // Preserve the saved generation even when stale route caches are pruned.
      state.viewLayout = {
        positions, zoom: state.viewLayout.zoom,
        ...(state.baseLayoutRevision !== null
          ? { layoutRevision: state.baseLayoutRevision } : {}),
      };
    }
    state.engineReadiness = { compilable: verified.engineCompilable, blocker: verified.engineBlocker };
    return verified;
  }

  async function applyV2Mutation(change, successMessage) {
    if (!isV2()) throw new Error("Den här åtgärden kräver NetworkDocument v2.");
    const candidate = clone(state.document);
    change(candidate);
    await commitDocumentCandidate(candidate);
    markDirty();
    renderAll();
    if (successMessage) toast(successMessage);
  }
    return Object.freeze({commitDocumentCandidate, applyV2Mutation});
  }

  globalThis.SimClassicDocumentController = Object.freeze({
    create: createClassicDocumentController,
  });
})();
