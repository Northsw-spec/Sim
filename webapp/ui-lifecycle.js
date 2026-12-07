/* Browser lifecycle for the locally launched Linux desktop workflow.
 * A tab owns only its own random lease; no window can close another tab.
 * Normal refresh/navigation has a server-side grace period. Browser crashes
 * do not send pagehide, so the server expires stale tabs conservatively.
 *
 * The server can close itself ONLY if SIM_EXIT_WITH_LAST_TAB=1 was set by the
 * packaged local launcher, after all tabs leave and all Sim runs finish.
 */
(() => {
  "use strict";
  const KEY = "sim-local-access-key";
  const csrf = document.body?.dataset?.csrfToken;
  if (!csrf) return;
  let id = crypto.randomUUID();
  let closing = false;
  let inFlight = false;

  function headers() {
    let key = "";
    try { key = sessionStorage.getItem(KEY) || ""; } catch (_) {}
    if (!key) return null;
    return {"Content-Type": "application/json",
      "X-Sim-CSRF": csrf, "X-Sim-Access-Key": key};
  }
  async function alive() {
    if (closing || inFlight) return;
    const h = headers();
    if (!h) return;
    inFlight = true;
    try {
      await fetch("/api/ui/session", {
        method:"POST", headers:h,
        body:JSON.stringify({action:"alive",tabId:id}),cache:"no-store",
      });
    } catch (_) {
      // A temporary heartbeat failure is not an instruction to kill the
      // simulator. The server applies a long, bounded crash timeout instead.
    } finally { inFlight = false; }
  }
  function release() {
    if (closing) return;
    closing = true;
    const h = headers();
    if (!h) return;
    try {
      // keepalive is supported for small POST bodies while the tab closes.
      // Even if it is dropped (browser crash), the lease eventually expires.
      fetch("/api/ui/session", {
        method:"POST", headers:h, keepalive:true,
        body:JSON.stringify({action:"leave",tabId:id}),cache:"no-store",
      }).catch(() => {});
    } catch (_) {}
  }

  window.addEventListener("pagehide", release);
  window.addEventListener("sim-authenticated", alive);
  window.addEventListener("pageshow", event => {
    if (event.persisted && closing) {
      // Returning from back/forward cache needs a NEW identity: the old
      // release tombstone must remain authoritative.
      id = crypto.randomUUID();
      closing = false;
      alive();
    }
  });
  // Browsers throttle timers in hidden tabs. A conservative 10-minute
  // server-side expiry avoids premature shutdown during brief sleep.
  window.setInterval(alive, 8000);
  alive();
})();
