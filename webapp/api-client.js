/* Shared same-origin API transport. It owns HTTP details, never editor state. */
(() => {
  "use strict";

  function createApiClient({
    getAccessKey,
    csrfToken,
    fetchImpl = globalThis.fetch,
    includeErrorCode = false,
    validatePath = null,
    onUnauthorized = null,
  }) {
    if (typeof getAccessKey !== "function" || typeof fetchImpl !== "function") {
      throw new TypeError("API client requires an access-key reader and fetch function");
    }

    return async function request(path, options = {}) {
      if (validatePath && !validatePath(path)) throw new Error("Ogiltig lokal API-väg.");
      const headers = { ...(options.headers || {}) };
      if (options.body !== undefined) {
        Object.assign(headers, {
          "Content-Type": "application/json",
          "X-Sim-CSRF": csrfToken,
          "X-Sim-Access-Key": getAccessKey(),
        });
      } else if (path.startsWith("/api/") && path !== "/api/health") {
        headers["X-Sim-Access-Key"] = getAccessKey();
      }

      const response = await fetchImpl(path, {
        ...options,
        headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        cache: "no-store",
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        const detail = data.error || {};
        const authMessage = response.status === 401 && onUnauthorized
          ? onUnauthorized(data, response)
          : undefined;
        const message = authMessage ?? detail.message ?? `HTTP ${response.status}`;
        throw new Error((includeErrorCode && detail.code ? detail.code + ": " : "") + message);
      }
      return data;
    };
  }

  globalThis.SimApiClient = Object.freeze({ create: createApiClient });
})();
