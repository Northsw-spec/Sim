/* Shared same-origin API transport. It owns HTTP details, never editor state. */
(() => {
  "use strict";

  function createApiClient({
    getAccessKey,
    csrfToken,
    fetchImpl = null,
    includeErrorCode = false,
    validatePath = null,
    onUnauthorized = null,
  }) {
    if (typeof getAccessKey !== "function" ||
        (fetchImpl !== null && typeof fetchImpl !== "function")) {
      throw new TypeError("API client requires an access-key reader and fetch function");
    }

    function fetchRequest(path, options) {
      const transport = fetchImpl || globalThis.fetch;
      if (typeof transport !== "function") throw new TypeError("Fetch is not available");
      return transport(path, options);
    }

    function requestHeaders(path, options) {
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
      return headers;
    }

    function requestOptions(path, options) {
      return {
        ...options,
        headers: requestHeaders(path, options),
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
        cache: "no-store",
      };
    }

    function errorMessage(data, response) {
      const detail = data.error || {};
      const authMessage = response.status === 401 && onUnauthorized
        ? onUnauthorized(data, response)
        : undefined;
      const message = authMessage ?? detail.message ?? `HTTP ${response.status}`;
      return (includeErrorCode && detail.code ? detail.code + ": " : "") + message;
    }

    async function request(path, options = {}) {
      const response = await fetchRequest(path, requestOptions(path, options));
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(errorMessage(data, response));
      }
      return data;
    }

    request.download = async function download(path, options = {}) {
      const response = await fetchRequest(path, requestOptions(path, options));
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(errorMessage(data, response));
      }
      return response.blob();
    };

    return request;
  }

  globalThis.SimApiClient = Object.freeze({ create: createApiClient });
})();
