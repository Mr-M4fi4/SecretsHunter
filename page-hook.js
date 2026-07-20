// Runs in the page's MAIN world. It remains dormant until the isolated content
// script confirms that this frame is inside the user's configured scan scope.

(function () {
  "use strict";
  if (window !== window.top) return;
  const HOOK_MARKER = "__secretsHunterMainHookInstalled";
  if (window[HOOK_MARKER]) return;
  try { Object.defineProperty(window, HOOK_MARKER, { value: true, configurable: false }); } catch { return; }
  const CHANNEL = "__secrets_hunter_v1__";
  const MAX_BODY_SIZE = 1_000_000;
  const NETWORK_WINDOW_MS = 60_000;
  const MAX_INSPECTIONS_PER_WINDOW = 30;
  const MAX_INSPECTED_CHARACTERS_PER_WINDOW = 5_000_000;
  const MAX_CONCURRENT_INSPECTIONS = 4;
  const XHR_URL = Symbol("secrets-hunter-url");
  let installed = false;
  let networkWindowStartedAt = Date.now();
  let inspectionCount = 0;
  let inspectedCharacters = 0;
  let concurrentInspections = 0;

  function beginInspection() {
    const now = Date.now();
    if (now - networkWindowStartedAt >= NETWORK_WINDOW_MS && concurrentInspections === 0) {
      networkWindowStartedAt = now;
      inspectionCount = 0;
      inspectedCharacters = 0;
    }
    if (inspectionCount >= MAX_INSPECTIONS_PER_WINDOW || inspectedCharacters >= MAX_INSPECTED_CHARACTERS_PER_WINDOW || concurrentInspections >= MAX_CONCURRENT_INSPECTIONS) return false;
    inspectionCount++;
    concurrentInspections++;
    return true;
  }

  function endInspection(characterCount) {
    inspectedCharacters += Math.min(MAX_BODY_SIZE, Math.max(0, Number(characterCount) || 0));
    concurrentInspections = Math.max(0, concurrentInspections - 1);
  }

  function post(url, text) {
    if (!text || typeof text !== "string") return;
    try {
      window.postMessage({ channel: CHANNEL, type: "response", url, text: text.slice(0, MAX_BODY_SIZE) }, location.origin);
    } catch {
      // Never affect the page because scanning failed.
    }
  }

  async function readResponseTextLimited(response) {
    const declaredSize = Number(response.headers.get("content-length"));
    if (Number.isFinite(declaredSize) && declaredSize > MAX_BODY_SIZE) return "";
    if (!response.body?.getReader) return (await response.text()).slice(0, MAX_BODY_SIZE);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let bytes = 0;
    let text = "";
    try {
      while (bytes < MAX_BODY_SIZE) {
        const { done, value } = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        text += decoder.decode(value, { stream: true });
        if (bytes >= MAX_BODY_SIZE) { await reader.cancel(); break; }
      }
      return (text + decoder.decode()).slice(0, MAX_BODY_SIZE);
    } finally {
      reader.releaseLock();
    }
  }

  function installHooks() {
    if (installed) return;
    installed = true;

    const originalFetch = window.fetch;
    if (originalFetch) {
      try {
        window.fetch = async function (...args) {
          const response = await originalFetch.apply(this, args);
          try {
            const url = typeof args[0] === "string" ? args[0] : args[0]?.url || "";
            const contentType = response.headers.get("content-type") || "";
            if (/json|javascript|text|xml/i.test(contentType) && beginInspection()) {
              readResponseTextLimited(response.clone())
                .then((body) => { endInspection(body.length); post(url, body); })
                .catch(() => endInspection(0));
            }
          } catch {
            // Never break the page's real fetch flow.
          }
          return response;
        };
      } catch { /* a page may lock this property; scanning must not break it */ }
    }

    const originalOpen = XMLHttpRequest.prototype.open;
    const originalSend = XMLHttpRequest.prototype.send;
    try {
      XMLHttpRequest.prototype.open = function (method, url, ...rest) {
        this[XHR_URL] = url;
        return originalOpen.call(this, method, url, ...rest);
      };
      XMLHttpRequest.prototype.send = function (...args) {
        this.addEventListener("loadend", function () {
          let inspectionStarted = false;
          try {
            const contentType = this.getResponseHeader?.("content-type") || "";
            if ((!contentType || /json|javascript|text|xml/i.test(contentType)) && beginInspection()) {
              inspectionStarted = true;
              const body = String(this.responseText || "").slice(0, MAX_BODY_SIZE);
              endInspection(body.length);
              inspectionStarted = false;
              post(this[XHR_URL], body);
            }
          } catch {
            if (inspectionStarted) endInspection(0);
            // Never affect the page's real XHR flow.
          }
        });
        return originalSend.apply(this, args);
      };
    } catch { /* a page may freeze the prototype; leave it untouched */ }
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window || event.origin !== location.origin) return;
    const data = event.data;
    if (data?.channel === CHANNEL && data.type === "enable") installHooks();
  });
})();
