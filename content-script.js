// Isolated-world scanner. Every input originating in the page is untrusted and
// subject to size/rate limits before it reaches the detection engine.

(async function () {
  "use strict";
  // Scanning only the top frame prevents a hostile page from multiplying work
  // by creating large numbers of same-origin or nested frames.
  if (window !== window.top) return;
  if (globalThis.__secretsHunterScannerState === "running" || globalThis.__secretsHunterScannerState === "starting") return;
  globalThis.__secretsHunterScannerState = "starting";
  const CHANNEL = "__secrets_hunter_v1__";
  const MAX_TEXT_BYTES = 1_000_000;
  const MAX_DOM_CHARACTERS = 1_000_000;
  const MAX_DOM_NODES = 25_000;
  const MAX_SEEN_KEYS = 3000;
  const MAX_INLINE_SCRIPTS = 20;
  const MAX_INLINE_CHARACTERS = 4_000_000;
  const MAX_EXTERNAL_SCRIPTS = 20;
  const MAX_EXTERNAL_CHARACTERS = 8_000_000;
  const MAX_EXTERNAL_BYTES = 8_000_000;
  const MAX_DOCUMENT_RESOURCE_CHARACTERS = 8_000_000;
  const MAX_EXTERNAL_FETCH_MS = 15_000;
  const MAX_SCRIPT_ELEMENTS_INSPECTED = 200;
  const NETWORK_WINDOW_MS = 60_000;
  const MAX_NETWORK_MESSAGES = 40;
  const MAX_NETWORK_CHARACTERS = 6_000_000;
  const MIN_DOM_SCAN_INTERVAL_MS = 10_000;
  const seen = new Set();
  const inlineSignatures = new WeakMap();
  let networkWindowStartedAt = Date.now();
  let networkMessageCount = 0;
  let networkCharacterCount = 0;
  let lastDomScanAt = 0;

  const decision = await chrome.runtime.sendMessage({ type: "SS_SHOULD_SCAN", pageUrl: location.href }).catch(() => null);
  if (!decision?.allowed || !window.SecretsHunter) {
    delete globalThis.__secretsHunterScannerState;
    return;
  }
  globalThis.__secretsHunterScannerState = "running";
  window.postMessage({ channel: CHANNEL, type: "enable" }, location.origin);

  function report(findings) {
    if (!Array.isArray(findings)) return;
    const fresh = [];
    for (const finding of findings) {
      // Do not retain raw credentials in the document-lifetime dedupe set.
      const key = `${finding.providerId}:${finding.masked}:${finding.source}`;
      if (seen.has(key)) continue;
      if (seen.size >= MAX_SEEN_KEYS) seen.clear();
      seen.add(key);
      fresh.push(finding);
      if (fresh.length >= 100) break;
    }
    if (fresh.length) chrome.runtime.sendMessage({ type: "SS_FINDINGS", findings: fresh }).catch(() => {});
  }

  function collectDomText() {
    if (!document.documentElement) return "";
    const chunks = [];
    let characters = 0;
    let nodes = 0;
    const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    let node = walker.currentNode;
    while (node && nodes++ < MAX_DOM_NODES && characters < MAX_DOM_CHARACTERS) {
      let value = "";
      if (node.nodeType === Node.TEXT_NODE) {
        value = node.nodeValue || "";
      } else if (node.attributes) {
        value = Array.from(node.attributes, (attribute) => `${attribute.name}=${attribute.value}`).join("\n");
      }
      if (value) {
        const remaining = MAX_DOM_CHARACTERS - characters;
        const bounded = value.slice(0, remaining);
        chunks.push(bounded);
        characters += bounded.length;
      }
      node = walker.nextNode();
    }
    return chunks.join("\n");
  }

  function scanDom() {
    const now = Date.now();
    if (now - lastDomScanAt < MIN_DOM_SCAN_INTERVAL_MS) return;
    lastDomScanAt = now;
    try { report(window.SecretsHunter.scanText(collectDomText(), location.href)); } catch { /* page remains unaffected */ }
  }

  function scriptSignature(text) {
    const middle = Math.floor(text.length / 2);
    return `${text.length}:${text.slice(0, 64)}:${text.slice(middle, middle + 64)}:${text.slice(-64)}`;
  }

  function scanInlineScripts() {
    try {
      const findings = [];
      let scannedScripts = 0;
      let scannedCharacters = 0;
      let inspectedElements = 0;
      for (let index = 0; index < document.scripts.length && inspectedElements < MAX_SCRIPT_ELEMENTS_INSPECTED; index++) {
        const script = document.scripts[index];
        inspectedElements++;
        if (script.src) continue;
        if (scannedScripts >= MAX_INLINE_SCRIPTS || scannedCharacters >= MAX_INLINE_CHARACTERS) break;
        const text = script.textContent || "";
        const signature = scriptSignature(text);
        if (!text || inlineSignatures.get(script) === signature) continue;
        inlineSignatures.set(script, signature);
        const boundedText = text.slice(0, Math.min(MAX_TEXT_BYTES, MAX_INLINE_CHARACTERS - scannedCharacters));
        scannedScripts++;
        scannedCharacters += boundedText.length;
        findings.push(...window.SecretsHunter.scanText(boundedText, `${location.href} (inline script)`));
        if (findings.length >= 100) break;
      }
      report(findings);
    } catch { /* page remains unaffected */ }
  }

  function scanDocumentResource() {
    try {
      const contentType = String(document.contentType || "").toLowerCase();
      const path = String(location.pathname || "").toLowerCase();
      const isScriptResource = /javascript|json/.test(contentType) || /\.(?:m?js|json)$/.test(path);
      if (!isScriptResource) return;
      const text = String(document.documentElement?.textContent || document.body?.textContent || "");
      if (!text) return;
      const boundedText = text.slice(0, MAX_DOCUMENT_RESOURCE_CHARACTERS);
      const scan = window.SecretsHunter.scanTextChunks || window.SecretsHunter.scanText;
      report(scan(boundedText, location.href));
    } catch { /* a raw resource page must never affect the host document */ }
  }

  async function readResponseTextLimited(response, characterLimit, byteLimit) {
    const safeCharacterLimit = Math.max(0, Math.min(MAX_EXTERNAL_CHARACTERS, Number(characterLimit) || 0));
    const safeByteLimit = Math.max(0, Math.min(MAX_EXTERNAL_BYTES, Number(byteLimit) || 0));
    if (!safeCharacterLimit || !safeByteLimit) return { text: "", bytes: 0 };
    const declaredSize = Number(response.headers.get("content-length"));
    if (!response.body?.getReader) {
      // Avoid response.text() when the browser cannot stream an unbounded body.
      if (!Number.isFinite(declaredSize) || declaredSize > safeByteLimit) return { text: "", bytes: 0 };
      const text = (await response.text()).slice(0, safeCharacterLimit);
      return { text, bytes: Math.min(declaredSize, safeByteLimit) };
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let bytes = 0;
    const chunks = [];
    try {
      while (bytes < safeByteLimit) {
        const { done, value } = await reader.read();
        if (done) break;
        const remainingBytes = safeByteLimit - bytes;
        const boundedValue = value.byteLength > remainingBytes ? value.subarray(0, remainingBytes) : value;
        bytes += boundedValue.byteLength;
        chunks.push(decoder.decode(boundedValue, { stream: true }));
        if (value.byteLength > remainingBytes || bytes >= safeByteLimit) { await reader.cancel(); break; }
      }
      chunks.push(decoder.decode());
      return { text: chunks.join("").slice(0, safeCharacterLimit), bytes };
    } finally {
      reader.releaseLock();
    }
  }

  async function scanExternalScripts() {
    try {
      const sources = [];
      const seenSources = new Set();
      for (let index = 0; index < document.scripts.length && index < MAX_SCRIPT_ELEMENTS_INSPECTED && sources.length < MAX_EXTERNAL_SCRIPTS; index++) {
        const source = document.scripts[index].src;
        if (!source || seenSources.has(source)) continue;
        try {
          const url = new URL(source);
          if (!/^https?:$/.test(url.protocol) || url.origin !== location.origin || url.username || url.password) continue;
        } catch { continue; }
        seenSources.add(source);
        sources.push(source);
      }
      let scannedCharacters = 0;
      let downloadedBytes = 0;
      for (const source of sources) {
        if (scannedCharacters >= MAX_EXTERNAL_CHARACTERS || downloadedBytes >= MAX_EXTERNAL_BYTES) break;
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), MAX_EXTERNAL_FETCH_MS);
        try {
          const response = await fetch(source, { credentials: "omit", cache: "force-cache", redirect: "error", signal: controller.signal });
          if (!response.ok) continue;
          if (!response.url || new URL(response.url).origin !== location.origin) continue;
          const contentType = response.headers.get("content-type") || "";
          if (contentType && !/javascript|json|text|xml/i.test(contentType)) continue;
          const result = await readResponseTextLimited(
            response,
            MAX_EXTERNAL_CHARACTERS - scannedCharacters,
            MAX_EXTERNAL_BYTES - downloadedBytes
          );
          downloadedBytes += result.bytes;
          const text = result.text;
          if (text) {
            const boundedText = text.slice(0, MAX_EXTERNAL_CHARACTERS - scannedCharacters);
            scannedCharacters += boundedText.length;
            const scan = window.SecretsHunter.scanTextChunks || window.SecretsHunter.scanText;
            report(scan(boundedText, source));
          }
        } catch { /* skip unreachable script */ }
        finally { clearTimeout(timeout); }
      }
    } catch { /* page remains unaffected */ }
  }

  function networkBudgetAllows(length) {
    const now = Date.now();
    if (now - networkWindowStartedAt >= NETWORK_WINDOW_MS) {
      networkWindowStartedAt = now;
      networkMessageCount = 0;
      networkCharacterCount = 0;
    }
    if (networkMessageCount >= MAX_NETWORK_MESSAGES || networkCharacterCount + length > MAX_NETWORK_CHARACTERS) return false;
    networkMessageCount++;
    networkCharacterCount += length;
    return true;
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window || event.origin !== location.origin) return;
    const data = event.data;
    if (data?.channel !== CHANNEL || data.type !== "response" || typeof data.text !== "string") return;
    const text = data.text.slice(0, MAX_TEXT_BYTES);
    if (!networkBudgetAllows(text.length)) return;
    try { report(window.SecretsHunter.scanText(text, String(data.url || "unknown").slice(0, 2048))); } catch { /* ignore malformed page data */ }
  });

  function initializeDocumentScanning() {
    scanDom();
    scanDocumentResource();
    scanInlineScripts();
    scanExternalScripts();
    let mutationTimer = null;
    const observer = new MutationObserver(() => {
      if (mutationTimer !== null) return;
      const delay = Math.max(1500, MIN_DOM_SCAN_INTERVAL_MS - (Date.now() - lastDomScanAt));
      mutationTimer = setTimeout(() => {
        mutationTimer = null;
        scanDom();
        scanInlineScripts();
      }, delay);
    });
    if (document.documentElement) observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initializeDocumentScanning, { once: true });
  else initializeDocumentScanning();
})();
