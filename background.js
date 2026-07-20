// SecretsHunter Manifest V3 service worker.
// Web pages are untrusted. Only validated, bounded metadata is persisted.

const FINDINGS_KEY = "ss_findings_v2";
const SETTINGS_KEY = "ss_settings";
const SESSION_RAW_KEY = "ss_session_raw_v1";
const CONTENT_SCRIPT_IDS = ["ss-main-hook", "ss-isolated-scanner"];
const MAX_INCOMING_FINDINGS = 100;
const MAX_FINDINGS = 1500;
const MAX_FINDINGS_PER_ORIGIN = 300;
const MAX_SOURCES_PER_FINDING = 10;
const MAX_SESSION_RAW_FINDINGS = 500;
const INGRESS_WINDOW_MS = 60_000;
const MAX_INGRESS_MESSAGES_PER_WINDOW = 30;
const MAX_INGRESS_FINDINGS_PER_WINDOW = 300;
const MAX_INGRESS_RAW_CHARACTERS_PER_WINDOW = 750_000;
const MAX_NOTIFICATIONS_PER_WINDOW = 6;
const ALLOWED_STATUSES = new Set(["candidate", "needs_review", "likely_public_key", "validated", "false_positive", "reported", "resolved"]);
const tabFindingIds = new Map();
const tabIngressBudgets = new Map();
let findingsWriteQueue = Promise.resolve();
let notificationWindowStartedAt = Date.now();
let notificationWindowCount = 0;
const COMMON_COUNTRY_SUFFIX_LABELS = new Set(["ac", "co", "com", "edu", "gov", "net", "org"]);
const KNOWN_MULTI_TENANT_PARENTS = new Set([
  "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net", "cloudfunctions.net",
  "firebaseapp.com", "fly.dev", "github.io", "herokuapp.com", "myshopify.com", "netlify.app",
  "onrender.com", "pages.dev", "pantheonsite.io", "render.com", "run.app", "s3.amazonaws.com",
  "surge.sh", "vercel.app", "web.app", "workers.dev", "wordpress.com", "zendesk.com",
]);

const DEFAULT_SETTINGS = {
  enabled: true,
  notifyOnHighConfidence: true,
  highConfidenceThreshold: 70,
  notificationMode: "once",
  retentionDays: 90,
  scanMode: "allowlist",
  allowListDomains: [],
  denyListDomains: [],
};

function clampInteger(value, minimum, maximum, fallback) {
  const number = Number(value);
  return Number.isFinite(number) ? Math.min(maximum, Math.max(minimum, Math.round(number))) : fallback;
}

function normalizeDomainRule(value, allowWildcard = true) {
  let rule = String(value || "").trim().toLowerCase();
  if (!rule || rule.length > 260) return null;
  rule = rule.replace(/^https?:\/\//, "").split(/[/?#]/)[0].replace(/\.$/, "");
  const wildcard = allowWildcard && rule.startsWith("*.");
  const host = wildcard ? rule.slice(2) : rule;
  if (!host || host.length > 253 || host.includes(":")) return null;
  if (host !== "localhost" && !/^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(host)) return null;
  const ipv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) && host.split(".").every((part) => Number(part) <= 255);
  const labels = host.split(".");
  if (host !== "localhost" && !ipv4 && labels.length < 2) return null;
  const unsafeCountrySuffix = labels.length === 2 && labels[1].length === 2 && COMMON_COUNTRY_SUFFIX_LABELS.has(labels[0]);
  if (wildcard && (ipv4 || unsafeCountrySuffix || KNOWN_MULTI_TENANT_PARENTS.has(host))) return null;
  return wildcard ? `*.${host}` : host;
}

function normalizeDomainList(values, allowWildcard = true) {
  if (!Array.isArray(values)) return [];
  const normalized = values.slice(0, 200).map((value) => normalizeDomainRule(value, allowWildcard)).filter(Boolean);
  return Array.from(new Set(normalized));
}

function sanitizeSettings(input = {}) {
  return {
    enabled: input.enabled !== false,
    notifyOnHighConfidence: input.notifyOnHighConfidence !== false,
    highConfidenceThreshold: clampInteger(input.highConfidenceThreshold, 0, 100, DEFAULT_SETTINGS.highConfidenceThreshold),
    notificationMode: ["once", "daily", "always"].includes(input.notificationMode) ? input.notificationMode : "once",
    retentionDays: clampInteger(input.retentionDays, 0, 3650, DEFAULT_SETTINGS.retentionDays),
    scanMode: input.scanMode === "all" ? "all" : "allowlist",
    allowListDomains: normalizeDomainList(input.allowListDomains, true),
    denyListDomains: normalizeDomainList(input.denyListDomains, false),
  };
}

async function getSettings() {
  const stored = await chrome.storage.local.get(SETTINGS_KEY);
  const input = stored[SETTINGS_KEY];
  return sanitizeSettings({ ...DEFAULT_SETTINGS, ...(input && typeof input === "object" && !Array.isArray(input) ? input : {}) });
}

async function getFindings() {
  const stored = await chrome.storage.local.get(FINDINGS_KEY);
  const input = stored[FINDINGS_KEY];
  return input && typeof input === "object" && !Array.isArray(input) ? input : {};
}

function queueFindingsWrite(operation) {
  const queued = findingsWriteQueue.then(operation, operation);
  findingsWriteQueue = queued.catch(() => {});
  return queued;
}

function matchesAllowedDomain(host, rule) {
  const normalizedHost = String(host || "").toLowerCase().replace(/^\.+|\.+$/g, "");
  if (rule.startsWith("*.")) {
    const root = rule.slice(2);
    return normalizedHost === root || normalizedHost.endsWith(`.${root}`);
  }
  return normalizedHost === rule;
}

function isDenied(url, denyList) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return denyList.some((domain) => host === domain || host.endsWith(`.${domain}`));
  } catch {
    return true;
  }
}

function shouldScanUrl(url, settings) {
  if (!settings.enabled || isDenied(url, settings.denyListDomains)) return false;
  try {
    const parsed = new URL(url);
    if (!/^https?:$/.test(parsed.protocol)) return false;
    return settings.scanMode === "all" || settings.allowListDomains.some((rule) => matchesAllowedDomain(parsed.hostname, rule));
  } catch {
    return false;
  }
}

function rulesToMatchPatterns(settings) {
  if (!settings.enabled) return [];
  if (settings.scanMode === "all") return ["http://*/*", "https://*/*"];
  return Array.from(new Set(settings.allowListDomains.flatMap((rule) => {
    const host = rule.startsWith("*.") ? `*.${rule.slice(2)}` : rule;
    return [`http://${host}/*`, `https://${host}/*`];
  })));
}

async function hasHostAccess(url) {
  try {
    const parsed = new URL(url);
    return chrome.permissions.contains({ origins: [`${parsed.protocol}//${parsed.hostname}/*`] });
  } catch {
    return false;
  }
}

async function syncContentScripts(settings) {
  const effectiveSettings = settings || await getSettings();
  try {
    await chrome.scripting.unregisterContentScripts({ ids: CONTENT_SCRIPT_IDS });
  } catch {
    // The scripts may not have been registered yet.
  }

  const matches = [];
  for (const pattern of rulesToMatchPatterns(effectiveSettings)) {
    if (await chrome.permissions.contains({ origins: [pattern] })) matches.push(pattern);
  }
  if (!matches.length) return;

  await chrome.scripting.registerContentScripts([
    {
      id: "ss-main-hook",
      matches,
      js: ["page-hook.js"],
      allFrames: false,
      runAt: "document_start",
      world: "MAIN",
      persistAcrossSessions: true,
    },
    {
      id: "ss-isolated-scanner",
      matches,
      js: ["patterns.js", "content-script.js"],
      allFrames: false,
      runAt: "document_start",
      world: "ISOLATED",
      persistAcrossSessions: true,
    },
  ]);
  return { registered: true, matches: matches.length };
}

async function revokeUnusedHostPermissions(settings) {
  const effectiveSettings = settings || await getSettings();
  const desired = new Set(rulesToMatchPatterns(effectiveSettings));
  const current = await chrome.permissions.getAll();
  const stale = (current.origins || []).filter((origin) => /^https?:\/\//.test(origin) && !desired.has(origin));
  if (stale.length) await chrome.permissions.remove({ origins: stale });
}

async function injectScanner(tabId, pageUrl) {
  if (!Number.isInteger(tabId) || typeof pageUrl !== "string") return false;
  const verifiedUrl = await verifiedTabUrl(tabId, pageUrl);
  if (!verifiedUrl) return false;
  const settings = await getSettings();
  if (!shouldScanUrl(verifiedUrl, settings) || !(await hasHostAccess(verifiedUrl))) return false;
  try {
    await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      files: ["page-hook.js"],
      world: "MAIN",
      injectImmediately: true,
    });
    await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      files: ["patterns.js", "content-script.js"],
      world: "ISOLATED",
      injectImmediately: true,
    });
    return true;
  } catch {
    return false;
  }
}

async function addScopeRule(rule, pageUrl, tabId) {
  const normalizedRule = normalizeDomainRule(rule, true);
  if (!normalizedRule || typeof pageUrl !== "string" || !Number.isInteger(tabId)) return { ok: false, reason: "invalid_scope" };
  const verifiedUrl = await verifiedTabUrl(tabId, pageUrl);
  if (!verifiedUrl) return { ok: false, reason: "tab_url_mismatch" };
  let host;
  try { host = new URL(verifiedUrl).hostname; } catch { return { ok: false, reason: "invalid_url" }; }
  if (!matchesAllowedDomain(host, normalizedRule)) return { ok: false, reason: "scope_mismatch" };
  const current = await getSettings();
  if (isDenied(verifiedUrl, current.denyListDomains)) return { ok: false, reason: "deny_list_conflict" };
  if (!(await hasHostAccess(verifiedUrl))) return { ok: false, reason: "permission_missing" };

  const settings = sanitizeSettings({
    ...current,
    enabled: true,
    scanMode: "allowlist",
    allowListDomains: [...current.allowListDomains, normalizedRule],
  });
  await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
  const runtime = await syncContentScripts(settings) || { registered: false, matches: 0 };
  const injected = await injectScanner(tabId, verifiedUrl);
  return { ok: injected, rule: normalizedRule, settings, runtime };
}

async function verifiedTabUrl(tabId, claimedUrl) {
  if (!Number.isInteger(tabId) || typeof claimedUrl !== "string") return null;
  try {
    const claimed = new URL(claimedUrl);
    if (!/^https?:$/.test(claimed.protocol)) return null;
    const tab = await chrome.tabs.get(tabId);
    const actual = new URL(tab?.url || "");
    if (!/^https?:$/.test(actual.protocol) || actual.origin !== claimed.origin) return null;
    return actual.href;
  } catch {
    return null;
  }
}

async function getScopeContext(pageUrl) {
  const settings = await getSettings();
  let url;
  try { url = new URL(String(pageUrl || "")); } catch { return { ok: false, reason: "invalid_url" }; }
  if (!/^https?:$/.test(url.protocol)) return { ok: true, supported: false, host: url.hostname || "Browser page", allowed: false, matchingRules: [] };
  const matchingRules = settings.scanMode === "allowlist"
    ? settings.allowListDomains.filter((rule) => matchesAllowedDomain(url.hostname, rule))
    : [];
  const denied = isDenied(url.href, settings.denyListDomains);
  const permitted = await hasHostAccess(url.href);
  return {
    ok: true,
    supported: true,
    host: url.hostname,
    origin: url.origin,
    scanMode: settings.scanMode,
    enabled: settings.enabled,
    denied,
    permitted,
    allowed: permitted && shouldScanUrl(url.href, settings),
    matchingRules,
  };
}

async function removeScopeRule(rule) {
  const normalizedRule = normalizeDomainRule(rule, true);
  if (!normalizedRule) return { ok: false, reason: "invalid_scope" };
  const current = await getSettings();
  if (!current.allowListDomains.includes(normalizedRule)) return { ok: false, reason: "scope_not_found" };
  const settings = sanitizeSettings({
    ...current,
    allowListDomains: current.allowListDomains.filter((entry) => entry !== normalizedRule),
  });
  await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
  const host = normalizedRule.startsWith("*.") ? `*.${normalizedRule.slice(2)}` : normalizedRule;
  await chrome.permissions.remove({ origins: [`http://${host}/*`, `https://${host}/*`] }).catch(() => false);
  const runtime = await syncContentScripts(settings) || { registered: false, matches: 0 };
  return { ok: true, removedRule: normalizedRule, settings, runtime };
}

function originOf(url) {
  try { return new URL(url).origin; } catch { return "unknown"; }
}

function stringEntropy(value) {
  if (!value) return 0;
  const counts = new Map();
  for (const character of value) counts.set(character, (counts.get(character) || 0) + 1);
  let result = 0;
  for (const count of counts.values()) {
    const probability = count / value.length;
    result -= probability * Math.log2(probability);
  }
  return result;
}

function sanitizePathSegment(segment) {
  let decoded;
  try { decoded = decodeURIComponent(segment); } catch { decoded = segment; }
  const parts = decoded.split(/([._-])/);
  return parts.map((part) => {
    if (/^[._-]$/.test(part)) return part;
    const tokenShaped = /^(?:AIza|AKIA|gh[pousr]|glpat|sk|rk|pk|xox|npm|dop|dckr|hf|SG)[A-Za-z0-9+/_=-]{12,}$/i.test(part);
    const highEntropy = part.length >= 20 && stringEntropy(part) >= 3.3;
    return tokenShaped || highEntropy || part.length > 128 ? "[redacted]" : part;
  }).join("").slice(0, 160);
}

function sanitizeSource(source) {
  try {
    const url = new URL(String(source).slice(0, 2048));
    if (!/^https?:$/.test(url.protocol)) return "non-http source";
    url.username = "";
    url.password = "";
    url.search = "";
    url.hash = "";
    url.pathname = url.pathname.split("/").map(sanitizePathSegment).join("/");
    return url.href.slice(0, 500);
  } catch {
    return "non-http source";
  }
}

function maskForStorage(value) {
  if (value.length <= 8) return `${value.slice(0, 1)}***`;
  const prefixLength = Math.min(10, Math.max(4, value.length - 8));
  return `${value.slice(0, prefixLength)}…${value.slice(-4)}`.replace(/[\u0000-\u001f\u007f]/g, "");
}

function sanitizeFinding(finding) {
  if (!finding || typeof finding !== "object" || typeof finding.raw !== "string") return null;
  if (!/^[a-z0-9_-]{1,64}$/.test(String(finding.providerId || ""))) return null;
  if (!finding.raw || finding.raw.length > 4096 || /[\u0000-\u001f\u007f]/.test(finding.raw)) return null;
  return {
    providerId: finding.providerId,
    providerName: String(finding.providerName || finding.providerId).replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 100),
    category: String(finding.category || "unknown").replace(/[^a-z0-9_-]/gi, "").slice(0, 50),
    // Derive the durable handle from the raw match. Never trust a sender to
    // provide a safely masked representation of a credential.
    masked: maskForStorage(finding.raw),
    raw: finding.raw,
    confidence: clampInteger(finding.confidence, 0, 100, 0),
    source: String(finding.source || "unknown").slice(0, 2048),
  };
}

async function fingerprint(providerId, rawValue) {
  const normalized = `${providerId}\n${rawValue.trim()}`;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(normalized));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function shouldNotify(record, settings, now) {
  if (!settings.notifyOnHighConfidence || record.confidence < settings.highConfidenceThreshold) return false;
  if (settings.notificationMode === "always") return true;
  if (settings.notificationMode === "daily") return !record.notifiedAt || now - record.notifiedAt >= 86_400_000;
  return !record.notifiedAt;
}

function pruneExpired(findings, retentionDays, now = Date.now()) {
  if (!retentionDays) return findings;
  const cutoff = now - retentionDays * 86_400_000;
  return Object.fromEntries(Object.entries(findings).filter(([, finding]) => Number(finding.lastSeenAt) >= cutoff));
}

function normalizeHttpOrigin(value) {
  try {
    const url = new URL(String(value || ""));
    return /^https?:$/.test(url.protocol) ? url.origin : null;
  } catch {
    return null;
  }
}

function finiteTimestamp(value, fallback) {
  const timestamp = Number(value);
  return Number.isFinite(timestamp) && timestamp > 0 ? Math.round(timestamp) : fallback;
}

function sanitizeStoredFinding(id, finding, now = Date.now()) {
  if (!/^[a-f0-9]{64}$/.test(String(id)) || !finding || typeof finding !== "object") return null;
  const providerId = String(finding.providerId || "unknown").toLowerCase();
  if (!/^[a-z0-9_-]{1,64}$/.test(providerId)) return null;

  const origins = Array.from(new Set([
    ...(Array.isArray(finding.origins) ? finding.origins.slice(-MAX_SOURCES_PER_FINDING * 2) : []),
    finding.origin,
  ].map(normalizeHttpOrigin).filter(Boolean))).slice(-MAX_SOURCES_PER_FINDING);
  const sources = Array.from(new Set([
    ...(Array.isArray(finding.sources) ? finding.sources.slice(-MAX_SOURCES_PER_FINDING * 2) : []),
    finding.source,
  ].filter((source) => typeof source === "string").map(sanitizeSource))).slice(-MAX_SOURCES_PER_FINDING);
  const lastSeenAt = finiteTimestamp(finding.lastSeenAt, now);
  const firstSeenAt = Math.min(finiteTimestamp(finding.firstSeenAt, lastSeenAt), lastSeenAt);
  const legacyMasked = String(finding.masked || "").replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 200);
  const masked = typeof finding.raw === "string" && finding.raw && finding.raw.length <= 4096
    ? maskForStorage(finding.raw)
    : (legacyMasked.includes("…") || legacyMasked.includes("***") ? legacyMasked : "Masked value unavailable");

  return {
    id: String(id),
    providerId,
    providerName: String(finding.providerName || providerId).replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 100),
    category: String(finding.category || "unknown").replace(/[^a-z0-9_-]/gi, "").slice(0, 50) || "unknown",
    masked,
    confidence: clampInteger(finding.confidence, 0, 100, 0),
    origin: normalizeHttpOrigin(finding.origin) || origins.at(-1) || "unknown",
    origins,
    sources,
    firstSeenAt,
    lastSeenAt,
    occurrenceCount: clampInteger(finding.occurrenceCount, 1, Number.MAX_SAFE_INTEGER, 1),
    notifiedAt: finding.notifiedAt ? finiteTimestamp(finding.notifiedAt, null) : null,
    status: ALLOWED_STATUSES.has(finding.status) ? finding.status : "candidate",
  };
}

function normalizeStoredFindings(findings, retentionDays) {
  const now = Date.now();
  const safeRecords = Object.entries(findings && typeof findings === "object" && !Array.isArray(findings) ? findings : {})
    .slice(0, MAX_FINDINGS * 2)
    .map(([id, finding]) => sanitizeStoredFinding(id, finding, now))
    .filter(Boolean)
    .sort((a, b) => b.lastSeenAt - a.lastSeenAt)
    .slice(0, MAX_FINDINGS);
  const normalized = pruneExpired(Object.fromEntries(safeRecords.map((finding) => [finding.id, finding])), retentionDays, now);
  const deprecatedIds = new Set(["google_maps_key", "gemini_key", "firebase_key"]);
  const canonical = Object.values(normalized).filter((finding) => finding.providerId === "gcp_api_key");
  for (const [id, finding] of Object.entries(normalized)) {
    if (!deprecatedIds.has(finding.providerId)) continue;
    const match = canonical.find((candidate) =>
      candidate.masked?.slice(0, 4) === finding.masked?.slice(0, 4) &&
      candidate.masked?.slice(-4) === finding.masked?.slice(-4) &&
      (candidate.sources || []).some((source) => (finding.sources || []).includes(source))
    );
    if (!match) continue;
    match.firstSeenAt = Math.min(match.firstSeenAt, finding.firstSeenAt);
    match.lastSeenAt = Math.max(match.lastSeenAt, finding.lastSeenAt);
    match.occurrenceCount = Math.max(match.occurrenceCount, finding.occurrenceCount);
    match.sources = Array.from(new Set([...(match.sources || []), ...(finding.sources || [])])).slice(-MAX_SOURCES_PER_FINDING);
    match.origins = Array.from(new Set([...(match.origins || []), ...(finding.origins || [])])).slice(-MAX_SOURCES_PER_FINDING);
    delete normalized[id];
  }
  return normalized;
}

async function getSessionRaw() {
  if (!chrome.storage.session) return {};
  const stored = await chrome.storage.session.get(SESSION_RAW_KEY);
  const input = stored[SESSION_RAW_KEY];
  if (!input || typeof input !== "object") return {};
  const safe = {};
  for (const [id, entry] of Object.entries(input).slice(0, MAX_SESSION_RAW_FINDINGS * 2)) {
    if (!/^[a-f0-9]{64}$/.test(id) || !entry || typeof entry.value !== "string" || !entry.value || entry.value.length > 4096) continue;
    safe[id] = { value: entry.value, storedAt: finiteTimestamp(entry.storedAt, Date.now()) };
  }
  return safe;
}

async function storeSessionRaw(entries) {
  if (!chrome.storage.session || !entries.length) return;
  const current = await getSessionRaw();
  for (const entry of entries.slice(0, MAX_INCOMING_FINDINGS)) current[entry.id] = { value: entry.value, storedAt: entry.storedAt };
  const bounded = Object.fromEntries(Object.entries(current)
    .sort(([, a], [, b]) => b.storedAt - a.storedAt)
    .slice(0, MAX_SESSION_RAW_FINDINGS));
  await chrome.storage.session.set({ [SESSION_RAW_KEY]: bounded });
}

async function removeSessionRaw(ids) {
  if (!chrome.storage.session) return;
  const current = await getSessionRaw();
  for (const id of ids) delete current[id];
  await chrome.storage.session.set({ [SESSION_RAW_KEY]: current });
}

async function pruneSessionRawToFindings(findings) {
  if (!chrome.storage.session) return;
  const permittedIds = new Set(Object.keys(findings));
  const current = await getSessionRaw();
  const staleIds = Object.keys(current).filter((id) => !permittedIds.has(id));
  if (staleIds.length) await removeSessionRaw(staleIds);
}

async function revealSessionRaw(id) {
  if (!/^[a-f0-9]{64}$/.test(String(id))) return null;
  return (await getSessionRaw())[id]?.value || null;
}

function updateBadge(tabId) {
  const count = (tabFindingIds.get(tabId) || new Set()).size;
  chrome.action.setBadgeText({ tabId, text: count ? String(count) : "" });
  chrome.action.setBadgeBackgroundColor({ tabId, color: count ? "#d9534f" : "#5cb85c" });
}

function ingressBudgetAllows(tabId, candidates) {
  const now = Date.now();
  const previous = tabIngressBudgets.get(tabId);
  const budget = !previous || now - previous.startedAt >= INGRESS_WINDOW_MS
    ? { startedAt: now, messages: 0, findings: 0, characters: 0 }
    : previous;
  budget.messages++;
  const boundedCandidates = Array.isArray(candidates) ? candidates.slice(0, MAX_INCOMING_FINDINGS) : [];
  const characters = boundedCandidates.reduce((sum, candidate) => sum + (typeof candidate?.raw === "string" ? Math.min(candidate.raw.length, 4097) : 0), 0);
  const allowed = budget.messages <= MAX_INGRESS_MESSAGES_PER_WINDOW &&
    budget.findings + boundedCandidates.length <= MAX_INGRESS_FINDINGS_PER_WINDOW &&
    budget.characters + characters <= MAX_INGRESS_RAW_CHARACTERS_PER_WINDOW;
  if (allowed) {
    budget.findings += boundedCandidates.length;
    budget.characters += characters;
  }
  tabIngressBudgets.set(tabId, budget);
  return allowed;
}

function notificationBudgetAllows() {
  const now = Date.now();
  if (now - notificationWindowStartedAt >= INGRESS_WINDOW_MS) {
    notificationWindowStartedAt = now;
    notificationWindowCount = 0;
  }
  if (notificationWindowCount >= MAX_NOTIFICATIONS_PER_WINDOW) return false;
  notificationWindowCount++;
  return true;
}

async function notifyFinding(finding) {
  return chrome.notifications.create(`ss-${finding.id}`, {
    type: "basic",
    iconUrl: "icons/icon128.png",
    title: `Possible ${finding.providerName} found`,
    message: `Confidence ${finding.confidence}% - ${finding.masked}\n${finding.origin}`,
    priority: 1,
  });
}

async function handleFindings(message, sender) {
  if (!sender.tab || typeof sender.url !== "string") return { accepted: 0 };
  if (Number.isInteger(sender.frameId) && sender.frameId !== 0) return { accepted: 0 };
  if (!ingressBudgetAllows(sender.tab.id, message.findings)) return { accepted: 0, rateLimited: true };
  const pageUrl = sender.url;
  const settings = await getSettings();
  if (!shouldScanUrl(pageUrl, settings) || !(await hasHostAccess(pageUrl))) return { accepted: 0 };

  const prepared = [];
  for (const candidate of (Array.isArray(message.findings) ? message.findings : []).slice(0, MAX_INCOMING_FINDINGS)) {
    const finding = sanitizeFinding(candidate);
    if (finding) prepared.push({ ...finding, id: await fingerprint(finding.providerId, finding.raw) });
  }

  const result = await queueFindingsWrite(async () => {
    const now = Date.now();
    const origin = originOf(pageUrl);
    const findings = normalizeStoredFindings(await getFindings(), settings.retentionDays);
    const idsForTab = tabFindingIds.get(sender.tab.id) || new Set();
    const notifications = [];
    const sessionValues = [];
    let accepted = 0;
    let totalCount = Object.keys(findings).length;
    let originCount = Object.values(findings).filter((finding) => finding.origins?.includes(origin)).length;

    for (const item of prepared) {
      const existing = findings[item.id];
      if (!existing && (totalCount >= MAX_FINDINGS || originCount >= MAX_FINDINGS_PER_ORIGIN)) continue;
      const source = sanitizeSource(item.source || pageUrl);
      const record = {
        id: item.id,
        providerId: item.providerId,
        providerName: item.providerName,
        category: item.category,
        masked: item.masked,
        confidence: Math.max(existing?.confidence || 0, item.confidence),
        origin,
        origins: Array.from(new Set([...(existing?.origins || []), origin])).slice(-MAX_SOURCES_PER_FINDING),
        sources: Array.from(new Set([...(existing?.sources || []), source])).slice(-MAX_SOURCES_PER_FINDING),
        firstSeenAt: existing?.firstSeenAt || now,
        lastSeenAt: now,
        occurrenceCount: Math.min(Number.MAX_SAFE_INTEGER, (existing?.occurrenceCount || 0) + 1),
        notifiedAt: existing?.notifiedAt || null,
        status: ALLOWED_STATUSES.has(existing?.status) ? existing.status : "candidate",
      };
      if (shouldNotify(record, settings, now)) {
        record.notifiedAt = now;
        notifications.push(record);
      }
      findings[item.id] = record;
      sessionValues.push({ id: item.id, value: item.raw, storedAt: now });
      idsForTab.add(item.id);
      accepted++;
      if (!existing) { totalCount++; originCount++; }
    }

    await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
    if (sessionValues.length) await storeSessionRaw(sessionValues).catch(() => {});
    tabFindingIds.set(sender.tab.id, idsForTab);
    return { accepted, notifications };
  });

  updateBadge(sender.tab.id);
  for (const finding of result.notifications.slice(0, 3)) {
    if (!notificationBudgetAllows()) break;
    await notifyFinding(finding);
  }
  return { accepted: result.accepted };
}

async function listFindings(origin) {
  const settings = await getSettings();
  return queueFindingsWrite(async () => {
    const normalized = normalizeStoredFindings(await getFindings(), settings.retentionDays);
    await chrome.storage.local.set({ [FINDINGS_KEY]: normalized });
    await pruneSessionRawToFindings(normalized).catch(() => {});
    const sessionRaw = await getSessionRaw().catch(() => ({}));
    const findings = Object.values(normalized).map((finding) => ({ ...finding, rawAvailable: Boolean(sessionRaw[finding.id]) }));
    return origin ? findings.filter((finding) => finding.origins?.includes(origin)) : findings;
  });
}

async function enforceRetention() {
  const settings = await getSettings();
  return queueFindingsWrite(async () => {
    const findings = normalizeStoredFindings(await getFindings(), settings.retentionDays);
    await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
    await pruneSessionRawToFindings(findings).catch(() => {});
  });
}

async function updateFinding(id, status) {
  if (!/^[a-f0-9]{64}$/.test(String(id)) || !ALLOWED_STATUSES.has(status)) return false;
  return queueFindingsWrite(async () => {
    const findings = await getFindings();
    if (!findings[id]) return false;
    findings[id].status = status;
    delete findings[id].raw;
    await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
    return true;
  });
}

async function deleteFindings(ids) {
  const safeIds = new Set((Array.isArray(ids) ? ids : []).slice(0, 500).filter((id) => /^[a-f0-9]{64}$/.test(String(id))));
  return queueFindingsWrite(async () => {
    const findings = await getFindings();
    for (const id of safeIds) delete findings[id];
    await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
    await removeSessionRaw(safeIds).catch(() => {});
  });
}

async function deleteOriginFindings(origin) {
  let safeOrigin;
  try { safeOrigin = new URL(origin).origin; } catch { return; }
  return queueFindingsWrite(async () => {
    const findings = await getFindings();
    const deletedIds = [];
    for (const [id, finding] of Object.entries(findings)) {
      if (finding.origins?.includes(safeOrigin)) {
        delete findings[id];
        deletedIds.push(id);
      }
    }
    await chrome.storage.local.set({ [FINDINGS_KEY]: findings });
    await removeSessionRaw(deletedIds).catch(() => {});
  });
}

async function clearAllFindings() {
  return queueFindingsWrite(async () => {
    await chrome.storage.local.set({ [FINDINGS_KEY]: {} });
    if (chrome.storage.session) await chrome.storage.session.remove(SESSION_RAW_KEY);
    for (const tabId of tabFindingIds.keys()) {
      chrome.action.setBadgeText({ tabId, text: "" });
    }
    tabFindingIds.clear();
    return true;
  });
}

function isExtensionPage(sender) {
  // Extension pages opened as normal tabs include sender.tab. Trust the
  // extension origin, not the absence of tab metadata. Content scripts keep
  // the inspected page's http(s) URL and therefore cannot pass this check.
  try { return new URL(sender.url).origin === new URL(chrome.runtime.getURL("")).origin; } catch { return false; }
}

function scheduleRetention() {
  chrome.alarms.create("ss-retention", { delayInMinutes: 1, periodInMinutes: 1440 });
}

async function hardenStorageAccess() {
  if (typeof chrome.storage.local.setAccessLevel === "function") {
    await chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  }
  if (chrome.storage.session && typeof chrome.storage.session.setAccessLevel === "function") {
    await chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== "string" || sender.id !== chrome.runtime.id) return false;

  if (message.type === "SS_FINDINGS" && sender.tab) {
    handleFindings(message, sender).then((result) => sendResponse({ ok: true, ...result })).catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.type === "SS_SHOULD_SCAN") {
    const pageUrl = isExtensionPage(sender) ? message.pageUrl : (sender.tab && sender.url ? sender.url : message.pageUrl);
    Promise.all([getSettings(), hasHostAccess(pageUrl)]).then(([settings, permitted]) => sendResponse({ allowed: permitted && shouldScanUrl(pageUrl, settings) }));
    return true;
  }
  if (!isExtensionPage(sender)) return false;

  if (message.type === "SS_LIST_FINDINGS" || message.type === "SS_GET_TAB_FINDINGS") {
    listFindings(message.origin).then((findings) => sendResponse({ ok: true, findings })).catch((error) => sendResponse({ ok: false, error: String(error?.message || "storage_error").slice(0, 160) }));
    return true;
  }
  if (message.type === "SS_REVEAL_FINDING") {
    revealSessionRaw(message.id).then((raw) => sendResponse({ ok: Boolean(raw), raw })).catch(() => sendResponse({ ok: false, raw: null }));
    return true;
  }
  if (message.type === "SS_UPDATE_FINDING") {
    updateFinding(message.id, message.status).then((ok) => sendResponse({ ok })).catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.type === "SS_DELETE_FINDINGS") {
    deleteFindings(message.ids).then(() => sendResponse({ ok: true })).catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.type === "SS_CLEAR_ALL_FINDINGS") {
    clearAllFindings().then(() => sendResponse({ ok: true })).catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.type === "SS_CLEAR_TAB") {
    const tabId = Number.isInteger(message.tabId) ? message.tabId : null;
    if (tabId === null) { sendResponse({ ok: false }); return false; }
    verifiedTabUrl(tabId, message.origin).then((verifiedUrl) => {
      if (!verifiedUrl || originOf(verifiedUrl) !== normalizeHttpOrigin(message.origin)) { sendResponse({ ok: false }); return; }
      tabFindingIds.delete(tabId);
      deleteOriginFindings(message.origin).then(() => { updateBadge(tabId); sendResponse({ ok: true }); });
    }).catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.type === "SS_GET_SETTINGS") {
    getSettings().then((settings) => sendResponse({ settings })).catch(() => sendResponse({ settings: sanitizeSettings(DEFAULT_SETTINGS) }));
    return true;
  }
  if (message.type === "SS_SET_SETTINGS") {
    (async () => {
      const settings = sanitizeSettings(message.settings);
      await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
      await revokeUnusedHostPermissions(settings);
      await enforceRetention();
      const runtime = await syncContentScripts(settings) || { registered: false, matches: 0 };
      sendResponse({ ok: true, settings, runtime });
    })().catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.type === "SS_ENSURE_SCANNER") {
    injectScanner(message.tabId, message.pageUrl).then((injected) => sendResponse({ ok: injected }));
    return true;
  }
  if (message.type === "SS_ADD_SCOPE") {
    addScopeRule(message.rule, message.pageUrl, message.tabId).then(sendResponse).catch(() => sendResponse({ ok: false, reason: "internal_error" }));
    return true;
  }
  if (message.type === "SS_REMOVE_SCOPE") {
    removeScopeRule(message.rule).then(sendResponse).catch(() => sendResponse({ ok: false, reason: "internal_error" }));
    return true;
  }
  if (message.type === "SS_GET_SCOPE_CONTEXT") {
    getScopeContext(message.pageUrl).then(sendResponse).catch(() => sendResponse({ ok: false, reason: "internal_error" }));
    return true;
  }
  if (message.type === "SS_GET_RUNTIME_STATUS") {
    Promise.all([
      getSettings(),
      chrome.scripting.getRegisteredContentScripts({ ids: CONTENT_SCRIPT_IDS }).catch(() => []),
      hasHostAccess(message.pageUrl),
    ]).then(([settings, scripts, permitted]) => sendResponse({
      permitted,
      allowed: permitted && shouldScanUrl(message.pageUrl, settings),
      registeredScriptIds: scripts.map((script) => script.id),
    }));
    return true;
  }
  if (message.type === "SS_OPEN_DASHBOARD") {
    chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
    sendResponse({ ok: true });
    return false;
  }
  return false;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  tabFindingIds.delete(tabId);
  tabIngressBudgets.delete(tabId);
});
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading") {
    tabFindingIds.delete(tabId);
    updateBadge(tabId);
    const pageUrl = changeInfo.url || tab?.url;
    if (pageUrl) injectScanner(tabId, pageUrl);
  }
});
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "ss-retention") enforceRetention().catch(() => {});
});
chrome.runtime.onInstalled.addListener(() => {
  scheduleRetention();
  (async () => {
    await hardenStorageAccess();
    await enforceRetention();
    const settings = await getSettings();
    await revokeUnusedHostPermissions(settings);
    await syncContentScripts(settings);
  })().catch(() => {});
});
chrome.runtime.onStartup.addListener(() => {
  scheduleRetention();
  (async () => {
    await hardenStorageAccess();
    await enforceRetention();
    const settings = await getSettings();
    await revokeUnusedHostPermissions(settings);
    await syncContentScripts(settings);
  })().catch(() => {});
});

// Restrict storage immediately on every service-worker start when supported.
hardenStorageAccess().catch(() => {});
