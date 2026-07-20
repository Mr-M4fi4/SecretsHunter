const COMMON_COUNTRY_SUFFIX_LABELS = new Set(["ac", "co", "com", "edu", "gov", "net", "org"]);
const KNOWN_MULTI_TENANT_PARENTS = new Set([
  "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net", "cloudfunctions.net",
  "firebaseapp.com", "fly.dev", "github.io", "herokuapp.com", "myshopify.com", "netlify.app",
  "onrender.com", "pages.dev", "pantheonsite.io", "render.com", "run.app", "s3.amazonaws.com",
  "surge.sh", "vercel.app", "web.app", "workers.dev", "wordpress.com", "zendesk.com",
]);

function normalizeRule(value, allowWildcard = true) {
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

function parseRules(elementId, allowWildcard) {
  const values = document.getElementById(elementId).value.split("\n").map((value) => value.trim()).filter(Boolean);
  if (values.length > 200) throw new Error("A maximum of 200 domain rules is supported.");
  const normalized = values.map((value) => normalizeRule(value, allowWildcard));
  if (normalized.some((value) => !value)) throw new Error(`One or more entries in ${elementId === "allowList" ? "Allowed domains" : "Never scan"} are invalid.`);
  return Array.from(new Set(normalized));
}

function requiredOrigins(settings) {
  if (!settings.enabled) return [];
  if (settings.scanMode === "all") return ["http://*/*", "https://*/*"];
  return settings.allowListDomains.flatMap((rule) => {
    const host = rule.startsWith("*.") ? `*.${rule.slice(2)}` : rule;
    return [`http://${host}/*`, `https://${host}/*`];
  });
}

function showStatus(message, isError = false) {
  const status = document.getElementById("savedMsg");
  status.textContent = message;
  status.classList.add("visible");
  status.classList.toggle("error", isError);
}

async function load() {
  const response = await chrome.runtime.sendMessage({ type: "SS_GET_SETTINGS" });
  const settings = response.settings;
  document.getElementById("enabled").checked = settings.enabled;
  document.getElementById("notify").checked = settings.notifyOnHighConfidence;
  document.getElementById("threshold").value = settings.highConfidenceThreshold;
  document.getElementById("notificationMode").value = settings.notificationMode || "once";
  document.getElementById("retentionDays").value = settings.retentionDays ?? 90;
  document.getElementById("scanMode").value = settings.scanMode || "allowlist";
  document.getElementById("allowList").value = (settings.allowListDomains || []).join("\n");
  document.getElementById("denyList").value = (settings.denyListDomains || []).join("\n");
}

document.getElementById("saveBtn").addEventListener("click", async () => {
  const button = document.getElementById("saveBtn");
  button.disabled = true;
  showStatus("Checking permissions…");
  try {
    if (document.getElementById("enabled").checked && !document.getElementById("dataConsent").checked) {
      throw new Error("Confirm the local-processing disclosure before enabling website access.");
    }
    const settings = {
      enabled: document.getElementById("enabled").checked,
      notifyOnHighConfidence: document.getElementById("notify").checked,
      highConfidenceThreshold: Number(document.getElementById("threshold").value),
      notificationMode: document.getElementById("notificationMode").value,
      retentionDays: Number(document.getElementById("retentionDays").value),
      scanMode: document.getElementById("scanMode").value,
      allowListDomains: parseRules("allowList", true),
      denyListDomains: parseRules("denyList", false),
    };

    const desired = Array.from(new Set(requiredOrigins(settings)));
    const current = await chrome.permissions.getAll();
    const currentWebOrigins = (current.origins || []).filter((origin) => /^https?:\/\//.test(origin));
    const stale = currentWebOrigins.filter((origin) => !desired.includes(origin));

    if (desired.length) {
      const granted = await chrome.permissions.request({ origins: desired });
      if (!granted) throw new Error("Host access was not granted. No new scope was activated.");
    }
    // Revoke stale access only after replacement permissions are granted so a
    // denied prompt cannot silently break the previously saved scope.
    if (stale.length) await chrome.permissions.remove({ origins: stale });

    const response = await chrome.runtime.sendMessage({ type: "SS_SET_SETTINGS", settings });
    if (!response?.ok) throw new Error("Settings could not be saved.");
    showStatus("Saved. Reload already-open target pages.");
  } catch (error) {
    showStatus(error.message || "Settings could not be saved.", true);
  } finally {
    button.disabled = false;
  }
});

load().catch(() => showStatus("Settings could not be loaded.", true));
