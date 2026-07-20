let currentSiteAllowed = false;
let currentScannerActive = false;
let scopeContext = null;
let currentScopeInfo = null;

const COMMON_COUNTRY_SUFFIX_LABELS = new Set(["ac", "co", "com", "edu", "gov", "net", "org"]);
const KNOWN_MULTI_TENANT_PARENTS = new Set([
  "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net", "cloudfunctions.net",
  "firebaseapp.com", "fly.dev", "github.io", "herokuapp.com", "myshopify.com", "netlify.app",
  "onrender.com", "pages.dev", "pantheonsite.io", "render.com", "run.app", "s3.amazonaws.com",
  "surge.sh", "vercel.app", "web.app", "workers.dev", "wordpress.com", "zendesk.com",
]);

function immediateParentDomain(hostname) {
  const host = String(hostname || "").toLowerCase();
  if (!host || host === "localhost" || /^\d+(?:\.\d+){3}$/.test(host) || host.includes(":")) return null;
  const labels = host.split(".");
  if (labels.length < 3) return null;
  const parent = labels.slice(1).join(".");
  const parentLabels = parent.split(".");
  if (parentLabels.length === 2 && parentLabels[1].length === 2 && COMMON_COUNTRY_SUFFIX_LABELS.has(parentLabels[0])) return null;
  if (KNOWN_MULTI_TENANT_PARENTS.has(parent)) return null;
  return parent;
}

function appendText(parent, tag, className, value) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.textContent = String(value ?? "");
  parent.appendChild(element);
  return element;
}

function setScopeStatus(message) {
  document.getElementById("scopeStatus").textContent = message || "";
}

function setScopeChip(label, state = "") {
  const chip = document.getElementById("scopeChip");
  chip.textContent = label;
  chip.className = `status-chip${state ? ` ${state}` : ""}`;
}

function configureScopePrompt(context, info) {
  const prompt = document.getElementById("scopePrompt");
  if (!info?.supported || info.allowed || !context?.origin) { prompt.hidden = true; return; }
  const url = new URL(context.tab.url);
  scopeContext = { ...context, url };
  prompt.hidden = false;
  document.getElementById("exactScopeBtn").textContent = `Scan only ${url.hostname}`;
  document.getElementById("exactScopeBtn").dataset.rule = url.hostname;
  const parent = immediateParentDomain(url.hostname);
  const parentButton = document.getElementById("parentScopeBtn");
  parentButton.hidden = !parent;
  if (parent) {
    parentButton.textContent = `Scan ${parent} and all subdomains`;
    parentButton.dataset.rule = `*.${parent}`;
  }
  setScopeStatus("");
}

async function removeScope(rule) {
  const affectsSubdomains = rule.startsWith("*.");
  const warning = affectsSubdomains ? " This also removes coverage for its subdomains." : "";
  if (!confirm(`Remove ${rule} from SecretsHunter scan scope?${warning}`)) return;
  const response = await chrome.runtime.sendMessage({ type: "SS_REMOVE_SCOPE", rule });
  if (!response?.ok) {
    setScopeStatus("The selected scope could not be removed.");
    return;
  }
  await load();
}

function renderScope(context, info) {
  currentScopeInfo = info;
  const host = info?.host || "Browser page";
  document.getElementById("currentHost").textContent = host;
  const coverage = document.getElementById("scopeCoverage");
  const rules = document.getElementById("activeScopes");
  rules.replaceChildren();

  if (!info?.supported) {
    setScopeChip("Unavailable", "warning");
    coverage.textContent = "Browser-internal and extension pages cannot be scanned.";
  } else if (info.denied) {
    setScopeChip("Blocked", "blocked");
    coverage.textContent = "This host is on the Never scan list. Remove it from Settings to enable scanning.";
  } else if (info.allowed) {
    setScopeChip(currentScannerActive ? "Scanning" : "In scope", "active");
    if (info.scanMode === "all") {
      coverage.textContent = "Covered by All visited websites mode. Manage this global choice in Settings.";
    } else {
      coverage.textContent = currentScannerActive ? "Scanner active for the current tab." : "Host is covered. Use Scan now or reload the page to activate scanning.";
      for (const rule of info.matchingRules || []) {
        const row = document.createElement("div");
        row.className = "scope-row";
        appendText(row, "code", "", rule);
        const remove = appendText(row, "button", "", "Remove");
        remove.setAttribute("aria-label", `Remove ${rule} from scan scope`);
        remove.addEventListener("click", () => removeScope(rule));
        rules.appendChild(row);
      }
    }
  } else if ((info.matchingRules || []).length && !info.permitted) {
    setScopeChip("Permission needed", "warning");
    coverage.textContent = "The host is configured, but browser host access is missing. Choose the scope below to grant it again.";
  } else {
    setScopeChip("Not added", "warning");
    coverage.textContent = "Choose whether to scan only this host or its displayed parent domain and subdomains.";
  }
  configureScopePrompt(context, info);
}

async function grantScope(rule) {
  if (!scopeContext || !rule) return;
  setScopeStatus("Waiting for browser permission…");
  const originPattern = `${scopeContext.url.protocol}//${rule}/*`;
  try {
    const granted = await chrome.permissions.request({ origins: [originPattern] });
    if (!granted) { setScopeStatus("Permission was not granted."); return; }
    const response = await chrome.runtime.sendMessage({
      type: "SS_ADD_SCOPE",
      rule,
      pageUrl: scopeContext.tab.url,
      tabId: scopeContext.tab.id,
    });
    if (!response?.ok) {
      setScopeStatus(response?.reason === "deny_list_conflict" ? "This host is blocked by your Never scan list." : "The scope could not be activated.");
      return;
    }
    await load();
  } catch {
    setScopeStatus("The browser could not grant this scope.");
  }
}

function renderEmpty(list) {
  const empty = document.createElement("div");
  empty.className = "empty";
  const primary = !currentSiteAllowed
    ? "This site is not currently being scanned."
    : currentScannerActive ? "No potential secrets found on this page yet." : "This site is in scope, but the scanner is not active yet.";
  const secondary = !currentSiteAllowed
    ? "Use the current-site controls above to add it."
    : currentScannerActive ? "SecretsHunter is watching page content and eligible network responses." : "Select Scan now or reload the page.";
  appendText(empty, "div", "", primary);
  appendText(empty, "div", "", secondary);
  list.appendChild(empty);
}

function render(findings) {
  const list = document.getElementById("list");
  document.getElementById("count").textContent = String(findings.length);
  list.replaceChildren();
  if (!findings.length) { renderEmpty(list); return; }

  for (const finding of [...findings].sort((a, b) => b.confidence - a.confidence)) {
    const confidence = Math.max(0, Math.min(100, Number(finding.confidence) || 0));
    const latestSource = finding.sources?.at(-1) || "unknown";
    const card = document.createElement("div");
    card.className = "finding";
    appendText(card, "div", "provider", finding.providerName);
    const secret = appendText(card, "div", "masked", finding.masked);

    const progress = document.createElement("progress");
    progress.className = `confidence${confidence >= 75 ? " high" : confidence >= 50 ? " medium" : ""}`;
    progress.max = 100;
    progress.value = confidence;
    progress.setAttribute("aria-label", `${confidence}% confidence`);
    card.appendChild(progress);
    appendText(card, "div", "meta", `Confidence ${confidence}% · Seen ${Number(finding.occurrenceCount) || 1} time(s)\n${latestSource}`);

    const actions = document.createElement("div");
    actions.className = "finding-actions";
    const reveal = appendText(actions, "button", "", "Reveal key");
    let revealed = false;
    reveal.addEventListener("click", async () => {
      if (revealed) {
        secret.textContent = finding.masked;
        reveal.textContent = "Reveal key";
        revealed = false;
        return;
      }
      reveal.disabled = true;
      const response = await chrome.runtime.sendMessage({ type: "SS_REVEAL_FINDING", id: finding.id }).catch(() => null);
      if (response?.ok && typeof response.raw === "string") {
        secret.textContent = response.raw;
        reveal.textContent = "Hide key";
        revealed = true;
      } else {
        secret.textContent = "Complete value unavailable — rescan this page.";
      }
      reveal.disabled = false;
    });
    card.appendChild(actions);
    list.appendChild(card);
  }
}

async function activeTabContext() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return null;
  try { return { tab, origin: new URL(tab.url).origin }; } catch { return { tab, origin: null }; }
}

async function load() {
  const context = await activeTabContext();
  if (!context) return;
  const initialScope = await chrome.runtime.sendMessage({ type: "SS_GET_SCOPE_CONTEXT", pageUrl: context.tab.url });
  currentSiteAllowed = Boolean(initialScope?.allowed);
  currentScannerActive = false;
  if (currentSiteAllowed) {
    const activation = await chrome.runtime.sendMessage({ type: "SS_ENSURE_SCANNER", tabId: context.tab.id, pageUrl: context.tab.url });
    currentScannerActive = Boolean(activation?.ok);
  }
  const scope = await chrome.runtime.sendMessage({ type: "SS_GET_SCOPE_CONTEXT", pageUrl: context.tab.url });
  currentSiteAllowed = Boolean(scope?.allowed);
  renderScope(context, scope);
  const response = await chrome.runtime.sendMessage({ type: "SS_GET_TAB_FINDINGS", tabId: context.tab.id, origin: context.origin });
  render(response?.findings || []);
}

document.getElementById("exportBtn").addEventListener("click", async () => {
  const context = await activeTabContext();
  if (!context) return;
  const response = await chrome.runtime.sendMessage({ type: "SS_GET_TAB_FINDINGS", tabId: context.tab.id, origin: context.origin });
  const findings = (response?.findings || []).map(({ raw, rawAvailable, ...finding }) => finding);
  const blob = new Blob([JSON.stringify({
    schemaVersion: 1,
    exportedAt: new Date().toISOString(),
    notice: "Candidate matches are not confirmed vulnerabilities. Complete values are never exported.",
    findings,
  }, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  chrome.downloads.download({ url, filename: `secrets-hunter-findings-${Date.now()}.json`, saveAs: true }, () => URL.revokeObjectURL(url));
});

document.getElementById("clearBtn").addEventListener("click", async () => {
  const context = await activeTabContext();
  if (!context?.origin || !confirm(`Delete locally stored findings for ${context.origin}?`)) return;
  await chrome.runtime.sendMessage({ type: "SS_CLEAR_TAB", tabId: context.tab.id, origin: context.origin });
  await load();
});

document.getElementById("optionsBtn").addEventListener("click", () => chrome.runtime.openOptionsPage());
document.getElementById("dashboardBtn").addEventListener("click", () => chrome.runtime.sendMessage({ type: "SS_OPEN_DASHBOARD" }));
document.getElementById("scanBtn").addEventListener("click", async () => {
  const context = await activeTabContext();
  if (!context) return;
  await chrome.runtime.sendMessage({ type: "SS_ENSURE_SCANNER", tabId: context.tab.id, pageUrl: context.tab.url });
  setTimeout(load, 1000);
});
document.getElementById("exactScopeBtn").addEventListener("click", (event) => grantScope(event.currentTarget.dataset.rule));
document.getElementById("parentScopeBtn").addEventListener("click", (event) => grantScope(event.currentTarget.dataset.rule));
document.getElementById("dismissScopeBtn").addEventListener("click", () => { document.getElementById("scopePrompt").hidden = true; });

load().catch(() => {
  document.getElementById("currentHost").textContent = "Unable to read current tab";
  setScopeChip("Unavailable", "blocked");
});
