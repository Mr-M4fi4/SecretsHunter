const STATUS_LABELS = {
  candidate: "Candidate",
  needs_review: "Needs review",
  likely_public_key: "Likely public key",
  validated: "Validated",
  false_positive: "False positive",
  reported: "Reported",
  resolved: "Resolved",
};

let allFindings = [];
let loadError = "";

function formatDate(timestamp) {
  return timestamp ? new Date(timestamp).toLocaleString() : "Unknown";
}

function addText(parent, tag, className, value) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.textContent = value;
  parent.appendChild(element);
  return element;
}

function metaItem(parent, label, value) {
  const wrapper = document.createElement("div");
  addText(wrapper, "span", "", label);
  addText(wrapper, "strong", "", value);
  parent.appendChild(wrapper);
}

function findingCard(finding) {
  const card = document.createElement("article");
  card.className = "finding";

  const top = document.createElement("div");
  top.className = "finding-top";
  const identity = document.createElement("div");
  addText(identity, "div", "provider", finding.providerName || finding.providerId);
  const secretElement = addText(identity, "div", "secret", finding.masked || "Masked value unavailable");
  addText(top, "div", "confidence", `${finding.confidence || 0}% confidence`);
  top.prepend(identity);
  card.appendChild(top);

  const meta = document.createElement("div");
  meta.className = "meta";
  metaItem(meta, "Latest origin", finding.origin || "Unknown");
  metaItem(meta, "First seen", formatDate(finding.firstSeenAt));
  metaItem(meta, "Occurrences", String(finding.occurrenceCount || 1));
  card.appendChild(meta);

  const details = document.createElement("details");
  addText(details, "summary", "", `${(finding.sources || []).length} evidence source(s)`);
  const sources = document.createElement("ul");
  sources.className = "sources";
  for (const source of finding.sources || []) addText(sources, "li", "", source);
  details.appendChild(sources);
  card.appendChild(details);

  const actions = document.createElement("div");
  actions.className = "finding-actions";
  const status = document.createElement("select");
  status.setAttribute("aria-label", `Status for ${finding.providerName}`);
  for (const [value, label] of Object.entries(STATUS_LABELS)) {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    option.selected = value === finding.status;
    status.appendChild(option);
  }
  status.addEventListener("change", () => {
    chrome.runtime.sendMessage({ type: "SS_UPDATE_FINDING", id: finding.id, status: status.value }, loadFindings);
  });
  actions.appendChild(status);

  const reveal = addText(actions, "button", "reveal", "Reveal key");
  reveal.title = finding.rawAvailable ? "Reveal the complete value held for this browser session" : "Rescan the source page to capture a session value";
  let revealed = false;
  reveal.addEventListener("click", async () => {
    if (revealed) {
      secretElement.textContent = finding.masked || "Masked value unavailable";
      reveal.textContent = "Reveal key";
      revealed = false;
      return;
    }
    reveal.disabled = true;
    try {
      const response = await chrome.runtime.sendMessage({ type: "SS_REVEAL_FINDING", id: finding.id });
      if (!response?.ok || typeof response.raw !== "string") throw new Error("Complete value unavailable. Rescan the source page in this browser session.");
      secretElement.textContent = response.raw;
      reveal.textContent = "Hide key";
      revealed = true;
    } catch (error) {
      secretElement.textContent = error.message || "Session value is no longer available.";
    } finally {
      reveal.disabled = false;
    }
  });

  const remove = addText(actions, "button", "delete", "Delete");
  remove.addEventListener("click", () => {
    if (!confirm("Delete this locally stored finding?")) return;
    chrome.runtime.sendMessage({ type: "SS_DELETE_FINDINGS", ids: [finding.id] }, loadFindings);
  });
  card.appendChild(actions);
  return card;
}

function filteredFindings() {
  const query = document.getElementById("searchInput").value.trim().toLowerCase();
  const status = document.getElementById("statusFilter").value;
  const confidence = Number(document.getElementById("confidenceFilter").value);
  return allFindings.filter((finding) => {
    const haystack = [finding.providerName, finding.providerId, finding.masked, finding.origin, ...(finding.origins || []), ...(finding.sources || [])].join(" ").toLowerCase();
    return (!query || haystack.includes(query)) && (!status || finding.status === status) && (finding.confidence || 0) >= confidence;
  });
}

function render() {
  const visible = filteredFindings().sort((a, b) => b.lastSeenAt - a.lastSeenAt);
  const list = document.getElementById("findingList");
  list.replaceChildren(...visible.map(findingCard));
  document.getElementById("emptyState").hidden = visible.length !== 0;
  const resultSummary = document.getElementById("resultSummary");
  resultSummary.textContent = loadError || `Showing ${visible.length} of ${allFindings.length} locally stored findings`;
  resultSummary.classList.toggle("error", Boolean(loadError));

  document.getElementById("totalCount").textContent = String(allFindings.length);
  document.getElementById("newCount").textContent = String(allFindings.filter((finding) => ["candidate", "needs_review"].includes(finding.status)).length);
  document.getElementById("domainCount").textContent = String(new Set(allFindings.flatMap((finding) => finding.origins || [finding.origin])).size);
  document.getElementById("highCount").textContent = String(allFindings.filter((finding) => finding.confidence >= 70).length);
}

async function loadFindings() {
  try {
    const response = await chrome.runtime.sendMessage({ type: "SS_LIST_FINDINGS" });
    if (response?.ok === false) throw new Error(response.error || "The background service could not read extension storage.");
    if (!Array.isArray(response?.findings)) {
      throw new Error("No findings response was received. Reload the extension and reopen this dashboard.");
    }
    allFindings = response.findings;
    loadError = "";
  } catch (error) {
    allFindings = [];
    loadError = `Could not load locally stored findings: ${error.message || "unknown storage error"}`;
  }
  render();
}

function exportMaskedJson() {
  const safeFindings = filteredFindings().map(({ raw, rawAvailable, ...finding }) => finding);
  const payload = {
    schemaVersion: 1,
    exportedAt: new Date().toISOString(),
    notice: "Candidate matches are not confirmed vulnerabilities. Raw values are excluded.",
    findings: safeFindings,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  chrome.downloads.download({ url, filename: `secrets-hunter-masked-${Date.now()}.json`, saveAs: true }, () => URL.revokeObjectURL(url));
}

async function clearAllFindings() {
  if (!allFindings.length) return;
  if (!confirm(`Delete all ${allFindings.length} locally stored findings and their session values? This cannot be undone.`)) return;
  const button = document.getElementById("clearAllBtn");
  button.disabled = true;
  try {
    const response = await chrome.runtime.sendMessage({ type: "SS_CLEAR_ALL_FINDINGS" });
    if (!response?.ok) throw new Error("The findings could not be cleared.");
    await loadFindings();
  } catch (error) {
    loadError = error.message || "The findings could not be cleared.";
    render();
  } finally {
    button.disabled = false;
  }
}

document.getElementById("searchInput").addEventListener("input", render);
document.getElementById("statusFilter").addEventListener("change", render);
document.getElementById("confidenceFilter").addEventListener("change", render);
document.getElementById("refreshBtn").addEventListener("click", loadFindings);
document.getElementById("exportBtn").addEventListener("click", exportMaskedJson);
document.getElementById("clearAllBtn").addEventListener("click", clearAllFindings);
document.getElementById("settingsBtn").addEventListener("click", () => chrome.runtime.openOptionsPage());

loadFindings();
