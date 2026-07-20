<p align="center">
  <img src="https://addons.mozilla.org/user-media/addon_icons/3039/3039824-64.png?modified=832e7c2b" width="96" height="96" alt="SecretsHunter icon">
</p>

<h1 align="center">Secrets Hunter</h1>

<p align="center"><em>Local-first browser reconnaissance for finding exposed secret candidates in authorized web applications.</em></p>

<p align="center">
  <a href="https://addons.mozilla.org/en-US/firefox/addon/secretshunter/"><img src="https://img.shields.io/badge/Firefox-Install%20from%20AMO-FF7139?logo=firefoxbrowser&logoColor=white" alt="Install SecretsHunter for Firefox"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
  <a href="https://github.com/Mr-M4fi4/SecretsHunter/releases/tag/v1.0.1"><img src="https://img.shields.io/badge/release-v1.0.1-2ea44f" alt="SecretsHunter v1.0.1"></a>
</p>

**SecretsHunter** is a local-first Manifest V3 browser extension designed to find candidate API keys, access tokens, credentials, and private-key material in authorized web applications and JavaScript assets. 

<img width="1917" height="927" alt="Screenshot 2026-07-20 144148" src="https://github.com/user-attachments/assets/b4692aa7-79bc-463d-abc5-4130c41d654e" />


---

### 🚀 Installation

## <img src="https://cdn.simpleicons.org/firefox/FF7139" width="24" height="24" align="absmiddle" alt="Firefox"> Firefox

Install the approved add-on directly from Mozilla Add-ons (Requires Firefox 142+):
**[Install SecretsHunter for Firefox](https://addons.mozilla.org/en-US/firefox/addon/secretshunter/)**

## <img src="https://cdn.simpleicons.org/googlechrome/4285F4" width="24" height="24" align="absmiddle" alt="Chrome"> Chrome, Edge, and Brave

Chrome Web Store publication is pending. You can use SecretsHunter immediately as an unpacked extension (Requires Chrome 102+):

1. Open your browser's extension management page (e.g., `chrome://extensions`).
2. Enable **Developer mode**.
3. Select **Load unpacked**.
4. Choose the repository root folder containing `manifest.json`.
5. Open SecretsHunter **Settings** and configure an authorized scope.
6. Open an authorized target and reload the page after saving the scope.

---

## ⚙️ First-Time Setup & Scope

SecretsHunter uses scoped mode by default and does not receive permanent website access during installation.

1. Open the toolbar popup on an authorized website.
2. Choose the exact host or the root domain with its subdomains.
3. Approve the requested host permission.
4. Reload any already-open pages after changing your scope.

### Scope Examples

```text
# Exact host only
api.example.com

# Root domain and all subdomains
*.example.com

# Multiple authorized targets
app.example.com
api.example.com
*.staging.example.com
```
*Note: The deny list always takes precedence. Do not add assets outside the applicable security program's written scope.*

---

## <img src="https://addons.mozilla.org/user-media/addon_icons/3039/3039824-64.png?modified=832e7c2b" width="28" height="28" align="absmiddle" alt="SecretsHunter"> Using the Extension

SecretsHunter scans page content, inline scripts, same-origin JavaScript bundles, direct JavaScript/JSON resources, and bounded text/JSON/JavaScript fetch/XHR responses.

### Basic Workflow
1. Pin SecretsHunter to your browser toolbar.
2. Open an authorized target page and select the domain scope from the popup.
3. Approve the requested host permission and reload the page.
4. Click **Scan now** for an immediate scan, or continue browsing to observe eligible resources passively.
5. Open **All findings** to review candidates in the dashboard.

### Interface Features

| Interface | Features Included |
| :--- | :--- |
| **Toolbar Popup** | Current host & scope status, Scan-now action, New-finding count, Site export & clear actions, Link to dashboard. |
| **Dashboard** | Provider/confidence/origin details, Search & status filters, Deduplication of observations, Masked JSON export, Session-only reveal, Individual or Clear-all deletion. |

> **Data Persistence:** Persistent findings contain only a fingerprint, masked search handle, sanitized source URL, timestamps, confidence, and review metadata. Complete values exist only in bounded browser-session memory and vanish when the session ends. Complete values are never exported.

---

## 🛡️ Responsible Security Research

When using SecretsHunter, always adhere to these rules of engagement:

1. **Strict Scoping:** Configure only assets explicitly listed in the program scope.
2. **Assume Unconfirmed:** Treat every match as a candidate, not a confirmed vulnerability.
3. **Safe Location:** Use the masked search handle or current-session reveal to locate the candidate.
4. **No Destructive Action:** Follow the program's rules for non-destructive validation. Do not make destructive, write, billing, PII, or privilege-changing requests.
5. **Proper Reporting:** Report only through the program's authorized channel.

## 🔍 Optional Follow-Up Validation
SecretsHunter is strictly for discovery. For authorized follow-up checks, see **[Secrets Validator](https://github.com/Mr-M4fi4/secrets-validator/)**, which helps researchers validate leaked API keys, JWTs, and tokens from the browser without backend logging.

---

## 🔒 Privacy & Security Model

SecretsHunter is built with strict isolation and local-only processing:

* **Zero Egress:** No telemetry, cloud storage, backend, or remote code.
* **No Auto-Calls:** No automatic provider API calls or validation requests.
* **Least Privilege:** Optional host permissions requested only for selected scopes.
* **Strict CSP:** Deny-by-default extension-page Content Security Policy.
* **Execution Safety:** No `eval`, `new Function`, inline scripts, or HTML-string injection.
* **Bounded Limits:** Restricted scan sizes, regex work, storage, and findings.
* **Sanitized URLs:** Query strings, fragments, usernames, and passwords are removed from evidence URLs.

For more details, read **[PRIVACY.md](PRIVACY.md)** for data handling and **[SECURITY.md](SECURITY.md)** for the threat model and reporting guidance.

---

## 💻 Development & Repository Layout

The repository uses plain JavaScript, HTML, and CSS without bundlers, minifiers, transpilers, or template engines. 

To run tests from the repository root:
```powershell
Get-ChildItem tests -Filter *.test.js | ForEach-Object { node $_.FullName }
```

### File Structure

| File / Directory | Purpose |
| :--- | :--- |
| `manifest.json` | Chrome/Chromium manifest |
| `manifest.firefox.json` | Firefox manifest source |
| `background.js` | Service-worker and background logic |
| `content-script.js` | Isolated-world scanner |
| `page-hook.js` | Bounded MAIN-world response observer |
| `patterns.js` | Detection providers and scan engine |
| `popup.*` | Toolbar popup UI and logic |
| `dashboard.*` | Findings dashboard UI and logic |
| `options.*` | Settings page UI and logic |
| `tests/` | Security and behavior tests |
| `icons/` | Extension icons |

---

## ⚠️ Known Limitations

* MAIN-world fetch/XHR hooks share a process with the target page and act as observers, not a security boundary.
* Authorized pages can deliberately generate false candidate text; human review is always required.
* Source maps and cross-origin bundles are not automatically downloaded.
* OS notification history can expose masked metadata to anyone with access to the browser profile.
* No software can guarantee absolute freedom from vulnerabilities. Review the code, permissions, and target scope before use.

---

MIT License — built for penetration testers, security researchers, and developers who need local-first browser reconnaissance to hunt down exposed credentials where they shouldn't be.
