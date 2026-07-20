<p align="center">
  <img src="icons/icon128.png" width="96" height="96" alt="SecretsHunter icon">
</p>

<h1 align="center">SecretsHunter</h1>

<p align="center">Local-first browser reconnaissance for finding exposed secret candidates in authorized web applications.</p>

<p align="center">
  <a href="https://addons.mozilla.org/en-US/firefox/addon/secretshunter/"><img src="https://img.shields.io/badge/Firefox-Install%20from%20AMO-FF7139?logo=firefoxbrowser&logoColor=white" alt="Install SecretsHunter for Firefox"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
  <a href="https://github.com/Mr-M4fi4/SecretsHunter/releases/tag/v1.0.1"><img src="https://img.shields.io/badge/release-v1.0.1-2ea44f" alt="SecretsHunter v1.0.1"></a>
</p>

SecretsHunter is a local-first Manifest V3 browser extension for finding candidate API keys, access tokens, credentials, and private-key material in authorized web applications and JavaScript assets.

A match is a **candidate**, not proof that a credential is valid or that a vulnerability exists. SecretsHunter never automatically uses, validates, or reports a credential.

## Installation

### Firefox

Install the approved add-on directly from Mozilla Add-ons:

[Install SecretsHunter for Firefox](https://addons.mozilla.org/en-US/firefox/addon/secretshunter/)

Firefox 142 or newer is required for the current Firefox package.

### Chrome, Edge, and Brave

Chrome Web Store publication is pending, but you can use SecretsHunter immediately as an unpacked extension:

1. Open the browser's extension management page, such as `chrome://extensions`.
2. Enable **Developer mode**.
3. Select **Load unpacked**.
4. Choose the repository root containing `manifest.json`.
5. Open SecretsHunter Settings and configure an authorized scope.
6. Open an authorized target and reload the page after saving the scope.

Chrome 102 or newer is required. Edge and Brave use the Chromium extension platform, but each browser should be tested separately before distribution.

## First-time setup and scope

SecretsHunter uses scoped mode by default. It does not receive permanent website access during installation.

1. Open the toolbar popup on an authorized website.
2. Choose the exact host or the root domain with its subdomains.
3. Approve the requested host permission.
4. Reload already-open pages after changing scope.

Scope examples:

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

The deny list always takes precedence. Do not add assets outside the applicable security program's written scope.

## Using the extension

SecretsHunter scans page content, inline scripts, same-origin JavaScript bundles, direct JavaScript/JSON resources, and bounded text/JSON/JavaScript fetch/XHR responses.

### Firefox users

After installing from AMO:

1. Pin SecretsHunter to the Firefox toolbar if desired.
2. Open an authorized target page and select the domain scope from the popup.
3. Approve the requested host permission and reload the page.
4. Use **Scan now** for an immediate scan or continue browsing to observe eligible resources.
5. Open **All findings** to review candidates in the dashboard.

The Firefox build is fully local and declares no data collection. It uses the existing AMO add-on identity `secrets-hunter@local`.

### Chrome, Edge, and Brave users

After loading the unpacked extension:

1. Open SecretsHunter Settings or the toolbar popup.
2. Choose **Scoped domains only** and add only authorized hosts.
3. Approve the browser's runtime host-permission prompt.
4. Reload already-open target pages.
5. Use the popup, dashboard, and **Scan now** action as described above.

The popup provides:

- Current host and scope status
- Scan-now action
- New-finding count
- Site export and clear actions
- Link to the full findings dashboard

The dashboard provides:

- Provider, confidence, origin, and source details
- Search and confidence/status filters
- Deduplication of repeated observations
- Masked JSON export
- Per-finding session-only reveal
- Clear-all and individual deletion

Persistent findings contain only a fingerprint, masked search handle, sanitized source URL, timestamps, confidence, and review metadata. Complete values are held only in bounded browser-session memory and disappear when the browser or extension session ends. Complete values are never exported.

## Responsible security research

1. Configure only assets explicitly listed in the program scope.
2. Treat every match as unconfirmed.
3. Use the masked search handle or current-session reveal to locate the candidate.
4. Follow the program's rules for non-destructive validation.
5. Do not make destructive, write, billing, PII, or privilege-changing requests.
6. Report only through the program's authorized channel.

## Optional follow-up validation

SecretsHunter is intentionally discovery-focused. It does not automatically extract, use, or validate discovered values.

For authorized follow-up checks, see [Secrets Validator](https://github.com/Mr-M4fi4/secrets-validator/), which helps researchers validate leaked API keys, JWTs, and tokens from the browser without backend logging.

Only validate credentials and assets that are explicitly authorized by the applicable security program or system owner.

## Privacy and security model

- No telemetry, cloud storage, backend, or remote code
- No automatic provider API calls or validation requests
- Optional host permissions requested only for selected scopes
- Deny-by-default extension-page CSP
- No `eval`, `new Function`, inline scripts, or HTML-string injection
- Top-frame-only scanning
- Bounded scan sizes, regex work, mutation handling, message ingress, notifications, storage, and findings
- Sanitized evidence URLs with query strings, fragments, usernames, and passwords removed
- Masked notifications and exports

Read [PRIVACY.md](PRIVACY.md) for data handling and [SECURITY.md](SECURITY.md) for the threat model, controls, residual risks, and vulnerability-reporting process.

## Development and verification

The repository contains plain JavaScript, HTML, and CSS. It does not use a bundler, minifier, transpiler, or template engine.

Run the tests from the repository root:

```powershell
Get-ChildItem tests -Filter *.test.js | ForEach-Object { node $_.FullName }
```

The Firefox build uses `manifest.firefox.json` as its source manifest and retains the AMO add-on ID `secrets-hunter@local`. For Firefox publication, package the shared runtime files with that manifest renamed to `manifest.json`.

## Repository layout

```text
manifest.json             Chrome/Chromium manifest
manifest.firefox.json     Firefox manifest source
background.js              Service-worker/background logic
content-script.js          Isolated-world scanner
page-hook.js               Bounded MAIN-world response observer
patterns.js                Detection providers and scan engine
popup.*                    Toolbar popup
dashboard.*               Findings dashboard
options.*                 Settings page
tests/                    Security and behavior tests
icons/                    Extension icons
PRIVACY.md                Privacy disclosure
SECURITY.md               Threat model and reporting guidance
LICENSE                   MIT license
```

## Known limitations

- MAIN-world fetch/XHR hooks share a process with the target page and are for observation, not a security boundary.
- Authorized pages can deliberately generate false candidate text; every result requires human review.
- Source maps and cross-origin bundles are not automatically downloaded.
- OS notification history can expose masked metadata to anyone with access to the browser profile.
- No software can guarantee freedom from vulnerabilities. Review the code, permissions, release archive, and target scope before use.

## License

SecretsHunter is released under the [MIT License](LICENSE).
