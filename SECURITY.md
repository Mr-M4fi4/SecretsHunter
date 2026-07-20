# Security policy and threat model

## Security objective

SecretsHunter should help an authorized researcher find credential candidates without creating a second credential leak, granting unnecessary browser privilege, executing page-controlled code in an extension context, or turning untrusted page data into persistent denial of service.

This project does not claim to be vulnerability-free. Security is maintained through least privilege, bounded processing, local-only data handling, review, and rapid remediation.

## Trust boundaries

1. **Web page and MAIN world: untrusted.** DOM content, attributes, URLs, scripts, fetch/XHR bodies, and `window.postMessage` events may be malicious.
2. **Isolated content script: partially trusted.** It may read only a user-granted host. It has no direct access to extension storage.
3. **Service worker and extension pages: trusted.** Messages are accepted by role, validated, bounded, and rendered with text APIs.
4. **Browser profile and OS: outside the vault boundary.** A compromised browser profile, malicious local software, screen capture, or notification-history access can expose masked metadata.

## Implemented controls

- Optional host permissions and dynamic scanner registration.
- One-click popup scoping requires an explicit user action and shows the processing disclosure before requesting the exact selected host pattern.
- Allowlist-first scope with deny-list precedence.
- No externally connectable messaging or web-accessible resources.
- Deny-by-default extension-page CSP with no inline code/styles; no remote code, `eval`, `new Function`, or `document.write`.
- No HTML-string injection in extension JavaScript.
- Trusted-context-only `storage.local` access where supported.
- Complete credentials are never written to durable storage or exported; legacy plaintext fields are purged.
- Complete-value retention uses protected session storage, trusted extension-page message checks, per-finding reveal, bounded entries, and browser-managed session erasure.
- Exact extension sender identity, extension-origin role checks, and real tab/claimed-origin verification for privileged actions.
- Strict provider/status/domain schemas and length limits.
- Top-frame-only activation plus response, DOM, inline/external script, mutation, background-ingress, notification, regex, finding-count, storage, and evidence-count limits.
- Same-origin script rescans omit credentials, reject redirects, and re-check the final response origin.
- Unsafe public-suffix and known multi-tenant wildcard scopes are rejected.
- Sanitized source URLs and masked OS notifications.
- No automatic provider API calls or secret validation.

## Important residual risks

- On an authorized page, MAIN-world hooks necessarily share a process and JavaScript environment with hostile application code. The page can interfere with or spoof observed response text. This can cause missed findings or false candidates, but independent content/background budgets and sender-role checks prevent it from granting extension privileges.
- SHA-256 fingerprints are intended for deduplication, not password hashing. Provider credentials normally have high entropy; low-entropy candidate values could be guessed by someone who already controls the browser profile.
- Credential validation is intentionally absent. Adding it requires a separate design review, explicit request preview, rate limiting, and provider-specific non-destructive methods.
- Broad **All sites** mode remains available only through an explicit runtime permission prompt. Scoped mode is recommended.

## Vulnerability reporting

Before publication, enable private vulnerability reporting on the source repository and publish a supported contact method. Reports should include affected version, reproduction steps, impact, and whether a malicious page, extension page, or local attacker is required.

Do not include real third-party credentials in public issues, screenshots, fixtures, or test cases.

## Release checklist

- Run all automated tests.
- Load the packed candidate in a clean Chrome profile.
- Confirm installation requests no website access.
- Confirm saving an exact scope requests only that host.
- Confirm removing a scope revokes it and unregisters scanners.
- Test hostile DOM strings, oversized bodies, mutation storms, invalid messages, and storage quota errors.
- Inspect the packed archive for unexpected files, source maps, secrets, and remote code.
- Review Chrome Web Store privacy disclosures and permission justifications.
- Repeat manual tests on every browser/store being targeted.
