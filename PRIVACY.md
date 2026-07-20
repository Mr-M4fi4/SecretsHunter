# Privacy notice

## Data processed

For user-authorized hosts, SecretsHunter locally examines bounded page text, script text, and eligible fetch/XHR response text for credential-like patterns.

Complete matches are kept only in bounded, protected `chrome.storage.session` memory so trusted extension pages can reveal one selected finding. They are not written to durable local storage, exported, transmitted to a developer-controlled service, or sent to credential providers.

## Data stored locally

- SHA-256 finding fingerprint
- provider/category label
- masked search handle
- confidence score and review status
- sanitized origin and source URL without credentials, query, or fragment
- first/last seen timestamps and occurrence count
- notification timestamp

Masked local findings use `chrome.storage.local`, not synchronized storage. Retention defaults to 90 days and can be changed by the user. Complete values use `chrome.storage.session` and are cleared when the browser restarts or the extension is reloaded, updated, or disabled. Users can delete individual findings, clear a site's findings, clear all findings, clear extension data, or uninstall the extension.

## Network and telemetry

SecretsHunter has no analytics, advertising, telemetry, cloud synchronization, remote rules, remote code, or developer backend. It does not automatically validate credentials.

The content script may fetch same-origin JavaScript assets already referenced by an authorized page using omitted credentials. Those requests go directly to the target origin, reject redirects, and are subject to the site's/browser's normal controls.

## Browser and operating-system surfaces

Browser/OS notification history may retain the provider label, masked handle, confidence, and origin. JSON exports are written only after a user action and always exclude complete values. A complete value explicitly revealed in the dashboard can be exposed to screen capture or malicious software with access to the browser session. Users are responsible for protecting their browser profile and exported files.

## Permissions

Website access is optional. The user grants specific hosts or broad All-sites access at runtime. Removed scope origins are revoked. Required API permissions support local storage, dynamic script registration, the active popup tab, notifications, user-triggered downloads, and retention alarms.

## Limited use

Website content and browsing activity are processed only to provide the user-facing secret-candidate detection and findings-workspace features described here. They are not used for advertising, profiling, credit decisions, sale, or unrelated purposes and are not transferred to the developer or third parties.
