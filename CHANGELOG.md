# Changelog

All notable changes to CrimsonFingerprint will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.

### Fixed

- The results of a "Save as" copy do not show when you open the original again.

## [0.4.2] - 2026-12-31

### Changed

- The add-on display name now reads "Crimson Fingerprint" (a space after "Crimson") everywhere it is shown: menus, tabs, dialogs, help and the options title.

### Changed

- Plugin ID changed from `60600` to `60800` so it does not clash with CrimsonRules' passive web shell rule.

### Fixed

- The options page and the quick start text show no HTML source. Long text wraps.
- The privacy note shows the folder path again. HTML hid the `<zap home>` and `<id>` parts.
- The Tools menu items no longer log a `MissingResourceException`, and they show the correct text.
- STRIP removes a meta CSP that has an unknown character reference. RELAX reads `&Tab;` and `&NewLine;`.
- **Diagnostics** reports a meta CSP that stays unchanged.
- Documents in `<object>` and `<embed>` elements get the probe.
- The meta CSP change reads `<!--!>` comments and `<!--` inside scripts as a browser does.
- A page with many `<meta` tags that do not end can no longer stall the proxy.
- The meta CSP change decodes character references first, so it no longer cuts values apart.
- The meta CSP change edits real meta tags only. It no longer changes scripts, comments, templates or `srcdoc` values.
- RELAX reduces each CSP policy separately, so framing protection stays as strict as before.
- **Diagnostics** reports a CSP `sandbox` that can block the probe.
- Frames get the probe again. **Diagnostics** reports pages skipped because they are not documents.
- Pages without `Sec-Fetch-Dest` that start with `<head>`, `<body>` or a long comment get the probe.
- Two session state saves can no longer run at the same time.
- A report with unfinished checks no longer removes the earlier checks.

## [0.4.1] - 2026-12-30

### Fixed

- A page with many unclosed tags can no longer stall the passive scan. One slow pattern is also stopped.
- A page cannot grow the store without limit. Unknown technique ids are dropped, reports per token are limited, and pages, hosts and stored size have limits.
- Reports over 64 KiB are no longer lost.
- The probe is injected only into documents, not into HTML that scripts fetch.
- Runtime alerts show that the page reported them and have Low confidence.
- Page data is not rendered as HTML in tables, tooltips or the Markdown report. CSV cells cannot be formulas.
- Common words and file names are no longer reported as vendors.
- Page activity during the integrity checks is recorded. The probe frame is not listed as a page change.
- Session state is saved on a session change and during steady traffic. "Persist session" keeps open probes.
- Readers get copies of store records. The add-on can be unloaded.
- Counts are not doubled by follow-up reports. A new page load replaces old checks.
- RELAX keeps framing and sandbox rules of the Content Security Policy.

## [0.4.0-beta] - 2026-12-30

### Added

- Main ZAP toolbar toggle for probe injection with on/off tooltip and right-click panel/options menu.
- One-click **Probe all HTML responses** shortcut in the quick-start banner for first-run targets without a ZAP context/scope.
- Rate-limited diagnostics events for pages skipped because they are out of scope or excluded, with plain-language reasons.
- Empty-state guidance for Technologies and Techniques tabs; tooltips on main/detail tabs; plain-language intro labels on each Options tab; exclude-pattern example.
- Baseline-diff change status notification when a new report arrives for a baselined page.
- Easier first run: automatic selection of the first arriving page report; contextual per-tab filters; successful exports/copies report via status bar instead of modal dialogs.
- `docs/EASE_OF_USE.md` workflow review.

### Changed

- Pages filter moved into the Pages tab so every tab has its own contextual filter.
- Version bumped to 0.4.0.

## [0.3.0-beta] - 2026-12-30

### Added

- UI/usability overhaul: quick-start banner, automatic first-report selection, bottom status bar with transient action messages and last-report time, detail action bar (Set/Update baseline, Clear baseline, Remove page, Copy tab), Export popup menu (JSON/Markdown/CSV), Options and Help toolbar buttons, keyboard shortcuts (`Ctrl+F`, `Esc`, `F5`), tooltips and right-click copy/actions menus.
- Integrity checks detail pane showing catalog description, finding detail/evidence, solution and references; tab titles with counts and baseline-diff change indicator.
- Structured Changes view with sortable Cookies & storage, DOM additions and Outbound requests tables.
- Localized/filterable Diagnostics tab with readable event names.
- Options dialog split into Passive scanning / Runtime probe / Alerts & privacy tabs with persistent Reset footer, delay validation, inline catalog warning status, Reload catalog using the typed path, and extra tooltips.
- `docs/UI_REVIEW.md` UI/usability review.

### Changed

- Clear all now confirms before deleting session data; success toasts replace blocking export dialogs.
- Severity colours adapt to light/dark table backgrounds; status text uses localized short scope/CSP labels.
- Version bumped to 0.3.0.

## [0.2.0-beta] - 2026-12-30

### Fixed

- Fixed `ClassCastException` in the Integrity checks table renderer (replaced the lambda cast with a theme-aware `DefaultTableCellRenderer` subclass) and added headless Swing UI tests.
- Reports now merge checks across follow-ups/reloads instead of clearing earlier evidence; up to 10 run-history snapshots per page are retained, with baseline/diff support (panel tab, API `setBaseline`/`clearBaseline`/`diff`/`history`, Markdown/JSON export).
- Server-observed header checks now override probe-supplied check ids; unknown check ids are ignored and report strings/arrays/counts are bounded; probe token is stripped before storage.
- Probe instrumentation no longer mutates native functions with `__cfWrapped`; it uses closure `WeakSet`s, wraps `sendBeacon` on `Navigator.prototype` with a native-preserving Proxy, samples stack capture instead of doing it on every call, uses a per-token non-enumerable guard and removes dead code.
- Probe/report detection added for Proxy-wrapped `navigator.plugins`/`mimeTypes`/`webdriver`, screen available area and `devicePixelRatio` in clean-iframe realm checks; version-vector checks now require native features.
- Header/cookie-only passive detections are now stored in the Technologies/Techniques views.
- The reserved proxy path is only intercepted while probe injection is enabled.
- Default probe scope is now `IN_SCOPE` (safer for normal browsing).
- Runtime technique alerts are limited to high-signal techniques; software/VM renderer checks are INFO and no longer alert by default.
- Passive scanning masks visible HTML prose before vendor matching, uses mandatory-literal prefilters and a soft per-body scan budget.
- Store notifications run outside the store monitor; probe report + runtime technique updates are atomic; technique counts are capped.
- Stored reports redact query values in captured request URLs by default (configurable) and bound report field sizes; session files are smaller and safer.
- Missing ZAP API message keys added; raw `/OTHER/crimsonfingerprint/report/` and `/OTHER/crimsonfingerprint/markdown/` endpoints added; `pendingProbes` now counts tokens still awaiting a report, with `activeTokens`/`completedTokens`/`lastReportAt` added.
- Added Diagnostics tab/log (injection, skips, report receipt/rejection, catalog warnings), localized panel table headers/buttons, friendly option labels, catalog validation/warnings in Options, overwrite confirmation/extension handling/remembered export directory for JSON/Markdown export, and JavaHelp documentation.
- Added `.gitignore`, `LICENSE`, portability env overrides for browser paths, and troubleshooting documentation.

### Added

- New `redactQueryValues` option/API setting.
- New `removePage` API action; `diff` and `history` API views.
- Additional unit/UI tests: report sanitizer, diff, panel rendering/options round-trip, token awaiting state, HTML text masking, catalog literal hints, atomic report merge/history/baseline.

## [0.1.0-beta] - 2026-12-30

### Added

- Passive scan rule (`60600`) that detects 21 fingerprinting technique families and 37 known fingerprinting, bot-management, fraud and identity vendors in HTML/JavaScript bodies, script URLs/globals, cookies and headers, and flags high-entropy Client Hints requests.
- Data-driven detection catalog (`fingerprint-catalog.json`) for techniques, vendors and integrity checks, with optional user override file and runtime reload.
- In-browser runtime probe injected into HTML responses before page scripts via a same-origin proxy-intercepted script, with per-page random token validation.
- Fingerprinting runtime instrumentation for canvas/OffscreenCanvas, WebGL/WebGL2, WebGPU, audio, fonts, navigator/screen/navigator-hardware getters, media devices, WebRTC, permissions, Client Hints, battery, storage, speech, keyboard, media capabilities, timezone APIs, cookies and storage.
- Page-change observation: cookies set by script, storage keys written, IndexedDB names, DOM element additions (hidden/visible canvases, iframes, scripts, images, forms), and outbound fetch/XHR/sendBeacon/image/WebSocket requests with sizes and form field names/terms.
- 36 integrity and anti-detect checks covering automation markers, native-function/Proxy-getter tampering, clean-iframe `prototype_lie`/`iframe_mismatch`, Web Worker mismatches, canvas stability/noise/realm mismatch, WebGL readPixels noise and renderer consistency, software/VM GPU detection, GPU vs platform/WebGPU contradictions, UA vs Client Hints, platform/vendor mismatch, engine/version vectors, timezone consistency, permissions/plugins consistency, impossible hardware/geometry, CSS media-query mismatch, fonts vs platform, codec API inconsistency, plus HTTP-header vs JavaScript mismatches for UA, Client Hints platform, Accept-Language and mobile flag.
- ZAP work panel with Page reports (Summary, Integrity checks, Changes, Environment, Raw), Technologies and Techniques tabs, filtering, clear/refresh, JSON and Markdown export.
- Deduplicated ZAP alerts for vendors, passive API usage, high-entropy Client Hints, runtime integrity checks (by severity) and runtime fingerprinting API usage.
- ZAP API (`/JSON/crimsonfingerprint/...`) with `status`, `reports`, `report`, `technologies`, `techniques`, `catalog`, `config` views and `setEnabled`, `setPassiveEnabled`, `setOption`, `clear`, `reloadCatalog` actions.
- Options panel with passive scanning, probe injection scope, CSP mode (`RELAX`/`STRIP`/`LEAVE`), settle/follow-up delays, network/artifact capture, integrity checks, exclusion regexes, alert severity threshold and storage limits.
- Per-session persistence of reports and host technologies.
- Unit tests, real-browser probe self-test, and ZAP end-to-end integration test.
- Documentation: README, research notes (`docs/RESEARCH.md`) and demo page.
