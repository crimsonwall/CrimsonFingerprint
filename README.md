# Crimson Fingerprint

**Browser fingerprinting and anti-detect integrity testing for ZAP.**

![Crimson Fingerprint](https://img.shields.io/badge/version-0.4.1--beta-red)
![ZAP](https://img.shields.io/badge/ZAP-2.17.0%2B-blue)
![License](https://img.shields.io/badge/license-Apache%202.0-green)

---

## Overview

Websites and bot-defence vendors no longer identify visitors with a single cookie. They combine canvas and WebGL rendering, audio processing, installed fonts, navigator and screen properties, timezones, media devices, WebRTC, Client Hints and dozens of other signals into a device fingerprint. In response, anti-detect browsers, privacy extensions and automation profiles overwrite the browser APIs that produce those signals.

**Crimson Fingerprint** is a ZAP add-on that automates both sides of that cat-and-mouse game:

1. **What fingerprinting technologies are present?** Passive analysis of HTML, JavaScript responses, cookies and headers identifies fingerprinting APIs and known fingerprinting, bot-management, fraud and identity vendors.
2. **What does the page actually do at runtime?** A small probe injected by ZAP into HTML runs before page scripts, records which fingerprinting APIs are called (with call sites), and reports back through a reserved same-origin proxy endpoint.
3. **What changed as a result of fingerprinting?** The probe records cookies and storage keys written by scripts, hidden canvases/iframes and other DOM elements added, outbound requests/beacons (URLs, sizes, form field names), and — crucially — integrity checks that expose anti-detect spoofing: non-native functions, hidden prototype overrides, canvas/audio/WebGL noise, cross-realm mismatches, impossible hardware, UA/Client Hints contradictions, header vs JavaScript mismatches and more.

Everything is visible in a ZAP work panel, exported to JSON or Markdown for reports, accessible through the ZAP API, and raised as deduplicated ZAP alerts.

---

## Features

### Passive detection (automatic, proxy-speed)

- **21 fingerprinting technique families**: canvas, WebGL, WebGPU, AudioContext, fonts, navigator/hardware, screen, WebRTC, Client Hints, timezone/locale, storage, media devices, speech voices, battery, keyboard layout, permissions, media codecs, performance memory, JavaScript-engine fingerprinting, automation markers and behavioural collection.
- **37 known vendors** including FingerprintJS/Fingerprint, BotD, ClientJS, FingerprintJS2, DataDome, HUMAN/PerimeterX, Akamai Bot Manager, Cloudflare Bot Management/Turnstile, Kasada, Imperva/Incapsula, AWS WAF, ThreatMetrix, BioCatch, Sift, Forter, SEON, Castle, MaxMind, Iovation, Kount, Arkose Labs, hCaptcha, reCAPTCHA, ID5, LiveRamp, The Trade Desk, Adobe Audience Manager, Lotame, NeuroID, Sardine, Feedzai, Riskified, Signifyd, ClearSale, DeviceAtlas, 51Degrees and WURFL.
- Detects signatures in **HTML and JavaScript bodies**, **script URLs/globals**, **Set-Cookie / Cookie names** and **request/response headers**.
- Flags **high-entropy Client Hints requests** (`Accept-CH` / `Critical-CH` asking for model, platform version, architecture, full version list, device memory, DPR, etc.).
- Data-driven catalog (`fingerprint-catalog.json`) with optional user override file — add new vendors, techniques or checks without recompiling.

### In-browser runtime probe

- Injected at the top of HTML documents as a synchronous same-origin script (`/__crimsonfingerprint__/probe.js?t=<token>`), **after ZAP records history and runs passive scanning**, so history, the Sites tree and passive scans keep the original response.
- Runs before page scripts and **instruments fingerprinting APIs** via transparent Proxies: canvas (`toDataURL`, `toBlob`, `getContext`, `getImageData`, `fillText`, `measureText`, OffscreenCanvas), WebGL/WebGL2 (`getParameter`, `getExtension`, `readPixels`), audio (`AudioContext`, `OfflineAudioContext`, `AnalyserNode`, `AudioBuffer`), fonts (`FontFaceSet.check`, `queryLocalFonts`), navigator getters, screen getters, media devices, WebRTC, permissions, Client Hints, battery, storage, speech, keyboard, WebGPU, media capabilities, timezone APIs, cookies and storage access.
- Reports **what actually executed**, how often, and from which script URL/line — not just what libraries are present.

### Integrity and anti-detect checks (36 checks)

Grouped by category:

| Category | Checks |
| --- | --- |
| Automation | `automation_webdriver`, `automation_globals`, `exposed_binding`, `headless_user_agent`, `headless_markers` |
| Tampering | `native_tampering`, `prototype_lie`, `navigator_own_property`, `webdriver_writable`, `plugins_inconsistent`, `canvas_unstable`, `canvas_noise`, `canvas_realm_mismatch`, `webgl_noise`, `audio_noise`, `codec_inconsistent` |
| Inconsistency | `webgl_renderer_mismatch`, `gpu_inconsistent`, `ua_ch_mismatch`, `platform_ua_mismatch`, `engine_mismatch`, `version_vector_mismatch`, `timezone_inconsistent`, `permissions_inconsistent`, `media_query_mismatch`, `touch_platform_mismatch`, `fonts_platform_mismatch`, `worker_mismatch` |
| Environment | `software_renderer`, `vm_renderer`, `impossible_hardware`, `window_geometry_impossible` |
| Request vs JavaScript | `header_ua_mismatch`, `header_platform_mismatch`, `header_language_mismatch`, `header_mobile_mismatch` |

Highlights:

- **Clean-iframe realm checks** detect Proxy-wrapped native getters that still print `[native code]` — the exact technique used by browser-impersonation scripts such as `boost.py`/`boostmac.py`.
- **Cross-context checks** compare the page realm with a fresh `about:blank` iframe and with a Web Worker, catching spoofing that is only applied to the top frame.
- **Canvas checks** test repeated-render stability, pixel-exact solid fills and DOM canvas vs OffscreenCanvas output.
- **WebGL checks** test readPixels noise, WebGL1 vs WebGL2 renderer agreement, software/VM renderers and GPU vs platform/WebGPU contradictions.
- **Audio checks** render the same OfflineAudioContext graph twice and compare hashes.
- **Header checks** compare the HTTP request headers ZAP observed (`User-Agent`, `Accept-Language`, `Sec-CH-UA-Platform`, `Sec-CH-UA-Mobile`) with the JavaScript environment reported by the probe.

### Changes made as a result of fingerprinting

For each page report, Crimson Fingerprint records:

- **Cookies set by script** (names only) and current cookie names/lengths.
- **localStorage / sessionStorage keys written** (names and value lengths, never values) and IndexedDB database names.
- **DOM elements added** — hidden/visible canvases, iframes, scripts, images, forms, embeds — via a MutationObserver plus creation counters.
- **Outbound requests after probe installation** — fetch, XHR, `sendBeacon`, image, WebSocket: method, URL, transport, accumulated size, form field names and fingerprint-related terms found in bodies. Request bodies are not stored.
- **Fingerprinting APIs executed at runtime** with call counts and call-site URLs.

### ZAP work panel

- **Page reports** tab: page URL, host, techniques, integrity flag count/worst severity, change counts, last seen. Selecting a row shows Summary, Integrity checks, Changes, Environment and Raw report tabs.
- **Technologies** tab: passive vendor detections per host with category, associated techniques, evidence, source URLs and last seen.
- **Techniques** tab: per-host techniques with passive/runtime sources, observation counts, evidence and source URL.
- Filter boxes, Clear, Refresh, **Export JSON** and **Export Markdown** (report-ready).
- Reports and detected technologies persist per ZAP session under `<zap home>/crimsonfingerprint/session-<id>.json`.

### Options and API

- **Run history, baseline and diff**: up to 10 compact snapshots per page are kept; click **Set baseline** on a clean run, reload with another profile, and inspect the **Baseline diff** tab (added/removed checks, techniques, requests, cookies/storage and environment changes). Checks are merged across reports so earlier evidence is never lost.
- **Diagnostics** tab: localized, filterable log explaining probe injection/skips (charset, size, CSP relaxation), report receipt/rejection and catalog warnings.
- **Workflow ease-of-use**: quick-start banner includes a one-click **Probe all HTML responses** shortcut; diagnostics explains skipped out-of-scope/excluded pages; contextual per-tab filters; `Ctrl+F`/`Esc`/`F5`; auto-selection of the first report; baseline-diff change status notification; empty-table guidance; tab/option tooltips; successful exports report in the status bar instead of a modal dialog.
- **UI usability**: dismissible quick-start banner, auto-selection of the first page report, bottom status bar with transient action feedback, detail action bar (Set/Update baseline, Clear baseline, Remove page, Copy tab), sortable structured Changes tables (cookies/storage, DOM, requests), check description/solution/references pane, tooltips, right-click copy menus, `Ctrl+F`/`Esc`/`F5` shortcuts, tabbed Options dialog with validation and inline catalog status, and an Export menu (JSON/Markdown/CSV).
- Tools → Options → **Crimson Fingerprint** with passive scanning, runtime probe, CSP handling, capture toggles, query-value redaction, excluded URL regexes, alert severity threshold and storage limits.
- Tools → **Crimson Fingerprint probe** toggle and a **main ZAP toolbar toggle** (right-click for panel/options) for probe injection.
- Full ZAP API surface (`/JSON/crimsonfingerprint/...` plus raw `/OTHER/crimsonfingerprint/other/report/` and `/OTHER/crimsonfingerprint/other/markdown/`) for CI/automation.
- JavaHelp documentation (`F1`) and localized UI labels/tables.

---

## How it works

```
 Browser ──► ZAP proxy ──► Target
    ▲            │
    │            ├─ 1. History + passive scan see the original response
    │            ├─ 2. ProbeProxyListener injects <script src="/__crimsonfingerprint__/probe.js?t=TOKEN">
    │            │     (after <head>, or <html>/doctype; CSP relaxed per option)
    │            └─ 3. OverrideMessageProxyListener serves the probe and intercepts
    │                  POST /__crimsonfingerprint__/report?t=TOKEN (never forwarded,
    │                  never recorded in ZAP history)
    │
    └─ Probe runs before page scripts:
         • wraps fingerprinting APIs (Proxy preserves native toString)
         • watches cookies/storage/DOM/network changes
         • runs integrity & consistency checks
         • sends JSON report after load + settle delay (and optional follow-up)
              │
              ▼
        ReportProcessor ──► FingerprintStore (pages + hosts) ──► Panel / API / Export
                        └──► FingerprintAlertHelper (deduplicated ZAP alerts)
```

No Selenium dependency is required: any browser proxied through ZAP (manual browsing, AJAX Spider, Client Spider) receives the probe automatically. A token ties each injected page request to its report. Other sites cannot send reports. The page under test can read its token and forge its own data, so runtime alerts have Low confidence. ZAP accepts three reports for each token.

---

## Installation

### Manual installation

1. Download the `.zap` from the [releases page](https://github.com/crimsonwall/CrimsonFingerprint/releases) (or build it below).
2. In ZAP, load it via **File > Load Add-on File...** (or **Tools > Manage Add-ons**, then **Load Add-on from File**).

### Building from source

Requirements: Java 17+, Gradle 8.13+ (wrapper included).

```bash
./gradlew build
# add-on: build/zapAddOn/bin/crimsonfingerprint-beta-0.4.1.zap
```

If your environment has a broken global `org.gradle.java.home`, pass `-Dorg.gradle.java.home=/path/to/jdk17`.

---

## Usage

1. Install the add-on. Passive detection and probe injection are enabled by default; probe injection defaults to **in-scope targets only** (`IN_SCOPE`), so add the target to a ZAP context/scope first (or switch scope to `ALL` in Options/API).
2. Browse the target through ZAP (or run the AJAX Spider / Client Spider, or any automation using ZAP as its proxy).
3. Open the **Crimson Fingerprint** work panel:
   - **Page reports** shows runtime results. Select a page to inspect executed techniques, integrity findings, page changes, environment and raw JSON.
   - **Technologies** shows vendors recognised passively (and their source URLs/evidence).
   - **Techniques** shows every fingerprinting technique with passive/runtime sources.
4. Check ZAP's **Alerts** tab for deduplicated alerts under plugin ID `60800`.
5. Export JSON or Markdown from the panel, or pull results from the API.

### Recommended workflow for bot-defence / anti-detect testing

- Test the site with a normal browser through ZAP first: the integrity checks give you a baseline. Clean desktop Chrome should report no tampering; headless/CDP/automation sessions will surface automation markers and environment flags.
- Then repeat with your hardened/anti-detect profile (or with the Python impersonation scripts in this repository's history as inspiration). Compare the **Integrity checks** tab: `native_tampering`, `prototype_lie`, `iframe_mismatch`, `worker_mismatch`, `canvas_noise`, `canvas_unstable`, `ua_ch_mismatch`, `header_*` and similar findings pinpoint where the spoofed profile contradicts itself or leaks.
- Use **Changes** to see what the site writes/beacons as a consequence of fingerprinting (cookies, storage, hidden canvases, POST bodies with fingerprint terms).

### Options (Tools → Options → Crimson Fingerprint)

| Option | Default | Description |
| --- | --- | --- |
| Passive detection enabled | on | Analyze HTML, JS responses, cookies and headers. |
| Scan JavaScript responses | on | Also match external/inline JS bodies, not only HTML. |
| Only catalog responses in scope | off | Skip out-of-scope URLs. |
| User catalog override file | empty | JSON file merged over the bundled catalog (same schema). |
| Inject probe into HTML responses | on | Master switch for runtime probing. |
| Probe scope | IN_SCOPE | `IN_SCOPE` (targets in a ZAP context/scope) or `ALL` (every HTML response). |
| CSP handling | RELAX | `RELAX` removes the enforcing CSP directives that can block the probe (keeps `frame-ancestors`, `sandbox`, `form-action`, `base-uri` and report-only); `STRIP` removes all CSP; `LEAVE` leaves CSP untouched (probe may be blocked by strict CSP). |
| Report delay after load | 2000 ms | Wait after `load` before collecting/sending. |
| Follow-up report delay | 8000 ms | Second report from load to catch late calls (0 disables; must be greater than settle delay). |
| Capture outbound requests | on | URLs, sizes, field names/terms; no bodies stored. |
| Capture page changes | on | Cookie/storage key names, DOM additions, IndexedDB names. |
| Redact query values | on | Replace query parameter values in stored request URLs with `[redacted]` (keys/paths kept). |
| Run integrity checks | on | Run all in-browser integrity/consistency checks. |
| Excluded URL regexes | empty | Newline-separated regexes; matching HTML is not injected. |
| Raise runtime alerts | on | Raise ZAP alerts for fired checks and runtime techniques. |
| Minimum runtime alert severity | LOW | Checks below threshold remain in reports/panel but do not alert. |
| Maximum stored page reports | 500 | Oldest reports evicted (10–5000). |

### API examples

```bash
BASE=http://127.0.0.1:8080
KEY=your-api-key

curl "$BASE/JSON/crimsonfingerprint/view/status/?apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/view/reports/?apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/view/report/?url=http%3A%2F%2Fexample.com%2F&apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/view/technologies/?apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/view/techniques/?apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/view/catalog/?apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/view/config/?apikey=$KEY"

# Actions
curl "$BASE/JSON/crimsonfingerprint/action/setEnabled/?enabled=true&apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/action/setPassiveEnabled/?enabled=false&apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/action/setOption/?name=minAlertSeverity&value=MEDIUM&apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/action/setBaseline/?url=http%3A%2F%2Fexample.com%2F&apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/view/diff/?url=http%3A%2F%2Fexample.com%2F&apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/action/clear/?apikey=$KEY"
curl "$BASE/JSON/crimsonfingerprint/action/reloadCatalog/?apikey=$KEY"
# Raw report JSON / Markdown (not wrapped in the API envelope)
curl "$BASE/OTHER/crimsonfingerprint/other/report/?url=http%3A%2F%2Fexample.com%2F&apikey=$KEY"
curl "$BASE/OTHER/crimsonfingerprint/other/markdown/?apikey=$KEY"
```

`setOption` accepts: `probeEnabled`, `passiveEnabled`, `passiveScanScripts`, `passiveScopeOnly`, `catalogOverridePath`, `probeScopeMode`, `probeExcludePatterns`, `probeSettleMs`, `probeFollowUpMs`, `captureNetwork`, `captureArtifacts`, `runChecks`, `cspMode`, `raiseAlerts`, `minAlertSeverity`, `maxPages`.

---

## Detection catalog

The bundled catalog lives at `src/main/resources/com/crimsonwall/crimsonfingerprint/fingerprint-catalog.json`. It contains three arrays:

- `techniques`: `id`, `name`, `family`, `description`, `apiPatterns` (Java regex, case-insensitive), `references`.
- `vendors`: `id`, `name`, `category`, `patterns` (body/script/URL/global signatures), `cookiePatterns`, `headerPatterns`, `techniques`, `notes`, `references`.
- `checks`: `id`, `name`, `category`, `severity` (`INFO`/`LOW`/`MEDIUM`/`HIGH`), `description`, `solution`, `references`.

A user override file uses the same schema; entries with an existing `id` replace bundled entries and new entries are appended. Invalid regexes are reported as catalog warnings (see `status` API view and ZAP log) rather than breaking the add-on.

---

## Safety, privacy and limitations

- **History is not modified.** Probe injection happens in a proxy listener after history/passive scan; synthetic probe/report requests are intercepted by an override listener and are never forwarded or logged in ZAP history.
- **CSP is relaxed on injected HTML** in the default `RELAX` mode (directives that can block the probe are removed, from CSP headers and from `<meta>` policy tags) because strict nonce/hash policies would block the probe. RELAX keeps a `sandbox` directive. A sandbox without `allow-scripts allow-same-origin` can block the probe, and **Diagnostics** then shows "Probe may be blocked (CSP sandbox)". The probe goes into pages, frames, objects and embeds, not into HTML that scripts fetch. `RELAX` keeps a `<meta>` policy that has an unknown character reference, and **Diagnostics** then shows "Probe may be blocked (meta CSP kept)". A navigation that a service worker answers with `fetch` is also skipped. Use `LEAVE` to avoid changing CSP (some pages will not run the probe). Exclude sensitive URLs if needed.
- **Reports stay inside ZAP** (memory + per-session JSON under `<zap home>/crimsonfingerprint/`). The probe does not send data anywhere else.
- **Minimal data capture:** cookie/storage names and lengths, DOM tag/attribute summaries, request URLs/sizes/field names/terms; no cookie/storage values and no request bodies. DOM attributes are truncated; query values in stored request URLs are redacted by default; strings/arrays/counts are bounded and the probe token is stripped before storage. You can disable artifact/network capture in Options.
- **Heuristic, not proof.** Integrity checks are signals, not verdicts: privacy extensions, corporate proxies and headful/headless quirks can trigger some flags; a sophisticated adversary controls their own browser and can remove client-side flags. Use flags as evidence with context.
- **Scope:** client-side browser fingerprinting and anti-detect consistency. It does not analyze TLS/JA3/JA4 or HTTP/2 fingerprints, and it only probes HTML documents (not WebSocket-only or non-browser traffic).
- **Injected probe is visible** to page scripts (as any client-side instrumentation is); it is designed for testing your own browser profiles/targets, not for evading detection.

---

## Testing

```bash
# Java unit tests + add-on build
./gradlew test build

# 44 Java unit/UI tests are part of ./gradlew build (UI panels are tested headlessly).

# Real-browser probe self-test (headless Chrome via Playwright):
# verifies clean-page detection, spoof detection (navigator Proxy getters,
# canvas noise, toString masking), instrumentation hygiene and no false positives.
# Override paths with CHROME_PATH=/path/to/chrome PLAYWRIGHT_MODULE=/path/to/playwright
node tools/probe_selftest.mjs

# End-to-end test against a running ZAP daemon with the add-on installed:
node tools/zap_integration.mjs
```

---

## Troubleshooting: why is there no page report?

- **Scope:** probe injection defaults to `IN_SCOPE`. Add the target to a ZAP context/scope, or set probe scope to `ALL`.
- **CSP `LEAVE`:** with CSP handling set to `LEAVE`, strict `script-src`/`connect-src` policies can block the probe script or its report. Use `RELAX` (default) or `STRIP`, or allow the same-origin probe path.
- **Excluded / non-HTML:** excluded URL regexes, non-HTML responses, attachments, non-2xx/204/206/304 responses, oversized bodies (>5 MB), undecodable or non-lossless charsets are skipped; the **Diagnostics** tab records the reason.
- **Synthetic request not intercepted:** probe/report endpoints only respond while probe injection is enabled.
- **No JavaScript:** the probe needs a browser executing JavaScript through the ZAP proxy; WebSocket-only or API-only traffic is not probed (passive detection still scans HTTP responses).
- **Inspect the Diagnostics tab** for injection, report receipt/rejection and catalog warnings.

## Research and references

The design is grounded in browser fingerprinting and anti-detect detection research. Key sources include:

- W3C, *Mitigating Browser Fingerprinting in Web Specifications* (2025) — https://www.w3.org/TR/fingerprinting-guidance/
- Mozilla, *Large-Scale Measurement and Real-World Mitigation of Web Browser Fingerprinting in the Wild* (2026) — https://research.mozilla.org/
- FP-Inconsistent, *Measurement and Analysis of Fingerprint Inconsistencies in Evasive Bot Traffic*, ACM IMC 2025 — https://dl.acm.org/doi/10.1145/3730567.3732919
- *Byte by Byte: Unmasking Browser Fingerprinting at the Function Level Using V8 Bytecode Transformers* (2025) — https://arxiv.org/html/2509.09950
- *Canvassing the Fingerprinters: Characterizing Canvas Fingerprinting Use Across the Web*, ACM IMC 2025 — https://doi.org/10.1145/3730567.3764500
- *Breaking the Shield: Analyzing and Attacking Canvas Fingerprinting Defenses in the Wild*, ACM Web 2025 — https://dl.acm.org/doi/10.1145/3696410.3714713
- FP-tracer: *Fine-grained Browser Fingerprinting Detection via Taint-tracking and Entropy-based Thresholds*, PETS 2024 — https://petsymposium.org/popets/2024/popets-2024-0092.pdf
- Castle, *Detecting noise in canvas fingerprinting* (2025) — http://blog.castle.io/detecting-noise-in-canvas-fingerprinting
- Fingerprint, *How to detect anti-detect browsers: 4-layer approach* (2026) — https://fingerprint.com/blog/anti-detect-browser-detection
- WhiskerJS integrity checks documentation — https://whiskerjs.com/docs/integrity/
- Prynt, *Detecting Canvas and Fingerprint Spoofing* — http://pryntid.com/blog/detecting-canvas-spoofing
- Stopbots, *How to detect antidetect browsers* — https://stopbots.io/learn/fake-accounts/how-to-detect-antidetect-browsers
- CHEQ, *Detecting Automated and Anti-Detect Browsers: A Security Researcher's Approach* — https://cheq.ai/blog/detecting-automated-and-anti-detect-browsers-a-security-researchers-approach

---

## License

Apache License 2.0 © 2026 [Crimson Wall](https://crimsonwall.com)

## Author

Renico Koen / [Crimson Wall](https://crimsonwall.com)
