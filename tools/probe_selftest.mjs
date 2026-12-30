#!/usr/bin/env node
/*
 * Self-test for the CrimsonFingerprint in-browser probe.
 *
 * Runs the real probe.js in headless Chrome via Playwright against a local HTTP
 * server, exercising:
 *   1. a clean page with fingerprinting calls (techniques, artifacts, requests)
 *   2. a page with pre-existing anti-detect spoofing (navigator, canvas noise,
 *      toString masking, WebGL/UA mismatches) to verify integrity checks fire
 *   3. a clean page with no fingerprinting to check for false positives
 *
 * Usage: node tools/probe_selftest.mjs [path-to-playwright-module]
 */
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const playwrightPath =
  process.argv[2] ||
  process.env.PLAYWRIGHT_MODULE ||
  '/home/renico/tools/agentuitester/driver/node_modules/playwright';
const { chromium } = require(playwrightPath);

const probeTemplate = fs.readFileSync(
  path.join(__dirname, '..', 'src', 'main', 'resources', 'com', 'crimsonwall', 'crimsonfingerprint', 'probe.js'),
  'utf8'
);

function buildProbe(token, settleMs = 1200, followUpMs = 0) {
  return probeTemplate
    .replace('__CF_TOKEN__', token)
    .replace('__CF_REPORT_URL__', '/__crimsonfingerprint__/report')
    .replace('__CF_SETTLE_MS__', String(settleMs))
    .replace('__CF_FOLLOWUP_MS__', String(followUpMs))
    .replace('__CF_CAPTURE_NETWORK__', 'true')
    .replace('__CF_CAPTURE_ARTIFACTS__', 'true')
    .replace('__CF_RUN_CHECKS__', 'true')
    .replace(/<\//g, '<\\/');
}

function makePage(bodyScript, token) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>probe test</title>
<script data-crimsonfingerprint="1">
${buildProbe(token)}
</script>
</head><body><h1>Test</h1>
<script>
${bodyScript}
</script>
</body></html>`;
}

const cleanFingerprintScript = `
(async function(){
  try {
    var c = document.createElement('canvas'); c.width = 220; c.height = 40;
    var ctx = c.getContext('2d');
    ctx.textBaseline = 'top'; ctx.fillStyle = '#f60'; ctx.fillRect(0,0,220,40);
    ctx.fillStyle = '#069'; ctx.font = '14px Arial';
    ctx.fillText('CrimsonFingerprint test ' + Math.random(), 2, 12);
    var url = c.toDataURL();
    ctx.getImageData(0, 0, 10, 10);
    try { var gl = document.createElement('canvas').getContext('webgl'); if (gl) { var e = gl.getExtension('WEBGL_debug_renderer_info'); if (e) gl.getParameter(e.UNMASKED_RENDERER_WEBGL); } } catch(e) {}
    var hc = navigator.hardwareConcurrency; var dm = navigator.deviceMemory;
    var pl = navigator.plugins; var uad = navigator.userAgentData;
    if (uad && uad.getHighEntropyValues) { try { await uad.getHighEntropyValues(['platformVersion']); } catch(e) {} }
    try { var ac = new OfflineAudioContext(1, 1000, 44100); } catch(e) {}
    try { ctx.measureText('fonts probe'); } catch(e) {}
    try { new Date().getTimezoneOffset(); Intl.DateTimeFormat().resolvedOptions(); } catch(e) {}
    try { await navigator.mediaDevices.enumerateDevices(); } catch(e) {}
    try { var pc = new RTCPeerConnection(); pc.close(); } catch(e) {}
    try { localStorage.setItem('cf_test_key', 'value123'); } catch(e) {}
    try { sessionStorage.setItem('cf_sess_key', 'value456'); } catch(e) {}
    document.cookie = 'cf_test_cookie=abc123; path=/';
    var hidden = document.createElement('canvas'); hidden.width = 16; hidden.height = 16; hidden.style.display = 'none'; document.body.appendChild(hidden);
    var ifr = document.createElement('iframe'); ifr.src = 'about:blank'; ifr.style.display = 'none'; document.body.appendChild(ifr);
    try { await fetch('/beacon', { method: 'POST', body: 'canvas=' + encodeURIComponent(url.slice(0,40)) + '&fp=1&screen=' + screen.width }); } catch(e) {}
    try { navigator.sendBeacon('/beacon2', new Blob(['webgl=1&fingerprint=abc'], {type:'text/plain'})); } catch(e) {}
    window.__cfProbeSelftest = {
      canvasExtra: Object.getOwnPropertyNames(HTMLCanvasElement.prototype.toDataURL).includes('__cfWrapped'),
      canvasNative: /\[native code\]/.test(Function.prototype.toString.call(HTMLCanvasElement.prototype.toDataURL)),
      beaconNative: /\[native code\]/.test(Function.prototype.toString.call(navigator.sendBeacon)),
      beaconOwn: Object.prototype.hasOwnProperty.call(navigator, 'sendBeacon'),
      guardVisible: Object.keys(window).some(function (k) { return k.indexOf('__cfp_') === 0; })
    };
  } catch(e) { document.title = 'err:' + e.message; }
})();
`;

const spoofInitScript = `
(function(){
  if (window.top !== window) { return; }
  // boost.py-style navigator spoofing with Proxy over native getter
  var d = Object.getOwnPropertyDescriptor(Navigator.prototype, 'platform');
  if (d && d.get) {
    Object.defineProperty(Navigator.prototype, 'platform', { get: new Proxy(d.get, { apply: function(){ return 'Win32'; } }), configurable: true, enumerable: true });
  }
  var d2 = Object.getOwnPropertyDescriptor(Navigator.prototype, 'hardwareConcurrency');
  if (d2 && d2.get) {
    Object.defineProperty(Navigator.prototype, 'hardwareConcurrency', { get: new Proxy(d2.get, { apply: function(){ return 3; } }), configurable: true, enumerable: true });
  }
  // per-read canvas noise (unstable) on getImageData
  var origGID = CanvasRenderingContext2D.prototype.getImageData;
  CanvasRenderingContext2D.prototype.getImageData = function(){
    var r = origGID.apply(this, arguments);
    for (var i = 0; i < r.data.length; i += 4) { r.data[i] = (r.data[i] + (Math.random() < 0.2 ? 1 : 0)) & 255; }
    return r;
  };
  // mask toString of the noisy wrapper
  var origToString = Function.prototype.toString;
  var fake = {};
  Function.prototype.toString = new Proxy(origToString, { apply: function(t, th, a){ return Reflect.apply(t, th, a); } });
})();
`;

const cleanNoFingerprintScript = `document.title = 'nothing interesting';`;

// Many long request URLs make a report over 64 KiB.
const largeReportScript = `
  for (var i = 0; i < 140; i++) { fetch('/CW-' + i + '?q=' + 'a'.repeat(600)).catch(function () {}); }
  for (var j = 0; j < 80; j++) { localStorage.setItem('CW-' + j + '-' + 'k'.repeat(95), 'v'); }
`;

class Collector {
  constructor() { this.reports = []; this.waiters = []; }
  push(report) {
    this.reports.push(report);
    for (const w of this.waiters.splice(0)) w(report);
  }
  next(timeoutMs = 8000) {
    if (this.reports.length) return Promise.resolve(this.reports.shift());
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('timeout waiting for probe report')), timeoutMs);
      this.waiters.push((r) => { clearTimeout(t); resolve(r); });
    });
  }
}

async function runCase(browser, name, bodyScript, opts = {}) {
  const collector = new Collector();
  const token = `${name.replace(/[^a-z0-9]/gi, '')}${Date.now()}`;
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'POST' && url.pathname === '/__crimsonfingerprint__/report') {
      let chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        try { collector.push(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch (e) { collector.push({ parseError: String(e) }); }
        res.writeHead(204); res.end();
      });
      return;
    }
    if (req.method === 'POST' && (url.pathname === '/beacon' || url.pathname === '/beacon2')) {
      res.writeHead(204); res.end(); return;
    }
    if (url.pathname === '/page.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(makePage(bodyScript, token));
      return;
    }
    res.writeHead(404); res.end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const context = await browser.newContext({
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36',
    viewport: { width: 1280, height: 800 },
    screen: { width: 1920, height: 1080 },
  });
  if (opts.initScript) {
    await context.addInitScript(opts.initScript);
  }
  const page = await context.newPage();
  const consoleErrors = [];
  page.on('pageerror', (e) => consoleErrors.push(String(e)));
  await page.goto(`http://127.0.0.1:${port}/page.html`, { waitUntil: 'load' });
  let report;
  let selftest = null;
  try {
    report = await collector.next(9000);
    await new Promise((r) => setTimeout(r, 100));
    selftest = await page.evaluate(() => window.__cfProbeSelftest || null).catch(() => null);
  } finally {
    await context.close();
    await new Promise((resolve) => server.close(resolve));
  }
  return { report, consoleErrors, selftest };
}

function checkIds(report) {
  return (report.checks || []).map((c) => c.id).sort();
}

async function main() {
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome',
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  let failures = 0;
  const expect = (cond, msg) => {
    if (cond) console.log(`  PASS: ${msg}`);
    else { console.log(`  FAIL: ${msg}`); failures++; }
  };
  try {
    console.log('\n=== Case 1: clean page with fingerprinting calls ===');
    const clean = await runCase(browser, 'cleanfp', cleanFingerprintScript);
    const r1 = clean.report;
    console.log('  techniques:', (r1.techniques || []).map((t) => `${t.id}(${t.count})`).join(', '));
    console.log('  checks:', checkIds(r1).join(', ') || '(none)');
    console.log('  artifacts:', JSON.stringify({
      cookiesSet: r1.artifacts && r1.artifacts.cookiesSet,
      storageSet: r1.artifacts && r1.artifacts.storageSet,
      dom: (r1.artifacts && r1.artifacts.dom || []).length,
      requests: (r1.artifacts && r1.artifacts.requests || []).map((x) => x.method + ' ' + x.url.replace(/^http:\/\/[^/]+/, '')),
    }));
    if (r1.environment) console.log('  env:', JSON.stringify({ ua: r1.environment.userAgent, platform: r1.environment.platform, hc: r1.environment.hardwareConcurrency, dm: r1.environment.deviceMemory, screen: r1.environment.screen, win: r1.environment.window, tz: r1.environment.timezone, fonts: r1.environment.detectedFonts }));
    const techIds = new Set((r1.techniques || []).map((t) => t.id));
    for (const id of ['canvas', 'fonts', 'navigator', 'screen', 'storage', 'audio', 'media-devices', 'webrtc', 'client-hints', 'timezone']) {
      expect(techIds.has(id), `runtime technique recorded: ${id}`);
    }
    const ids1 = new Set(checkIds(r1));
    for (const bad of ['canvas_unstable', 'canvas_noise', 'canvas_realm_mismatch', 'native_tampering', 'prototype_lie', 'iframe_mismatch', 'timezone_inconsistent', 'ua_ch_mismatch', 'platform_ua_mismatch', 'fonts_platform_mismatch', 'worker_mismatch', 'media_query_mismatch', 'webdriver_writable', 'navigator_own_property']) {
      expect(!ids1.has(bad), `no false positive: ${bad}`);
    }
    const art = r1.artifacts || {};
    expect((art.cookiesSet || []).includes('cf_test_cookie'), 'cookie set captured');
    expect((art.storageSet || []).some((x) => x.includes('cf_test_key')), 'localStorage key captured');
    expect((art.storageSet || []).some((x) => x.includes('cf_sess_key')), 'sessionStorage key captured');
    expect((art.requests || []).some((x) => x.url.includes('/beacon')), 'fetch beacon captured');
    expect((art.requests || []).some((x) => x.url.includes('/beacon2')), 'sendBeacon captured');
    expect((art.dom || []).some((x) => x.tag === 'canvas' && x.hidden), 'hidden canvas DOM addition captured');
    expect((art.dom || []).some((x) => x.tag === 'iframe'), 'iframe DOM addition captured');
    console.log('  instrumentation hygiene:', JSON.stringify(clean.selftest));
    expect(clean.selftest && !clean.selftest.canvasExtra, 'no __cfWrapped property on native functions');
    expect(clean.selftest && clean.selftest.canvasNative, 'wrapped canvas function still reports native source');
    expect(clean.selftest && clean.selftest.beaconNative, 'wrapped sendBeacon still reports native source');
    expect(clean.selftest && !clean.selftest.beaconOwn, 'sendBeacon not moved onto navigator instance');
    expect(clean.selftest && !clean.selftest.guardVisible, 'probe guard is non-enumerable');

    console.log('\n=== Case 2: pre-existing anti-detect spoofing ===');
    const spoof = await runCase(browser, 'spoof', cleanNoFingerprintScript, { initScript: spoofInitScript });
    const r2 = spoof.report;
    console.log('  checks:', JSON.stringify((r2.checks || []).map((c) => ({ id: c.id, detail: c.detail })), null, 2));
    const ids2 = new Set(checkIds(r2));
    for (const id of ['native_tampering', 'prototype_lie', 'canvas_unstable', 'canvas_noise', 'platform_ua_mismatch', 'iframe_mismatch']) {
      expect(ids2.has(id), `spoof detected: ${id}`);
    }
    expect(!ids2.has('headless_user_agent'), 'normal UA not flagged as headless UA');

    console.log('\n=== Case 4: report over 64 KiB ===');
    const large = await runCase(browser, 'largereport', largeReportScript);
    const size = JSON.stringify(large.report).length;
    expect(size > 65536, `large report received (${size} characters)`);

    console.log('\n=== Case 3: clean page without fingerprinting ===');
    const plain = await runCase(browser, 'plain', cleanNoFingerprintScript);
    const r3 = plain.report;
    console.log('  techniques:', (r3.techniques || []).map((t) => `${t.id}(${t.count})`).join(', ') || '(none)');
    console.log('  checks:', JSON.stringify((r3.checks || []).map((c) => ({ id: c.id, detail: c.detail })), null, 2));
    expect((r3.techniques || []).length === 0, 'no runtime techniques on plain page');
    const ids3 = new Set(checkIds(r3));
    for (const bad of ['canvas_unstable', 'canvas_noise', 'canvas_realm_mismatch', 'native_tampering', 'prototype_lie', 'iframe_mismatch', 'timezone_inconsistent', 'ua_ch_mismatch', 'platform_ua_mismatch', 'fonts_platform_mismatch', 'worker_mismatch', 'media_query_mismatch', 'webdriver_writable', 'navigator_own_property', 'audio_noise', 'webgl_noise']) {
      expect(!ids3.has(bad), `plain page no false positive: ${bad}`);
    }
  } finally {
    await browser.close();
  }
  console.log(`\n${failures === 0 ? 'ALL PROBE SELF-TESTS PASSED' : failures + ' PROBE SELF-TEST FAILURE(S)'}`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
