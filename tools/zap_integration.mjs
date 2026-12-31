#!/usr/bin/env node
/*
 * End-to-end integration test for CrimsonFingerprint against a running ZAP daemon.
 *
 * Prerequisites:
 *   - ZAP 2.17.x running with the CrimsonFingerprint add-on installed, e.g.:
 *       zap.sh -daemon -dir /tmp/cf-zaphome -port 18085 -config api.key=testkey
 *   - Playwright available (see tools/probe_selftest.mjs for the path override)
 *
 * Usage: node tools/zap_integration.mjs
 * Environment overrides: ZAP_URL (http://127.0.0.1:18085), ZAP_KEY (testkey), TARGET_PORT (18091)
 */
import http from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const playwrightPath =
  process.env.PLAYWRIGHT_MODULE ||
  '/home/renico/tools/agentuitester/driver/node_modules/playwright';
const { chromium } = require(playwrightPath);

const ZAP = process.env.ZAP_URL || 'http://127.0.0.1:18085';
const ZAP_KEY = process.env.ZAP_KEY || 'testkey';
const TARGET_PORT = Number(process.env.TARGET_PORT || 18091);
const TARGET = `http://127.0.0.1:${TARGET_PORT}`;

async function api(path) {
  const sep = path.includes('?') ? '&' : '?';
  const res = await fetch(`${ZAP}${path}${sep}apikey=${encodeURIComponent(ZAP_KEY)}`);
  if (!res.ok) throw new Error(`ZAP API ${path} -> HTTP ${res.status}`);
  return res.json();
}

const pageHtml = `<!doctype html>
<html><head><meta charset="utf-8"><title>CrimsonFingerprint integration</title>
<script src="/fp.min.js"></script>
</head><body>
<h1>Fingerprint test page</h1>
<script>
(async function(){
  try {
    const c = document.createElement('canvas'); c.width = 240; c.height = 40;
    const ctx = c.getContext('2d');
    ctx.textBaseline = 'top'; ctx.fillStyle = '#f60'; ctx.fillRect(0, 0, 240, 40);
    ctx.fillStyle = '#069'; ctx.font = '14px Arial';
    ctx.fillText('CrimsonFingerprint integration ' + Math.random(), 2, 12);
    const fp = c.toDataURL();
    ctx.getImageData(0, 0, 20, 20);
    ctx.measureText('fingerprint');
    const hc = navigator.hardwareConcurrency;
    const dm = navigator.deviceMemory;
    const pl = navigator.plugins;
    const tz = new Date().getTimezoneOffset();
    const tzName = Intl.DateTimeFormat().resolvedOptions().timeZone;
    try { localStorage.setItem('cf_integration_key', 'value-' + Date.now()); } catch (e) {}
    document.cookie = 'cf_integration_cookie=abc123; path=/';
    const hidden = document.createElement('canvas'); hidden.width = 16; hidden.height = 16; hidden.style.display = 'none'; document.body.appendChild(hidden);
    const ifr = document.createElement('iframe'); ifr.src = 'about:blank'; ifr.style.display = 'none'; document.body.appendChild(ifr);
    try { await fetch('/beacon', { method: 'POST', body: 'canvas=' + encodeURIComponent(fp.slice(0, 80)) + '&fingerprint=1&screen=' + screen.width }); } catch (e) {}
    try { navigator.sendBeacon('/beacon2', new Blob(['webgl=1&fp=1&visitorId=abc'], { type: 'text/plain' })); } catch (e) {}
    window.__cfRan = { canvas: !!fp, hc, dm, plugins: pl ? pl.length : -1, tz, tzName };
  } catch (e) { window.__cfErr = String(e); }
})();
</script>
</body></html>`;

const fpJs = `/* fingerprintjs integration stub */ window.FingerprintJS = { load: function(){ return Promise.resolve({ get: function(){ return { visitorId: 'test' }; } }); } };`;

async function main() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, TARGET);
    if (url.pathname === '/page.html') {
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Security-Policy': "default-src 'self'; script-src 'self'",
        'Accept-CH': 'Sec-CH-UA-Model, Sec-CH-UA-Platform-Version',
        'Critical-CH': 'Sec-CH-UA-Arch',
        'Set-Cookie': 'datadome=integration; Path=/',
      });
      res.end(pageHtml);
      return;
    }
    if (url.pathname === '/fp.min.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end(fpJs);
      return;
    }
    if (url.pathname === '/beacon' || url.pathname === '/beacon2') {
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise((resolve) => server.listen(TARGET_PORT, '127.0.0.1', resolve));

  let failures = 0;
  const expect = (cond, msg) => {
    if (cond) console.log(`  PASS: ${msg}`);
    else { console.log(`  FAIL: ${msg}`); failures++; }
  };

  const chromePath = process.env.CHROME_PATH || '/usr/bin/google-chrome';
  const browser = await chromium.launch({
    headless: true,
    executablePath: chromePath,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  try {
    // Probe injection defaults to IN_SCOPE; this target has no ZAP context, so browsing first
    // must not inject/probe anything.
    const cfgBefore = await api('/JSON/crimsonfingerprint/view/config/');
    expect(cfgBefore.probeScopeMode === 'IN_SCOPE', 'default probe scope is IN_SCOPE');
    const preContext = await browser.newContext({
      proxy: { server: ZAP },
      ignoreHTTPSErrors: true,
    });
    const prePage = await preContext.newPage();
    await prePage.goto(`${TARGET}/page.html`, { waitUntil: 'load', timeout: 30000 });
    await new Promise((r) => setTimeout(r, 1500));
    const preStatus = await api('/JSON/crimsonfingerprint/view/status/');
    expect(Number(preStatus.pages) === 0 && Number(preStatus.pendingProbes) === 0, 'IN_SCOPE default does not probe out-of-scope target');
    await preContext.close();

    // Switch probing to ALL through the API (also exercising the setOption action).
    const setScope = await api('/JSON/crimsonfingerprint/action/setOption/?name=probeScopeMode&value=ALL');
    expect(setScope.Result === 'OK', 'API setOption probeScopeMode=ALL');

    const context = await browser.newContext({
      proxy: { server: ZAP },
      ignoreHTTPSErrors: true,
      viewport: { width: 1280, height: 800 },
      screen: { width: 1920, height: 1080 },
    });
    const page = await context.newPage();
    const pageErrors = [];
    page.on('pageerror', (e) => pageErrors.push(String(e)));
    const responses = [];
    page.on('response', (r) => responses.push(r.status() + ' ' + r.url()));
    await page.goto(`${TARGET}/page.html`, { waitUntil: 'load', timeout: 30000 });
    try {
      await page.waitForFunction(() => window.__cfRan || window.__cfErr, null, { timeout: 10000 });
    } catch (e) { /* reported below */ }
    const ran = await page.evaluate(() => window.__cfRan || { error: window.__cfErr || 'not run' });
    console.log('  browser page result:', JSON.stringify(ran));
    console.log('  responses:', responses.join(', '));
    expect(ran.canvas === true, 'page scripts executed (CSP relaxed on injected HTML)');
    expect(pageErrors.length === 0, `no page errors (${pageErrors.join('; ')})`);

    // Wait for the probe's settle delay + follow-up-free report and passive scan.
    for (let i = 0; i < 40; i++) {
      const status = await api('/JSON/crimsonfingerprint/view/status/');
      if (Number(status.pages) >= 1 && Number(status.hosts) >= 1) break;
      await new Promise((r) => setTimeout(r, 500));
    }
    await new Promise((r) => setTimeout(r, 2500));

    const status = await api('/JSON/crimsonfingerprint/view/status/');
    console.log('  status:', JSON.stringify(status));
    expect(Number(status.pages) >= 1, 'runtime report stored');
    expect(Number(status.hosts) >= 1, 'host technologies catalogued');
    expect(Number(status.pendingProbes) === 0, 'pendingProbes reflects reports received');
    expect(Number(status.completedTokens) >= 1, 'completedTokens counts reported probes');

    const reports = (await api('/JSON/crimsonfingerprint/view/reports/')).reports || [];
    const reportRow = reports.find((r) => r.url === `${TARGET}/page.html`);
    console.log('  reports:', JSON.stringify(reports));
    expect(!!reportRow, 'page report listed');
    expect(reportRow && reportRow.techniques.includes('canvas'), 'runtime canvas technique recorded');
    expect(reportRow && reportRow.techniques.includes('fonts'), 'runtime fonts technique recorded');
    expect(reportRow && reportRow.techniques.includes('navigator'), 'runtime navigator technique recorded');
    expect(reportRow && reportRow.techniques.includes('storage'), 'runtime storage technique recorded');
    expect(reportRow && reportRow.techniques.includes('timezone'), 'runtime timezone technique recorded');
    expect(reportRow && Number(reportRow.cookiesSet) >= 1, 'cookie change observed');
    expect(reportRow && Number(reportRow.storageSet) >= 1, 'storage change observed');
    expect(reportRow && Number(reportRow.domAdded) >= 1, 'DOM addition observed');
    expect(reportRow && Number(reportRow.requests) >= 1, 'outbound request observed');

    if (reportRow) {
      const detail = await api('/JSON/crimsonfingerprint/view/report/?url=' + encodeURIComponent(reportRow.url));
      const report = JSON.parse(detail.json);
      const raw = report.report || {};
      const checks = (report.checks || []).map((c) => c.id);
      console.log('  checks:', checks.join(', ') || '(none)');
      console.log('  techniques:', (raw.techniques || []).map((t) => `${t.id}(${t.count})`).join(', '));
      console.log('  artifacts:', JSON.stringify({
        cookiesSet: raw.artifacts && raw.artifacts.cookiesSet,
        storageSet: raw.artifacts && raw.artifacts.storageSet,
        requests: (raw.artifacts && raw.artifacts.requests || []).map((x) => x.method + ' ' + x.url.replace(TARGET, '')),
      }));
      expect(raw.environment && raw.environment.userAgent, 'environment snapshot captured');
      expect(raw.artifacts && (raw.artifacts.cookiesSet || []).includes('cf_integration_cookie'), 'cookie set by page captured');
      expect(raw.artifacts && (raw.artifacts.storageSet || []).some((k) => k.includes('cf_integration_key')), 'localStorage key captured');
      expect(raw.artifacts && (raw.artifacts.requests || []).some((r) => r.url.endsWith('/beacon')), 'fetch beacon captured');
      expect(raw.artifacts && (raw.artifacts.requests || []).some((r) => r.url.endsWith('/beacon2')), 'sendBeacon captured');
      expect(!checks.some((id) => id.startsWith('canvas_')), 'clean browser has no canvas tampering checks');
      expect(!checks.includes('native_tampering'), 'clean browser has no native tampering check');
      expect(!checks.includes('iframe_mismatch'), 'clean browser has no iframe mismatch');

      const rawRes = await fetch(`${ZAP}/OTHER/crimsonfingerprint/other/report/?url=${encodeURIComponent(reportRow.url)}&apikey=${encodeURIComponent(ZAP_KEY)}`);
      const rawText = await rawRes.text();
      expect(rawRes.ok && rawText.trim().startsWith('{') && JSON.parse(rawText).pageUrl === reportRow.url, 'raw JSON OTHER endpoint returns report JSON');
      const mdRes = await fetch(`${ZAP}/OTHER/crimsonfingerprint/other/markdown/?url=${encodeURIComponent(reportRow.url)}&apikey=${encodeURIComponent(ZAP_KEY)}`);
      const mdText = await mdRes.text();
      expect(mdRes.ok && mdText.includes('# CrimsonFingerprint Report'), 'markdown OTHER endpoint returns report');
      const baseline = await api('/JSON/crimsonfingerprint/action/setBaseline/?url=' + encodeURIComponent(reportRow.url));
      expect(baseline.Result === 'OK', 'API setBaseline action');
      const diff = await api('/JSON/crimsonfingerprint/view/diff/?url=' + encodeURIComponent(reportRow.url));
      expect(diff.json && JSON.parse(diff.json).hasChanges === false, 'baseline diff view works');
      const hist = await api('/JSON/crimsonfingerprint/view/history/?url=' + encodeURIComponent(reportRow.url));
      expect(hist.json && JSON.parse(hist.json).length >= 1, 'history view works');
    }

    const technologies = (await api('/JSON/crimsonfingerprint/view/technologies/')).technologies || [];
    console.log('  technologies:', technologies.map((t) => `${t.host}:${t.vendorId}`).join(', '));
    expect(technologies.some((t) => t.vendorId === 'fingerprintjs'), 'passive vendor fingerprintjs detected');
    expect(technologies.some((t) => t.vendorId === 'datadome'), 'passive vendor datadome cookie detected');

    const techniques = (await api('/JSON/crimsonfingerprint/view/techniques/')).techniques || [];
    expect(techniques.some((t) => t.techniqueId === 'canvas' && t.sources.includes('runtime')), 'techniques view shows runtime canvas');
    expect(techniques.some((t) => t.techniqueId === 'canvas' && t.sources.includes('passive')), 'techniques view shows passive canvas');

    const alerts = (await api('/JSON/core/view/alerts/?baseurl=' + encodeURIComponent(TARGET) + '&start=0&count=500')).alerts || [];
    const cfAlerts = alerts.filter((a) => String(a.pluginId) === '60800');
    console.log('  cfg alerts:', cfAlerts.map((a) => `${a.alertRef}|${a.name}|${a.risk}`).join('\n              '));
    expect(cfAlerts.some((a) => a.alertRef === '60800/vendor-fingerprintjs'), 'vendor alert raised');
    expect(cfAlerts.some((a) => a.alertRef === '60800/vendor-datadome'), 'datadome cookie alert raised');
    expect(cfAlerts.some((a) => a.alertRef === '60800/apis'), 'passive API usage alert raised');
    expect(cfAlerts.some((a) => a.alertRef === '60800/client-hints'), 'high-entropy client hints alert raised');
    expect(cfAlerts.some((a) => a.alertRef === '60800/runtime-techniques'), 'runtime technique alert raised');
    expect(!cfAlerts.some((a) => a.alertRef === '60800/check-software_renderer'), 'INFO environment flag does not alert by default');

    const urls = (await api('/JSON/core/view/urls/?start=0&count=1000')).urls || [];
    expect(!urls.some((u) => u.includes('__crimsonfingerprint__')), 'synthetic report endpoint not recorded in ZAP history');

    const core = await api('/JSON/core/view/version/');
    console.log('  ZAP version:', core.version);
  } finally {
    await browser.close();
    await new Promise((resolve) => server.close(resolve));
  }
  console.log(`\n${failures === 0 ? 'ALL ZAP INTEGRATION TESTS PASSED' : failures + ' ZAP INTEGRATION FAILURE(S)'}`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
