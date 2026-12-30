#!/usr/bin/env python3
"""Stealth test: launch browser with fingerprint JS for each Linux profile,
   then verify fingerprint properties via DOM (shared between worlds).

   Patchright runs page.evaluate() in a utility world separate from the page's
   main world, so we can't read spoofed navigator properties directly from
   evaluate(). Instead, we inject a script into the page that reads properties
   from the main world and writes them to DOM elements that evaluate() can read.
"""

import asyncio
import os
import random
import sys

from boost import (
    LINUX_PROFILES,
    LINUX_UAS,
    make_fingerprint_js,
    chrome_version_from_ua,
    chrome_full_version_from_ua,
    _gre_version_brand,
    _webgpu_from_webgl,
    profile_to_keyboard_map,
)

from patchright.async_api import async_playwright


# This JS runs in the MAIN world (injected as a page script) and writes results
# to DOM so the utility world (page.evaluate) can read them.
_MAIN_WORLD_PROBE_JS = """
(function() {
    const results = {};

    // Navigator basics
    results['navigator.platform'] = navigator.platform;
    results['navigator.userAgent'] = navigator.userAgent;
    results['navigator.hardwareConcurrency'] = navigator.hardwareConcurrency;
    results['navigator.deviceMemory'] = navigator.deviceMemory;
    results['navigator.maxTouchPoints'] = navigator.maxTouchPoints;
    results['navigator.languages'] = JSON.stringify(navigator.languages);
    results['navigator.webdriver'] = String(navigator.webdriver);
    results['navigator.plugins.length'] = navigator.plugins.length;
    results['navigator.mimeTypes.length'] = navigator.mimeTypes.length;

    // UA-CH
    try {
        const uaData = navigator.userAgentData;
        results['uaCh.platform'] = uaData.platform;
        results['uaCh.mobile'] = String(uaData.mobile);
    } catch(e) { results['uaCh'] = 'N/A'; }

    // Getter toString — MUST show [native code]
    try {
        const platDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'platform');
        const ts = platDesc.get.toString();
        results['platform.getter.toString'] = ts.substring(0, 100);
        results['platform.getter.isNative'] = ts.includes('[native code]') ? 'YES' : 'NO';
    } catch(e) { results['platform.getter.toString'] = 'ERROR: ' + e.message; }

    // chrome.runtime.connect toString
    try {
        const ts = chrome.runtime.connect.toString();
        results['chrome.runtime.connect.toString'] = ts.substring(0, 100);
        results['chrome.runtime.connect.isNative'] = ts.includes('[native code]') ? 'YES' : 'NO';
    } catch(e) { results['chrome.runtime.connect.toString'] = 'N/A'; }

    // Screen
    results['screen.width'] = screen.width;
    results['screen.height'] = screen.height;
    results['screen.availHeight'] = screen.availHeight;
    results['devicePixelRatio'] = window.devicePixelRatio;

    // Connection
    try {
        results['connection.effectiveType'] = navigator.connection.effectiveType;
        results['connection.prototype'] = Object.getPrototypeOf(navigator.connection).constructor.name;
    } catch(e) {}

    // Performance.memory identity
    try {
        const m1 = performance.memory;
        const m2 = performance.memory;
        results['perf.memory.identity'] = (m1 === m2) ? 'STABLE' : 'UNSTABLE';
    } catch(e) {}

    // Document state
    results['document.hasFocus()'] = String(document.hasFocus());
    results['document.hidden'] = String(document.hidden);

    // Notifications
    results['Notification.permission'] = Notification.permission;

    // Voices
    results['speechSynthesis.voices'] = speechSynthesis.getVoices().length;

    // WebGL
    try {
        const c = document.createElement('canvas');
        const gl = c.getContext('webgl');
        if (gl) {
            const ext = gl.getExtension('WEBGL_debug_renderer_info');
            results['WebGL.vendor'] = ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : 'N/A';
            results['WebGL.renderer'] = ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : 'N/A';
            const exts = gl.getSupportedExtensions() || [];
            results['WebGL1.extCount'] = exts.length;
            results['WebGL1.hasETC'] = exts.includes('WEBGL_compressed_texture_etc');
        }
    } catch(e) { results['WebGL'] = 'ERROR: ' + e.message; }

    try {
        const c2 = document.createElement('canvas');
        const gl2 = c2.getContext('webgl2');
        if (gl2) {
            const exts2 = gl2.getSupportedExtensions() || [];
            results['WebGL2.extCount'] = exts2.length;
            results['WebGL2.hasPolygonMode'] = exts2.includes('WEBGL_polygon_mode');
        }
    } catch(e) {}

    // Canvas stability (deterministic noise)
    try {
        const c = document.createElement('canvas');
        c.width = 50; c.height = 50;
        const ctx = c.getContext('2d');
        ctx.fillStyle = '#ff0000';
        ctx.fillRect(0, 0, 50, 50);
        const d1 = ctx.getImageData(0, 0, 1, 1);
        const d2 = ctx.getImageData(0, 0, 1, 1);
        results['canvas.stable'] = (d1.data[0] === d2.data[0]) ? 'YES' : 'NO';
    } catch(e) {}

    // Plugin enabledPlugin consistency
    try {
        const p0 = navigator.plugins[0];
        const m0 = p0[0];
        results['plugin.enabledPlugin'] = (m0.enabledPlugin === p0) ? 'CONSISTENT' : 'INCONSISTENT';
    } catch(e) { results['plugin.enabledPlugin'] = 'NO PLUGINS'; }

    // Fonts
    try { results['document.fonts.size'] = document.fonts.size; } catch(e) {}

    // Write to DOM for utility world to read
    const el = document.createElement('div');
    el.id = '__stealth_results__';
    el.style.display = 'none';
    el.textContent = JSON.stringify(results);
    document.body.appendChild(el);
})();
"""


async def read_main_world(page) -> dict:
    """Read the stealth probe results from the DOM."""
    for _ in range(20):
        text = await page.evaluate("""() => {
            const el = document.getElementById('__stealth_results__');
            return el ? el.textContent : null;
        }""")
        if text:
            import json
            return json.loads(text)
        await asyncio.sleep(0.5)
    return {"error": "probe results not found in DOM"}


def flag(key, value, expected=None, check_native=False):
    """Return a warning flag if the value doesn't match expectations."""
    if check_native and str(value) != 'N/A' and '[native code]' not in str(value):
        return " ⚠️ SHOULD contain [native code]"
    if expected is not None and str(value) != str(expected):
        return f" ⚠️ EXPECTED '{expected}'"
    return ""


async def test_profile(profile, profile_name):
    """Test a single Linux profile."""
    print(f"\n{'='*70}")
    print(f"  Testing: Linux/{profile['name']}")
    print(f"{'='*70}")

    ua = random.choice(LINUX_UAS)
    chrome_version = chrome_version_from_ua(ua)
    chrome_full_version = chrome_full_version_from_ua(ua)

    hw_opt = random.choice(profile["hw_options"])
    hw_concurrency, _ram_tier, webgl_vendor, webgl_renderer = hw_opt
    device_memory = min(_ram_tier, 8)

    screen_w, screen_h = random.choice(profile["screen_resolutions"])
    panel_h = random.randint(28, 36)
    chrome_ui_h = random.randint(85, 130)
    avail_h = screen_h - panel_h
    outer_w, outer_h = screen_w, avail_h
    viewport_w = max(800, outer_w - random.randint(0, 15))
    viewport_h = max(600, (outer_h - chrome_ui_h) - random.randint(0, 15))

    webgpu_info = _webgpu_from_webgl(webgl_renderer)
    device_pixel_ratio = random.choice(profile["dpr_options"])
    net_downlink = round(random.uniform(20.0, 250.0), 1)
    net_rtt = random.randint(25, 120)
    heap_limit = random.randint(int(_ram_tier * 256), int(_ram_tier * 512)) * 1024 * 1024
    heap_total = random.randint(80, 400) * 1024 * 1024
    heap_used = int(heap_total * random.uniform(0.45, 0.80))
    battery_charging = random.random() < 0.85
    battery_level = 1.0 if battery_charging else round(random.uniform(0.5, 1.0), 2)
    canvas_salt = random.randint(0, 0xFFFFFFFF)
    canvas_threshold = random.randint(2, 5)

    fingerprint_js = make_fingerprint_js(
        chrome_version=chrome_version,
        chrome_full_version=chrome_full_version,
        is_edge=False,
        hw_concurrency=hw_concurrency,
        device_memory=device_memory,
        screen_w=screen_w, screen_h=screen_h, avail_h=avail_h,
        outer_w=outer_w, outer_h=outer_h,
        viewport_w=viewport_w, viewport_h=viewport_h,
        webgl_vendor=webgl_vendor, webgl_renderer=webgl_renderer,
        webgpu_info=webgpu_info,
        languages=["en-US", "en"],
        device_pixel_ratio=device_pixel_ratio,
        net_downlink=net_downlink, net_rtt=net_rtt,
        heap_limit=heap_limit, heap_total=heap_total, heap_used=heap_used,
        keyboard_map=profile_to_keyboard_map(""),
        linux_fonts=profile["fonts"],
        battery_level=battery_level,
        battery_charging=battery_charging,
        canvas_salt=canvas_salt,
        canvas_threshold=canvas_threshold,
    )

    print(f"  UA: {ua}")
    print(f"  Screen: {screen_w}x{screen_h}  Viewport: {viewport_w}x{viewport_h}")
    print(f"  HW: {hw_concurrency}cpu · {device_memory}GB · {webgl_renderer}")
    print(f"  Expected: platform=Linux x86_64, hc={hw_concurrency}, dm={device_memory}")

    _sandbox = ["--no-sandbox", "--disable-setuid-sandbox"] if os.geteuid() == 0 else []

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=True,
            args=[*_sandbox, "--disable-dev-shm-usage",
                  f"--force-device-scale-factor={device_pixel_ratio}",
                  "--disable-background-timer-throttling",
                  "--disable-renderer-backgrounding",
                  "--disable-backgrounding-occluded-windows",
                  "--disable-default-apps", "--no-first-run",
                  "--no-default-browser-check", "--disable-popup-blocking",
                  "--disable-prompt-on-repost",
                  "--disable-client-side-phishing-detection"],
        )

        context = await browser.new_context(
            user_agent=ua,
            viewport={"width": viewport_w, "height": viewport_h},
            screen={"width": screen_w, "height": screen_h},
            device_scale_factor=device_pixel_ratio,
            locale="en-US",
            timezone_id="America/New_York",
            extra_http_headers={
                "Accept-Language": "en-US,en;q=0.9",
                "Sec-Ch-Ua-Platform": '"Linux"',
                "Sec-Ch-Ua-Mobile": "?0",
                "Sec-Ch-Ua-Form-Factors": '"Desktop"',
            },
        )

        await context.add_init_script(fingerprint_js)
        page = await context.new_page()

        # Navigate to example.com and inject the main-world probe script
        await page.goto("https://example.com")
        # Use createElement (not innerHTML) so the script actually executes
        await page.evaluate("""(probeJs) => {
            const s = document.createElement('script');
            s.textContent = probeJs;
            document.body.appendChild(s);
        }""", _MAIN_WORLD_PROBE_JS)
        await asyncio.sleep(1)

        results = await read_main_world(page)

        print(f"\n  --- Main-world fingerprint results ---")
        issues = 0
        for k, v in results.items():
            f = ""
            if k == "navigator.platform" and v != "Linux x86_64":
                f = f" ⚠️ EXPECTED 'Linux x86_64'"; issues += 1
            elif k == "navigator.webdriver" and v not in ("false", "False"):
                f = " ⚠️ SHOULD BE false"; issues += 1
            elif k == "navigator.maxTouchPoints" and v != 0:
                f = " ⚠️ SHOULD BE 0"; issues += 1
            elif k == "navigator.hardwareConcurrency" and v != hw_concurrency:
                f = f" ⚠️ EXPECTED {hw_concurrency}"; issues += 1
            elif k == "navigator.deviceMemory" and v != device_memory:
                f = f" ⚠️ EXPECTED {device_memory}"; issues += 1
            elif k == "navigator.plugins.length" and v != 2:
                f = " ⚠️ EXPECTED 2"; issues += 1
            elif k == "Notification.permission" and v != "default":
                f = " ⚠️ EXPECTED 'default'"; issues += 1
            elif "isNative" in k and v != "YES":
                f = " ⚠️ SHOULD BE YES"; issues += 1
            elif k == "perf.memory.identity" and v != "STABLE":
                f = " ⚠️ SHOULD BE STABLE"; issues += 1
            elif k == "WebGL.vendor" and v != webgl_vendor:
                f = f" ⚠️ EXPECTED '{webgl_vendor}'"; issues += 1
            elif k == "WebGL.renderer" and v != webgl_renderer:
                f = f" ⚠️ EXPECTED '{webgl_renderer}'"; issues += 1
            elif k == "canvas.stable" and v != "YES":
                f = " ⚠️ SHOULD BE YES"; issues += 1
            elif k == "plugin.enabledPlugin" and v != "CONSISTENT":
                f = " ⚠️ SHOULD BE CONSISTENT"; issues += 1
            elif k == "uaCh.platform" and v != "Linux":
                f = " ⚠️ EXPECTED 'Linux'"; issues += 1
            elif k == "uaCh.mobile" and v != "false":
                f = " ⚠️ EXPECTED 'false'"; issues += 1

            print(f"    {k}: {v}{f}")

        status = "PASS ✓" if issues == 0 else f"{issues} ISSUE(S) ✗"
        print(f"\n  Status: {status}")

        await browser.close()
    return issues


async def main():
    total_issues = 0
    for i, profile in enumerate(LINUX_PROFILES):
        issues = await test_profile(profile, f"Profile {i+1}")
        total_issues += issues
        if i < len(LINUX_PROFILES) - 1:
            await asyncio.sleep(2)

    print(f"\n{'='*70}")
    print(f"  Tested {len(LINUX_PROFILES)} profiles, total issues: {total_issues}")
    print(f"{'='*70}")


if __name__ == "__main__":
    asyncio.run(main())
