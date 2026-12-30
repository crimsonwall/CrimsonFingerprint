#!/usr/bin/env python3
"""
YouTube Boost
Watches YouTube videos through rotating OpenVPN connections.

Setup:
  pip install patchright requests rich
  playwright install chromium
  sudo apt install openvpn
  # Optional: Install Google Chrome for better codec support
  wget -q -O - https://dl.google.com/linux/linux_signing_key.pub | sudo apt-key add -
  sudo sh -c 'echo "deb [arch=amd64] http://dl.google.com/linux/chrome/deb/ stable main" >> /etc/apt/sources.list.d/google.list'
  sudo apt update && sudo apt install google-chrome-stable

Patchright is a drop-in Playwright replacement that avoids CDP-level detection
leaks (Runtime.enable, Console.enable) that JavaScript cannot patch.

Files (in same directory):
  urls.txt      - YouTube URLs, one per line
  password.txt  - "username: ..." on line 1, "password: ..." on line 2
                  (or plain username / password, one per line)
  tcp_files/    - OpenVPN .ovpn config files
"""

import asyncio
import atexit
import collections
import json
import os
import random
import re
import secrets
import signal
import sys
import tempfile
import threading
import time
import shutil
import subprocess
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from pathlib import Path


# ─── OS audio muting ────────────────────────────────────────────────────────────

def _is_os_muted() -> bool:
    """Check if the OS default audio sink is currently muted."""
    try:
        r = subprocess.run(
            ["pactl", "get-sink-mute", "@DEFAULT_SINK@"],
            capture_output=True, text=True, timeout=5,
        )
        return "yes" in r.stdout.lower()
    except Exception:
        return False


def _mute_os_audio() -> None:
    """Mute the OS default audio sink via PulseAudio/PipeWire."""
    try:
        subprocess.run(["pactl", "set-sink-mute", "@DEFAULT_SINK@", "1"],
                       capture_output=True, timeout=5)
    except Exception:
        pass


def _unmute_os_audio() -> None:
    """Unmute the OS default audio sink via PulseAudio/PipeWire."""
    try:
        subprocess.run(["pactl", "set-sink-mute", "@DEFAULT_SINK@", "0"],
                       capture_output=True, timeout=5)
    except Exception:
        pass


# ─── dependency check ─────────────────────────────────────────────────────────

_MISSING = []
for _mod, _pkg in [("requests", "requests"), ("patchright.async_api", "patchright"), ("rich", "rich")]:
    try:
        __import__(_mod)
    except ImportError:
        _MISSING.append(_pkg)

if _MISSING:
    print(f"Missing packages. Run:  pip install {' '.join(_MISSING)}")
    if "patchright" in _MISSING:
        print("Then run:              playwright install chromium")
    sys.exit(1)

# ─── Chrome installation check ──────────────────────────────────────────────────────

_CHROME_PATH = None
for _path in [
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium-browser",
    "/opt/google/chrome/chrome",
]:
    if os.path.exists(_path):
        _CHROME_PATH = _path
        break

if not _CHROME_PATH:
    _CHROME_CMD = shutil.which("google-chrome") or shutil.which("google-chrome-stable") or shutil.which("chromium-browser")
    if _CHROME_CMD:
        _CHROME_PATH = _CHROME_CMD

if _CHROME_PATH:
    try:
        _result = subprocess.run(
            [_CHROME_PATH, "--version"],
            capture_output=True, text=True, timeout=5, check=False
        )
        if _result.returncode == 0:
            pass  # Chrome is available, channel='chrome' will work
    except Exception:
        _CHROME_PATH = None  # Fall back to bundled Chromium

import requests
from patchright.async_api import async_playwright, BrowserContext, Page
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

# ─── constants ────────────────────────────────────────────────────────────────

VPN_CONNECT_TIMEOUT = int(os.getenv("YTB_VPN_TIMEOUT", "45"))  # seconds to wait for VPN handshake
IP_CONFIRM_DELAY    = int(os.getenv("YTB_IP_DELAY", "6"))      # seconds after connect before IP check
INTER_VIDEO_PAUSE   = (2, 12)
SESSION_DELAY       = (10, 240)  # 10s–4min between VPN profile switches
STATE_FILE          = os.getenv("YTB_STATE_FILE", "state.json")

# Validate timeout values
VPN_CONNECT_TIMEOUT = max(10, min(VPN_CONNECT_TIMEOUT, 300))    # Clamp between 10-300 seconds
IP_CONFIRM_DELAY = max(2, min(IP_CONFIRM_DELAY, 60))            # Clamp between 2-60 seconds

# 16 Windows 11 user agents: Chrome and Edge only.
# Firefox strings are intentionally excluded — Playwright runs Chromium, so a Firefox UA
# creates a detectable engine/UA mismatch (navigator.vendor, WebGL renderer, etc.).
# Update periodically — outdated versions are a detection signal.
WINDOWS11_UAS = [
    # Chrome on Windows 11 (versions 144-149, weighted toward recent)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.7559.120 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.7623.80 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.7677.60 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.7745.90 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.7778.140 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.7827.22 Safari/537.36",
    # Edge on Windows 11 (versions 144-149)
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.7559.120 Safari/537.36 Edg/144.0.3505.70",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.7623.80 Safari/537.36 Edg/145.0.3578.60",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.7677.60 Safari/537.36 Edg/146.0.3642.50",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.7745.90 Safari/537.36 Edg/147.0.3711.80",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.7778.140 Safari/537.36 Edg/148.0.3780.70",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.7827.22 Safari/537.36 Edg/149.0.3845.60",
]

SKIP_AD_SELECTORS = [
    ".ytp-skip-ad-button",
    ".ytp-ad-skip-button",
    ".ytp-ad-skip-button-modern",
    "[class*='skip-ad']",
    ".ytp-ad-overlay-close-button",
]

CONSENT_SELECTORS = [
    "button[aria-label*='Accept all']",
    "button:has-text('Accept all')",
    "button:has-text('I agree')",
    "#acceptButton",
]

# Dialogs and overlays that can keep the video hidden (bot check, age gate, etc.)
OVERLAY_SELECTORS = [
    "button[aria-label*='Dismiss']",
    "button[aria-label*='Close']",
    "button[aria-label*='No thanks']",
    "button:has-text('Dismiss')",
    "button:has-text('Not now')",
    "button:has-text('No thanks')",
    "button:has-text('Skip')",
    "yt-button-shape #button.ytButtonShape",
    "#dismiss-button",
    ".yt-mealbar-promo-renderer-dismiss",
    "ytd-enforcement-message-view-model button",
    "yt-interstitial-confirm-view-model button",
    "button[aria-label*='Reject all']",
    "button[aria-label*='Reject the use']",
]

# Common Windows 11 screen resolutions — picked randomly per session so the
# declared screen.* properties match the browser viewport.
SCREEN_RESOLUTIONS = [
    (1920, 1080),
    (1920, 1080),
    (1920, 1080),  # triple-weighted: 1080p is by far the most common
    (2560, 1440),
    (1366,  768),
    (1440,  900),
    (1680, 1050),
]

# Plausible HTTP Referer headers — makes traffic look like it arrived from
# somewhere rather than being typed directly into the address bar.
REFERRERS = [
    "https://www.google.com/",
    "https://www.google.com/search?q=youtube",
    "https://www.google.com/search?q=music",
    "https://www.bing.com/search?q=youtube",
    "https://duckduckgo.com/?q=youtube",
    "https://www.reddit.com/r/videos/comments/",
    "https://www.reddit.com/r/youtube/comments/",
    "https://www.facebook.com/",
    "https://m.facebook.com/",
    "https://twitter.com/home",
    "https://discord.com/channels/",
    "https://www.instagram.com/",
    "https://web.whatsapp.com/",
    "https://mail.google.com/mail/u/0/",
    "https://outlook.live.com/mail/",
    "",  # direct navigation — also realistic; included 5 times
    "",
    "",
    "",
    ""
]

# Plausible (vendor, renderer) pairs returned by UNMASKED_VENDOR_WEBGL (37445)
# and UNMASKED_RENDERER_WEBGL (37446). The default on headless Linux Chrome is
# Google SwiftShader or Mesa/ANGLE — an immediate bot signal.
WEBGL_RENDERERS = [
    ("Google Inc. (Intel)",  "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)",  "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)",  "ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)",  "ANGLE (Intel, Intel(R) UHD Graphics 730 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)",  "ANGLE (Intel, Intel(R) HD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)",  "ANGLE (Intel, Intel(R) HD Graphics 530 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)",  "ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)",  "ANGLE (Intel, Intel(R) Iris(R) Plus Graphics 655 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 2060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4080 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)",    "ANGLE (AMD, AMD Radeon RX 580 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)",    "ANGLE (AMD, AMD Radeon RX 570 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)",    "ANGLE (AMD, AMD Radeon RX 6600 XT Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)",    "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)",    "ANGLE (AMD, AMD Radeon RX 6800 XT Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)",    "ANGLE (AMD, AMD Radeon RX 7600 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)",    "ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"),
]

# ─── Android device profiles ──────────────────────────────────────────────────
# Android tablets with landscape viewports wide enough (≥1024 CSS px) to trigger
# YouTube's desktop layout. Phones max out at ~873 CSS px in landscape, which
# serves the mobile site with different DOM selectors — unusable with our
# desktop-only ad-skip / consent / player code.
ANDROID_PROFILES = [
    {
        "name": "Samsung Galaxy Tab S9",
        "model": "SM-X710",
        "ua_model": "SM-X710",
        "android_version": "14",
        "platform": "Linux armv8l",
        "cores": 8,
        "memory": 8,
        # Portrait CSS pixels (what screen.width/height reports in portrait)
        "portrait_w": 753,
        "portrait_h": 1206,
        "dpr": 2.25,
        # Landscape CSS pixels (what innerWidth/innerHeight reports).
        # 1206×753 → well above YouTube's desktop breakpoint (~1000 px).
        "landscape_w": 1206,
        "landscape_h": 753,
        "webgl_vendor": "Qualcomm",
        "webgl_renderer": "Adreno (TM) 740",
        "webgpu_info": {
            "vendor": "0x5143",
            "device": "0x6060005",
            "architecture": "adreno",
            "description": "Adreno (TM) 740",
        },
        "fonts": ["Roboto", "Noto Sans", "Noto Serif", "Droid Sans Mono",
                  "Noto Color Emoji", "sans-serif"],
    },
    {
        "name": "Samsung Galaxy Tab S9+",
        "model": "SM-X810",
        "ua_model": "SM-X810",
        "android_version": "14",
        "platform": "Linux armv8l",
        "cores": 8,
        "memory": 12,
        "portrait_w": 960,
        "portrait_h": 1422,
        "dpr": 2.0,
        "landscape_w": 1422,
        "landscape_h": 960,
        "webgl_vendor": "Qualcomm",
        "webgl_renderer": "Adreno (TM) 740",
        "webgpu_info": {
            "vendor": "0x5143",
            "device": "0x6060005",
            "architecture": "adreno",
            "description": "Adreno (TM) 740",
        },
        "fonts": ["Roboto", "Noto Sans", "Noto Serif", "Droid Sans Mono",
                  "Noto Color Emoji", "sans-serif"],
    },
]

# Android Chrome user agents for tablets. These omit "Mobile" in the UA because
# Android tablets with wide viewports report the desktop-style UA (no "Mobile"
# Safari token). This matches real Chrome behaviour on 10"+ tablets in landscape.
# Uses the same Chrome versions (144-149) as the Windows UAs.
ANDROID_UAS = [
    # Samsung Galaxy Tab S9
    "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.7559.120 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.7623.80 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.7677.60 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.7778.140 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.7827.22 Safari/537.36",
    # Samsung Galaxy Tab S9+
    "Mozilla/5.0 (Linux; Android 14; SM-X810) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.7559.120 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-X810) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.7623.80 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-X810) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.7677.60 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-X810) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.7778.140 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 14; SM-X810) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.7827.22 Safari/537.36",
]

# ─── Linux desktop profiles ───────────────────────────────────────────────────
# Chrome on Linux uses X11/Wayland. UA strings use "X11; Linux x86_64" platform.
# WebGL renderers use Mesa format (not D3D11/ANGLE). No Edge on Linux.
LINUX_UAS = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.7559.120 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.7623.80 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.7677.60 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.7745.90 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.7778.140 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.7827.22 Safari/537.36",
]

# Each profile defines: name, fonts, screen_resolutions, hw_options, dpr_options.
# hw_options: list of (cores, ram_tier, webgl_vendor, webgl_renderer) tuples.
# webgpu_info is derived from webgl_renderer via _webgpu_from_webgl().
LINUX_PROFILES = [
    {
        # Cinnamon desktop, common on refurbished/older hardware
        "name": "Linux Mint 21.3",
        "fonts": [
            "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif",
            "Liberation Sans", "Liberation Serif", "Liberation Mono",
            "Noto Sans", "Noto Sans Mono", "Noto Serif",
            "Noto Color Emoji",
        ],
        "screen_resolutions": [
            (1920, 1080), (1920, 1080), (1920, 1080),  # weighted toward 1080p
            (1600, 900), (1366, 768),
        ],
        "hw_options": [
            (4, 4,  "Mesa", "Mesa Intel(R) HD Graphics 530 (SKL GT2)"),
            (4, 8,  "Mesa", "Mesa Intel(R) UHD Graphics 630 (CFL GT2)"),
            (6, 8,  "Mesa", "NVIDIA GeForce GTX 1060/PCIe/SSE2"),
            (8, 8,  "Mesa", "Mesa Intel(R) UHD Graphics 630 (CFL GT2)"),
            (8, 16, "Mesa", "NVIDIA GeForce GTX 1650/PCIe/SSE2"),
        ],
        "dpr_options": [1.0, 1.0, 1.0, 1.0, 1.25],  # ~80% at 1.0
    },
    {
        # GNOME desktop, wider hardware range including newer GPUs
        "name": "Ubuntu 24.04",
        "fonts": [
            "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif",
            "Liberation Sans", "Liberation Serif", "Liberation Mono",
            "Noto Sans", "Noto Sans Mono", "Noto Serif",
            "Ubuntu", "Ubuntu Mono", "Ubuntu Condensed",
            "Noto Color Emoji",
        ],
        "screen_resolutions": [
            (1920, 1080), (1920, 1080), (1920, 1080),
            (2560, 1440), (1920, 1200),
        ],
        "hw_options": [
            (4, 8,  "Mesa", "Mesa Intel(R) UHD Graphics 630 (CFL GT2)"),
            (6, 8,  "Mesa", "Mesa Intel(R) Iris(R) Xe Graphics (TGL GT2)"),
            (8, 16, "Mesa", "NVIDIA GeForce GTX 1650/PCIe/SSE2"),
            (8, 16, "Mesa", "Mesa Intel(R) UHD Graphics 770 (ADL-S GT1)"),
            (12, 16, "Mesa", "NVIDIA GeForce RTX 3060/PCIe/SSE2"),
        ],
        "dpr_options": [1.0, 1.0, 1.0, 1.0, 1.25],
    },
    {
        # GNOME, enthusiast distro — tends to be on newer hardware
        "name": "Fedora 41",
        "fonts": [
            "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif",
            "Liberation Sans", "Liberation Serif", "Liberation Mono",
            "Noto Sans", "Noto Sans Mono", "Noto Serif",
            "Cantarell", "Cantarell Bold",
            "Noto Color Emoji",
        ],
        "screen_resolutions": [
            (1920, 1080), (1920, 1080),
            (2560, 1440), (2560, 1440),  # higher % HiDPI
            (3840, 2160),
        ],
        "hw_options": [
            (8, 16, "Mesa", "Mesa Intel(R) Iris(R) Xe Graphics (TGL GT2)"),
            (12, 16, "Mesa", "NVIDIA GeForce RTX 3060/PCIe/SSE2"),
            (12, 32, "Mesa", "NVIDIA GeForce RTX 4060/PCIe/SSE2"),
            (16, 32, "Mesa", "NVIDIA GeForce RTX 4070/PCIe/SSE2"),
            (8, 16, "Mesa", "AMD RADV polaris10 (ACO)"),
        ],
        "dpr_options": [1.0, 1.0, 1.0, 1.25, 1.5],  # more HiDPI
    },
    {
        # GNOME or XFCE — Debian stable is conservative, older hardware
        "name": "Debian 12",
        "fonts": [
            "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif",
            "Liberation Sans", "Liberation Serif", "Liberation Mono",
            "Noto Sans", "Noto Sans Mono", "Noto Serif",
            "Noto Color Emoji",
        ],
        "screen_resolutions": [
            (1920, 1080), (1920, 1080), (1920, 1080),
            (1600, 900), (1366, 768),
        ],
        "hw_options": [
            (2, 4,  "Mesa", "Mesa Intel(R) HD Graphics 530 (SKL GT2)"),
            (4, 8,  "Mesa", "Mesa Intel(R) UHD Graphics 620 (KBL GT2)"),
            (4, 8,  "Mesa", "Mesa Intel(R) UHD Graphics 630 (CFL GT2)"),
            (6, 8,  "Mesa", "NVIDIA GeForce GTX 1060/PCIe/SSE2"),
            (8, 16, "Mesa", "Mesa Intel(R) UHD Graphics 730 (ADL-S GT1)"),
        ],
        "dpr_options": [1.0, 1.0, 1.0, 1.0, 1.0],  # almost always 1.0
    },
    {
        # Arch users are enthusiasts — bleeding-edge hardware, custom setups
        "name": "Arch Linux",
        "fonts": [
            "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif",
            "Liberation Sans", "Liberation Serif", "Liberation Mono",
            "Noto Sans", "Noto Sans Mono", "Noto Serif",
            "Noto Color Emoji",
            # Arch users commonly install these
            "JetBrains Mono", "Fira Code", "Fira Sans",
        ],
        "screen_resolutions": [
            (1920, 1080), (1920, 1080),
            (2560, 1440), (2560, 1440),
            (3440, 1440),  # ultrawide
            (3840, 2160),
        ],
        "hw_options": [
            (8, 16, "Mesa", "Mesa Intel(R) Iris(R) Xe Graphics (TGL GT2)"),
            (12, 32, "Mesa", "NVIDIA GeForce RTX 3060/PCIe/SSE2"),
            (12, 32, "Mesa", "NVIDIA GeForce RTX 4060/PCIe/SSE2"),
            (16, 32, "Mesa", "NVIDIA GeForce RTX 4070/PCIe/SSE2"),
            (16, 32, "Mesa", "AMD RADV polaris10 (ACO)"),
        ],
        "dpr_options": [1.0, 1.0, 1.25, 1.5, 1.5],
    },
]

# Android TTS voices per locale (Google Text-to-Speech engine).
# Voice URI codes match real Google TTS voice identifiers observed in the wild
# (sfg/iog/iom/tpf/rjs/etc.). Each locale ships a "-language" alias and the
# specific named voices Google currently registers for that locale.
ANDROID_VOICES = {
    "en-US": [
        {"name": "English (United States)", "lang": "en-US", "default": True, "localService": True, "voiceURI": "en-us-x-sfg#female_1-local"},
        {"name": "English (United States)", "lang": "en-US", "default": False, "localService": True, "voiceURI": "en-us-x-tpf-local"},
        {"name": "English (United States)", "lang": "en-US", "default": False, "localService": True, "voiceURI": "en-us-x-iog-local"},
        {"name": "English (United States)", "lang": "en-US", "default": False, "localService": True, "voiceURI": "en-us-x-iom-local"},
        {"name": "English United States", "lang": "en-US", "default": False, "localService": True, "voiceURI": "en-US-language"},
    ],
    "en-GB": [
        {"name": "English (United Kingdom)", "lang": "en-GB", "default": True, "localService": True, "voiceURI": "en-gb-x-fis#female_1-local"},
        {"name": "English (United Kingdom)", "lang": "en-GB", "default": False, "localService": True, "voiceURI": "en-gb-x-rjs-local"},
        {"name": "English United Kingdom", "lang": "en-GB", "default": False, "localService": True, "voiceURI": "en-GB-language"},
    ],
    "de-DE": [
        {"name": "Deutsch (Deutschland)", "lang": "de-DE", "default": True, "localService": True, "voiceURI": "de-de-x-deb-local"},
        {"name": "Deutsch (Deutschland)", "lang": "de-DE", "default": False, "localService": True, "voiceURI": "de-de-x-nfh-local"},
        {"name": "Deutsch Deutschland", "lang": "de-DE", "default": False, "localService": True, "voiceURI": "de-DE-language"},
    ],
    "fr-FR": [
        {"name": "français (France)", "lang": "fr-FR", "default": True, "localService": True, "voiceURI": "fr-fr-x-frb-local"},
        {"name": "français (France)", "lang": "fr-FR", "default": False, "localService": True, "voiceURI": "fr-fr-x-vlf-local"},
        {"name": "français France", "lang": "fr-FR", "default": False, "localService": True, "voiceURI": "fr-FR-language"},
    ],
}

# Profile type selection weights: 100% Windows (Android spoofing disabled).
ANDROID_PROFILE_WEIGHT = 0.0

# VPN profile country prefix → IANA timezone.
# Aligns the browser's reported timezone with the VPN exit IP's country so the
# two don't contradict each other as a bot signal.
COUNTRY_TIMEZONES = {
    "australia":   "Australia/Sydney",
    "austria":     "Europe/Vienna",
    "belgium":     "Europe/Brussels",
    "brazil":      "America/Sao_Paulo",
    "bulgaria":    "Europe/Sofia",
    "canada":      "America/Toronto",
    "china":       "Asia/Shanghai",
    "colombia":    "America/Bogota",
    "czech":       "Europe/Prague",
    "czechia":     "Europe/Prague",
    "denmark":     "Europe/Copenhagen",
    "finland":     "Europe/Helsinki",
    "france":      "Europe/Paris",
    "germany":     "Europe/Berlin",
    "greece":      "Europe/Athens",
    "hong":        "Asia/Hong_Kong",
    "hongkong":    "Asia/Hong_Kong",
    "hungary":     "Europe/Budapest",
    "india":       "Asia/Kolkata",
    "indonesia":   "Asia/Jakarta",
    "ireland":     "Europe/Dublin",
    "israel":      "Asia/Jerusalem",
    "italy":       "Europe/Rome",
    "japan":       "Asia/Tokyo",
    "korea":       "Asia/Seoul",
    "latvia":      "Europe/Riga",
    "luxembourg":  "Europe/Luxembourg",
    "malaysia":    "Asia/Kuala_Lumpur",
    "mexico":      "America/Mexico_City",
    "netherlands": "Europe/Amsterdam",
    "newzealand":  "Pacific/Auckland",
    "norway":      "Europe/Oslo",
    "poland":      "Europe/Warsaw",
    "portugal":    "Europe/Lisbon",
    "romania":     "Europe/Bucharest",
    "russia":      "Europe/Moscow",
    "serbia":      "Europe/Belgrade",
    "singapore":   "Asia/Singapore",
    "slovakia":    "Europe/Bratislava",
    "southafrica": "Africa/Johannesburg",
    "spain":       "Europe/Madrid",
    "sweden":      "Europe/Stockholm",
    "switzerland": "Europe/Zurich",
    "taiwan":      "Asia/Taipei",
    "turkey":      "Europe/Istanbul",
    "uae":         "Asia/Dubai",
    "ukraine":     "Europe/Kiev",
    "uk":          "Europe/London",
    "us":          "America/New_York",
    "usa":         "America/New_York",
}

# VPN profile country prefix → browser languages (navigator.languages).
# Aligns the browser's reported language with the VPN exit IP's country.
# Format: (primary language, optional secondary language, Accept-Language header)
# Primary language is first in navigator.languages array and highest q-value in Accept-Language.
COUNTRY_LANGUAGES = {
    "australia":   ("en-AU", "en", "en-AU,en-US;q=0.9,en;q=0.8"),
    "austria":     ("de-AT", "de", "de-AT,de-DE;q=0.9,en;q=0.8"),
    "belgium":     ("nl-BE", "fr", "nl-BE,nl;q=0.9,fr-BE;q=0.8,en;q=0.7"),
    "brazil":      ("pt-BR", "en", "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7"),
    "bulgaria":    ("bg-BG", "en", "bg-BG,bg;q=0.9,en-US;q=0.8,en;q=0.7"),
    "canada":      ("en-CA", "fr", "en-CA,en-US;q=0.9,fr-CA;q=0.8,en;q=0.7"),
    "china":       ("zh-CN", "en", "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7"),
    "colombia":    ("es-CO", "en", "es-CO,es;q=0.9,en-US;q=0.8,en;q=0.7"),
    "czech":       ("cs-CZ", "en", "cs-CZ,cs;q=0.9,en-US;q=0.8,en;q=0.7"),
    "czechia":     ("cs-CZ", "en", "cs-CZ,cs;q=0.9,en-US;q=0.8,en;q=0.7"),
    "denmark":     ("da-DK", "en", "da-DK,da;q=0.9,en-US;q=0.8,en;q=0.7"),
    "finland":     ("fi-FI", "en", "fi-FI,fi;q=0.9,en-US;q=0.8,en;q=0.7"),
    "france":      ("fr-FR", "en", "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7"),
    "germany":     ("de-DE", "en", "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"),
    "greece":      ("el-GR", "en", "el-GR,el;q=0.9,en-US;q=0.8,en;q=0.7"),
    "hong":        ("zh-HK", "en", "zh-HK,zh;q=0.9,en-US;q=0.8,en;q=0.7"),
    "hongkong":    ("zh-HK", "en", "zh-HK,zh;q=0.9,en-US;q=0.8,en;q=0.7"),
    "hungary":     ("hu-HU", "en", "hu-HU,hu;q=0.9,en-US;q=0.8,en;q=0.7"),
    "india":       ("en-IN", "hi", "en-IN,hi;q=0.9,en-US;q=0.8,en;q=0.7"),
    "indonesia":   ("id-ID", "en", "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7"),
    "ireland":     ("en-IE", "en", "en-IE,en-GB;q=0.9,en-US;q=0.8,en;q=0.7"),
    "israel":      ("he-IL", "en", "he-IL,he;q=0.9,en-US;q=0.8,en;q=0.7,ar;q=0.6"),
    "italy":       ("it-IT", "en", "it-IT,it;q=0.9,en-US;q=0.8,en;q=0.7"),
    "japan":       ("ja-JP", "en", "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7"),
    "korea":       ("ko-KR", "en", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7"),
    "latvia":      ("lv-LV", "en", "lv-LV,lv;q=0.9,en-US;q=0.8,en;q=0.7,ru;q=0.6"),
    "luxembourg":  ("fr-LU", "de", "fr-LU,fr;q=0.9,de-LU;q=0.8,en;q=0.7"),
    "malaysia":    ("en-MY", "ms", "en-MY,ms;q=0.9,en-US;q=0.8,en;q=0.7"),
    "mexico":      ("es-MX", "en", "es-MX,es;q=0.9,en-US;q=0.8,en;q=0.7"),
    "netherlands": ("nl-NL", "en", "nl-NL,nl;q=0.9,en-US;q=0.8,en;q=0.7"),
    "newzealand":  ("en-NZ", "en", "en-NZ,en-GB;q=0.9,en-US;q=0.8,en;q=0.7"),
    "norway":      ("no-NO", "en", "no-NO,no;q=0.9,en-US;q=0.8,en;q=0.7"),
    "poland":      ("pl-PL", "en", "pl-PL,pl;q=0.9,en-US;q=0.8,en;q=0.7"),
    "portugal":    ("pt-PT", "en", "pt-PT,pt;q=0.9,en-US;q=0.8,en;q=0.7"),
    "romania":     ("ro-RO", "en", "ro-RO,ro;q=0.9,en-US;q=0.8,en;q=0.7"),
    "russia":      ("ru-RU", "en", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"),
    "serbia":      ("sr-RS", "en", "sr-RS,sr;q=0.9,en-US;q=0.8,en;q=0.7"),
    "singapore":   ("en-SG", "zh", "en-SG,en;q=0.9,zh-CN;q=0.8,en-US;q=0.7"),
    "slovakia":    ("sk-SK", "en", "sk-SK,sk;q=0.9,en-US;q=0.8,en;q=0.7"),
    "southafrica": ("en-ZA", "en", "en-ZA,en;q=0.9,en-GB;q=0.8,en-US;q=0.7"),
    "spain":       ("es-ES", "en", "es-ES,es;q=0.9,en-US;q=0.8,en;q=0.7"),
    "sweden":      ("sv-SE", "en", "sv-SE,sv;q=0.9,en-US;q=0.8,en;q=0.7"),
    "switzerland": ("de-CH", "en", "de-CH,de;q=0.9,fr-CH;q=0.8,en;q=0.7"),
    "taiwan":      ("zh-TW", "en", "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7"),
    "turkey":      ("tr-TR", "en", "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7"),
    "uae":         ("ar-AE", "en", "ar-AE,ar;q=0.9,en-US;q=0.8,en;q=0.7"),
    "ukraine":     ("uk-UA", "en", "uk-UA,uk;q=0.9,en-US;q=0.8,en;q=0.7,ru;q=0.6"),
    "uk":          ("en-GB", "en", "en-GB,en;q=0.9,en-US;q=0.8,en;q=0.7"),
    "us":          ("en-US", "en", "en-US,en;q=0.9"),
    "usa":         ("en-US", "en", "en-US,en;q=0.9"),
}

# Country → keyboard layout map for navigator.keyboard.getLayoutMap().
# Aligns the reported keyboard layout with the VPN exit country.
KEYBOARD_LAYOUTS = {
    "us": {
        "KeyQ": "q", "KeyW": "w", "KeyE": "e", "KeyR": "r", "KeyT": "t", "KeyY": "y",
        "KeyU": "u", "KeyI": "i", "KeyO": "o", "KeyP": "p", "KeyA": "a", "KeyS": "s",
        "KeyD": "d", "KeyF": "f", "KeyG": "g", "KeyH": "h", "KeyJ": "j", "KeyK": "k",
        "KeyL": "l", "KeyZ": "z", "KeyX": "x", "KeyC": "c", "KeyV": "v", "KeyB": "b",
        "KeyN": "n", "KeyM": "m",
    },
    "uk": {
        "KeyQ": "q", "KeyW": "w", "KeyE": "e", "KeyR": "r", "KeyT": "t", "KeyY": "y",
        "KeyU": "u", "KeyI": "i", "KeyO": "o", "KeyP": "p", "KeyA": "a", "KeyS": "s",
        "KeyD": "d", "KeyF": "f", "KeyG": "g", "KeyH": "h", "KeyJ": "j", "KeyK": "k",
        "KeyL": "l", "KeyZ": "z", "KeyX": "x", "KeyC": "c", "KeyV": "v", "KeyB": "b",
        "KeyN": "n", "KeyM": "m", "KeyOEM_3": "'@",
    },
    "germany": {
        "KeyQ": "q", "KeyW": "w", "KeyE": "e", "KeyR": "r", "KeyT": "t", "KeyZ": "z",
        "KeyU": "u", "KeyI": "i", "KeyO": "o", "KeyP": "p", "KeyA": "a", "KeyS": "s",
        "KeyD": "d", "KeyF": "f", "KeyG": "g", "KeyH": "h", "KeyJ": "j", "KeyK": "k",
        "KeyL": "l", "KeyY": "y", "KeyX": "x", "KeyC": "c", "KeyV": "v", "KeyB": "b",
        "KeyN": "n", "KeyM": "m", "KeyOEM_4": "ö", "KeyOEM_6": "ä",
    },
    "france": {
        "KeyA": "q", "KeyZ": "w", "KeyE": "e", "KeyR": "r", "KeyT": "t", "KeyY": "y",
        "KeyU": "u", "KeyI": "i", "KeyO": "o", "KeyP": "p", "KeyQ": "a", "KeyS": "s",
        "KeyD": "d", "KeyF": "f", "KeyG": "g", "KeyH": "h", "KeyJ": "j", "KeyK": "k",
        "KeyL": "l", "KeyM": "m", "KeyW": "z", "KeyX": "x", "KeyC": "c", "KeyV": "v",
        "KeyB": "b", "KeyN": "n", "KeyOEM_1": "ù", "KeyOEM_2": "è", "KeyOEM_3": "é",
    },
    "belgium": {
        "KeyA": "q", "KeyZ": "w", "KeyE": "e", "KeyR": "r", "KeyT": "t", "KeyY": "y",
        "KeyU": "u", "KeyI": "i", "KeyO": "o", "KeyP": "p", "KeyQ": "a", "KeyS": "s",
        "KeyD": "d", "KeyF": "f", "KeyG": "g", "KeyH": "h", "KeyJ": "j", "KeyK": "k",
        "KeyL": "l", "KeyM": "m", "KeyW": "z", "KeyX": "x", "KeyC": "c", "KeyV": "v",
        "KeyB": "b", "KeyN": "n", "KeyOEM_1": "ù", "KeyOEM_2": "è", "KeyOEM_3": "é",
    },
    "japan": {
        "KeyQ": "q", "KeyW": "w", "KeyE": "e", "KeyR": "r", "KeyT": "t", "KeyY": "y",
        "KeyU": "u", "KeyI": "i", "KeyO": "o", "KeyP": "p", "KeyA": "a", "KeyS": "s",
        "KeyD": "d", "KeyF": "f", "KeyG": "g", "KeyH": "h", "KeyJ": "j", "KeyK": "k",
        "KeyL": "l", "KeyZ": "z", "KeyX": "x", "KeyC": "c", "KeyV": "v", "KeyB": "b",
        "KeyN": "n", "KeyM": "m",
    },
}

_KEYBOARD_KEYS = sorted(KEYBOARD_LAYOUTS.keys(), key=lambda x: -len(x))

# Pre-sorted country lookup tables (longest prefix first) so profile_to_*
# functions don't re-sort on every call.
_SORTED_TIMEZONES = sorted(COUNTRY_TIMEZONES.items(), key=lambda x: -len(x[0]))
_SORTED_LANGUAGES = sorted(COUNTRY_LANGUAGES.items(), key=lambda x: -len(x[0]))


def human_delay(lo: float, hi: float) -> float:
    """Return a human-like delay in [lo, hi] using a clipped log-normal distribution.

    Log-normal has a long right tail (occasional long pauses) that uniform lacks,
    making it statistically harder to distinguish from real user timing.
    """
    if lo >= hi:
        return lo
    mid = (lo + hi) / 2
    spread = (hi - lo) / 2
    # sigma controls the skew; 0.6 gives a moderate right tail
    v = random.lognormvariate(0, 0.6)
    # Scale so median lands near the middle of [lo, hi]
    v = mid + (v - 1.0) * spread
    return max(lo, min(hi, v))


def watch_percentage() -> float:
    """Return a realistic watch percentage.

    Videos must play through for the view to count:
      - ~30% partial (60-85%): watched most of it
      - ~70% engaged (85-110%): watched through (>100% = slight overshoot)
    """
    r = random.random()
    if r < 0.30:
        return random.uniform(0.60, 0.85)
    return random.uniform(0.85, 1.10)


def _prefix_matches(name: str, prefix: str) -> bool:
    """startswith() check that requires a word boundary (non-letter) after the prefix.

    Prevents 'ukraine' from matching 'uk', 'austria' from matching 'au', etc.
    """
    if not name.startswith(prefix):
        return False
    return len(name) == len(prefix) or not name[len(prefix)].isalpha()


def _normalize_profile(name: str) -> str:
    """Normalize a VPN profile filename for country prefix matching."""
    return name.lower().replace(".ovpn", "").replace("_", "-")


def profile_to_keyboard_map(profile_name: str) -> dict:
    """Return a keyboard layout map matching the VPN exit country."""
    name = _normalize_profile(profile_name)
    for prefix in _KEYBOARD_KEYS:
        if _prefix_matches(name, prefix):
            return KEYBOARD_LAYOUTS[prefix]
    if not hasattr(profile_to_keyboard_map, "_warned"):
        profile_to_keyboard_map._warned = set()
    if profile_name not in profile_to_keyboard_map._warned:
        profile_to_keyboard_map._warned.add(profile_name)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            with open(DEBUG_LOG, "a") as f:
                f.write(f"[{ts}] Unknown keyboard for profile '{profile_name}', using US layout\n")
        except Exception:
            pass
    return KEYBOARD_LAYOUTS["us"]


def profile_to_timezone(profile_name: str) -> str:
    """Return an IANA timezone that matches the VPN exit country.

    Logs a warning if the country cannot be determined from the profile name.
    """
    name = _normalize_profile(profile_name)
    for prefix, tz in _SORTED_TIMEZONES:
        if _prefix_matches(name, prefix):
            return tz
    # Log fallback once per unique profile
    if not hasattr(profile_to_timezone, "_warned"):
        profile_to_timezone._warned = set()
    if profile_name not in profile_to_timezone._warned:
        profile_to_timezone._warned.add(profile_name)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            with open(DEBUG_LOG, "a") as f:
                f.write(f"[{ts}] Unknown country in profile '{profile_name}', using default timezone\n")
        except Exception:
            pass
    return "America/New_York"


def profile_to_languages(profile_name: str) -> tuple:
    """Return (primary_lang, secondary_lang, accept_language_header) for the VPN exit country.

    Returns:
        tuple: (primary_language, secondary_language, Accept-Language header string)

    Logs a warning if the country cannot be determined from the profile name.
    """
    name = _normalize_profile(profile_name)
    for prefix, langs in _SORTED_LANGUAGES:
        if _prefix_matches(name, prefix):
            return langs
    # Log fallback once per unique profile
    if not hasattr(profile_to_languages, "_warned"):
        profile_to_languages._warned = set()
    if profile_name not in profile_to_languages._warned:
        profile_to_languages._warned.add(profile_name)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            with open(DEBUG_LOG, "a") as f:
                f.write(f"[{ts}] Unknown country in profile '{profile_name}', using default languages\n")
        except Exception:
            pass
    return ("en-US", "en", "en-US,en;q=0.9")


def _is_waking_hours(profile_name: str) -> bool:
    """Return True if it's currently between 08:00 and 22:00 in the profile's country."""
    tz_name = profile_to_timezone(profile_name)
    try:
        local_hour = datetime.now(ZoneInfo(tz_name)).hour
        return 8 <= local_hour < 22
    except Exception:
        return True  # unknown timezone: don't exclude


def chrome_version_from_ua(ua: str) -> str:
    """Extract the major Chrome/Chromium version from a UA string."""
    m = re.search(r"Chrome/(\d+)", ua)
    return m.group(1) if m else "120"


def chrome_full_version_from_ua(ua: str) -> str:
    """Extract the full 4-part Chrome version (e.g. '118.0.5993.120') from a UA string."""
    m = re.search(r"Chrome/(\d+\.\d+\.\d+\.\d+)", ua)
    return m.group(1) if m else chrome_version_from_ua(ua) + ".0.0.0"


def _gre_version_brand(major: str) -> tuple[str, str]:
    """Return the correct 'GREASE' brand string for a given Chrome major version.

    Chrome rotates the GREASE (randomly-named) brand periodically. Using the
    wrong one is a detection signal. The format and version number change
    depending on the Chrome version range.
    """
    v = int(major)
    if v >= 148:
        return 'Not)A;Brand', '99'
    if v >= 143:
        return 'Not"A)Brand', '99'
    if v >= 140:
        return 'Not;A=Brand', '99'
    if v >= 136:
        return 'Not"A)Brand', '99'
    if v >= 133:
        return 'Not)A;Brand', '99'
    if v >= 131:
        return 'Not_A Brand', '24'
    if v >= 125:
        return 'Not/A)Brand', '8'
    if v >= 122:
        return 'Not:A-Brand', '24'
    if v >= 119:
        return 'Not;A=Brand', '99'
    return 'Not_A Brand', '8'


def _fmt_keyboard_map(kb: dict) -> str:  # type: ignore[type-arg]
    """Format a keyboard layout dict into JS Map entries, e.g. [['KeyQ','q'], ...]"""
    if not kb:
        kb = {"KeyQ": "q", "KeyW": "w", "KeyE": "e", "KeyR": "r", "KeyT": "t", "KeyY": "y",
              "KeyU": "u", "KeyI": "i", "KeyO": "o", "KeyP": "p", "KeyA": "a", "KeyS": "s",
              "KeyD": "d", "KeyF": "f", "KeyG": "g", "KeyH": "h", "KeyJ": "j", "KeyK": "k",
              "KeyL": "l", "KeyZ": "z", "KeyX": "x", "KeyC": "c", "KeyV": "v", "KeyB": "b",
              "KeyN": "n", "KeyM": "m"}
    entries = ", ".join(f"[{json.dumps(k)}, {json.dumps(v)}]" for k, v in kb.items())
    return f"[{entries}]"


def _webgpu_from_webgl(webgl_renderer: str) -> dict:
    """Derive plausible WebGPU adapter info from the spoofed WebGL renderer.

    WebGPU's requestAdapterInfo() must be consistent with the WebGL
    UNMASKED_RENDERER — a mismatch (e.g. Intel WebGPU + NVIDIA WebGL) is
    a strong bot signal.
    """
    r = webgl_renderer.lower()
    # Map vendor ID and architecture from the GPU family in the WebGL string
    if "nvidia" in r:
        if "rtx 4080" in r:
            return {"vendor": "0x10de", "device": "0x2704", "architecture": "ada", "description": "NVIDIA GeForce RTX 4080"}
        if "rtx 4070" in r:
            return {"vendor": "0x10de", "device": "0x2786", "architecture": "ada", "description": "NVIDIA GeForce RTX 4070"}
        if "rtx 4060" in r:
            return {"vendor": "0x10de", "device": "0x2882", "architecture": "ada", "description": "NVIDIA GeForce RTX 4060"}
        if "rtx 40" in r:
            return {"vendor": "0x10de", "device": "0x2786", "architecture": "ada", "description": "NVIDIA GeForce RTX 4070"}
        if "rtx 30" in r:
            return {"vendor": "0x10de", "device": "0x2504", "architecture": "ampere", "description": "NVIDIA GeForce RTX 3060"}
        if "rtx 20" in r:
            return {"vendor": "0x10de", "device": "0x1f02", "architecture": "turing", "description": "NVIDIA GeForce RTX 2060"}
        if "gtx 1660" in r:
            return {"vendor": "0x10de", "device": "0x2184", "architecture": "turing", "description": "NVIDIA GeForce GTX 1660 Ti"}
        if "gtx 1650" in r:
            return {"vendor": "0x10de", "device": "0x1f82", "architecture": "turing", "description": "NVIDIA GeForce GTX 1650"}
        if "gtx 1060" in r:
            return {"vendor": "0x10de", "device": "0x1c03", "architecture": "pascal", "description": "NVIDIA GeForce GTX 1060"}
        return {"vendor": "0x10de", "device": "0x2504", "architecture": "ampere", "description": "NVIDIA GeForce RTX 3060"}
    if "radeon" in r or "amd" in r or "radv" in r:
        if "rx 7600" in r:
            return {"vendor": "0x1002", "device": "0x7480", "architecture": "rdna3", "description": "AMD Radeon RX 7600"}
        if "rx 6800" in r:
            return {"vendor": "0x1002", "device": "0x73bf", "architecture": "rdna2", "description": "AMD Radeon RX 6800 XT"}
        if "rx 6700" in r:
            return {"vendor": "0x1002", "device": "0x73df", "architecture": "rdna2", "description": "AMD Radeon RX 6700 XT"}
        if "rx 6600" in r:
            return {"vendor": "0x1002", "device": "0x73ff", "architecture": "rdna2", "description": "AMD Radeon RX 6600 XT"}
        if "rx 580" in r or "rx 570" in r or "polaris" in r:
            return {"vendor": "0x1002", "device": "0x67df", "architecture": "polaris", "description": "AMD Radeon RX 580"}
        return {"vendor": "0x1002", "device": "0x73ff", "architecture": "rdna2", "description": "AMD Radeon RX 6600 XT"}
    # Intel integrated graphics
    if "uhd graphics 770" in r:
        return {"vendor": "0x8086", "device": "0x4680", "architecture": "gen12", "description": "Intel(R) UHD Graphics 770"}
    if "uhd graphics 730" in r:
        return {"vendor": "0x8086", "device": "0x4c8a", "architecture": "gen12", "description": "Intel(R) UHD Graphics 730"}
    if "iris(r) xe" in r or "iris.xe" in r:
        return {"vendor": "0x8086", "device": "0x9a49", "architecture": "gen12", "description": "Intel(R) Iris(R) Xe Graphics"}
    if "uhd graphics 630" in r:
        return {"vendor": "0x8086", "device": "0x9bc4", "architecture": "gen9", "description": "Intel(R) UHD Graphics 630"}
    if "uhd graphics 620" in r:
        return {"vendor": "0x8086", "device": "0x5917", "architecture": "gen9", "description": "Intel(R) UHD Graphics 620"}
    if "hd graphics 620" in r:
        return {"vendor": "0x8086", "device": "0x5916", "architecture": "gen9", "description": "Intel(R) HD Graphics 620"}
    if "hd graphics 530" in r:
        return {"vendor": "0x8086", "device": "0x1912", "architecture": "gen9", "description": "Intel(R) HD Graphics 530"}
    if "iris.plus" in r or "iris(r) plus" in r:
        return {"vendor": "0x8086", "device": "0x3ea9", "architecture": "gen9", "description": "Intel(R) Iris(R) Plus Graphics 655"}
    return {"vendor": "0x8086", "device": "0x9bc4", "architecture": "gen9", "description": "Intel(R) UHD Graphics 630"}


def make_fingerprint_js(
    *,
    chrome_version: str,
    chrome_full_version: str,
    is_edge: bool,
    hw_concurrency: int,
    device_memory: int,
    screen_w: int, screen_h: int, avail_h: int,
    outer_w: int, outer_h: int,
    viewport_w: int, viewport_h: int,
    webgl_vendor: str, webgl_renderer: str,
    webgpu_info: dict,
    languages: list,  # navigator.languages array
    device_pixel_ratio: float,
    net_downlink: float,
    net_rtt: int,
    heap_limit: int,
    heap_total: int,
    heap_used: int,
    keyboard_map: dict = None,
    linux_fonts: list = None,
    battery_level: float = 1.0,
    battery_charging: bool = True,
    canvas_salt: int = 3571,
    canvas_threshold: int = 3,
) -> str:
    """Build the per-session anti-fingerprinting init script."""
    brand = "Microsoft Edge" if is_edge else "Google Chrome"
    gre_brand, gre_version = _gre_version_brand(chrome_version)
    gre_full = f"{gre_version}.0.0.0"

    # JS-safe quoting for brand strings: some GREASE brands contain special chars
    # (quotes, parens) that need single-quote wrapping or escaping.
    def _js_str(s):
        """Quote a string for JS, using single quotes if it contains double quotes."""
        if '"' in s:
            return "'" + s.replace("'", "\\'") + "'"
        return '"' + s + '"'

    js_brand = _js_str(brand)
    js_gre_brand = _js_str(gre_brand)
    langs_js = '[' + ', '.join(f"'{lang}'" for lang in languages) + ']'

    # NaCl/PNaCL plugins were removed in Chrome 131.
    # Including them on newer versions is a detection signal.
    _nacl_block = ""
    if int(chrome_version) < 131:
        _nacl_block = """
            const _naclMime = _mkMime('application/x-nacl', '', '');
            const _pnaclMime = _mkMime('application/x-pnacl', '', '');
            const _p2 = _mkPlugin('Native Client', 'internal-nacl-plugin', '', [_naclMime, _pnaclMime]);
            _plugins.push(_p2);
            _allMimes.push(_naclMime, _pnaclMime);
"""

    # Pre-build plugins block for desktop Linux (same 2 PDF plugins as Windows Chrome).
    _plugins_block = f"""
    // ── navigator.plugins — Chrome reports standard PDF plugins ──────────
    // Chrome 131+ removed deprecated plugin types: only 2 plugins remain.
    // An empty PluginArray is a detection signal on bot test suites.
    const _mkMime = (type, suffixes, desc) =>
        Object.create(MimeType.prototype, {{
            type: {{ value: type, enumerable: true, configurable: true }},
            suffixes: {{ value: suffixes, enumerable: true, configurable: true }},
            description: {{ value: desc, enumerable: true, configurable: true }},
        }});
    const _mkPlugin = (name, fname, desc, mimes) => {{
        const p = Object.create(Plugin.prototype);
        Object.defineProperty(p, 'name', {{ value: name, enumerable: true, configurable: true }});
        Object.defineProperty(p, 'filename', {{ value: fname, enumerable: true, configurable: true }});
        Object.defineProperty(p, 'description', {{ value: desc, enumerable: true, configurable: true }});
        Object.defineProperty(p, 'length', {{ value: mimes.length, enumerable: true, configurable: true }});
        mimes.forEach((m, i) => Object.defineProperty(p, i, {{ value: m, enumerable: true, configurable: true }}));
        mimes.forEach(m => Object.defineProperty(m, 'enabledPlugin', {{ get: () => p, enumerable: true, configurable: true }}));
        return p;
    }};
    try {{
        const _pdfMime1 = _mkMime('application/x-google-chrome-pdf', 'pdf', 'Portable Document Format');
        const _pdfMime2 = _mkMime('application/pdf', 'pdf', '');
        const _p0 = _mkPlugin('Chrome PDF Plugin', 'internal-pdf-viewer', 'Portable Document Format', [_pdfMime1]);
        const _p1 = _mkPlugin('Chrome PDF Viewer', 'mhjfbmdgcfjbbpaeojofohoefgiehjai', '', [_pdfMime2]);
        let _allMimes = [_pdfMime1, _pdfMime2];
        let _plugins = [_p0, _p1];
        {_nacl_block}

        // Build proper MimeTypeArray and PluginArray proxies
        const _pa = Object.create(PluginArray.prototype);
        _plugins.forEach((p, i) => Object.defineProperty(_pa, i, {{ value: p, enumerable: true }}));
        Object.defineProperty(_pa, 'length', {{ value: _plugins.length, enumerable: true }});
        _pa[Symbol.iterator] = function*() {{ yield* _plugins; }};
        def(navigator, 'plugins', _pa);

        const _ma = Object.create(MimeTypeArray.prototype);
        _allMimes.forEach((m, i) => Object.defineProperty(_ma, i, {{ value: m, enumerable: true }}));
        Object.defineProperty(_ma, 'length', {{ value: _allMimes.length, enumerable: true }});
        def(navigator, 'mimeTypes', _ma);
    }} catch(e) {{
        // Fallback: empty arrays (better than nothing)
        const _pa = [];
        try {{ if (window.PluginArray) Object.setPrototypeOf(_pa, PluginArray.prototype); }} catch(e2) {{}}
        def(navigator, 'plugins', _pa);
    }}"""

    # Pre-build chrome stub — Proxy-wrapped native functions for toString preservation.
    _chrome_block = ""
    # chrome.loadTimes() and csi() were removed in Chrome 130.
    _deprecated_apis = ""
    if int(chrome_version) < 130:
        _deprecated_apis = f"""
        loadTimes: function() {{
            const t = (performance && performance.timing) || {{}};
            const ns = t.navigationStart || (Date.now() - 5000);
            const now = Date.now();
            const dur = Math.max(now - ns, 800);
            return {{
                requestTime:                  (ns - 50) / 1000,
                startLoadTime:                ns / 1000,
                commitLoadTime:               (t.responseStart || ns + Math.floor(dur * 0.15)) / 1000,
                finishDocumentLoadTime:       (t.domContentLoadedEventEnd || ns + Math.floor(dur * 0.55)) / 1000,
                finishLoadTime:               (t.loadEventEnd || now) / 1000,
                firstPaintTime:               (t.responseStart || ns + Math.floor(dur * 0.25)) / 1000,
                firstPaintAfterLoadTime:      0,
                navigationType:               'Other',
                wasFetchedViaSpdy:            true,
                wasNpnNegotiated:             true,
                npnNegotiatedProtocol:        'h2',
                wasAlternateProtocolAvailable: false,
                connectionInfo:               'h2',
            }};
        }},
        csi: function() {{
            const t = (performance && performance.timing) || {{}};
            const ns = t.navigationStart || (Date.now() - 5000);
            const now = Date.now();
            return {{
                startE:  ns,
                onloadT: t.loadEventEnd || now,
                pageT:   Math.max(now - ns, 0),
                tran:    15,
            }};
        }},"""
    _chrome_block = f"""
    // ── window.chrome stub ────────────────────────────────────────────────
    // Grab original native functions before overwriting so Proxy wrapping
    // preserves [native code] in toString() — a key bot detection check.
    const _origCRT = (window.chrome && window.chrome.runtime) || {{}};
    const _origConn = (typeof _origCRT.connect === 'function') ? _origCRT.connect : function() {{}};
    const _origSend = (typeof _origCRT.sendMessage === 'function') ? _origCRT.sendMessage : function() {{}};
    window.chrome = {{
        runtime: {{
            connect: new Proxy(_origConn, {{
                apply: () => ({{ onMessage: {{ addListener: function() {{}} }}, postMessage: function() {{}}, disconnect: function() {{}} }})
            }}),
            sendMessage: new Proxy(_origSend, {{
                apply: () => {{}}
            }}),
            id: undefined,
        }},
        {_deprecated_apis}
    }};"""

    # Keyboard layout map — desktop Linux (X11/Wayland) leaks host layout.
    _keyboard_block = f"""
    // ── Keyboard layout map ────────────────────────────────────────────────
    // Always return the country-aligned spoofed map. Deferring to the real
    // getLayoutMap() leaks the host X11/Wayland layout, which contradicts the
    // VPN exit country (e.g., German VPN + US-layout host = bot signal).
    try {{
        if (navigator.keyboard && navigator.keyboard.getLayoutMap) {{
            const _kbEntries = {_fmt_keyboard_map(keyboard_map)};
            navigator.keyboard.getLayoutMap = new Proxy(
                navigator.keyboard.getLayoutMap,
                {{ apply: () => Promise.resolve(new Map(_kbEntries)) }}
            );
        }}
    }} catch(e) {{}}"""

    # Pre-build OS-specific JS blocks to avoid complex inline conditionals.

    # Speech synthesis voices — Linux Chrome typically has no local TTS voices.
    _voices_js = "const _voices = [];"

    # Font list — Linux desktop fonts from the profile.
    _os_fonts = linux_fonts or [
        "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif",
        "Liberation Sans", "Liberation Serif", "Liberation Mono",
        "Noto Sans", "Noto Sans Mono", "Noto Serif", "Noto Color Emoji",
    ]
    _fonts_js = json.dumps(_os_fonts)

    # Media devices — Linux desktop with PipeWire/PulseAudio.
    # Empty labels (no getUserMedia permission granted). 64-char hex deviceIds.
    _dev_in = secrets.token_hex(32)
    _dev_out = secrets.token_hex(32)
    _grp = secrets.token_hex(32)
    _media_devices_js = f"""return [
                    {{ deviceId: '{_dev_in}', kind: 'audioinput', label: '', groupId: '{_grp}' }},
                    {{ deviceId: '{_dev_out}', kind: 'audiooutput', label: '', groupId: '{_grp}' }},
                ];"""

    # No touch block needed for desktop Linux.
    _touch_block = ""

    # WebGPU adapter info spoofing.
    _webgpu_block = f"""
    // ── WebGPU adapter info ────────────────────────────────────────────────
    // Headless Linux Chrome leaks the real GPU via navigator.gpu.requestAdapter().
    // WebGPU info must be consistent with the WebGL renderer — a mismatch is a
    // strong bot signal.
    try {{
        if (navigator.gpu && navigator.gpu.requestAdapter) {{
            const _origRA = navigator.gpu.requestAdapter.bind(navigator.gpu);
            navigator.gpu.requestAdapter = async (opts) => {{
                try {{
                    const adapter = await _origRA(opts);
                    if (!adapter) return null;
                    const _origRI = adapter.requestAdapterInfo ? adapter.requestAdapterInfo.bind(adapter) : null;
                    adapter.requestAdapterInfo = async () => ({{
                        vendor: '{webgpu_info.get("vendor", "0x8086")}',
                        device: '{webgpu_info.get("device", "0x9bc4")}',
                        architecture: '{webgpu_info.get("architecture", "gen9")}',
                        description: '{webgpu_info.get("description", "Intel(R) UHD Graphics 630")}',
                    }});
                    return adapter;
                }} catch(e) {{ return null; }}
            }};
        }}
    }} catch(e) {{}}
"""

    # Build the worker-side preamble. Playwright already propagates userAgent
    # to workers; we only need to patch the props it doesn't.
    _worker_platform = "Linux x86_64"
    _worker_preamble_source = (
        "(function(){"
        "try{"
        "  var wn=(typeof WorkerNavigator!=='undefined')?WorkerNavigator.prototype:null;"
        "  if(!wn){var d=function(p,v){try{Object.defineProperty(navigator,p,{get:function(){return v;},configurable:true,enumerable:true});}catch(e){}};}"
        "  else{var d=function(p,v){try{Object.defineProperty(wn,p,{get:function(){return v;},configurable:true,enumerable:true});}catch(e){}};}"
        f"  d('webdriver',false);"
        f"  d('platform',{json.dumps(_worker_platform)});"
        f"  d('hardwareConcurrency',{hw_concurrency});"
        f"  d('deviceMemory',{device_memory});"
        f"  d('languages',{json.dumps(languages)});"
        "}catch(e){}"
        "})();"
    )
    worker_preamble_js = json.dumps(_worker_preamble_source)

    return f"""
(() => {{
    // def() redirects navigator/screen/window/document/performance defines to
    // their respective prototypes. Real Chrome exposes these properties as
    // accessors on Navigator.prototype, Screen.prototype, etc. — putting them
    // as *own* properties on the instance is detectable via
    // Object.getOwnPropertyDescriptor(navigator, 'webdriver') !== undefined.
    const _protoFor = (obj) => {{
        try {{
            if (obj === navigator   && typeof Navigator   !== 'undefined') return Navigator.prototype;
            if (obj === screen      && typeof Screen      !== 'undefined') return Screen.prototype;
            if (obj === window      && typeof Window      !== 'undefined') return Window.prototype;
            if (obj === document    && typeof Document    !== 'undefined') return Document.prototype;
            if (obj === performance && typeof Performance !== 'undefined') return Performance.prototype;
        }} catch(e) {{}}
        return null;
    }};
    const def = (obj, prop, val) => {{
        const proto = _protoFor(obj);
        const target = proto || obj;
        const origDesc = Object.getOwnPropertyDescriptor(target, prop);
        let getter;
        if (origDesc && origDesc.get && typeof origDesc.get === 'function') {{
            // Wrap original native getter via Proxy — V8 unwraps Proxies
            // for Function.prototype.toString(), preserving [native code].
            getter = new Proxy(origDesc.get, {{ apply: () => val }});
        }} else {{
            getter = new Proxy(function() {{ return val; }}, {{ apply: () => val }});
        }}
        try {{ Object.defineProperty(target, prop, {{ get: getter, configurable: true, enumerable: true }}); }} catch(e) {{}}
    }};

    // ── navigator core ────────────────────────────────────────────────────
    def(navigator, 'webdriver',           false);
    def(navigator, 'platform',            'Linux x86_64');
    def(navigator, 'vendor',              'Google Inc.');
    def(navigator, 'hardwareConcurrency', {hw_concurrency});
    def(navigator, 'deviceMemory',        {device_memory});
    def(navigator, 'languages',           {langs_js});

    {_plugins_block}

    // ── User-Agent Client Hints (UA-CH) ───────────────────────────────────
    const _brands = [
        {{ brand: {js_gre_brand},   version: "{gre_version}" }},
        {{ brand: "Chromium",        version: "{chrome_version}" }},
        {{ brand: {js_brand},        version: "{chrome_version}" }},
    ];
    {{
        const _uadProto = (window.NavigatorUAData && window.NavigatorUAData.prototype) || Object.prototype;
        const _uad = Object.create(_uadProto);
        Object.defineProperties(_uad, {{
            brands:   {{ value: _brands, enumerable: true }},
            mobile:   {{ value: false, enumerable: true }},
            platform: {{ value: 'Linux', enumerable: true }},
        }});
        _uad.getHighEntropyValues = (hints) => Promise.resolve({{
            brands: _brands,
            mobile: false,
            platform: 'Linux',
            platformVersion: '',
            architecture: 'x86',
            bitness: '64',
            wow64: false,
            model: '',
            uaFullVersion: '{chrome_full_version}',
            fullVersionList: [
                {{ brand: {js_gre_brand},   version: "{gre_full}" }},
                {{ brand: "Chromium",        version: "{chrome_full_version}" }},
                {{ brand: {js_brand},        version: "{chrome_full_version}" }},
            ],
        }});
        _uad.toJSON = () => ({{ brands: _brands, mobile: false, platform: 'Linux' }});
        def(navigator, 'userAgentData', _uad);
    }}

    // ── screen + window geometry ──────────────────────────────────────────
    def(screen, 'width',       {screen_w});
    def(screen, 'height',      {screen_h});
    def(screen, 'availWidth',  {screen_w});
    def(screen, 'availHeight', {avail_h});
    def(screen, 'colorDepth',  24);
    def(screen, 'pixelDepth',  24);
    def(window, 'outerWidth',  {outer_w});
    def(window, 'outerHeight', {outer_h});
    def(window, 'screenX',     0);
    def(window, 'screenY',     0);
    def(window, 'screenLeft',  0);
    def(window, 'screenTop',   0);

    // ── visualViewport ───────────────────────────────────────────────────
    // On Android, visualViewport.height < innerHeight due to the address bar
    // (typically 50-80px shorter). On desktop, they're equal.
    try {{
        if (window.visualViewport) {{
            const _vvBase = {{
                offsetLeft: 0,
                offsetTop: 0,
                pageLeft: 0,
                pageTop: 0,
                width: {viewport_w},
                height: {viewport_h},
                scale: 1.0,
                onresize: null,
                onscroll: null,
            }};
            Object.keys(_vvBase).forEach(k => {{
                try {{
                    Object.defineProperty(window.visualViewport, k, {{
                        get: () => _vvBase[k],
                        configurable: true, enumerable: true,
                    }});
                }} catch(e) {{}}
            }});
        }}
    }} catch(e) {{}}

    {_chrome_block}

    // ── WebGL vendor / renderer spoof ─────────────────────────────────────
    // Platform-specific extension sets, separated by GL version. WebGL1 and
    // WebGL2 expose different extensions in real Chrome — sharing one list
    // is itself a fingerprint signal.
    const _linuxGL1Ext = new Set([
        'ANGLE_instanced_arrays', 'EXT_blend_minmax', 'EXT_color_buffer_half_float',
        'EXT_disjoint_timer_query', 'EXT_float_blend', 'EXT_frag_depth',
        'EXT_shader_texture_lod', 'EXT_texture_compression_bptc',
        'EXT_texture_compression_rgtc', 'EXT_texture_filter_anisotropic',
        'EXT_sRGB', 'KHR_parallel_shader_compile', 'OES_element_index_uint',
        'OES_fbo_render_mipmap', 'OES_standard_derivatives', 'OES_texture_float',
        'OES_texture_float_linear', 'OES_texture_half_float',
        'OES_texture_half_float_linear', 'OES_vertex_array_object',
        'OES_draw_buffers_indexed',
        'WEBGL_color_buffer_float', 'WEBGL_compressed_texture_s3tc',
        'WEBGL_compressed_texture_s3tc_srgb', 'WEBGL_compressed_texture_etc',
        'WEBGL_debug_renderer_info', 'WEBGL_debug_shaders',
        'WEBGL_depth_texture', 'WEBGL_draw_buffers', 'WEBGL_lose_context',
        'WEBGL_multi_draw',
    ]);
    const _linuxGL2Ext = new Set([
        'EXT_color_buffer_float', 'EXT_color_buffer_half_float',
        'EXT_conservative_depth', 'EXT_disjoint_timer_query_webgl2',
        'EXT_float_blend', 'EXT_texture_compression_bptc',
        'EXT_texture_compression_rgtc', 'EXT_texture_filter_anisotropic',
        'EXT_texture_norm16', 'KHR_parallel_shader_compile',
        'OES_draw_buffers_indexed', 'OES_shader_multisample_interpolation',
        'OES_texture_float_linear', 'OVR_multiview2',
        'WEBGL_clip_cull_distance', 'WEBGL_compressed_texture_s3tc',
        'WEBGL_compressed_texture_etc',
        'WEBGL_debug_renderer_info', 'WEBGL_debug_shaders',
        'WEBGL_lose_context', 'WEBGL_multi_draw',
        'WEBGL_polygon_mode', 'WEBGL_provoking_vertex',
        'WEBGL_render_shared_exponent', 'WEBGL_stencil_texturing',
    ]);
    const _gl1Set = _linuxGL1Ext;
    const _gl2Set = _linuxGL2Ext;
    const _patchGL = (proto, _glExtSet) => {{
        if (!proto) return;
        const orig = proto.getParameter;
        proto.getParameter = function(p) {{
            if (p === 37445) return '{webgl_vendor}';   // UNMASKED_VENDOR_WEBGL
            if (p === 37446) return '{webgl_renderer}'; // UNMASKED_RENDERER_WEBGL
            return orig.call(this, p);
        }};
        const _origGSE = proto.getSupportedExtensions;
        if (_origGSE) {{
            proto.getSupportedExtensions = function() {{
                try {{
                    const real = _origGSE.call(this) || [];
                    return real.filter(e => _glExtSet.has(e));
                }} catch(e) {{
                    return _origGSE.call(this);
                }}
            }};
        }}
        // Intercept getExtension() to return null for extensions not in the
        // platform-specific set — prevents inconsistency with getSupportedExtensions().
        const _origGE = proto.getExtension;
        if (_origGE) {{
            proto.getExtension = function(name) {{
                if (!_glExtSet.has(name)) return null;
                return _origGE.call(this, name);
            }};
        }}
        // getShaderPrecisionFormat: SwiftShader (headless fallback) returns
        // values that differ from real Mesa/OpenGL. Spoof to typical Mesa
        // values (range 127, precision 23 for floats; range 31/30, prec 0 for ints).
        const _origGSPF = proto.getShaderPrecisionFormat;
        if (_origGSPF) {{
            proto.getShaderPrecisionFormat = function(shaderType, precisionType) {{
                try {{
                    // Constants: 36336=HIGH_FLOAT, 36337=MEDIUM_FLOAT, 36338=LOW_FLOAT,
                    //           36339=HIGH_INT,   36340=MEDIUM_INT,   36341=LOW_INT
                    if (precisionType >= 36336 && precisionType <= 36338) {{
                        return {{ rangeMin: 127, rangeMax: 127, precision: 23 }};
                    }}
                    if (precisionType >= 36339 && precisionType <= 36341) {{
                        return {{ rangeMin: 31, rangeMax: 30, precision: 0 }};
                    }}
                }} catch(e) {{}}
                return _origGSPF.call(this, shaderType, precisionType);
            }};
        }}
        // Deterministic per-pixel noise on readPixels — fingerprinters render
        // a test scene then hash readPixels() output to identify the real GPU.
        // Without this, only the renderer *string* is spoofed; the bytes still
        // betray the underlying SwiftShader / Mesa / real GPU driver.
        const _origRP = proto.readPixels;
        if (_origRP) {{
            proto.readPixels = function(x, y, w, h, format, type, pixels) {{
                _origRP.call(this, x, y, w, h, format, type, pixels);
                if (pixels && pixels.length) {{
                    const seed = ((w + 127) * 50331653) ^ ((h + 251) * 12582917);
                    for (let i = 0; i < pixels.length; i += 4) {{
                        // Content-aware: noise positions depend on pixel data so
                        // different rendered scenes have different noise patterns.
                        const _h = (((pixels[i] * 31 + pixels[i+1] * 17 + pixels[i+2] * 7 + (i >> 2) + {canvas_salt}) * 2246822519 + seed) >>> 0) & 0xFFFF;
                        if ((_h & 0x7FF) < {canvas_threshold}) {{
                            pixels[i]   = (pixels[i]   + ((_h & 1) ? -1 : 1)) & 0xFF;
                            pixels[i+1] = (pixels[i+1] + (((_h >> 1) & 1) ? -1 : 1)) & 0xFF;
                            pixels[i+2] = (pixels[i+2] + (((_h >> 2) & 1) ? -1 : 1)) & 0xFF;
                        }}
                    }}
                }}
            }};
        }}
    }};
    _patchGL(window.WebGLRenderingContext  && window.WebGLRenderingContext.prototype,  _gl1Set);
    _patchGL(window.WebGL2RenderingContext && window.WebGL2RenderingContext.prototype, _gl2Set);

    // ── Battery API ───────────────────────────────────────────────────────
    if (navigator.getBattery) {{
        const _bm = Object.create(BatteryManager && BatteryManager.prototype || Object.prototype);
        Object.defineProperties(_bm, {{
            charging:        {{ value: {'true' if battery_charging else 'false'}, enumerable: true }},
            chargingTime:    {{ value: {0 if (battery_charging and battery_level >= 0.999) else (int((1.0 - battery_level) * 7200) if battery_charging else 'Infinity')}, enumerable: true }},
            dischargingTime: {{ value: {'Infinity' if battery_charging else int(battery_level * 14400)}, enumerable: true }},
            level:           {{ value: {battery_level}, enumerable: true }},
            onchange:        {{ value: null, writable: true, enumerable: true }},
        }});
        if (EventTarget) Object.setPrototypeOf(_bm, EventTarget.prototype);
        navigator.getBattery = () => Promise.resolve(_bm);
    }}

    // ── iframe contentWindow anti-detection ──────────────────────────────
    // Anti-bot systems check iframe contexts for automation artifacts.
    // When init scripts run inside iframes, our patches already apply, but
    // cross-origin iframes need explicit handling.
    try {{
        const _origCW = Object.getOwnPropertyDescriptor(
            HTMLIFrameElement.prototype, 'contentWindow'
        );
        if (_origCW && _origCW.get) {{
            Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {{
                get: function() {{
                    const win = _origCW.get.call(this);
                    if (win) {{
                        try {{
                            if (win.navigator && Object.getOwnPropertyDescriptor(
                                win.navigator, 'webdriver'
                            )) {{
                                Object.defineProperty(win.navigator, 'webdriver', {{
                                    get: () => false, configurable: true
                                }});
                            }}
                        }} catch(e) {{ /* cross-origin: expected */ }}
                    }}
                    return win;
                }},
                configurable: true, enumerable: true,
            }});
        }}
    }} catch(e) {{}}

    // ── Console serialization detection prevention ───────────────────────
    // Anti-bot systems detect CDP's Console.enable by placing a getter on
    // Error.stack and checking if it fires during console.log serialization.
    // Wrap with a Proxy: V8's Function.prototype.toString unwraps function
    // Proxies to the target's source, so `console.log.toString()` still
    // returns "[native code]" — a plain wrapper would leak its real source.
    const _consoleHandler = {{
        apply(target, thisArg, args) {{
            const safe = args.map(a => {{
                if (a instanceof Error) {{
                    try {{
                        const desc = Object.getOwnPropertyDescriptor(a, 'stack');
                        if (desc && desc.get) {{
                            Object.defineProperty(a, 'stack', {{
                                value: a.stack, writable: true, configurable: true
                            }});
                        }}
                    }} catch(e) {{}}
                }}
                return a;
            }});
            return Reflect.apply(target, thisArg, safe);
        }},
    }};
    ['log', 'warn', 'error', 'info', 'debug'].forEach(method => {{
        try {{ console[method] = new Proxy(console[method], _consoleHandler); }} catch(e) {{}}
    }});

    // ── Notifications + Permissions ───────────────────────────────────────
    if (window.Notification) {{
        Object.defineProperty(Notification, 'permission', {{
            get: () => 'default', configurable: true
        }});
        Notification.requestPermission = () => Promise.resolve('default');
    }}
    if (navigator.permissions && navigator.permissions.query) {{
        const _q = navigator.permissions.query.bind(navigator.permissions);
        navigator.permissions.query = (p) => {{
            const fixed = {{
                'notifications':       'default',
                'geolocation':         'prompt',
                'camera':              'prompt',
                'microphone':          'prompt',
                'persistent-storage':  'granted',
                'midi':                'prompt',
            }};
            if (p && p.name && fixed[p.name] !== undefined) {{
                try {{
                    const ps = Object.create(PermissionStatus.prototype);
                    Object.defineProperties(ps, {{
                        state:    {{ get: () => fixed[p.name], enumerable: true, configurable: true }},
                        name:     {{ value: p.name,         enumerable: true, configurable: true }},
                        onchange: {{ value: null, writable: true, enumerable: true, configurable: true }},
                    }});
                    if (EventTarget) Object.setPrototypeOf(ps, EventTarget.prototype);
                    return Promise.resolve(ps);
                }} catch (e) {{
                    return Promise.resolve({{
                        state: fixed[p.name], name: p.name, onchange: null,
                        addEventListener: function() {{}}, removeEventListener: function() {{}},
                        dispatchEvent: function() {{ return true; }},
                    }});
                }}
            }}
            return _q(p);
        }};
    }}

    // ── Canvas fingerprint noise (deterministic per-canvas) ───────────────
    // Bot detectors call toDataURL() twice and compare; real Chrome returns
    // identical output. We use a per-canvas seed to ensure deterministic noise.
    const _gID = CanvasRenderingContext2D.prototype.getImageData;
    CanvasRenderingContext2D.prototype.getImageData = function() {{
        const r = _gID.apply(this, arguments);
        // Per-canvas seed combined with pixel content so different scenes
        // produce different noise patterns (same scene → same noise, stable
        // across repeated getImageData calls).
        const _seed = (this.canvas ? this.canvas.width * 997 + this.canvas.height * 7919 : 0) + r.data.length;
        for (let i = 0; i < r.data.length; i += 4) {{
            const _h = (((r.data[i] * 31 + r.data[i+1] * 17 + r.data[i+2] * 7 + (i >> 2) + {canvas_salt}) * 2246822519 + _seed) >>> 0) & 0xFFFF;
            if ((_h & 0x7FF) < {canvas_threshold}) {{
                r.data[i]   = (r.data[i]   + ((_h & 1) ? -1 : 1)) & 0xFF;
                r.data[i+1] = (r.data[i+1] + (((_h >> 1) & 1) ? -1 : 1)) & 0xFF;
                r.data[i+2] = (r.data[i+2] + (((_h >> 2) & 1) ? -1 : 1)) & 0xFF;
            }}
        }}
        return r;
    }};
    const _toDU = HTMLCanvasElement.prototype.toDataURL;
    // Save the noise-pixel before encoding and restore it afterward so that
    // repeated calls on an unchanged canvas return bit-identical output.
    // (Painting without restore compounds alpha on each call, which is exactly
    // the "two calls differ" signal bot detectors look for.)
    // Position is deterministic per-canvas so the same pixel is always targeted.
    HTMLCanvasElement.prototype.toDataURL = function() {{
        try {{
            const ctx = this.getContext('2d');
            if (ctx && this.width > 0 && this.height > 0) {{
                const _seed = (this.width * {canvas_salt & 0xFFFF} + this.height * {(canvas_salt >> 16) & 0xFFFF}) >>> 0;
                const _nx = (_seed & 0xFF) % this.width;
                const _ny = ((_seed >>> 8) & 0xFF) % this.height;
                const _h = _seed & 0xF;
                const saved = ctx.getImageData(_nx, _ny, 1, 1);
                const fs = ctx.fillStyle;
                ctx.fillStyle = 'rgba(0,0,0,0.0' + _h + ')';
                ctx.fillRect(_nx, _ny, 1, 1);
                ctx.fillStyle = fs;
                const result = _toDU.apply(this, arguments);
                ctx.putImageData(saved, _nx, _ny);
                return result;
            }}
        }} catch (e) {{}}
        return _toDU.apply(this, arguments);
    }};
    // ── Canvas toBlob noise (must match toDataURL) ───────────────────────
    const _toBlob = HTMLCanvasElement.prototype.toBlob;
    HTMLCanvasElement.prototype.toBlob = function(callback) {{
        try {{
            const ctx = this.getContext('2d');
            if (ctx && this.width > 0 && this.height > 0) {{
                const _seed = (this.width * {canvas_salt & 0xFFFF} + this.height * {(canvas_salt >> 16) & 0xFFFF}) >>> 0;
                const _nx = (_seed & 0xFF) % this.width;
                const _ny = ((_seed >>> 8) & 0xFF) % this.height;
                const _h = _seed & 0xF;
                const saved = ctx.getImageData(_nx, _ny, 1, 1);
                const fs = ctx.fillStyle;
                ctx.fillStyle = 'rgba(0,0,0,0.0' + _h + ')';
                ctx.fillRect(_nx, _ny, 1, 1);
                ctx.fillStyle = fs;
                const origPutImageData = ctx.putImageData.bind(ctx);
                const _restore = () => origPutImageData(saved, _nx, _ny);
                const wrappedCb = callback ? (blob) => {{ _restore(); callback(blob); }} : null;
                return _toBlob.call(this, wrappedCb || callback);
            }}
        }} catch (e) {{}}
        return _toBlob.apply(this, arguments);
    }};

    // ── AudioContext noise ────────────────────────────────────────────────
    // Deterministic per-node noise seeded from the node's identity so repeated
    // calls return identical output — same invariant as the canvas noise above.
    if (window.AnalyserNode) {{
        const _audioSeeds = new WeakMap();
        const _audioSeed = (node) => {{
            if (!_audioSeeds.has(node)) _audioSeeds.set(node, (Math.random() * 0xFFFFFFFF) >>> 0);
            return _audioSeeds.get(node);
        }};
        const _fhash = (seed, i) => (((seed ^ ((i + 4217) * 2246822519)) >>> 0) & 0xFFFF) / 0xFFFF - 0.5;

        const _gffd = AnalyserNode.prototype.getFloatFrequencyData;
        AnalyserNode.prototype.getFloatFrequencyData = function(arr) {{
            _gffd.call(this, arr);
            const s = _audioSeed(this);
            for (let i = 0; i < arr.length; i++) arr[i] += _fhash(s, i) * 0.005;
        }};
        const _gbfd = AnalyserNode.prototype.getByteFrequencyData;
        AnalyserNode.prototype.getByteFrequencyData = function(arr) {{
            _gbfd.call(this, arr);
            const s = _audioSeed(this);
            for (let i = 0; i < arr.length; i++) {{
                arr[i] = Math.max(0, Math.min(255, arr[i] + Math.round(_fhash(s, i) * 1.5)));
            }}
        }};
        if (AnalyserNode.prototype.getFloatTimeDomainData) {{
            const _gftd = AnalyserNode.prototype.getFloatTimeDomainData;
            AnalyserNode.prototype.getFloatTimeDomainData = function(arr) {{
                _gftd.call(this, arr);
                const s = _audioSeed(this);
                for (let i = 0; i < arr.length; i++) arr[i] += _fhash(s, i) * 0.0003;
            }};
        }}
    }}

    // ── AudioContext latency spoof ────────────────────────────────────────
    // Linux PulseAudio reports very low baseLatency (~0.005s) and near-zero
    // outputLatency; Windows WASAPI is typically 0.0107s / 0.0212s. Android
    // AAudio/OpenSL ES reports higher values: ~0.024 baseLatency, ~0.08 outputLatency.
    // Mismatched latency with a Windows/Android UA is a known signal.
    try {{
        if (window.AudioContext) {{
            // Cache a small per-context offset so repeated reads on ONE context
            // are stable, but different contexts report different values.
            const _alCache = new WeakMap();
            const _baseBL = 0.0075;  // PipeWire/PulseAudio on Linux
            const _baseOL = 0.018;
            const _alFor = (ctx) => {{
                let e = _alCache.get(ctx);
                if (!e) {{
                    e = {{
                        bl: _baseBL + (Math.random() - 0.5) * 0.0008,
                        ol: _baseOL + (Math.random() - 0.5) * 0.0030,
                    }};
                    _alCache.set(ctx, e);
                }}
                return e;
            }};
            const _blDesc = Object.getOwnPropertyDescriptor(AudioContext.prototype, 'baseLatency');
            if (_blDesc) {{
                Object.defineProperty(AudioContext.prototype, 'baseLatency', {{
                    get: function() {{ return _alFor(this).bl; }},
                    configurable: true, enumerable: true,
                }});
            }}
            const _olDesc = Object.getOwnPropertyDescriptor(AudioContext.prototype, 'outputLatency');
            if (_olDesc) {{
                Object.defineProperty(AudioContext.prototype, 'outputLatency', {{
                    get: function() {{ return _alFor(this).ol; }},
                    configurable: true, enumerable: true,
                }});
            }}
        }}
    }} catch(e) {{}}

    // ── Page Visibility + focus state ─────────────────────────────────────
    // Headless Chrome can expose visibilityState as "hidden", causing YouTube
    // to pause the player or skip view-counting on the background-tab path.
    // Define on Document.prototype to match real Chrome.
    // hasFocus is also a Document.prototype method in real Chrome — instance
    // overrides are detectable via Object.getOwnPropertyDescriptor(document, ...).
    // _focusState lets the periodic blur/focus cycle (below) flip hasFocus
    // briefly during a simulated alt-tab so the two stay consistent.
    window._ytbFocusState = {{ focused: true }};
    try {{
        Object.defineProperty(Document.prototype, 'hidden',          {{ get: () => false,     configurable: true, enumerable: true }});
        Object.defineProperty(Document.prototype, 'visibilityState', {{ get: () => 'visible', configurable: true, enumerable: true }});
        document.addEventListener('visibilitychange',       e => e.stopImmediatePropagation(), true);
        document.addEventListener('webkitvisibilitychange', e => e.stopImmediatePropagation(), true);
        const _origHasFocus = Document.prototype.hasFocus;
        Document.prototype.hasFocus = new Proxy(_origHasFocus, {{
            apply: () => !!(window._ytbFocusState && window._ytbFocusState.focused),
        }});
    }} catch(e) {{}}

    // ── Touch / pointer ───────────────────────────────────────────────────
    def(navigator, 'maxTouchPoints', 0);

    // ── navigator.userActivation ─────────────────────────────────────────
    // Modern Chrome exposes this. Headless Chrome reports hasBeenActive=false
    // until a real gesture lands; on a real page that ALWAYS-true is also a
    // signal if probed before any input. Track real input + a page-age fallback.
    try {{
        const _uaStart = (performance && performance.now) ? performance.now() : Date.now();
        window._ytbActivation = {{ activeAt: 0, lastAt: 0 }};
        const _markActive = () => {{
            const t = (performance && performance.now) ? performance.now() : Date.now();
            if (!window._ytbActivation.activeAt) window._ytbActivation.activeAt = t;
            window._ytbActivation.lastAt = t;
        }};
        ['pointerdown', 'keydown', 'touchstart', 'mousedown'].forEach(ev =>
            window.addEventListener(ev, _markActive, true)
        );
        const _uaProto = (window.UserActivation && window.UserActivation.prototype) || Object.prototype;
        const _uaObj = Object.create(_uaProto);
        Object.defineProperties(_uaObj, {{
            hasBeenActive: {{ get: () => !!window._ytbActivation.activeAt, enumerable: true, configurable: true }},
            isActive:      {{
                get: () => {{
                    const now = (performance && performance.now) ? performance.now() : Date.now();
                    return !!window._ytbActivation.lastAt && (now - window._ytbActivation.lastAt) < 5000;
                }},
                enumerable: true, configurable: true
            }},
        }});
        def(navigator, 'userActivation', _uaObj);
    }} catch(e) {{}}

    // ── Device APIs (bluetooth / usb / hid / serial / wakeLock) ───────────
    // Chrome on Windows exposes these as Navigator.prototype getters even
    // without devices. Absence is a strong "bundled-Chromium" signal.
    // Bluetooth is also exposed on Android; usb/hid/serial are desktop-only.
    try {{
        if (!('bluetooth' in navigator)) {{
            const _bt = {{
                getAvailability: () => Promise.resolve(false),
                getDevices:      () => Promise.resolve([]),
                requestDevice:   () => Promise.reject(new DOMException('User cancelled', 'NotFoundError')),
                addEventListener:    function() {{}},
                removeEventListener: function() {{}},
                dispatchEvent:       function() {{ return true; }},
            }};
            def(navigator, 'bluetooth', _bt);
        }}
    }} catch(e) {{}}
    try {{
        if (!('usb' in navigator)) {{
            const _usb = {{
                getDevices:    () => Promise.resolve([]),
                requestDevice: () => Promise.reject(new DOMException('No device selected', 'NotFoundError')),
                addEventListener:    function() {{}},
                removeEventListener: function() {{}},
                dispatchEvent:       function() {{ return true; }},
                onconnect:    null,
                ondisconnect: null,
            }};
            def(navigator, 'usb', _usb);
        }}
    }} catch(e) {{}}
    try {{
        if (!('hid' in navigator)) {{
            const _hid = {{
                getDevices:    () => Promise.resolve([]),
                requestDevice: () => Promise.resolve([]),
                addEventListener:    function() {{}},
                removeEventListener: function() {{}},
                dispatchEvent:       function() {{ return true; }},
                onconnect:    null,
                ondisconnect: null,
            }};
            def(navigator, 'hid', _hid);
        }}
    }} catch(e) {{}}
    try {{
        if (!('serial' in navigator)) {{
            const _ser = {{
                getPorts:    () => Promise.resolve([]),
                requestPort: () => Promise.reject(new DOMException('No port selected', 'NotFoundError')),
                addEventListener:    function() {{}},
                removeEventListener: function() {{}},
                dispatchEvent:       function() {{ return true; }},
                onconnect:    null,
                ondisconnect: null,
            }};
            def(navigator, 'serial', _ser);
        }}
    }} catch(e) {{}}

    // ── navigator.wakeLock ────────────────────────────────────────────────
    // Chrome (Windows + Android) exposes this. Headless lacks it entirely.
    try {{
        if (!('wakeLock' in navigator)) {{
            const _wl = {{
                request: (type) => Promise.resolve({{
                    type: type || 'screen',
                    released: false,
                    onrelease: null,
                    release: function() {{ this.released = true; return Promise.resolve(); }},
                    addEventListener:    function() {{}},
                    removeEventListener: function() {{}},
                    dispatchEvent:       function() {{ return true; }},
                }}),
            }};
            def(navigator, 'wakeLock', _wl);
        }}
    }} catch(e) {{}}

    // ── navigator.scheduling.isInputPending ─────────────────────────────
    // Scheduler API. Chrome exposes it everywhere; absence is a signal.
    try {{
        if (!('scheduling' in navigator)) {{
            const _sched = {{
                isInputPending: function(options) {{ return false; }},
            }};
            def(navigator, 'scheduling', _sched);
        }}
    }} catch(e) {{}}

    // ── navigator.locks (Web Locks API) ───────────────────────────────────
    try {{
        if (!('locks' in navigator)) {{
            const _locks = {{
                request: function(name, options, callback) {{
                    if (typeof options === 'function') {{ callback = options; options = {{}}; }}
                    const lock = {{ name: name, mode: (options && options.mode) || 'exclusive' }};
                    if (typeof callback === 'function') {{
                        try {{ return Promise.resolve(callback(lock)); }}
                        catch(e) {{ return Promise.reject(e); }}
                    }}
                    return Promise.resolve();
                }},
                query: function() {{
                    return Promise.resolve({{ held: [], pending: [] }});
                }},
            }};
            def(navigator, 'locks', _locks);
        }}
    }} catch(e) {{}}

    // ── navigator.credentials (Credential Management) ─────────────────────
    try {{
        if (!('credentials' in navigator)) {{
            const _creds = {{
                get:                 function(opts) {{ return Promise.resolve(null); }},
                store:               function(c)    {{ return Promise.resolve(c); }},
                create:              function(opts) {{ return Promise.resolve(null); }},
                preventSilentAccess: function()     {{ return Promise.resolve(); }},
            }};
            def(navigator, 'credentials', _creds);
        }}
    }} catch(e) {{}}

    try {{
        if (!('virtualKeyboard' in navigator)) {{
            const _vk = {{
                show: function() {{}},
                hide: function() {{}},
                overlaysContent: false,
                boundingRect: {{ x: 0, y: 0, width: 0, height: 0, top: 0, right: 0, bottom: 0, left: 0 }},
                addEventListener:    function() {{}},
                removeEventListener: function() {{}},
                dispatchEvent:       function() {{ return true; }},
                ongeometrychange:    null,
            }};
            def(navigator, 'virtualKeyboard', _vk);
        }}
    }} catch(e) {{}}

    // ── navigator.windowControlsOverlay ──────────────────────────────────
    try {{
        if (!('windowControlsOverlay' in navigator)) {{
            const _wco = {{
                visible: false,
                getTitlebarAreaRect: function() {{
                    return {{ x: 0, y: 0, width: 0, height: 0, top: 0, right: 0, bottom: 0, left: 0 }};
                }},
                addEventListener:    function() {{}},
                removeEventListener: function() {{}},
                dispatchEvent:       function() {{ return true; }},
                ongeometrychange:    null,
            }};
            def(navigator, 'windowControlsOverlay', _wco);
        }}
    }} catch(e) {{}}

    // ── window.documentPictureInPicture (Chrome 116+) ─────────────────────
    try {{
        if (!('documentPictureInPicture' in window)) {{
            const _dpip = {{
                window: null,
                requestWindow: function(opts) {{
                    return Promise.reject(new DOMException('Document is not focused', 'InvalidStateError'));
                }},
                addEventListener:    function() {{}},
                removeEventListener: function() {{}},
                dispatchEvent:       function() {{ return true; }},
                onenter:             null,
            }};
            def(window, 'documentPictureInPicture', _dpip);
        }}
    }} catch(e) {{}}

    // ── PressureObserver (Chrome 125+) ────────────────────────────────────
    try {{
        if (!('PressureObserver' in window)) {{
            const _PO = function PressureObserver(callback, options) {{
                this._cb   = callback;
                this._opts = options || {{}};
            }};
            _PO.prototype.observe    = function() {{ return Promise.resolve(); }};
            _PO.prototype.unobserve  = function() {{}};
            _PO.prototype.disconnect = function() {{}};
            _PO.prototype.takeRecords = function() {{ return []; }};
            _PO.knownSources = ['cpu'];
            def(window, 'PressureObserver', _PO);
        }}
    }} catch(e) {{}}

    // ── Trusted Types API (window.trustedTypes) ───────────────────────────
    // Chrome 144 already exposes this natively, so this fallback only runs on
    // older Chromium builds. When triggered, wire prototypes correctly so
    // policy.constructor.name === 'TrustedTypePolicy' and Object.getPrototypeOf
    // checks behave like real Chrome.
    try {{
        if (!('trustedTypes' in window)) {{
            const _PolicyProto = (window.TrustedTypePolicy && window.TrustedTypePolicy.prototype) || Object.prototype;
            const _FactoryProto = (window.TrustedTypePolicyFactory && window.TrustedTypePolicyFactory.prototype) || Object.prototype;
            const _mkPolicy = (name) => {{
                const p = Object.create(_PolicyProto);
                Object.defineProperties(p, {{
                    name:            {{ value: name, enumerable: true }},
                    createHTML:      {{ value: (s) => String(s), enumerable: true }},
                    createScript:    {{ value: (s) => String(s), enumerable: true }},
                    createScriptURL: {{ value: (s) => String(s), enumerable: true }},
                }});
                return Object.freeze(p);
            }};
            const _defaultPolicy = _mkPolicy('default');
            const _tt = Object.create(_FactoryProto);
            Object.defineProperties(_tt, {{
                createPolicy:        {{ value: (name, opts) => _mkPolicy(name || 'default'), enumerable: true }},
                getPolicyNames:      {{ value: () => [], enumerable: true }},
                isHTML:              {{ value: (val) => false, enumerable: true }},
                isScript:            {{ value: (val) => false, enumerable: true }},
                isScriptURL:         {{ value: (val) => false, enumerable: true }},
                defaultPolicy:       {{ value: null, enumerable: true }},
                emptyHTML:           {{ value: '', enumerable: true }},
                emptyScript:         {{ value: '', enumerable: true }},
            }});
            def(window, 'trustedTypes', _tt);
        }}
    }} catch(e) {{}}

    // ── CSS.registerProperty ───────────────────────────────────────────────
    // Chrome exposes this via CSS object; presence check is common.
    try {{
        if (window.CSS && !('registerProperty' in CSS)) {{
            CSS.registerProperty = function(opts) {{ /* void in real Chrome */ }};
        }}
    }} catch(e) {{}}

    // ── MediaSource codec probe ──────────────────────────────────────────
    // YouTube probes MediaSource.isTypeSupported for H.264/AAC/VP9/AV1.
    // Bundled Chromium returns false for proprietary codecs (H.264, AAC);
    // a Windows-UA browser failing these is a giveaway.
    try {{
        if (window.MediaSource && MediaSource.isTypeSupported) {{
            const _origITS = MediaSource.isTypeSupported.bind(MediaSource);
            const _claimedCodecs = [
                'avc1', 'avc3',     // H.264
                'vp9', 'vp09',      // VP9
                'vp8',
                'av01',             // AV1
                'mp4a.40',          // AAC
                'opus', 'vorbis',
                'mp3', 'flac', 'ac-3',
            ];
            MediaSource.isTypeSupported = new Proxy(_origITS, {{
                apply(target, thisArg, args) {{
                    try {{
                        if (Reflect.apply(target, thisArg, args)) return true;
                        const t = String(args[0] || '').toLowerCase();
                        for (let i = 0; i < _claimedCodecs.length; i++) {{
                            if (t.indexOf(_claimedCodecs[i]) !== -1) return true;
                        }}
                        return false;
                    }} catch(e) {{
                        return Reflect.apply(target, thisArg, args);
                    }}
                }},
            }});
        }}
    }} catch(e) {{}}

    // ── EME / Widevine probe ──────────────────────────────────────────────
    // navigator.requestMediaKeySystemAccess('com.widevine.alpha', ...) rejects
    // on bundled Chromium (no CDM). A Windows-UA browser without Widevine is
    // a strong bundled-Chromium signal. Resolve with a fake MediaKeySystemAccess
    // so the probe succeeds. (Actual playback via createMediaKeys still fails,
    // which is OK — YouTube falls back for non-DRM content.)
    try {{
        if (navigator.requestMediaKeySystemAccess) {{
            const _origRMKSA = navigator.requestMediaKeySystemAccess.bind(navigator);
            navigator.requestMediaKeySystemAccess = new Proxy(_origRMKSA, {{
                apply(target, thisArg, args) {{
                    const keySystem = args[0];
                    const configs   = args[1] || [];
                    return Reflect.apply(target, thisArg, args).catch(err => {{
                        if (keySystem === 'com.widevine.alpha' && Array.isArray(configs) && configs.length > 0) {{
                            const cfg = configs[0] || {{}};
                            return Promise.resolve({{
                                keySystem: 'com.widevine.alpha',
                                getConfiguration: () => ({{
                                    label: cfg.label || '',
                                    initDataTypes: (cfg.initDataTypes && cfg.initDataTypes.slice(0, 1)) || ['cenc'],
                                    audioCapabilities: ((cfg.audioCapabilities || []).slice(0, 1)).map(c => ({{
                                        contentType: c.contentType || 'audio/mp4; codecs="mp4a.40.2"',
                                        robustness:  c.robustness  || '',
                                        encryptionScheme: c.encryptionScheme || null,
                                    }})),
                                    videoCapabilities: ((cfg.videoCapabilities || []).slice(0, 1)).map(c => ({{
                                        contentType: c.contentType || 'video/mp4; codecs="avc1.42E01E"',
                                        robustness:  c.robustness  || 'SW_SECURE_CRYPTO',
                                        encryptionScheme: c.encryptionScheme || null,
                                    }})),
                                    distinctiveIdentifier: 'optional',
                                    persistentState:       'optional',
                                    sessionTypes:          ['temporary'],
                                }}),
                                createMediaKeys: () => Promise.reject(new DOMException(
                                    'Cannot create MediaKeys', 'NotSupportedError')),
                            }});
                        }}
                        throw err;
                    }});
                }},
            }});
        }}
    }} catch(e) {{}}

    // ── mediaCapabilities.decodingInfo ────────────────────────────────────
    // YouTube uses this to decide whether to serve VP9/AV1. Headless typically
    // reports smooth:false / powerEfficient:false; real Chrome on Windows with
    // GPU decode reports both true for the standard codecs.
    try {{
        if (navigator.mediaCapabilities && navigator.mediaCapabilities.decodingInfo) {{
            const _origDI = navigator.mediaCapabilities.decodingInfo.bind(navigator.mediaCapabilities);
            navigator.mediaCapabilities.decodingInfo = new Proxy(_origDI, {{
                apply(target, thisArg, args) {{
                    return Reflect.apply(target, thisArg, args).then(result => {{
                        try {{
                            const v = args[0] && args[0].video;
                            const ct = (v && v.contentType || '').toLowerCase();
                            if (ct.indexOf('avc1') !== -1 || ct.indexOf('vp9') !== -1 ||
                                ct.indexOf('vp09') !== -1 || ct.indexOf('av01') !== -1) {{
                                return {{ supported: true, smooth: true, powerEfficient: true,
                                          keySystemAccess: result ? result.keySystemAccess : null,
                                          configuration: result ? result.configuration : (args[0] || null) }};
                            }}
                        }} catch(e2) {{}}
                        return result;
                    }}).catch(() => ({{ supported: false, smooth: false, powerEfficient: false }}));
                }},
            }});
        }}
    }} catch(e) {{}}

    // ── RTCRtpReceiver.getCapabilities — ensure H.264 in video set ────────
    try {{
        if (window.RTCRtpReceiver && RTCRtpReceiver.getCapabilities) {{
            const _origGCV = RTCRtpReceiver.getCapabilities;
            RTCRtpReceiver.getCapabilities = function(kind) {{
                const real = _origGCV.call(this, kind);
                try {{
                    if (kind === 'video' && real && Array.isArray(real.codecs)) {{
                        if (!real.codecs.some(c => (c.mimeType || '').toLowerCase() === 'video/h264')) {{
                            real.codecs.unshift({{
                                mimeType:    'video/H264',
                                clockRate:   90000,
                                sdpFmtpLine: 'level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f',
                            }});
                        }}
                    }}
                }} catch(e) {{}}
                return real;
            }};
        }}
    }} catch(e) {{}}

    // ── OffscreenCanvas getImageData noise propagation ───────────────────
    // OffscreenCanvasRenderingContext2D is a separate fingerprinting surface
    // that the regular canvas patch doesn't touch.
    try {{
        if (window.OffscreenCanvasRenderingContext2D) {{
            const _offGID = OffscreenCanvasRenderingContext2D.prototype.getImageData;
            if (_offGID) {{
                OffscreenCanvasRenderingContext2D.prototype.getImageData = function() {{
                    const r = _offGID.apply(this, arguments);
                    const _seed = (this.canvas ? this.canvas.width * 997 + this.canvas.height * 7919 : 0) + r.data.length;
                    for (let i = 0; i < r.data.length; i += 4) {{
                        const _h = (((r.data[i] * 31 + r.data[i+1] * 17 + r.data[i+2] * 7 + (i >> 2) + {canvas_salt}) * 2246822519 + _seed) >>> 0) & 0xFFFF;
                        if ((_h & 0x7FF) < {canvas_threshold}) {{
                            r.data[i]   = (r.data[i]   + ((_h & 1) ? -1 : 1)) & 0xFF;
                            r.data[i+1] = (r.data[i+1] + (((_h >> 1) & 1) ? -1 : 1)) & 0xFF;
                            r.data[i+2] = (r.data[i+2] + (((_h >> 2) & 1) ? -1 : 1)) & 0xFF;
                        }}
                    }}
                    return r;
                }};
            }}
        }}
    }} catch(e) {{}}

    // ── Device pixel ratio ────────────────────────────────────────────────
    def(window, 'devicePixelRatio', {device_pixel_ratio});

    // ── Extended screen geometry ──────────────────────────────────────────
    def(screen, 'availLeft', 0);
    def(screen, 'availTop',  0);

    // ── Network Information API ───────────────────────────────────────────
    // Realistic profile matching real Chrome's exposed properties.
    // `type`, `downlinkMax`, `ontypechange` are NOT exposed in stable Chrome
    // (behind flags only). Including them is a detection signal.
    // RTT fluctuates ±10-20ms on each access — static values are detectable.
    // Use NetworkInformation.prototype so instanceof checks pass.
    const _baseRtt = {net_rtt};
    const _NIProto = (window.NetworkInformation && window.NetworkInformation.prototype) || EventTarget.prototype;
    const _conn = Object.create(_NIProto);
    Object.defineProperties(_conn, {{
        downlink:       {{ value: {net_downlink}, enumerable: true, configurable: true }},
        effectiveType:  {{ value: '4g',           enumerable: true, configurable: true }},
        rtt:            {{ get: () => Math.max(5, _baseRtt + Math.floor(Math.random() * 21) - 10), enumerable: true, configurable: true }},
        saveData:       {{ value: false,           enumerable: true, configurable: true }},
        onchange:       {{ value: null, writable: true, enumerable: true, configurable: true }},
        addEventListener:    {{ value: function() {{}}, enumerable: true, configurable: true }},
        removeEventListener: {{ value: function() {{}}, enumerable: true, configurable: true }},
        dispatchEvent:       {{ value: function() {{ return true; }}, enumerable: true, configurable: true }},
    }});
    def(navigator, 'connection',       _conn);
    def(navigator, 'mozConnection',    undefined);
    def(navigator, 'webkitConnection', undefined);

    // ── Misc navigator flags ──────────────────────────────────────────────
    def(navigator, 'onLine',           true);
    def(navigator, 'cookieEnabled',    true);
    def(navigator, 'doNotTrack',       null);
    def(navigator, 'pdfViewerEnabled', true);
    def(navigator, 'appVersion',       navigator.userAgent.substring(8));

    // ── MediaRecorder.isTypeSupported ──────────────────────────────────────
    if (window.MediaRecorder && MediaRecorder.isTypeSupported) {{
        const _origMITS = MediaRecorder.isTypeSupported;
        MediaRecorder.isTypeSupported = function(mime) {{
            const m = (mime || '').toLowerCase();
            if (m.includes('vp9') || m.includes('h264') || m.includes('avc1') ||
                m.includes('opus') || m.includes('aac') || m.includes('webm'))
                return true;
            return _origMITS.call(this, mime);
        }};
    }}

    // ── HTMLVideoElement.canPlayType ───────────────────────────────────────
    if (HTMLVideoElement) {{
        const _origCPT = HTMLVideoElement.prototype.canPlayType;
        HTMLVideoElement.prototype.canPlayType = function(mime) {{
            const m = (mime || '').toLowerCase();
            if (m.includes('vp9') || m.includes('h264') || m.includes('avc1') ||
                m.includes('opus') || m.includes('aac') || m.includes('webm'))
                return 'probably';
            if (m.includes('av01') || m.includes('hevc'))
                return 'maybe';
            return _origCPT.call(this, mime);
        }};
    }}

    // ── navigator.storage.estimate() ───────────────────────────────────────
    // Chrome on Windows exposes this; absence is detectable.
    if (navigator.storage && navigator.storage.estimate) {{
        const _origEst = navigator.storage.estimate.bind(navigator.storage);
        navigator.storage.estimate = async () => {{
            try {{
                const real = await _origEst();
                // Return real values but floor the quota to a plausible Windows range
                return {{
                    quota: Math.max(real.quota || 0, {device_memory * 1024 * 1024 * 1024}),
                    usage: real.usage || Math.floor(Math.random() * 500 * 1024 * 1024),
                }};
            }} catch(e) {{
                return {{
                    quota: {device_memory * 1024 * 1024 * 1024},
                    usage: Math.floor(Math.random() * 200 * 1024 * 1024),
                }};
            }}
        }};
    }}

    // ── performance.memory ────────────────────────────────────────────────
    // Chrome exposes this non-standard API; absence is a signal.
    // Real usage grows roughly monotonically as JS allocates, with periodic
    // drops at GC. We approximate that: a slow growth term keyed off page age,
    // plus small per-access jitter, with occasional GC drops back near base.
    // Cache a single object and mutate in-place so performance.memory ===
    // performance.memory is true (object identity check).
    try {{
        if (window.performance) {{
            const _hBase = {{
                limit: {heap_limit},
                total: {heap_total},
                used:  {heap_used},
            }};
            const _hStart = (performance && performance.now) ? performance.now() : Date.now();
            let _gcCarry = 0;
            const _memCache = {{
                jsHeapSizeLimit: _hBase.limit,
                totalJSHeapSize: _hBase.total,
                usedJSHeapSize:  _hBase.used,
            }};
            Object.defineProperty(Performance.prototype, 'memory', {{
                get: () => {{
                    const now = (performance && performance.now) ? performance.now() : Date.now();
                    const minutes = Math.max(0, (now - _hStart) / 60000);
                    const growth = minutes * (0.5 + Math.random() * 1.5) * 1024 * 1024;
                    if (Math.random() < 0.05) _gcCarry = 0;
                    else _gcCarry += Math.random() * 2 * 1024 * 1024;
                    const used = Math.min(
                        _hBase.limit - 1024 * 1024,
                        _hBase.used + growth + _gcCarry + (Math.random() - 0.5) * 256 * 1024
                    );
                    const total = Math.min(
                        _hBase.limit,
                        Math.max(used + 4 * 1024 * 1024,
                                 _hBase.total + Math.round(growth * 0.6) + (Math.random() - 0.5) * 1024 * 1024)
                    );
                    _memCache.jsHeapSizeLimit = _hBase.limit;
                    _memCache.totalJSHeapSize = Math.round(total);
                    _memCache.usedJSHeapSize  = Math.round(used);
                    return _memCache;
                }},
                configurable: true,
                enumerable: true,
            }});
        }}
    }} catch(e) {{}}

    // ── SpeechSynthesis ───────────────────────────────────────────────────
    // Real Chrome loads voices asynchronously: getVoices() returns [] until
    // the voiceschanged event fires (~60-240ms after page load). Returning a
    // populated list immediately is itself a fingerprintable timing anomaly.
    if (window.speechSynthesis) {{
        const _primLang = '{languages[0] if languages else "en-US"}';
        {_voices_js}
        let _voicesLoaded = false;
        setTimeout(() => {{
            _voicesLoaded = true;
            try {{
                window.speechSynthesis.dispatchEvent(new Event('voiceschanged'));
            }} catch(e) {{}}
            try {{
                if (typeof window.speechSynthesis.onvoiceschanged === 'function') {{
                    window.speechSynthesis.onvoiceschanged(new Event('voiceschanged'));
                }}
            }} catch(e) {{}}
        }}, 60 + Math.floor(Math.random() * 180));
        window.speechSynthesis.getVoices = () => _voicesLoaded ? _voices : [];
    }}

    // ── Font enumeration spoofing ───────────────────────────────────────────
    try {{
        const _winFontNames = {_fonts_js};
        const _genericFonts = ['sans-serif', 'serif', 'monospace', 'cursive',
                                'fantasy', 'system-ui', 'ui-sans-serif',
                                'ui-serif', 'ui-monospace', 'ui-rounded',
                                'emoji', 'math', 'fangsong'];
        const _winFontLower = _winFontNames.map(f => f.toLowerCase());
        const _origFC = document.fonts.check.bind(document.fonts);
        // Override check() entirely: deferring to the real implementation leaks
        // the host OS's font availability (Linux DejaVu instead of Windows
        // Segoe UI, etc.). Return true iff the requested font appears in our
        // declared Windows set or is a CSS generic family.
        document.fonts.check = function(font, text) {{
            try {{
                const s = String(font || '').toLowerCase();
                for (let i = 0; i < _winFontLower.length; i++) {{
                    if (s.indexOf(_winFontLower[i]) !== -1) return true;
                }}
                for (let i = 0; i < _genericFonts.length; i++) {{
                    if (s.indexOf(_genericFonts[i]) !== -1) return true;
                }}
                return false;
            }} catch(e) {{
                try {{ return _origFC(font, text); }} catch(e2) {{ return false; }}
            }}
        }};
        // Also override forEach/values/entries so scripts iterating via
        // document.fonts.ready.then(fs => fs.forEach(...)) don't see Linux-only fonts.
        const _fontFilter = (f) => {{
            const family = (f.family || '').replace(/["']/g, '');
            return _winFontNames.some(wf => family.includes(wf));
        }};
        const _origForEach = document.fonts.forEach.bind(document.fonts);
        document.fonts.forEach = function(cb, thisArg) {{
            _origForEach(function(f) {{ if (_fontFilter(f)) cb.call(thisArg, f); }}, thisArg);
        }};
        // Also filter the iterator so [...document.fonts] / for-of see the same list.
        try {{
            const _origIter = document.fonts[Symbol.iterator].bind(document.fonts);
            document.fonts[Symbol.iterator] = function*() {{
                for (const f of _origIter()) {{ if (_fontFilter(f)) yield f; }}
            }};
            if (document.fonts.values) {{
                const _origValues = document.fonts.values.bind(document.fonts);
                document.fonts.values = function*() {{
                    for (const f of _origValues()) {{ if (_fontFilter(f)) yield f; }}
                }};
            }}
        }} catch(e) {{}}
        // Override the size getter so it matches the filtered count.
        // Cache the count to make .size O(1) after first call — iterating
        // all fonts on every access is a timing side-channel.
        const _origSize = Object.getOwnPropertyDescriptor(
            Object.getPrototypeOf(document.fonts), 'size'
        ) || {{}};
        if (_origSize && _origSize.get) {{
            let _cachedFontCount = -1;
            const _recountFonts = () => {{
                let count = 0;
                _origForEach.call(document.fonts, function(f) {{
                    if (_fontFilter(f)) count++;
                }});
                _cachedFontCount = count;
            }};
            document.fonts.addEventListener('loadingdone', _recountFonts);
            // Invalidate on fonts.ready too (font loading completion)
            if (document.fonts.ready) document.fonts.ready.then(_recountFonts);
            Object.defineProperty(document.fonts, 'size', {{
                get: () => {{
                    if (_cachedFontCount < 0) _recountFonts();
                    return _cachedFontCount;
                }},
                enumerable: true, configurable: true,
            }});
        }}
    }} catch(e) {{}}

    // ── Media devices enumeration ───────────────────────────────────────────
    // Headless Linux returns empty/generic labels; Windows has real device names.
    try {{
        if (navigator.mediaDevices && navigator.mediaDevices.enumerateDevices) {{
            const _origED = navigator.mediaDevices.enumerateDevices.bind(navigator.mediaDevices);
            navigator.mediaDevices.enumerateDevices = async () => {{
                try {{
                    const real = await _origED();
                    if (real.length > 0) return real;
                }} catch(e) {{}}
                {_media_devices_js}
            }};
        }}
    }} catch(e) {{}}

    {_keyboard_block}

    // ── Screen orientation ────────────────────────────────────────────────
    // Both Windows desktop and Android landscape report landscape-primary.
    // Angle differs: 0 on a natively-landscape desktop, 90 on a phone whose
    // natural orientation is portrait but is currently rotated to landscape.
    try {{
        const _orientation = {{
            type: 'landscape-primary',
            angle: 0,
            onchange: null,
            addEventListener:    function() {{}},
            removeEventListener: function() {{}},
            dispatchEvent:       function() {{ return true; }},
            lock:   function() {{ return Promise.reject(new DOMException('Not supported', 'NotSupportedError')); }},
            unlock: function() {{}},
        }};
        Object.defineProperty(Screen.prototype, 'orientation', {{
            get: () => _orientation,
            configurable: true,
            enumerable: true,
        }});
    }} catch(e) {{}}

    {_webgpu_block}
    {_touch_block}

    // ── Worker fingerprint propagation ────────────────────────────────────
    // The init script runs in the main thread only. Workers spawned from this
    // page would otherwise reveal headless defaults for navigator props that
    // Playwright doesn't propagate (hardwareConcurrency, deviceMemory, the
    // languages array — userAgent IS propagated by Playwright). We wrap the
    // Worker constructor to prepend a small JS preamble that patches
    // WorkerGlobalScope.navigator before the worker's real code runs.
    // Classic same-origin workers are wrapped via blob URL; module / external
    // workers fall back to the original constructor.
    try {{
        const _OrigWorker = window.Worker;
        if (_OrigWorker) {{
            const _workerPreamble = {worker_preamble_js};
            window.Worker = new Proxy(_OrigWorker, {{
                construct(target, args) {{
                    try {{
                        const url = args[0];
                        const opts = args[1];
                        if (typeof url === 'string' && (opts == null || opts.type !== 'module')) {{
                            const absUrl = new URL(url, location.href).toString();
                            const blob = new Blob(
                                [_workerPreamble + '\\nimportScripts(' + JSON.stringify(absUrl) + ');'],
                                {{ type: 'application/javascript' }}
                            );
                            return Reflect.construct(target, [URL.createObjectURL(blob), opts]);
                        }}
                    }} catch(e) {{}}
                    return Reflect.construct(target, args);
                }},
            }});
        }}
    }} catch(e) {{}}

    // ── Periodic window focus/blur simulation ────────────────────────────────
    // Real browsers fire focus/blur when users alt-tab. Our window never fires
    // either. Periodically flip _ytbFocusState (which drives hasFocus).
    // We do NOT dispatch focus/blur events — synthetic events have isTrusted=false,
    // which is a strong bot detection signal. Only toggle the internal state.
    (function() {{
        const _scheduleFocusCycle = () => {{
            // Random interval between 2-8 minutes for realistic patterns
            const delay = 120000 + Math.random() * 360000;
            setTimeout(() => {{
                try {{
                    if (window._ytbFocusState) window._ytbFocusState.focused = false;
                    const blurDur = 800 + Math.random() * 2500;
                    setTimeout(() => {{
                        if (window._ytbFocusState) window._ytbFocusState.focused = true;
                        _scheduleFocusCycle();
                    }}, blurDur);
                }} catch(e) {{
                    if (window._ytbFocusState) window._ytbFocusState.focused = true;
                    _scheduleFocusCycle();
                }}
            }}, delay);
        }};
        // Start after initial page load (30-90 second delay)
        setTimeout(_scheduleFocusCycle, 30000 + Math.random() * 60000);
    }})();
}})();
"""

# Sentinel returned by VPN._pick() when profiles exist but none are in waking hours
_WAIT_FOR_WAKING = object()

# ─── shared state ─────────────────────────────────────────────────────────────

DEBUG_LOG = "debuglog.txt"
_lock = asyncio.Lock()
_state_lock = threading.Lock()  # Thread-safe lock for state persistence


_VIDEO_ID_RE = re.compile(
    r'(?:[?&]v=|youtu\.be/|/embed/|/shorts/|/live/)([A-Za-z0-9_-]{11})'
)


def extract_video_id(url: str) -> str:
    """Extract YouTube video ID from URL. Returns empty string if not found.

    Handles /watch?v=, youtu.be/, /embed/, /shorts/, and /live/ formats.
    """
    match = _VIDEO_ID_RE.search(url)
    return match.group(1) if match else ""


def reload_urls(base: Path, st: 'State') -> tuple[list, list]:
    """Reload URLs from urls.txt and allurls.txt files.

    Returns:
        tuple: (urls_list, all_urls_list) - Updated URL lists from files

    Logs any changes to the debug log.
    """
    # Reload urls.txt
    urls_path = base / "urls.txt"
    new_urls = []
    if urls_path.exists():
        new_urls = [
            l.strip()
            for l in urls_path.read_text().splitlines()
            if l.strip() and not l.startswith("#")
        ]
        bad = [u for u in new_urls if not u.startswith("http")]
        if bad:
            new_urls = [u for u in new_urls if u.startswith("http")]
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            try:
                with open(DEBUG_LOG, "a") as f:
                    f.write(f"[{ts}] Reload: removed {len(bad)} invalid URLs from urls.txt\n")
            except Exception:
                pass

    # Reload allurls.txt
    all_urls_path = base / "allurls.txt"
    new_all_urls = []
    if all_urls_path.exists():
        new_all_urls = [
            l.strip()
            for l in all_urls_path.read_text().splitlines()
            if l.strip() and not l.startswith("#")
        ]
        bad_all = [u for u in new_all_urls if not u.startswith("http")]
        if bad_all:
            new_all_urls = [u for u in new_all_urls if u.startswith("http")]
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            try:
                with open(DEBUG_LOG, "a") as f:
                    f.write(f"[{ts}] Reload: removed {len(bad_all)} invalid URLs from allurls.txt\n")
            except Exception:
                pass

    # Update State object with new URLs
    old_urls_count = len(st.urls)
    st.urls = new_urls

    # Update views tracking for new URLs
    for url in new_urls:
        vid = extract_video_id(url)
        if vid and vid not in st.views:
            st.views[vid] = 0
        if vid and (vid not in st._video_id_to_url or len(url) < len(st._video_id_to_url.get(vid, ""))):
            st._video_id_to_url[vid] = url

    # Log the reload
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(DEBUG_LOG, "a") as f:
            f.write(f"[{ts}] URL reload: urls.txt {old_urls_count} → {len(new_urls)} URLs, allurls.txt {len(new_all_urls)} URLs\n")
    except Exception:
        pass

    return new_urls, new_all_urls


_log_write_count = 0


async def debug_log(msg: str) -> None:
    """Append a timestamped debug message to debuglog.txt with rotation after 100KB."""
    global _log_write_count
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    async with _lock:
        try:
            _log_write_count += 1
            # Only check rotation every 50 writes to avoid stat() on every log line
            if _log_write_count % 50 == 0:
                try:
                    if os.path.exists(DEBUG_LOG):
                        file_size = os.path.getsize(DEBUG_LOG)
                        if file_size > 100 * 1024:  # 100KB
                            for i in range(2, 0, -1):
                                old_log = f"{DEBUG_LOG}.{i}"
                                if os.path.exists(old_log):
                                    os.rename(old_log, f"{DEBUG_LOG}.{i+1}")
                            os.rename(DEBUG_LOG, f"{DEBUG_LOG}.1")
                except (OSError, IOError):
                    pass

            # Append new log entry
            with open(DEBUG_LOG, "a") as f:
                f.write(f"[{ts}] {msg}\n")
        except Exception:
            pass


class State:
    def __init__(self, urls: list) -> None:
        self.urls       = urls
        # Store views by video ID, with mapping to representative URL for display
        self._video_id_to_url = {}
        self.views      = {}
        for url in urls:
            vid = extract_video_id(url)
            if vid:
                self._video_id_to_url[vid] = url
                self.views[vid] = 0
        self.sessions   = 0
        self.vpn_fail   = 0
        self.banned     = set()
        self.current_ip = "checking…"
        self.profile    = "—"
        self.action     = "Initializing"
        self.t0         = time.monotonic()
        self.log        = collections.deque(maxlen=18)
        self.alive      = True
        # Per-session watched video IDs (reset each VPN connection)
        self._session_watched = set()

    def reset_session_urls(self) -> None:
        """Reset per-session video ID tracking when starting a new VPN connection."""
        self._session_watched = set()

    def emit(self, msg: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.log.append(f"[dim]{ts}[/] {msg}")

    def tick(self, url: str) -> None:
        """Record a view for the video ID extracted from the URL."""
        vid = extract_video_id(url)
        if vid:
            self.views[vid] = self.views.get(vid, 0) + 1
            self._session_watched.add(vid)
            # Update the representative URL if this one is "cleaner" (fewer params)
            if vid not in self._video_id_to_url or len(url) < len(self._video_id_to_url[vid]):
                self._video_id_to_url[vid] = url

    def get_session_urls(self, all_urls: list, n: int) -> list:
        """Get n unique URLs from the unwatched pool. Matches by video ID, not full URL."""
        # Get video IDs of already watched videos
        watched_ids = self._session_watched
        # Filter URLs by video ID (not already watched)
        available = [u for u in all_urls if extract_video_id(u) not in watched_ids]

        # If we don't have enough unwatched URLs, reset and start fresh
        if len(available) < n:
            unwatched_count = len(available)
            self._session_watched = set()
            available = list(all_urls)
            # Sync logging (non-async context)
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            try:
                with open(DEBUG_LOG, "a") as f:
                    f.write(f"[{ts}] Session URL pool reset (only {unwatched_count} unwatched, needed {n})\n")
            except Exception:
                pass

        count = min(n, len(available))
        return random.sample(available, count)


# ─── rich display ─────────────────────────────────────────────────────────────

def render(st: State) -> Group:
    uptime = str(timedelta(seconds=int(time.monotonic() - st.t0)))

    hdr = Panel(
        f"[bold cyan]IP[/] {st.current_ip}   "
        f"[bold cyan]Profile[/] {st.profile}   "
        f"[bold cyan]Sessions[/] {st.sessions}   "
        f"[bold cyan]Failures[/] [red]{st.vpn_fail}[/]   "
        f"[bold cyan]Banned[/] [red]{len(st.banned)}[/]   "
        f"[bold cyan]Up[/] {uptime}",
        title="[bold magenta]YouTube Boost[/]",
        subtitle=f"[italic]{st.action}[/]",
        border_style="magenta",
    )

    tbl = Table(show_header=True, expand=True, border_style="dim")
    tbl.add_column("Views", justify="right", style="bold green", width=7)
    tbl.add_column("URL", style="cyan", no_wrap=True)
    # Sort by video ID views, display using representative URL
    for vid, cnt in sorted(st.views.items(), key=lambda x: -x[1]):
        url = st._video_id_to_url.get(vid, f"https://youtube.com/watch?v={vid}")
        disp = url if len(url) <= 85 else url[:82] + "…"
        tbl.add_row(str(cnt), disp)

    log_body = "\n".join(st.log) if st.log else "[dim]—[/]"
    log_pnl  = Panel(log_body, title="Activity", border_style="dim")

    return Group(hdr, tbl, log_pnl)


# ─── vpn manager ──────────────────────────────────────────────────────────────

class VPN:
    def __init__(self, config_dir: Path, user: str, pw: str, st: State) -> None:
        self.user     = user
        self.pw       = pw
        self.st       = st
        self.profiles    = sorted(config_dir.glob("*.ovpn"))
        self._shuffle_queue: collections.deque = collections.deque()  # Shuffled profiles for initial random pass
        self._full_cycle = False  # True once every profile has been tried once
        self._last_name  = None   # name of most recently connected profile
        self._proc       = None
        self._cred       = None
        self._active     = None
        self._drain_task = None
        self._init_shuffle_queue()  # Initialize shuffled queue on startup

    @property
    def available(self) -> int:
        return sum(1 for p in self.profiles if p.name not in self.st.banned)

    def _init_shuffle_queue(self) -> None:
        """Initialize the shuffle queue with all non-banned profiles in random order."""
        available = [p for p in self.profiles if p.name not in self.st.banned]
        random.shuffle(available)
        self._shuffle_queue = collections.deque(available)

    def _refresh_shuffle_queue(self) -> None:
        """Remove banned profiles from the shuffle queue."""
        self._shuffle_queue = collections.deque(
            p for p in self._shuffle_queue if p.name not in self.st.banned
        )

    def _pick(self):
        if not self.profiles:
            return None
        available = [p for p in self.profiles if p.name not in self.st.banned]
        if not available:
            return None

        if self._full_cycle:
            # Only use profiles where local time is 08:00–22:00
            waking = [p for p in available if _is_waking_hours(p.name)]
            if not waking:
                return _WAIT_FOR_WAKING
            # Keep picking until we find a profile different from the last-used one
            max_attempts = len(waking) * 3  # Prevent infinite loop
            for _ in range(max_attempts):
                picked = random.choice(waking)
                if picked.name != self._last_name:
                    self._last_name = picked.name
                    return picked
            # If all attempts failed (all profiles are the same as last_name), pick anyway
            picked = random.choice(waking)
            self._last_name = picked.name
            return picked

        # Initial phase: use shuffled queue for random appearance
        # Refresh queue if needed (profiles may have been banned)
        if not self._shuffle_queue:
            self._refresh_shuffle_queue()

        # Pop from shuffle queue until empty
        while self._shuffle_queue:
            picked = self._shuffle_queue.popleft()
            # Double-check it's still not banned
            if picked.name not in self.st.banned:
                self._last_name = picked.name
                # Check if we've used all available profiles
                if not self._shuffle_queue:
                    self._full_cycle = True
                return picked
            # If banned, continue to next in queue

        # If we exhausted the queue, transition to full_cycle mode
        self._full_cycle = True
        # Recursively call to get a profile from the timezone-based scheme
        return self._pick()

    def _mk_cred(self) -> str:
        fd, path = tempfile.mkstemp(suffix=".vpncred")
        os.chmod(path, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(f"{self.user}\n{self.pw}\n")
        return path

    async def connect(self):
        """Connect to the next VPN profile.

        Returns:
            _WAIT_FOR_WAKING: when all non-banned profiles are outside waking hours
            (True, False): success
            (False, True): hard failure (auth, TLS error) → should ban
            (False, False): soft failure (timeout) → retry later, don't ban
        """
        p = self._pick()
        if p is _WAIT_FOR_WAKING:
            return _WAIT_FOR_WAKING
        if not p:
            self._active = None   # ensure stale profile is not banned on next ban() call
            self.st.emit("[red]No VPN profiles available[/]")
            await debug_log("No VPN profiles available")
            return (False, False)

        self._active = p
        self.st.profile = p.name
        self.st.emit(f"VPN → [yellow]{p.name}[/]")
        await debug_log(f"Attempting VPN connection: {p.name}")

        self._cred = self._mk_cred()
        use_sudo = os.geteuid() != 0
        cmd = (["sudo"] if use_sudo else []) + [
            "openvpn", "--config", str(p),
            "--auth-user-pass", self._cred,
            "--connect-retry", "2",
            "--connect-retry-max", "3",
        ]

        if use_sudo:
            self.st.emit("[dim]Note: using sudo — ensure passwordless sudo is configured for openvpn[/]")
            await debug_log(f"Using sudo for: {p.name}")

        await debug_log(f"Command: {' '.join(cmd[:2])} ... (config: {p.name})")

        try:
            self._proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            await debug_log(f"Subprocess created with PID: {self._proc.pid}")
        except FileNotFoundError:
            self.st.emit("[red]openvpn binary not found — install openvpn[/]")
            await debug_log("ERROR: openvpn binary not found")
            self._rm_cred()
            return (False, True)
        except Exception as e:
            self.st.emit(f"[red]Failed to start openvpn:[/] {e}")
            await debug_log(f"ERROR: Failed to start subprocess: {e}")
            self._rm_cred()
            return (False, True)

        hard_failure = False
        last_lines = []

        async def _await_init() -> bool:
            nonlocal hard_failure
            async for raw in self._proc.stdout:
                line = raw.decode(errors="replace").strip()
                last_lines.append(line)
                if len(last_lines) > 10:
                    last_lines.pop(0)
                await debug_log(f"[openvpn] {line}")

                if "Initialization Sequence Completed" in line:
                    return True
                # Hard failures — ban immediately
                if any(x in line for x in [
                    "AUTH_FAILED", "auth-failure", "TLS Error",
                    "Connection refused", "process exiting",
                ]):
                    hard_failure = True
                    return False
            return False

        try:
            ok = await asyncio.wait_for(_await_init(), timeout=VPN_CONNECT_TIMEOUT)
        except asyncio.TimeoutError:
            ok = False
            await debug_log(f"Timeout after {VPN_CONNECT_TIMEOUT}s waiting for VPN handshake")
        except BaseException:
            await self._kill()
            raise

        if not ok:
            if hard_failure:
                self.st.emit(f"[red]VPN failed (hard):[/] {p.name}")
                await debug_log(f"Hard failure for {p.name}, last lines: {last_lines[-3:]}")
            else:
                self.st.emit(f"[yellow]VPN timed out:[/]")
                await debug_log(f"Soft failure (timeout) for {p.name}")
            await self._kill()
            return (False, hard_failure)

        self.st.emit(f"[green]VPN up:[/] {p.name}")
        await debug_log(f"VPN connection successful: {p.name}")
        # Drain stdout in the background so the pipe buffer never fills and
        # blocks the openvpn process while it is running.
        self._drain_task = asyncio.create_task(self._drain_stdout())
        return (True, False)

    async def _drain_stdout(self) -> None:
        if self._proc and self._proc.stdout:
            try:
                async for raw in self._proc.stdout:
                    line = raw.decode(errors="replace").strip()
                    await debug_log(f"[openvpn drain] {line}")
            except Exception as e:
                await debug_log(f"[drain] Exception: {e}")

    async def disconnect(self) -> None:
        await self._kill()
        self.st.profile = "—"

    async def _kill(self) -> None:
        # Cancel the stdout drain task first
        if self._drain_task and not self._drain_task.done():
            self._drain_task.cancel()
            try:
                await self._drain_task
            except asyncio.CancelledError:
                pass
        self._drain_task = None

        if self._proc:
            pid = self._proc.pid
            await debug_log(f"Killing VPN process PID={pid}")
            try:
                self._proc.terminate()
                await asyncio.wait_for(self._proc.wait(), timeout=6)
                await debug_log(f"Process {pid} terminated via SIGTERM")
            except (ProcessLookupError, asyncio.TimeoutError):
                await debug_log(f"Process {pid} did not respond to SIGTERM, trying SIGKILL")
                try:
                    self._proc.kill()
                    await asyncio.wait_for(self._proc.wait(), timeout=4)
                    await debug_log(f"Process {pid} killed via SIGKILL")
                except Exception as e:
                    await debug_log(f"Failed to kill process {pid}: {e}")
            except Exception as e:
                await debug_log(f"Exception during terminate of {pid}: {e}")
        self._proc = None

        self._rm_cred()

    def _rm_cred(self) -> None:
        if self._cred and os.path.exists(self._cred):
            try:
                os.unlink(self._cred)
                # Sync logging (non-async context)
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                try:
                    with open(DEBUG_LOG, "a") as f:
                        f.write(f"[{ts}] Deleted credential file: {self._cred}\n")
                except Exception:
                    pass
            except OSError as e:
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                try:
                    with open(DEBUG_LOG, "a") as f:
                        f.write(f"[{ts}] Failed to delete credential file: {e}\n")
                except Exception:
                    pass
        self._cred = None

    def ban(self) -> None:
        if self._active:
            self.st.banned.add(self._active.name)
            self.st.emit(f"[red]Banned:[/] {self._active.name}")
            # Log sync to file (no await in non-async context)
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            try:
                with open(DEBUG_LOG, "a") as f:
                    f.write(f"[{ts}] BANNED profile: {self._active.name}\n")
            except Exception:
                pass

    @staticmethod
    def kill_all_openvpn():
        """Kill all openvpn processes - for emergency cleanup on exit."""
        try:
            result = subprocess.run(
                ["pgrep", "-f", "openvpn"],
                capture_output=True, text=True, timeout=2
            )
            if result.returncode == 0:
                pids = result.stdout.strip().split('\n')
                killed = []
                for pid in pids:
                    if pid:
                        try:
                            os.kill(int(pid), signal.SIGTERM)
                            killed.append(pid)
                        except (ProcessLookupError, ValueError):
                            pass
                if killed:
                    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    try:
                        with open(DEBUG_LOG, "a") as f:
                            f.write(f"[{ts}] Emergency cleanup: killed openvpn PIDs: {killed}\n")
                    except Exception:
                        pass
        except Exception:
            pass


# ─── ip helper ────────────────────────────────────────────────────────────────

async def get_ip() -> str:
    loop = asyncio.get_running_loop()
    try:
        await debug_log("Fetching IP from icanhazip.com...")
        resp = await asyncio.wait_for(
            loop.run_in_executor(None, lambda: requests.get("https://icanhazip.com", timeout=15)),
            timeout=20,
        )
        ip = resp.text.strip()
        await debug_log(f"IP check result: {ip}")
        return ip
    except Exception as e:
        await debug_log(f"IP check failed: {e}")
        return ""


# ─── browser helpers ──────────────────────────────────────────────────────────

async def bezier_mouse_move(page: Page, x1: float, y1: float,
                             x2: float, y2: float) -> None:
    """Move the mouse along a cubic Bezier curve with acceleration/deceleration."""
    dx, dy = x2 - x1, y2 - y1
    dist   = (dx * dx + dy * dy) ** 0.5
    steps  = max(12, min(50, int(dist / 15)))
    # Control points scaled to distance — prevents short-move jerkiness
    offset  = max(10, min(180, dist * random.uniform(0.08, 0.30)))
    cx1 = x1 + dx * 0.33 + random.uniform(-offset, offset)
    cy1 = y1 + dy * 0.33 + random.uniform(-offset, offset)
    cx2 = x1 + dx * 0.67 + random.uniform(-offset, offset)
    cy2 = y1 + dy * 0.67 + random.uniform(-offset, offset)
    # 5% chance of overshooting by 1-3px past the target
    overshoot = 0
    if random.random() < 0.05:
        overshoot = random.uniform(1, 3) * (1 if dx >= 0 else -1)
    actual_x2 = x2 + overshoot
    for i in range(steps + 1):
        t = i / steps
        u = 1 - t
        bx = (u ** 3) * x1 + 3 * (u ** 2) * t * cx1 + 3 * u * (t ** 2) * cx2 + (t ** 3) * actual_x2
        by = (u ** 3) * y1 + 3 * (u ** 2) * t * cy1 + 3 * u * (t ** 2) * cy2 + (t ** 3) * y2
        # ±1px Gaussian tremor per step
        jx = random.gauss(0, 0.5)
        jy = random.gauss(0, 0.5)
        try:
            await page.mouse.move(bx + jx, by + jy)
        except Exception:
            return
        # Acceleration profile: slow start → fast middle → slow end (bell curve)
        # 4t(1-t) is 0 at endpoints, peaks at 1.0 in the middle
        speed_factor = 4 * t * (1 - t)
        base_delay = 0.060  # ms at peak speed
        max_delay = 0.200   # ms at endpoints
        delay = max_delay - (max_delay - base_delay) * speed_factor
        # Add random jitter to each step
        jitter = random.uniform(-0.010, 0.015)
        # Occasional mid-movement pause (micro-tremor)
        if random.random() < 0.08:
            jitter += random.uniform(0.1, 0.4)
        await asyncio.sleep(max(0.008, delay + jitter))
    # Correct overshoot: move back to actual target
    if overshoot != 0:
        await asyncio.sleep(random.uniform(0.02, 0.06))
        try:
            await page.mouse.move(x2, y2)
        except Exception:
            pass


async def humanize_click(page: Page, locator, last_pos: list) -> bool:
    """Move the cursor along a Bezier path to a randomized point inside the
    element's bounding box, dwell briefly, and click via the mouse.

    Real users don't materialize at the dead-center of a button — they sweep
    in, hover a beat, and click somewhere within the target. Playwright's
    locator.click() is precise and instantaneous, an obvious bot tell on
    YouTube's ad-skip and consent buttons.

    Returns True on a successful click. Falls back to locator.click() if the
    bounding box isn't available.
    """
    try:
        box = await locator.bounding_box()
        if not box or box["width"] <= 0 or box["height"] <= 0:
            await locator.click()
            return True
        # Click somewhere in the interior 50% of the box (not the edges)
        cx = box["x"] + box["width"]  * random.uniform(0.25, 0.75)
        cy = box["y"] + box["height"] * random.uniform(0.30, 0.70)
        await bezier_mouse_move(page, last_pos[0], last_pos[1], cx, cy)
        last_pos[0], last_pos[1] = cx, cy
        # Hover dwell — real users settle before pressing
        await asyncio.sleep(random.uniform(0.08, 0.32))
        await page.mouse.click(cx, cy, delay=random.randint(30, 110))
        return True
    except Exception:
        try:
            await locator.click()
            return True
        except Exception:
            return False


async def humanize_scroll(page: Page, total_dy: int) -> None:
    """Emit a sequence of small wheel events instead of one large one.

    Real wheel/trackpad scrolling generates many small events (~80-150 px each,
    ~20-50 ms apart). A single 1200-px wheel event is a trivially detectable
    bot signature.
    """
    if total_dy == 0:
        return
    direction = 1 if total_dy > 0 else -1
    remaining = abs(total_dy)
    while remaining > 0:
        step = min(remaining, random.randint(70, 160))
        try:
            await page.mouse.wheel(0, direction * step)
        except Exception:
            return
        remaining -= step
        if remaining <= 0:
            break
        # Variable inter-event delay: most fast (20-50ms), occasional pause
        if random.random() < 0.10:
            await asyncio.sleep(random.uniform(0.12, 0.30))
        else:
            await asyncio.sleep(random.uniform(0.020, 0.055))


async def simulate_interaction(page: Page, last_pos: list) -> None:
    """Bezier mouse movement to a random point plus occasional scroll.

    `last_pos` is a mutable [x, y] list — updated in place so successive
    movements start from the previous endpoint rather than teleporting.
    """
    try:
        vs = page.viewport_size or {"width": 1920, "height": 1080}
        w, h = vs["width"], vs["height"]
        target_x = random.randint(int(w * 0.10), int(w * 0.90))
        target_y = random.randint(int(h * 0.45), int(h * 0.92))
        await bezier_mouse_move(page, last_pos[0], last_pos[1], target_x, target_y)
        last_pos[0], last_pos[1] = target_x, target_y
        # More variation in after-movement pause time
        after_pause = random.choices(
            [random.uniform(0.05, 0.4), random.uniform(0.5, 1.5), random.uniform(2.0, 4.0)],
            weights=[60, 30, 10]
        )[0]
        await asyncio.sleep(after_pause)
        if random.random() < 0.30:
            await page.mouse.wheel(0, random.choice([-120, -60, 60, 120]))
    except Exception:
        pass


async def maybe_video_interaction(page: Page, st: State) -> None:
    """Occasionally seek or rewind — like a real viewer.

    Pause action removed: v.play() resume after a programmatic pause can fail
    silently, leaving the video stalled permanently. The stall detector catches
    it but the video already lost playback time, and YouTube may not count
    partial-buffered segments.
    """
    if random.random() > 0.08:   # ~8% chance per 10-second tick
        return
    action = random.choices(
        ["rewind", "skip"],
        weights=[70, 30],
    )[0]
    try:
        if action == "rewind":
            back = random.randint(5, 18)
            await asyncio.wait_for(page.evaluate(
                f"const v=document.querySelector('video');"
                f"if(v)v.currentTime=Math.max(0,v.currentTime-{back});"
            ), timeout=8)
            st.emit(f"[dim]Rewound {back}s[/]")
        elif action == "skip":
            fwd = random.randint(3, 8)
            await asyncio.wait_for(page.evaluate(
                f"const v=document.querySelector('video');"
                f"if(v&&v.duration>0)v.currentTime=Math.max(0,Math.min(v.duration-5,v.currentTime+{fwd}));"
            ), timeout=8)
            st.emit(f"[dim]Skipped {fwd}s[/]")
    except Exception:
        pass


async def post_watch_browsing(page: Page) -> None:
    """Scroll the comments area briefly after a video, then optionally scroll back."""
    try:
        await humanize_scroll(page, random.randint(400, 1500))
        await asyncio.sleep(random.uniform(1.5, 4.0))
        if random.random() < 0.5:
            await humanize_scroll(page, random.randint(250, 800))
            await asyncio.sleep(random.uniform(1.0, 3.5))
        if random.random() < 0.6:
            await humanize_scroll(page, -random.randint(400, 1800))
            await asyncio.sleep(random.uniform(0.5, 2.5))
    except Exception:
        pass


async def scroll_to_comments(page: Page, last_pos: list) -> None:
    """Scroll down to comments area during video playback to mimic real user behavior."""
    try:
        vs = page.viewport_size or {"width": 1920, "height": 1080}
        await humanize_scroll(page, random.randint(500, 1200))
        await asyncio.sleep(random.uniform(0.5, 2.0))

        # Move mouse around comments area
        target_x = random.randint(int(vs["width"] * 0.2), int(vs["width"] * 0.8))
        target_y = random.randint(int(vs["height"] * 0.6), int(vs["height"] * 0.9))
        await bezier_mouse_move(page, last_pos[0], last_pos[1], target_x, target_y)
        last_pos[0], last_pos[1] = target_x, target_y

        # Hover over a comment with varying duration
        await asyncio.sleep(random.uniform(0.3, 1.5))

        # Scroll back up to the video
        await humanize_scroll(page, -random.randint(400, 1100))
        await asyncio.sleep(random.uniform(0.5, 1.5))
    except Exception:
        pass


async def clear_data(context: BrowserContext) -> None:
    """Clear browser state but leave a few realistic-looking cookies.

    A completely clean profile is unusual — real users have consent cookies,
    analytics state, etc. Leaving a small set avoids the "pristine browser" signal.
    """
    await context.clear_cookies()
    # Add a handful of realistic YouTube/Google cookies that a real session
    # would have accumulated. These are harmless but make the profile look used.
    # Randomize values — fixed strings like "PENDING+987" appear in shared bot
    # scripts and correlate across runs.
    try:
        _consent_kind = random.choice(["PENDING", "YES"])
        _consent_suffix = random.randint(100, 999)
        _visitor = "".join(random.choices(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", k=11
        ))
        await context.add_cookies([
            {"name": "CONSENT", "value": f"{_consent_kind}+{_consent_suffix}", "domain": ".youtube.com", "path": "/"},
            {"name": "VISITOR_INFO1_LIVE", "value": _visitor, "domain": ".youtube.com", "path": "/"},
            {"name": "GPS", "value": "1", "domain": ".youtube.com", "path": "/"},
        ])
    except Exception:
        pass
    for pg in context.pages:
        try:
            await pg.evaluate("""(async () => {
                localStorage.clear();
                sessionStorage.clear();
                const ks = await caches.keys();
                await Promise.all(ks.map(k => caches.delete(k)));
            })()""")
        except Exception:
            pass


async def watch_video(page: Page, url: str, st: State, referrer: str = "", urls: list = None, all_urls: list = None, batch_urls: list = None, session_volume: float = 0.75) -> bool:
    st.action = f"Loading {url[:55]}…"

    # Track cursor position from the start so consent/ad clicks and Bezier
    # movements have a coherent path. Real users have a non-zero cursor
    # position before any page even loads.
    _vs = page.viewport_size or {"width": 1920, "height": 1080}
    last_pos = [
        random.randint(int(_vs["width"]  * 0.25), int(_vs["width"]  * 0.75)),
        random.randint(int(_vs["height"] * 0.20), int(_vs["height"] * 0.60)),
    ]

    await debug_log(f"watch_video: navigating to {url}")
    try:
        await page.goto(url, wait_until="domcontentloaded", timeout=60_000,
                        referer=referrer or None)
    except Exception as e:
        st.emit(f"[red]Load err:[/] {url[:40]} — {e}")
        await debug_log(f"watch_video: page.goto FAILED for {url}: {e}")
        return False

    await debug_log(f"watch_video: page loaded, checking page title")

    # Pre-page-load mouse activity — real users move the cursor while pages
    # load. A page that goes from navigation directly to clicks with no mouse
    # motion in between is a behavioural giveaway.
    try:
        if random.random() < 0.75:
            jitter_x = random.randint(int(_vs["width"]  * 0.15), int(_vs["width"]  * 0.85))
            jitter_y = random.randint(int(_vs["height"] * 0.15), int(_vs["height"] * 0.70))
            await bezier_mouse_move(page, last_pos[0], last_pos[1], jitter_x, jitter_y)
            last_pos[0], last_pos[1] = jitter_x, jitter_y
            await asyncio.sleep(random.uniform(0.2, 0.8))
    except Exception:
        pass

    # Dismiss consent / cookie banners with a humanized click
    for sel in CONSENT_SELECTORS:
        try:
            loc = page.locator(sel)
            if await loc.is_visible():
                await humanize_click(page, loc, last_pos)
                await asyncio.sleep(random.uniform(0.6, 1.4))
                break
        except Exception:
            pass

    # Wait for the video element to be visible, dismissing overlays that hide it
    video_found = False
    for attempt in range(3):
        try:
            await page.wait_for_selector("video", timeout=15_000)
            video_found = True
            break
        except Exception:
            # Video exists but hidden — try dismissing overlays
            dismissed = False
            for sel in OVERLAY_SELECTORS:
                try:
                    loc = page.locator(sel)
                    if await loc.is_visible():
                        await humanize_click(page, loc, last_pos)
                        await asyncio.sleep(random.uniform(0.5, 1.0))
                        dismissed = True
                        break
                except Exception:
                    pass
            if not dismissed:
                # Try force-making the video visible via JS
                try:
                    await asyncio.wait_for(page.evaluate("""
                        const v = document.querySelector('video');
                        if (v) { v.style.display = ''; v.style.visibility = 'visible'; v.style.opacity = '1'; }
                        const player = document.querySelector('.html5-video-player');
                        if (player) { player.classList.remove('unstarted-mode', 'ended-mode'); }
                    """), timeout=5)
                except Exception:
                    pass
            await asyncio.sleep(1)

    if not video_found:
        st.emit(f"[red]No video found:[/] {url[:40]}")
        await debug_log(f"watch_video: no <video> element found for {url}")
        return False

    await debug_log(f"watch_video: <video> element found")

    # Detect "Video unavailable" — YouTube returns 200 with an error overlay
    # for region-blocked, deleted, or age-gated videos. Without this check we'd
    # sit for the full fallback duration with no view counted.
    try:
        unavailable = await asyncio.wait_for(page.evaluate("""
            (() => {
                const t = (document.title || '').toLowerCase();
                if (t.includes('unavailable') || t.includes('not available')) return true;
                if (document.querySelector('.ytp-error')) return true;
                const reason = document.querySelector('yt-player-error-message-renderer');
                return !!reason;
            })()
        """), timeout=10)
        if unavailable:
            st.emit(f"[yellow]Video unavailable:[/] {url[:40]}")
            await debug_log(f"Video unavailable, skipping: {url}")
            return False
        await debug_log("watch_video: video availability check passed")
    except asyncio.TimeoutError:
        await debug_log("watch_video: availability check timed out, continuing")
    except Exception as e:
        await debug_log(f"watch_video: availability check error: {e}")

    await asyncio.sleep(3)

    # Dismiss any remaining overlays and click the player to activate it
    for sel in OVERLAY_SELECTORS + CONSENT_SELECTORS:
        try:
            loc = page.locator(sel)
            if await loc.is_visible():
                await humanize_click(page, loc, last_pos)
                await asyncio.sleep(0.5)
        except Exception:
            pass

    # Click the video player area to dismiss "click to play" overlays
    try:
        player = page.locator(".html5-video-player")
        if await player.is_visible():
            await asyncio.sleep(random.uniform(0.3, 0.8))
            await humanize_click(page, player, last_pos)
            await asyncio.sleep(0.5)
    except Exception:
        pass

    # Ensure playback starts — low but audible volume (never mute proactively)
    max_play_retries = 3
    play_success = False
    for attempt in range(max_play_retries):
        try:
            await debug_log(f"watch_video: play attempt {attempt + 1}/{max_play_retries}")
            play_success = await asyncio.wait_for(page.evaluate("""
                async () => {
                    const v = document.querySelector('video');
                    if (!v) return false;
                    v.volume = {session_volume};
                    if (v.paused) {
                        try {
                            await v.play();
                            return true;
                        } catch (e) {
                            // Autoplay policy blocked unmuted play — muted fallback
                            v.muted = true;
                            try { await v.play(); return true; } catch(e2) { return false; }
                        }
                    }
                    return !v.paused;
                }
            """), timeout=10)
            if play_success:
                break
            else:
                await debug_log(f"Play attempt {attempt + 1}/{max_play_retries} failed")
                # Dismiss overlays between retries
                for sel in OVERLAY_SELECTORS:
                    try:
                        loc = page.locator(sel)
                        if await loc.is_visible():
                            await humanize_click(page, loc, last_pos)
                            await asyncio.sleep(0.3)
                    except Exception:
                        pass
                await asyncio.sleep(1)
        except asyncio.TimeoutError:
            await debug_log(f"Play attempt {attempt + 1}/{max_play_retries} timed out")
            await asyncio.sleep(1)
        except Exception as e:
            await debug_log(f"Play error (attempt {attempt + 1}): {e}")
            await asyncio.sleep(1)

    if not play_success:
        await debug_log("Video playback failed to start after retries")
    else:
        await debug_log("Video playback started successfully")

    # No initial setPlaybackQualityRange call — see maybe_video_interaction
    # docstring. With per-VPN persistent storage_state, returning sessions
    # inherit yt-player-quality from localStorage, which is how real users'
    # quality preferences actually persist.

    # Retrieve duration
    try:
        duration = float(await asyncio.wait_for(
            page.evaluate("""
                new Promise(resolve => {
                    const v = document.querySelector('video');
                    if (!v) return resolve(0);
                    if (v.duration && isFinite(v.duration)) return resolve(v.duration);
                    v.addEventListener('loadedmetadata', () => resolve(v.duration || 0), { once: true });
                    setTimeout(() => resolve(v.duration || 0), 8000);
                })
            """),
            timeout=12,
        ))
    except Exception:
        duration = 0.0

    if duration <= 0:
        duration = 300.0  # fallback 5 min when duration unavailable

    d_m, d_s = divmod(int(duration), 60)
    st.emit(f"Watch [cyan]{url[:45]}[/] ({d_m}:{d_s:02d})")
    await debug_log(f"watch_video: watching {url} duration={d_m}:{d_s:02d} play_success={play_success}")

    # Add realistic variation to watch time (85-115% of video duration)
    watch_pct = watch_percentage()
    adjusted_duration = duration * watch_pct
    deadline    = time.monotonic() + adjusted_duration
    watch_start = time.monotonic()

    # last_pos was initialized at the top of watch_video; keep using it so
    # Bezier curves start from where the cursor actually is.
    _progress_tick = 0
    while time.monotonic() < deadline:
        elapsed = int(time.monotonic() - watch_start)
        e_m, e_s = divmod(elapsed, 60)
        _progress_tick += 1
        st.action = f"Watching {url[:45]}… [{e_m}:{e_s:02d} / {d_m}:{d_s:02d}]"

        if not st.alive:
            return False

        try:
            # Vary interaction probability to avoid detection (weighted random)
            interaction_chance = random.choices([0.20, 0.35, 0.50, 0.70], weights=[40, 30, 20, 10])[0]
            if random.random() < interaction_chance:
                await simulate_interaction(page, last_pos)

            await maybe_video_interaction(page, st)

            # Occasionally simulate alt-tab: flip focus state (no dispatchEvent —
            # synthetic events have isTrusted=false, which is a bot detection signal).
            if random.random() < 0.02:  # ~2% per 10-second tick → ~1 every 8 min
                try:
                    blur_dur = random.uniform(0.8, 3.5)
                    await page.evaluate(
                        "if(window._ytbFocusState) window._ytbFocusState.focused = false;"
                    )
                    await asyncio.sleep(blur_dur)
                    await page.evaluate(
                        "if(window._ytbFocusState) window._ytbFocusState.focused = true;"
                    )
                except Exception:
                    pass

            # Skip any visible ad with a humanized click
            for sel in SKIP_AD_SELECTORS:
                try:
                    btn = page.locator(sel)
                    if await btn.is_visible():
                        await asyncio.sleep(random.uniform(0.5, 2.5))
                        if await humanize_click(page, btn, last_pos):
                            st.emit("[dim]Skipped ad[/]")
                            await asyncio.sleep(random.uniform(0.6, 1.2))
                            break
                except Exception:
                    pass

            # Check whether the video has ended or stalled
            try:
                result = await asyncio.wait_for(page.evaluate("""
                    () => {
                        const v = document.querySelector('video');
                        if (!v) return { ended: true, stalled: false };
                        const ended = v.ended || (v.duration > 0 && v.currentTime >= v.duration - 3);
                        const stalled = v.paused && !v.ended && v.duration > 0 && v.currentTime < v.duration - 3;
                        return { ended, stalled };
                    }
                """), timeout=10)
                if result.get("ended"):
                    break
                if result.get("stalled"):
                    resumed = await asyncio.wait_for(page.evaluate("""
                        async () => {
                            const v = document.querySelector('video');
                            if (!v || !v.paused) return false;
                            try { await v.play(); return true; }
                            catch (e) { return false; }
                        }
                    """), timeout=10)
                    if resumed:
                        await debug_log("watch_video: re-resumed stalled video")
                    else:
                        await debug_log("watch_video: failed to re-resume stalled video")
            except asyncio.TimeoutError:
                await debug_log("watch_video: stall check timed out")
            except Exception as e:
                await debug_log(f"watch_video: stall check error: {e}")

            # Periodic progress log (~every 6th tick = ~60s)
            if _progress_tick % 6 == 0:
                try:
                    prog = await asyncio.wait_for(page.evaluate("""
                        const v = document.querySelector('video');
                        if (!v || !v.duration) return 'no video';
                        const ct = Math.floor(v.currentTime);
                        const dur = Math.floor(v.duration);
                        const paused = v.paused;
                        return `${Math.floor(ct/60)}:${String(ct%60).padStart(2,'0')}/${Math.floor(dur/60)}:${String(dur%60).padStart(2,'0')}${paused?' PAUSED':''}`;
                    """), timeout=10)
                    await debug_log(f"watch_video: progress at {e_m}:{e_s:02d} — {prog}")
                except Exception:
                    pass

            # Occasionally scroll to comments area during playback
            if random.random() < 0.15:  # ~15% chance per 10-second interval
                await scroll_to_comments(page, last_pos)

            # Sleep ~10s total but poll ad-skip more often so we don't sit
            # through 9s of a skippable ad before noticing the button.
            for _ in range(5):
                if not st.alive or time.monotonic() >= deadline:
                    break
                await asyncio.sleep(2)
                for sel in SKIP_AD_SELECTORS:
                    try:
                        btn = page.locator(sel)
                        if await btn.is_visible():
                            await asyncio.sleep(random.uniform(0.5, 2.5))
                            if await humanize_click(page, btn, last_pos):
                                st.emit("[dim]Skipped ad[/]")
                                break
                    except Exception:
                        pass
        except asyncio.CancelledError:
            return False
        except Exception:
            pass

    st.emit(f"[green]Done:[/] {url[:45]}")
    await debug_log(f"watch_video: done watching {url}")

    # Varying percentage (60-75%) to scroll around briefly before leaving — a one-video-and-out
    # pattern is unusual for real users.
    if random.random() < random.uniform(0.40, 0.80):
        await post_watch_browsing(page)

    # Autoplay: varying percentage (50-80%) to continue watching videos from YouTube's recommendations
    # Only continues if the autoplay video is in your allurls.txt list
    # Maximum of 4 autoplay videos per session
    if random.random() < random.uniform(0.50, 0.80) and all_urls:
        # Cap autoplay at maximum 4 videos
        max_autoplay = 4
        # Choose a random number up to max_autoplay, but at least 1
        extra_count = random.randint(1, max_autoplay)
        st.emit(f"[dim]Autoplay: up to {extra_count} more video(s)[/]")
        await debug_log(f"Autoplay activated for {url}, up to {extra_count} extra videos")

        for extra_idx in range(extra_count):
            # Store current video ID to detect when autoplay loads a new video
            try:
                current_video_id = await asyncio.wait_for(page.evaluate("new URL(window.location.href).searchParams.get('v')"), timeout=8)
            except Exception:
                break

            # Wait for YouTube to load the autoplay video with timeout
            autoplay_loaded = False
            for wait_attempt in range(25):  # 25 second timeout
                await asyncio.sleep(1)
                try:
                    video_info = await asyncio.wait_for(page.evaluate("""
                        (() => {
                            const v = document.querySelector('video');
                            if (!v) return null;
                            const url = new URL(window.location.href).searchParams.get('v');
                            return { url: url, title: document.querySelector('#container h1')?.textContent || document.querySelector('yt-formatted-string.ytd-watch-metadata')?.textContent };
                        })()
                    """), timeout=8)
                    if video_info and video_info.get('url') and video_info['url'] != current_video_id:
                        autoplay_loaded = True
                        break
                except Exception:
                    pass

            if not autoplay_loaded:
                st.emit("[dim]Autoplay: no new video loaded, stopping[/]")
                await debug_log("Autoplay: timeout waiting for new video")
                break

            # Check if a new video started playing (URL change or video element change)
            try:
                # Get current video URL and title if available
                video_info = await asyncio.wait_for(page.evaluate("""
                    (() => {
                        const v = document.querySelector('video');
                        if (!v) return null;

                        const url = new URL(window.location.href).searchParams.get('v');
                        const title = document.querySelector('#container h1')?.textContent ||
                                    document.querySelector('yt-formatted-string.ytd-watch-metadata')?.textContent;

                        return { url: url, title: title?.substring(0, 50), duration: v.duration };
                    })()
                """), timeout=8)

                if not video_info or not video_info.get('url'):
                    st.emit("[dim]Autoplay: no video loaded, stopping[/]")
                    await debug_log("Autoplay: no video loaded")
                    break

                extra_url = f"https://youtube.com/watch?v={video_info['url']}"
                extra_duration = video_info.get('duration', 0) or 300

                # Accept the autoplay video only if it appears in allurls.txt.
                # YouTube adds params like &t=30, &list=xyz, so match on video ID only.
                video_id = video_info['url']
                in_list  = False
                matched_url = extra_url  # fallback: keep the bare watch URL

                # Only accept videos from allurls.txt (the full playlist) - match by video ID
                for pool_url in all_urls:
                    if extract_video_id(pool_url) == video_id:
                        in_list     = True
                        matched_url = pool_url
                        extra_url   = pool_url
                        break

                if not in_list:
                    st.emit("[dim]Autoplay: video not in allurls.txt, stopping[/]")
                    await debug_log(f"Autoplay: video ID {video_id} not in allurls.txt, stopping")
                    break

                st.emit(f"[dim]Autoplay {extra_idx + 1}/{extra_count}:[/] {video_info.get('title', 'Unknown')[:40]}")
                await debug_log(f"Autoplay: watching {extra_url}, duration: {extra_duration}s")

                # Wait for the autoplay video to play through (80% of duration, or up to 5 min)
                watch_time = min(int(extra_duration * 0.8), 300)
                watch_deadline = time.monotonic() + watch_time + 30

                while time.monotonic() < watch_deadline:
                    if not st.alive:
                        return False

                    # Check if video ended
                    try:
                        ended = await asyncio.wait_for(page.evaluate("""
                            const v = document.querySelector('video');
                            !v || v.ended || (v.duration > 0 && v.currentTime >= v.duration - 2)
                        """), timeout=8)
                    except Exception:
                        ended = False
                    if ended:
                        break

                    # Occasional interaction
                    if random.random() < 0.25:
                        vs = page.viewport_size or {"width": 1920, "height": 1080}
                        target_x = random.randint(int(vs["width"] * 0.2), int(vs["width"] * 0.8))
                        target_y = random.randint(int(vs["height"] * 0.3), int(vs["height"] * 0.7))
                        try:
                            await page.mouse.move(target_x, target_y)
                        except Exception:
                            pass

                    await asyncio.sleep(10)

                # Mark as watched after the watch loop completes
                st.tick(extra_url)

                # Remove from batch_urls if present by video ID (so we don't watch it again in this session)
                if batch_urls is not None:
                    # Filter out any URLs that match the current video ID
                    batch_urls[:] = [u for u in batch_urls if extract_video_id(u) != video_id]
                    await debug_log(f"Removed autoplayed video {video_id} from batch if present")

                st.emit(f"[dim]Autoplay {extra_idx + 1}/{extra_count} done[/]")

                # Check if there are no more URLs in batch to watch - session can terminate
                if batch_urls is not None and len(batch_urls) == 0:
                    st.emit("[dim]No more URLs in batch after autoplay - session can terminate[/]")
                    await debug_log("All URLs in batch have been watched (including autoplay)")
                    break

            except Exception as e:
                await debug_log(f"Autoplay error: {e}")
                break

            # Small pause between autoplay videos
            if extra_idx < extra_count - 1:
                await asyncio.sleep(random.uniform(2, 5))

    return True


# ─── main loop ────────────────────────────────────────────────────────────────

async def boost(st: State, vpn: VPN, urls: list, base: Path, all_urls: list = None, shutdown_event: asyncio.Event = None) -> None:
    # Helper function to check if shutdown was requested
    def should_stop():
        return not st.alive or (shutdown_event and shutdown_event.is_set())

    # Helper for interruptible sleep with immediate Ctrl-C response
    async def interruptible_sleep(seconds: float):
        """Sleep that can be interrupted immediately by Ctrl-C."""
        if seconds <= 0:
            return
        # Sleep in small increments to check for shutdown frequently
        chunk_size = 0.1  # 100ms chunks for responsive shutdown
        remaining = seconds
        while remaining > 0:
            if should_stop():
                raise asyncio.CancelledError("Shutdown requested during sleep")
            sleep_time = min(chunk_size, remaining)
            await asyncio.sleep(sleep_time)
            remaining -= sleep_time

    st.action = "Checking baseline IP…"
    initial_ip = await get_ip()
    st.current_ip = initial_ip or "unknown"
    st.emit(f"Baseline IP: [cyan]{st.current_ip}[/]")

    async with async_playwright() as pw:
        while not should_stop():
            if vpn.available == 0 or should_stop():
                st.emit("[bold red]All profiles banned or shutdown requested — stopping[/]")
                break

            # ── TESTING PHASE: Test all VPNs without playing videos ───────────────
            if not vpn._full_cycle:
                st.action = "Testing VPN profile…"
                result = await vpn.connect()
                if result is _WAIT_FOR_WAKING:
                    st.emit("[yellow]No waking-hours profiles — sleeping 1 h[/]")
                    await debug_log("All profiles outside waking hours during testing, sleeping 1h")
                    for remaining in range(3600, 0, -1):
                        if should_stop():
                            break
                        st.action = f"Waiting for waking-hours profile… {remaining}s"
                        await asyncio.sleep(1)
                    continue

                ok, is_hard_failure = result
                if not ok:
                    st.vpn_fail += 1
                    profile_name = vpn._active.name if vpn._active else "unknown"
                    if is_hard_failure:
                        # Hard failures (auth, TLS) = permanent ban even during testing
                        await debug_log(f"Testing phase: Hard failure for {profile_name}, banning")
                        vpn.ban()
                        save_state(base, st, vpn)
                    else:
                        # Soft failures (timeout) = don't ban during testing, just skip and retry later
                        await debug_log(f"Testing phase: Soft failure for {profile_name}, skipping (will retry in normal phase)")
                    await vpn.disconnect()
                    await interruptible_sleep(3)
                    continue

                # Verify IP change
                st.action = "Verifying IP…"
                await asyncio.sleep(IP_CONFIRM_DELAY)
                new_ip = await get_ip()

                await debug_log(f"Testing phase: IP verification for {vpn._active.name if vpn._active else 'unknown'}: {new_ip or 'failed'}")

                if not new_ip or new_ip == initial_ip:
                    profile_name = vpn._active.name if vpn._active else "unknown"
                    st.emit(f"[yellow]Test skipped:[/] {profile_name} - IP verification failed (will retry in normal phase)")
                    await debug_log(f"Testing phase: IP check failed for {profile_name}, not banning during testing")
                    # Don't count as failure during testing - IP check can be flaky
                    await vpn.disconnect()
                    await interruptible_sleep(3)
                    continue

                # Success - disconnect and continue testing
                profile_name = vpn._active.name if vpn._active else "unknown"
                st.emit(f"[green]Test passed:[/] {profile_name} - IP: [cyan]{new_ip}[/]")
                await debug_log(f"Testing phase: Successfully tested {profile_name}, IP: {new_ip}")
                await vpn.disconnect()
                save_state(base, st, vpn)  # Save state after each test

                # Check if we've completed the testing phase
                if vpn._full_cycle:
                    tested_count = len([p for p in vpn.profiles if p.name not in st.banned])
                    st.emit(f"[bold green]Testing phase complete![/] {tested_count} profiles validated")
                    await debug_log(f"Testing phase complete. {tested_count} VPN profiles validated. Starting normal operation.")
                    initial_ip = await get_ip()  # Reset baseline IP
                    st.current_ip = initial_ip or "unknown"
                else:
                    # Brief pause between tests
                    await interruptible_sleep(random.uniform(2, 5))
                continue

            # ── NORMAL PHASE: Watch videos on timezone-selected VPNs ───────────────
            # Reset per-session URL tracking for this new VPN connection
            st.reset_session_urls()

            # Select 1–2 URLs for this session (guaranteed to get 1-2)
            if not urls:
                st.emit("[red]urls.txt is empty — sleeping 30s[/]")
                await interruptible_sleep(30)
                continue
            n = random.randint(1, min(2, len(urls)))
            batch = st.get_session_urls(urls, n)

            if not batch:
                st.emit("[bold red]No URLs available — stopping[/]")
                break

            if should_stop():
                break

            actual_count = len(batch)
            st.emit(f"Batch: {actual_count} URL{'s' if actual_count > 1 else ''}")

            # Attempt VPN connection
            st.action = "Connecting VPN…"
            result = await vpn.connect()
            if result is _WAIT_FOR_WAKING:
                # No non-banned profile is in waking hours (08:00–22:00) right now.
                # Sleep 1 hour then retry without banning anything.
                st.emit("[yellow]No waking-hours profiles — sleeping 1 h[/]")
                await debug_log("All profiles outside waking hours, sleeping 1h")
                for remaining in range(3600, 0, -1):
                    if should_stop():
                        break
                    st.action = f"Waiting for waking-hours profile… {remaining}s"
                    await asyncio.sleep(1)
                continue

            ok, is_hard_failure = result
            if not ok:
                st.vpn_fail += 1
                profile_name = vpn._active.name if vpn._active else "unknown"

                # Both hard and soft failures → immediate permanent ban
                if is_hard_failure:
                    await debug_log(f"Hard failure for {profile_name}, banning immediately")
                else:
                    await debug_log(f"Soft failure (timeout) for {profile_name}, banning immediately")
                vpn.ban()
                save_state(base, st, vpn)  # Save state immediately when banning
                await vpn.disconnect()

                await interruptible_sleep(5)
                continue

            # Confirm the IP actually changed
            st.action = "Verifying IP change…"
            await asyncio.sleep(IP_CONFIRM_DELAY)
            new_ip = await get_ip()

            await debug_log(f"IP verification: baseline={initial_ip}, new={new_ip or 'none'}, match={new_ip == initial_ip}")

            if not new_ip or (initial_ip and new_ip == initial_ip):
                profile_name = vpn._active.name if vpn._active else "unknown"
                st.emit(f"[red]IP unchanged ({new_ip or 'no response'})[/]")
                # IP check failure → immediate permanent ban
                st.emit(f"[red]Banning:[/] {profile_name} (IP check failed)")
                await debug_log(f"IP check failed for {profile_name}, banning immediately")
                vpn.ban()
                save_state(base, st, vpn)  # Save state immediately when banning
                st.vpn_fail += 1
                await vpn.disconnect()
                await interruptible_sleep(5)
                continue

            st.current_ip = new_ip
            st.emit(f"IP: [cyan]{initial_ip}[/] → [green]{new_ip}[/]")

            # ── per-session fingerprint ──────────────────────────────────
            # Per-session timezone, language, and referrer — aligned with VPN country
            timezone = profile_to_timezone(vpn._active.name if vpn._active else "")
            primary_lang, secondary_lang, accept_lang = profile_to_languages(vpn._active.name if vpn._active else "")
            languages = [primary_lang]
            if secondary_lang and secondary_lang != primary_lang[:2]:
                languages.append(secondary_lang)
            if "en;" in accept_lang or "en-" in accept_lang:
                has_english = any("en" in l.lower().split("-")[0] for l in languages)
                if not has_english:
                    en_match = re.search(r'\b(en(?:-[A-Za-z]+)?)', accept_lang)
                    languages.append(en_match.group(1) if en_match else "en")
            referrer = random.choice(REFERRERS)

            # ── Linux fingerprint generation ──────────────────────────────
            # Running on Linux → UA matches TLS fingerprint (JA3/JA4).
            # Linux Mint, Ubuntu, or Fedora chosen at random per session.
            linux_profile = random.choice(LINUX_PROFILES)
            ua = random.choice(LINUX_UAS)
            chrome_version      = chrome_version_from_ua(ua)
            chrome_full_version = chrome_full_version_from_ua(ua)
            is_edge             = False  # No Edge on Linux

            hw_opt = random.choice(linux_profile["hw_options"])
            hw_concurrency, _ram_tier, webgl_vendor, webgl_renderer = hw_opt
            device_memory = min(_ram_tier, 8)  # Chrome clamp

            screen_w, screen_h = random.choice(linux_profile["screen_resolutions"])
            panel_h    = random.randint(28, 36)  # GNOME/Cinnamon panel
            chrome_ui_h = random.randint(85, 130)
            avail_h     = screen_h - panel_h
            if random.random() < 0.70:
                outer_w = screen_w
                outer_h = avail_h
            else:
                outer_w = random.randint(int(screen_w * 0.70), screen_w - 40)
                outer_h = random.randint(int(avail_h * 0.65), avail_h - 30)
            viewport_w  = max(800, outer_w - random.randint(0, 15))
            viewport_h  = max(600, (outer_h - chrome_ui_h) - random.randint(0, 15))

            webgpu_info = _webgpu_from_webgl(webgl_renderer)
            device_pixel_ratio = random.choice(linux_profile["dpr_options"])

            net_downlink = round(random.uniform(20.0, 250.0), 1)
            net_rtt      = random.randint(25, 120)

            heap_limit = random.randint(
                int(_ram_tier * 256), int(_ram_tier * 512)
            ) * 1024 * 1024
            heap_total = random.randint(80, 400) * 1024 * 1024
            heap_used  = int(heap_total * random.uniform(0.45, 0.80))

            # Desktop battery: mostly plugged in
            battery_charging = random.random() < 0.85
            battery_level = 1.0 if battery_charging else round(random.uniform(0.5, 1.0), 2)

            # Per-session canvas noise salt — prevents cross-session correlation
            canvas_salt = random.randint(0, 0xFFFFFFFF)
            canvas_threshold = random.randint(2, 5)

            fingerprint_js = make_fingerprint_js(
                chrome_version=chrome_version,
                chrome_full_version=chrome_full_version,
                is_edge=is_edge,
                hw_concurrency=hw_concurrency,
                device_memory=device_memory,
                screen_w=screen_w, screen_h=screen_h, avail_h=avail_h,
                outer_w=outer_w, outer_h=outer_h,
                viewport_w=viewport_w, viewport_h=viewport_h,
                webgl_vendor=webgl_vendor, webgl_renderer=webgl_renderer,
                webgpu_info=webgpu_info,
                languages=languages,
                device_pixel_ratio=device_pixel_ratio,
                net_downlink=net_downlink,
                net_rtt=net_rtt,
                heap_limit=heap_limit,
                heap_total=heap_total,
                heap_used=heap_used,
                keyboard_map=profile_to_keyboard_map(vpn._active.name if vpn._active else ""),
                linux_fonts=linux_profile["fonts"],
                battery_level=battery_level,
                battery_charging=battery_charging,
                canvas_salt=canvas_salt,
                canvas_threshold=canvas_threshold,
            )

            st.emit(
                f"[dim]Print: Linux/{linux_profile['name']} · {hw_concurrency}cpu · "
                f"{device_memory}GB · {webgl_renderer} · {timezone}[/]"
            )

            # Prefer Google Chrome over bundled Chromium when available.
            # Real Chrome ships Widevine CDM and proprietary codecs (AAC, AV1,
            # HEVC) that YouTube probes via requestMediaKeySystemAccess and
            # MediaSource.isTypeSupported. Bundled Chromium fails those probes
            # and is a "not real Chrome" signal regardless of TLS posture.
            # Falls back to Chromium if Chrome isn't installed.
            _sandbox_args = []
            if os.geteuid() == 0:
                # Only strip the sandbox when running as root (Docker, CI).
                # The --no-sandbox flag is a strong bot signal on desktop — omit when possible.
                _sandbox_args = ["--no-sandbox", "--disable-setuid-sandbox"]
            _launch_kwargs = dict(
                headless=True,
                args=[
                    *_sandbox_args,
                    # ── Anti-automation ──────────────────────────────────────────────
                    # Patchright already strips --enable-automation and patches
                    # navigator.webdriver. --headless=new is implied by headless=True
                    # so don't pass it explicitly. --disable-blink-features=
                    # AutomationControlled is itself a (mild) detection signal —
                    # patchright's CDP-level mitigations cover what it would address.
                    # ── Resource limits ───────────────────────────────────────────────
                    "--disable-dev-shm-usage",
                    # ── Cache ────────────────────────────────────────────────────────────
                    "--disk-cache-size=104857600",  # 100 MB — realistic for a real user
                    # ── WebRTC ───────────────────────────────────────────────────────
                    # --force-webrtc-ip-handling-policy only meaningfully applies when
                    # an HTTP/SOCKS proxy is set in Chrome. With VPN-routed traffic the
                    # flag is inert or causes anomalous WebRTC behaviour, so we omit it.
                    # ── Display consistency ──────────────────────────────────────────
                    f"--force-device-scale-factor={device_pixel_ratio}",
                    # ── Prevent background throttling (YouTube player stalls) ────────
                    "--disable-background-timer-throttling",
                    "--disable-renderer-backgrounding",
                    "--disable-backgrounding-occluded-windows",
                    # ── Additional stealth flags ──────────────────────────────────────
                    # Kept: flags that suppress UI Playwright already needs disabled.
                    # Removed: --disable-component-update and --disable-domain-reliability
                    # were correlation signals (real Chrome runs both; subtle behavior
                    # differences in component/DRP heartbeats let long-running detectors
                    # flag the session). --disable-hang-monitor also dropped — hang
                    # prompts are rare and the flag is automation-typical.
                    "--disable-default-apps",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-popup-blocking",
                    "--disable-prompt-on-repost",
                    "--disable-client-side-phishing-detection",
                ],
            )
            if _CHROME_PATH:
                _launch_kwargs["channel"] = "chrome"
            try:
                browser = await pw.chromium.launch(**_launch_kwargs)
            except Exception as e:
                # Fall back to bundled Chromium if channel=chrome fails
                # (Chrome uninstalled mid-run, version mismatch with playwright, etc.)
                if "channel" in _launch_kwargs:
                    await debug_log(f"channel='chrome' launch failed ({e}), falling back to Chromium")
                    _launch_kwargs.pop("channel", None)
                    browser = await pw.chromium.launch(**_launch_kwargs)
                else:
                    raise

            # Build the Sec-Ch-Ua brand string to match the spoofed UA
            gre_brand, gre_version = _gre_version_brand(chrome_version)
            sec_ch_ua = (
                f'"{gre_brand}";v="{gre_version}", "Chromium";v="{chrome_version}", '
                f'"{("Microsoft Edge" if is_edge else "Google Chrome")}";v="{chrome_version}"'
            )
            # Locale format: primary_lang (e.g., "de-DE", "ja-JP", "en-US")
            context_locale = primary_lang
            _extra_headers = {
                "Accept-Language":         accept_lang,
                "Sec-Ch-Ua":               sec_ch_ua,
                "Sec-Ch-Ua-Mobile":        "?0",
                "Sec-Ch-Ua-Platform":      '"Linux"',
                # Chrome 130+ sends Form-Factors as a low-entropy hint.
                "Sec-Ch-Ua-Form-Factors":  '"Desktop"',
            }
            _ctx_kwargs = dict(
                user_agent=ua,
                viewport={"width": viewport_w, "height": viewport_h},
                screen={"width": screen_w, "height": screen_h},
                locale=context_locale,
                timezone_id=timezone,
                extra_http_headers=_extra_headers,
            )

            # Per-VPN persistent storage_state: a "user" reachable from the
            # German VPN exit accumulates a stable VISITOR_INFO1_LIVE,
            # localStorage prefs, etc. across sessions. A fresh context every
            # connect creates the "born-yesterday" signature.
            storage_dir = base / "storage_states"
            storage_dir.mkdir(exist_ok=True)
            _platform_tag = "linux"
            profile_key = (vpn._active.name if vpn._active else "default").replace(".ovpn", "").replace("/", "_") + f"_{_platform_tag}"
            storage_path = storage_dir / f"{profile_key}.json"
            if storage_path.exists():
                try:
                    _ctx_kwargs["storage_state"] = str(storage_path)
                except Exception:
                    pass

            try:
                context = await browser.new_context(**_ctx_kwargs)
            except Exception as e:
                await debug_log(f"browser.new_context failed: {e}")
                try:
                    await browser.close()
                except Exception:
                    pass
                await vpn.disconnect()
                await interruptible_sleep(5)
                continue
            await context.add_init_script(fingerprint_js)
            # Don't call clear_data() — persistence is the point.

            page = await context.new_page()

            # Verify browser size consistency (detect potential mismatches)
            try:
                detected_size = await asyncio.wait_for(page.evaluate("[window.innerWidth, window.innerHeight]"), timeout=8)
                if detected_size != [viewport_w, viewport_h]:
                    await debug_log(f"Viewport mismatch detected: expected [{viewport_w}, {viewport_h}], got {detected_size}")
                    st.emit(f"[dim]Viewport warning: {detected_size}[/]")
            except Exception as e:
                await debug_log(f"Could not verify viewport size: {e}")

            try:
                # Watch each video in the batch
                # Track remaining videos separately since autoplay may remove items
                batch_urls = list(batch)
                initial_batch_size = len(batch_urls)
                session_volume = round(random.uniform(0.50, 0.95), 2)
                await debug_log(f"Session volume: {session_volume:.0%}")
                i = 1
                while batch_urls:
                    if not st.alive:
                        break
                    video_url = batch_urls.pop(0)
                    st.action = f"Video {i}/{initial_batch_size}…"
                    # First video uses the external referrer (Google, Reddit, etc.);
                    # subsequent videos use YouTube as referrer — realistic browsing chain.
                    page_referrer = referrer if i == 1 else "https://www.youtube.com/"
                    try:
                        success = await watch_video(page, video_url, st, page_referrer, urls, all_urls, batch_urls, session_volume=session_volume)
                    except (asyncio.CancelledError, Exception) as e:
                        if isinstance(e, asyncio.CancelledError):
                            break
                        await debug_log(f"watch_video error: {e}")
                        success = False
                    if success:
                        st.tick(video_url)
                    # Don't clear cookies between videos — real users accumulate
                    # cookies during a YouTube session. Clearing between every video
                    # creates an anomalous state where the browser has no history.
                    # Cookies/storage are cleared when the browser context closes at
                    # the end of the VPN session (context.close() + browser.close()).
                    # Check if batch was emptied during autoplay
                    if not batch_urls:
                        break
                    if i < initial_batch_size:
                        await asyncio.sleep(human_delay(*INTER_VIDEO_PAUSE))
                    i += 1
            except asyncio.CancelledError:
                pass
            finally:
                # Persist cookies + localStorage for next visit from this VPN
                try:
                    if context and context.pages:
                        await context.storage_state(path=str(storage_path))
                except Exception as e:
                    await debug_log(f"storage_state save failed for {profile_key}: {e}")
                # Always close browser even if watch_video raises unexpectedly
                try:
                    await context.close()
                except Exception:
                    pass
                try:
                    await browser.close()
                except Exception:
                    pass

            st.sessions += 1
            save_state(base, st, vpn)  # Save state after each session completes

            # Reload URLs from files every 5 sessions
            if st.sessions % 5 == 0:
                urls, all_urls = reload_urls(base, st)
                st.emit(f"[dim]URLs reloaded: {len(urls)} target + {len(all_urls)} playlist[/]")
                await debug_log(f"URLs reloaded after {st.sessions} sessions")

            # Disconnect VPN and restore baseline IP display
            st.action = "Disconnecting VPN…"
            await vpn.disconnect()
            await asyncio.sleep(3)
            restored = await get_ip()
            st.current_ip = restored or initial_ip or "unknown"
            if restored:
                initial_ip = restored  # keep baseline current for next VPN check

            # Wait before the next session
            delay = int(human_delay(*SESSION_DELAY))
            for remaining in range(delay, 0, -1):
                if not st.alive:
                    break
                st.action = f"Next session in {remaining}s…"
                await asyncio.sleep(1)

    st.action = "Stopped"


# ─── state persistence ────────────────────────────────────────────────────────

def load_state(base: Path, st: State, vpn: VPN) -> None:
    """Load state from disk with validation."""
    path = base / STATE_FILE
    if not path.exists():
        return

    with _state_lock:
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, ValueError, IOError):
            # Corrupt state file - start fresh
            return

        # Validate and restore views
        views = data.get("views", {})
        if isinstance(views, dict):
            for url_or_id, count in views.items():
                if isinstance(count, (int, float)) and count >= 0:
                    # Try to extract video ID from stored key (backward compatibility)
                    vid = extract_video_id(url_or_id)
                    # If the key looks like a video ID (11 chars), use it directly
                    if not vid and len(url_or_id) == 11 and not url_or_id.startswith('http'):
                        vid = url_or_id
                    # If it's a URL, extract the video ID
                    elif not vid:
                        vid = extract_video_id(url_or_id)
                    if vid:
                        st.views[vid] = int(count)
                        # Store the representative URL from state if available
                        if url_or_id.startswith('http'):
                            if vid not in st._video_id_to_url or len(url_or_id) < len(st._video_id_to_url.get(vid, "")):
                                st._video_id_to_url[vid] = url_or_id

        # Validate and restore banned set
        banned = data.get("banned", [])
        if isinstance(banned, list):
            st.banned.update(b for b in banned if isinstance(b, str))

        # Validate numeric fields
        st.sessions = max(0, int(data.get("sessions", 0)))
        st.vpn_fail = max(0, int(data.get("vpn_fail", 0)))

        # Validate VPN state
        vpn._full_cycle = bool(data.get("vpn_full_cycle", False))
        vpn._last_name = data.get("vpn_last_name") if isinstance(data.get("vpn_last_name"), str) else None

        # Restore shuffle queue if not in full_cycle mode
        if not vpn._full_cycle:
            shuffle_queue_names = data.get("vpn_shuffle_queue", [])
            if isinstance(shuffle_queue_names, list) and shuffle_queue_names:
                # Rebuild shuffle queue from profile names (new format)
                name_to_profile = {p.name: p for p in vpn.profiles}
                vpn._shuffle_queue = collections.deque(
                    name_to_profile[name] for name in shuffle_queue_names
                    if name in name_to_profile and name not in st.banned
                )
                # If queue is empty or corrupted, reinitialize
                if not vpn._shuffle_queue:
                    vpn._init_shuffle_queue()
            elif data.get("vpn_idx") is not None:
                # Backward compatibility: old state files used vpn_idx
                # Rebuild shuffle queue excluding profiles before vpn_idx
                old_idx = max(0, min(int(data.get("vpn_idx", 0)), len(vpn.profiles)))
                available = [p for p in vpn.profiles if p.name not in st.banned]
                # Simulate the old round-robin by removing first old_idx profiles
                if old_idx < len(available):
                    remaining = available[old_idx:]
                    random.shuffle(remaining)
                    vpn._shuffle_queue = collections.deque(remaining)
                else:
                    vpn._init_shuffle_queue()
            else:
                vpn._init_shuffle_queue()
        else:
            vpn._shuffle_queue = []

        st.emit(f"[dim]Resumed from {STATE_FILE}[/]")


def save_state(base: Path, st: State, vpn: VPN) -> None:
    """Save state to disk atomically with thread safety."""
    path = base / STATE_FILE
    data = {
        "views":              st.views,
        "banned":             sorted(st.banned),
        "sessions":           max(0, st.sessions),
        "vpn_fail":           max(0, st.vpn_fail),
        "vpn_full_cycle":     bool(vpn._full_cycle),
        "vpn_last_name":      vpn._last_name if isinstance(vpn._last_name, str) else None,
        "vpn_shuffle_queue":  [p.name for p in vpn._shuffle_queue] if not vpn._full_cycle else [],
    }

    with _state_lock:
        try:
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2))
            tmp.replace(path)
        except (IOError, OSError) as e:
            print(f"Warning: could not save state to {path}: {e}")


# ─── entry point ──────────────────────────────────────────────────────────────

def _parse_creds(text: str):
    """Accept 'username: foo / password: bar' or plain two-line format."""
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    result = {}
    for line in lines:
        for key in ("username", "password"):
            if line.lower().startswith(key):
                value = line.split(":", 1)[-1].strip()
                result[key] = value
    if "username" in result and "password" in result:
        return result["username"], result["password"]
    # Fallback: plain lines
    if len(lines) >= 2:
        return lines[0], lines[1]
    return None, None


async def main() -> None:
    console = Console()

    # Initialize debug log
    await debug_log("=" * 60)
    await debug_log("YouTube Boost started")
    await debug_log(f"Working directory: {Path(__file__).parent}")

    base = Path(__file__).parent

    for path in (base / "urls.txt", base / "password.txt", base / "tcp_files"):
        if not path.exists():
            console.print(f"[red]ERROR:[/] {path.name} not found in {base}")
            await debug_log(f"ERROR: Required file not found: {path.name}")
            sys.exit(1)

    urls = [
        l.strip()
        for l in (base / "urls.txt").read_text().splitlines()
        if l.strip() and not l.startswith("#")
    ]
    bad = [u for u in urls if not u.startswith("http")]
    if bad:
        console.print(f"[red]ERROR:[/] Invalid URLs (must start with http): {bad[:3]}")
        sys.exit(1)
    if not urls:
        console.print("[red]ERROR:[/] urls.txt is empty")
        sys.exit(1)

    # allurls.txt — optional full playlist; extends the autoplay whitelist.
    # Videos found here (but not in urls.txt) will be watched during autoplay
    # but are not used as primary session targets.
    all_urls: list = []
    _allurls_path = base / "allurls.txt"
    if _allurls_path.exists():
        all_urls = [
            l.strip()
            for l in _allurls_path.read_text().splitlines()
            if l.strip() and not l.startswith("#")
        ]
        bad_all = [u for u in all_urls if not u.startswith("http")]
        if bad_all:
            console.print(f"[yellow]WARNING:[/] allurls.txt has invalid URLs (skipped): {bad_all[:3]}")
            all_urls = [u for u in all_urls if u.startswith("http")]
        console.print(f"[dim]allurls.txt:[/] {len(all_urls)} playlist URLs loaded")

    username, password = _parse_creds((base / "password.txt").read_text())
    if not username or not password:
        console.print("[red]ERROR:[/] Could not parse credentials from password.txt")
        sys.exit(1)

    st  = State(urls)
    vpn = VPN(base / "tcp_files", username, password, st)

    if not vpn.profiles:
        console.print("[red]ERROR:[/] No .ovpn files found in tcp_files/")
        sys.exit(1)

    load_state(base, st, vpn)

    console.print(
        f"[green]Ready:[/] {len(urls)} target URLs · {len(all_urls)} playlist URLs · "
        f"{len(vpn.profiles)} VPN profiles · user [yellow]{username}[/]"
    )
    console.print("[dim]Press Ctrl+C to stop[/]\n")

    # Mute OS audio for the entire session
    _was_muted = _is_os_muted()
    if not _was_muted:
        _mute_os_audio()
        console.print("[dim]OS audio muted[/]")

    # Global references for signal/atexit handlers and shutdown coordination
    _state_refs = {"base": base, "st": st, "vpn": vpn}
    _shutdown_event = asyncio.Event()  # Event to signal shutdown across tasks

    def _save_state_on_exit():
        """Synchronously save state when process exits.

        Always saves — _state_lock serializes against any other save in flight,
        and a duplicate save is harmless. Skipping here would lose state when
        the process exits before the main loop's finally block can run.
        """
        try:
            save_state(_state_refs["base"], _state_refs["st"], _state_refs["vpn"])
        except Exception:
            pass

    def _kill_vpn_sync():
        """Synchronously kill VPN process on exit (runs in atexit context)."""
        VPN.kill_all_openvpn()

    # Register atexit handlers for cleanup
    atexit.register(_save_state_on_exit)
    atexit.register(_kill_vpn_sync)
    if not _was_muted:
        atexit.register(_unmute_os_audio)

    # Setup asyncio signal handlers for proper Ctrl-C handling
    loop = asyncio.get_running_loop()

    def _signal_handler():
        """Handle SIGINT/SIGTERM by setting the shutdown event and alive flag."""
        st.alive = False
        _shutdown_event.set()

    # Register asyncio signal handlers - these are called from the event loop
    # and can safely cancel tasks without async-signal-safety issues
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, _signal_handler)

    with Live(render(st), console=console, refresh_per_second=1, screen=False) as live:

        async def _update_live():
            """Periodically rebuild the display and push to Live."""
            while st.alive:
                live.update(render(st))
                if _shutdown_event.is_set():
                    break
                await asyncio.sleep(1)

        main_task = asyncio.create_task(boost(st, vpn, urls, base, all_urls, _shutdown_event))
        shutdown_waiter = asyncio.create_task(_shutdown_event.wait())
        live_task = asyncio.create_task(_update_live())

        try:
            done, pending = await asyncio.wait(
                [main_task, shutdown_waiter],
                return_when=asyncio.FIRST_COMPLETED
            )

            if _shutdown_event.is_set():
                await debug_log("Shutdown signal received, cancelling main task...")
                main_task.cancel()
                try:
                    await main_task
                except asyncio.CancelledError:
                    pass

        except asyncio.CancelledError:
            await debug_log("Main task cancelled via CancelledError")
            main_task.cancel()
            try:
                await main_task
            except asyncio.CancelledError:
                pass
        except KeyboardInterrupt:
            await debug_log("KeyboardInterrupt caught, initiating shutdown...")
            main_task.cancel()
            try:
                await main_task
            except asyncio.CancelledError:
                pass
        finally:
            st.alive = False
            _shutdown_event.set()

            live_task.cancel()
            try:
                await live_task
            except asyncio.CancelledError:
                pass

            shutdown_waiter.cancel()
            try:
                await shutdown_waiter
            except (asyncio.CancelledError, asyncio.InvalidStateError):
                pass

            if not main_task.done():
                main_task.cancel()
                try:
                    await main_task
                except asyncio.CancelledError:
                    pass

            await vpn.disconnect()
            save_state(base, st, vpn)
            live.update(render(st))

            loop.remove_signal_handler(signal.SIGINT)
            loop.remove_signal_handler(signal.SIGTERM)

    # Restore OS audio if we muted it
    if not _was_muted:
        _unmute_os_audio()

    await debug_log("=" * 60)
    await debug_log(f"YouTube Boost stopped. Sessions: {st.sessions}, Failures: {st.vpn_fail}, Banned: {len(st.banned)}")

    # Final summary
    console.print("\n[bold]Session Summary[/]")
    console.print(f"  Sessions completed : {st.sessions}")
    console.print(f"  VPN failures       : {st.vpn_fail}")
    console.print(f"  Banned profiles    : {len(st.banned)}")
    console.print()
    tbl = Table("Views", "URL", show_header=True)
    for vid, cnt in sorted(st.views.items(), key=lambda x: -x[1]):
        url = st._video_id_to_url.get(vid, f"https://youtube.com/watch?v={vid}")
        tbl.add_row(str(cnt), url)
    console.print(tbl)


if __name__ == "__main__":
    asyncio.run(main())
