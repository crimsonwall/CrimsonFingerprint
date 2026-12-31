/* CrimsonFingerprint in-browser probe.
 * Runs at the top of an HTML document before page scripts. It records which
 * fingerprinting APIs page scripts call, watches for tampering with native
 * browser APIs, runs fingerprint consistency/integrity checks, and reports
 * the observations plus page-side changes (cookies, storage, DOM, network)
 * back to ZAP through a reserved same-origin proxy endpoint.
 */
(function () {
  'use strict';
  try {
    if (window.top !== window) { return; }

    var CFG = {
      token: '__CF_TOKEN__',
      reportUrl: '__CF_REPORT_URL__',
      settleMs: __CF_SETTLE_MS__,
      followUpMs: __CF_FOLLOWUP_MS__,
      captureNetwork: __CF_CAPTURE_NETWORK__,
      captureArtifacts: __CF_CAPTURE_ARTIFACTS__,
      runChecks: __CF_RUN_CHECKS__
    };
    if (!CFG.reportUrl) { CFG.reportUrl = '/__crimsonfingerprint__/report'; }
    if (!(CFG.settleMs >= 0)) { CFG.settleMs = 2000; }
    if (!(CFG.followUpMs >= 0)) { CFG.followUpMs = 8000; }

    // Per-token, non-enumerable guard: a pre-head page script cannot guess it and block the probe.
    var guardName = '__cfp_' + CFG.token;
    if (window[guardName]) { return; }
    try {
      Object.defineProperty(window, guardName, {
        value: true, configurable: false, enumerable: false, writable: false
      });
    } catch (e) {
      try { window[guardName] = true; } catch (e2) { /* ignore */ }
    }

    var startedAt = Date.now();
    var perfStart = (window.performance && typeof performance.now === 'function') ? performance.now() : 0;
    function now() {
      try { return (window.performance && typeof performance.now === 'function') ? Math.round(performance.now() - perfStart) : (Date.now() - startedAt); }
      catch (e) { return Date.now() - startedAt; }
    }
    function desc(obj, prop) { try { return Object.getOwnPropertyDescriptor(obj, prop); } catch (e) { return null; } }
    function getter(obj, prop) { var d = desc(obj, prop); return d && typeof d.get === 'function' ? d.get : null; }
    function safe(fn, fallback) { try { return fn(); } catch (e) { return fallback; } }

    // ---------------------------------------------------------------------
    // Native snapshots (captured before any page script can run)
    // ---------------------------------------------------------------------
    var origToString = Function.prototype.toString;
    var origSendBeacon = (navigator && typeof navigator.sendBeacon === 'function') ? navigator.sendBeacon.bind(navigator) : null;
    var origFetch = (typeof window.fetch === 'function') ? window.fetch.bind(window) : null;
    var origJSONStringify = JSON.stringify;
    var origSetTimeout = window.setTimeout.bind(window);
    var doc = window.document;

    var wrappedFns = new WeakSet();
    var wrappedGetters = new WeakSet();

    function nativeSource(fn) {
      try { return origToString.call(fn); } catch (e) { return ''; }
    }
    function looksNative(fn) {
      var src = nativeSource(fn);
      if (!src) { return false; }
      if (!/\{\s*\[native code\]\s*\}/.test(src)) { return false; }
      var m = /^function\s+([A-Za-z0-9_$]+)\s*\(/.exec(src);
      if (m && m[1]) {
        var name = safe(function () { return fn.name; }, '');
        if (name && name !== m[1] && name !== 'get ' + m[1] && name !== 'set ' + m[1]) { return false; }
      }
      return true;
    }

    // Targets for native-code checks, own-property checks and getter checks.
    var NATIVE_TARGETS = [
      ['Function.prototype.toString', Function.prototype, 'toString'],
      ['HTMLCanvasElement.prototype.toDataURL', window.HTMLCanvasElement && HTMLCanvasElement.prototype, 'toDataURL'],
      ['HTMLCanvasElement.prototype.toBlob', window.HTMLCanvasElement && HTMLCanvasElement.prototype, 'toBlob'],
      ['HTMLCanvasElement.prototype.getContext', window.HTMLCanvasElement && HTMLCanvasElement.prototype, 'getContext'],
      ['CanvasRenderingContext2D.prototype.getImageData', window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, 'getImageData'],
      ['CanvasRenderingContext2D.prototype.fillText', window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, 'fillText'],
      ['CanvasRenderingContext2D.prototype.measureText', window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype, 'measureText'],
      ['WebGLRenderingContext.prototype.getParameter', window.WebGLRenderingContext && WebGLRenderingContext.prototype, 'getParameter'],
      ['WebGLRenderingContext.prototype.readPixels', window.WebGLRenderingContext && WebGLRenderingContext.prototype, 'readPixels'],
      ['WebGL2RenderingContext.prototype.getParameter', window.WebGL2RenderingContext && WebGL2RenderingContext.prototype, 'getParameter'],
      ['WebGL2RenderingContext.prototype.readPixels', window.WebGL2RenderingContext && WebGL2RenderingContext.prototype, 'readPixels'],
      ['AudioBuffer.prototype.getChannelData', window.AudioBuffer && AudioBuffer.prototype, 'getChannelData'],
      ['AnalyserNode.prototype.getFloatFrequencyData', window.AnalyserNode && AnalyserNode.prototype, 'getFloatFrequencyData'],
      ['AnalyserNode.prototype.getByteFrequencyData', window.AnalyserNode && AnalyserNode.prototype, 'getByteFrequencyData'],
      ['Date.prototype.getTimezoneOffset', Date.prototype, 'getTimezoneOffset'],
      ['Element.prototype.getBoundingClientRect', window.Element && Element.prototype, 'getBoundingClientRect'],
      ['Intl.DateTimeFormat.prototype.resolvedOptions', window.Intl && Intl.DateTimeFormat && Intl.DateTimeFormat.prototype, 'resolvedOptions'],
      ['Navigator.prototype.userAgent', window.Navigator && Navigator.prototype, 'userAgent'],
      ['Navigator.prototype.platform', window.Navigator && Navigator.prototype, 'platform'],
      ['Navigator.prototype.languages', window.Navigator && Navigator.prototype, 'languages'],
      ['Navigator.prototype.hardwareConcurrency', window.Navigator && Navigator.prototype, 'hardwareConcurrency'],
      ['Navigator.prototype.deviceMemory', window.Navigator && Navigator.prototype, 'deviceMemory'],
      ['Navigator.prototype.webdriver', window.Navigator && Navigator.prototype, 'webdriver'],
      ['Navigator.prototype.plugins', window.Navigator && Navigator.prototype, 'plugins'],
      ['Screen.prototype.width', window.Screen && Screen.prototype, 'width'],
      ['Screen.prototype.height', window.Screen && Screen.prototype, 'height'],
      ['Screen.prototype.colorDepth', window.Screen && Screen.prototype, 'colorDepth'],
      ['HTMLElement.prototype.offsetWidth', window.HTMLElement && HTMLElement.prototype, 'offsetWidth'],
      ['RTCPeerConnection', window, 'RTCPeerConnection'],
      ['MediaDevices.prototype.enumerateDevices', window.MediaDevices && MediaDevices.prototype, 'enumerateDevices'],
      ['SpeechSynthesis.prototype.getVoices', window.SpeechSynthesis && SpeechSynthesis.prototype, 'getVoices']
    ];
    var NAV_PROPS = ['userAgent', 'platform', 'vendor', 'languages', 'language', 'hardwareConcurrency', 'deviceMemory', 'webdriver', 'plugins', 'mimeTypes', 'maxTouchPoints', 'userAgentData'];

    function checkNativeTargets() {
      var bad = [];
      for (var i = 0; i < NATIVE_TARGETS.length; i++) {
        var t = NATIVE_TARGETS[i];
        try {
          if (!t[1]) { continue; }
          var fn = t[1][t[2]];
          if (typeof fn !== 'function') { continue; }
          if (!looksNative(fn)) { bad.push(t[0]); }
        } catch (e) { /* ignore */ }
      }
      return bad;
    }
    var preNative = checkNativeTargets();

    // ---------------------------------------------------------------------
    // Runtime technique logging
    // ---------------------------------------------------------------------
    var paused = false;
    // Nodes that the probe adds. They are not page changes.
    var probeNodes = new WeakSet();
    // Runs a probe step without recording it. Page calls between the steps stay recorded.
    function quiet(fn) {
      var before = paused;
      paused = true;
      try { return fn(); } finally { paused = before; }
    }
    var log = { techniques: {}, requests: {}, dom: {}, created: { canvas: 0, iframe: 0, worker: 0, script: 0 } };
    var MAX_SOURCES = 8;

    function callSource() {
      var stack = '';
      try { stack = (new Error()).stack || ''; } catch (e) { return ''; }
      var lines = stack.split('\n');
      for (var i = 1; i < lines.length && i < 12; i++) {
        var line = lines[i];
        var m = /((?:https?|file|blob):[^\s)]+|<anonymous>|eval at [^)]+)/.exec(line);
        if (m) {
          var s = m[1];
          if (s.indexOf('/__crimsonfingerprint__/') !== -1) { continue; }
          if (s.length > 180) { s = s.substring(0, 180); }
          return s;
        }
      }
      return '';
    }

    function record(technique, api, detail) {
      if (paused) { return; }
      try {
        var t = log.techniques[technique];
        if (!t) { t = log.techniques[technique] = { id: technique, count: 0, apis: {}, sources: [] }; }
        t.count++;
        var key = api + (detail ? '(' + detail + ')' : '');
        var a = t.apis[key];
        if (!a) { a = t.apis[key] = { count: 0, sources: [] }; }
        a.count++;
        // Capturing stacks on every call is expensive; sample the first calls and periodically.
        var needSource = a.count <= 2 || (a.sources.length < MAX_SOURCES && a.count % 50 === 0);
        var src = needSource ? callSource() : '';
        if (src) {
          if (a.sources.length < MAX_SOURCES && a.sources.indexOf(src) === -1) { a.sources.push(src); }
          if (t.sources.length < MAX_SOURCES && t.sources.indexOf(src) === -1) { t.sources.push(src); }
        }
      } catch (e) { /* logging must never break the page */ }
    }

    function wrapMethod(obj, name, technique, apiName) {
      try {
        if (!obj) { return; }
        var orig = obj[name];
        if (typeof orig !== 'function' || wrappedFns.has(orig)) { return; }
        var proxy = new Proxy(orig, {
          apply: function (target, thisArg, args) {
            record(technique, apiName || name, '');
            return Reflect.apply(target, thisArg, args);
          }
        });
        wrappedFns.add(orig);
        wrappedFns.add(proxy);
        obj[name] = proxy;
      } catch (e) { /* ignore */ }
    }

    function wrapGetter(obj, prop, technique, apiName) {
      try {
        if (!obj) { return; }
        var d = desc(obj, prop);
        if (!d || typeof d.get !== 'function' || wrappedGetters.has(d.get)) { return; }
        var origGet = d.get;
        var proxyGet = new Proxy(origGet, {
          apply: function (target, thisArg, args) {
            record(technique, apiName || prop, '');
            return Reflect.apply(target, thisArg, args);
          }
        });
        wrappedGetters.add(origGet);
        wrappedGetters.add(proxyGet);
        Object.defineProperty(obj, prop, {
          get: proxyGet,
          set: d.set,
          configurable: d.configurable,
          enumerable: d.enumerable
        });
      } catch (e) { /* ignore */ }
    }

    function wrapConstructor(owner, name, technique, apiName) {
      try {
        if (!owner || typeof owner[name] !== 'function' || wrappedFns.has(owner[name])) { return; }
        var orig = owner[name];
        var proxy = new Proxy(orig, {
          construct: function (target, args, newTarget) {
            record(technique, apiName || name, '');
            return Reflect.construct(target, args, newTarget);
          },
          apply: function (target, thisArg, args) {
            record(technique, apiName || name, '');
            return Reflect.apply(target, thisArg, args);
          }
        });
        wrappedFns.add(orig);
        wrappedFns.add(proxy);
        owner[name] = proxy;
      } catch (e) { /* ignore */ }
    }

    function wrapStatic(obj, name, technique, apiName) {
      wrapMethod(obj, name, technique, apiName);
    }

    // Capture native getters we want to observe before installing proxies.
    if (window.Navigator) {
      var navObserve = ['hardwareConcurrency', 'deviceMemory', 'plugins', 'mimeTypes', 'userAgentData', 'webdriver', 'maxTouchPoints'];
      wrapGetter(Navigator.prototype, 'hardwareConcurrency', 'navigator', 'hardwareConcurrency');
      wrapGetter(Navigator.prototype, 'deviceMemory', 'navigator', 'deviceMemory');
      wrapGetter(Navigator.prototype, 'plugins', 'navigator', 'plugins');
      wrapGetter(Navigator.prototype, 'mimeTypes', 'navigator', 'mimeTypes');
      wrapGetter(Navigator.prototype, 'userAgentData', 'navigator', 'userAgentData');
      wrapGetter(Navigator.prototype, 'webdriver', 'automation', 'webdriver');
      wrapGetter(Navigator.prototype, 'maxTouchPoints', 'navigator', 'maxTouchPoints');
    }
    if (window.Screen) {
      var screenObserve = ['width', 'height', 'availWidth', 'availHeight', 'colorDepth', 'pixelDepth'];
      wrapGetter(Screen.prototype, 'width', 'screen', 'width');
      wrapGetter(Screen.prototype, 'height', 'screen', 'height');
      wrapGetter(Screen.prototype, 'availWidth', 'screen', 'availWidth');
      wrapGetter(Screen.prototype, 'availHeight', 'screen', 'availHeight');
      wrapGetter(Screen.prototype, 'colorDepth', 'screen', 'colorDepth');
      wrapGetter(Screen.prototype, 'pixelDepth', 'screen', 'pixelDepth');
    }

    // Canvas
    if (window.HTMLCanvasElement) {
      wrapMethod(HTMLCanvasElement.prototype, 'toDataURL', 'canvas', 'toDataURL');
      wrapMethod(HTMLCanvasElement.prototype, 'toBlob', 'canvas', 'toBlob');
      wrapMethod(HTMLCanvasElement.prototype, 'getContext', 'canvas', 'getContext');
    }
    if (window.CanvasRenderingContext2D) {
      wrapMethod(CanvasRenderingContext2D.prototype, 'getImageData', 'canvas', 'getImageData');
      wrapMethod(CanvasRenderingContext2D.prototype, 'fillText', 'canvas', 'fillText');
      wrapMethod(CanvasRenderingContext2D.prototype, 'strokeText', 'canvas', 'strokeText');
      wrapMethod(CanvasRenderingContext2D.prototype, 'measureText', 'fonts', 'measureText');
    }
    if (window.OffscreenCanvasRenderingContext2D) {
      wrapMethod(OffscreenCanvasRenderingContext2D.prototype, 'getImageData', 'canvas', 'offscreenGetImageData');
      wrapMethod(OffscreenCanvasRenderingContext2D.prototype, 'fillText', 'canvas', 'offscreenFillText');
    }
    wrapConstructor(window, 'OffscreenCanvas', 'canvas', 'OffscreenCanvas');

    // WebGL
    function wrapGL(proto, label) {
      if (!proto) { return; }
      try {
        var origGP = proto.getParameter;
        if (typeof origGP === 'function' && !wrappedFns.has(origGP)) {
          var gp = new Proxy(origGP, {
            apply: function (target, thisArg, args) {
              try {
                if (!paused) {
                  var p = args[0];
                  if (p === 37445 || p === 37446 || p === 7936 || p === 7937) { record('webgl', 'getParameter', p); }
                  else { record('webgl', 'getParameter', ''); }
                }
              } catch (e) { /* ignore */ }
              return Reflect.apply(target, thisArg, args);
            }
          });
          wrappedFns.add(origGP);
          wrappedFns.add(gp);
          proto.getParameter = gp;
        }
        var origGE = proto.getExtension;
        if (typeof origGE === 'function' && !wrappedFns.has(origGE)) {
          var ge = new Proxy(origGE, {
            apply: function (target, thisArg, args) {
              try {
                if (!paused && args[0] === 'WEBGL_debug_renderer_info') { record('webgl', 'getExtension', 'WEBGL_debug_renderer_info'); }
              } catch (e) { /* ignore */ }
              return Reflect.apply(target, thisArg, args);
            }
          });
          wrappedFns.add(origGE);
          wrappedFns.add(ge);
          proto.getExtension = ge;
        }
      } catch (e) { /* ignore */ }
      wrapMethod(proto, 'readPixels', 'webgl', 'readPixels');
      wrapMethod(proto, 'getSupportedExtensions', 'webgl', 'getSupportedExtensions');
    }
    wrapGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype);
    wrapGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype);

    // Audio
    wrapConstructor(window, 'AudioContext', 'audio', 'AudioContext');
    wrapConstructor(window, 'OfflineAudioContext', 'audio', 'OfflineAudioContext');
    if (window.AnalyserNode) {
      wrapMethod(AnalyserNode.prototype, 'getFloatFrequencyData', 'audio', 'getFloatFrequencyData');
      wrapMethod(AnalyserNode.prototype, 'getByteFrequencyData', 'audio', 'getByteFrequencyData');
      wrapMethod(AnalyserNode.prototype, 'getFloatTimeDomainData', 'audio', 'getFloatTimeDomainData');
      wrapMethod(AnalyserNode.prototype, 'getByteTimeDomainData', 'audio', 'getByteTimeDomainData');
    }
    if (window.AudioBuffer) { wrapMethod(AudioBuffer.prototype, 'getChannelData', 'audio', 'getChannelData'); }

    // Fonts
    if (window.FontFaceSet) { wrapMethod(FontFaceSet.prototype, 'check', 'fonts', 'fontsCheck'); }
    if (typeof window.queryLocalFonts === 'function') { wrapMethod(window, 'queryLocalFonts', 'fonts', 'queryLocalFonts'); }

    // Device / media / APIs
    if (window.MediaDevices) { wrapMethod(MediaDevices.prototype, 'enumerateDevices', 'media-devices', 'enumerateDevices'); wrapMethod(MediaDevices.prototype, 'getUserMedia', 'media-devices', 'getUserMedia'); }
    wrapConstructor(window, 'RTCPeerConnection', 'webrtc', 'RTCPeerConnection');
    if (window.RTCPeerConnection) {
      wrapMethod(RTCPeerConnection.prototype, 'createDataChannel', 'webrtc', 'createDataChannel');
      wrapMethod(RTCPeerConnection.prototype, 'createOffer', 'webrtc', 'createOffer');
      wrapMethod(RTCPeerConnection.prototype, 'createAnswer', 'webrtc', 'createAnswer');
    }
    if (window.Permissions) { wrapMethod(Permissions.prototype, 'query', 'permissions', 'query'); }
    if (window.NavigatorUAData) { wrapMethod(NavigatorUAData.prototype, 'getHighEntropyValues', 'client-hints', 'getHighEntropyValues'); }
    wrapMethod(window.Navigator && Navigator.prototype, 'getBattery', 'battery', 'getBattery');
    if (window.StorageManager) { wrapMethod(StorageManager.prototype, 'estimate', 'storage', 'estimate'); }
    if (window.SpeechSynthesis) { wrapMethod(SpeechSynthesis.prototype, 'getVoices', 'speech', 'getVoices'); }
    if (window.Keyboard) { wrapMethod(Keyboard.prototype, 'getLayoutMap', 'keyboard', 'getLayoutMap'); }
    if (window.GPU) { wrapMethod(GPU.prototype, 'requestAdapter', 'webgpu', 'requestAdapter'); }
    if (window.GPUAdapter) { wrapMethod(GPUAdapter.prototype, 'requestAdapterInfo', 'webgpu', 'requestAdapterInfo'); }
    if (window.MediaCapabilities) { wrapMethod(MediaCapabilities.prototype, 'decodingInfo', 'media-capabilities', 'decodingInfo'); }
    if (window.MediaSource && typeof MediaSource.isTypeSupported === 'function') { wrapStatic(MediaSource, 'isTypeSupported', 'media-capabilities', 'isTypeSupported'); }
    if (window.MediaRecorder && typeof MediaRecorder.isTypeSupported === 'function') { wrapStatic(MediaRecorder, 'isTypeSupported', 'media-capabilities', 'isTypeSupported'); }
    if (window.HTMLMediaElement) { wrapMethod(HTMLMediaElement.prototype, 'canPlayType', 'media-capabilities', 'canPlayType'); }
    if (window.Intl && Intl.DateTimeFormat) { wrapMethod(Intl.DateTimeFormat.prototype, 'resolvedOptions', 'timezone', 'resolvedOptions'); }
    wrapMethod(Date.prototype, 'getTimezoneOffset', 'timezone', 'getTimezoneOffset');

    // Element creation counters / canvas detection
    try {
      var origCreateElement = Document.prototype.createElement;
      var proxyCreateElement = new Proxy(origCreateElement, {
        apply: function (target, thisArg, args) {
          var tag = args[0] ? String(args[0]).toLowerCase() : '';
          if (tag === 'canvas') { log.created.canvas++; record('canvas', 'createElement', 'canvas'); }
          else if (tag === 'iframe') { log.created.iframe++; }
          else if (tag === 'script') { log.created.script++; }
          return Reflect.apply(target, thisArg, args);
        }
      });
      wrappedFns.add(origCreateElement);
      wrappedFns.add(proxyCreateElement);
      Document.prototype.createElement = proxyCreateElement;
    } catch (e) { /* ignore */ }

    // ---------------------------------------------------------------------
    // Page-side changes: cookies, storage, network, DOM mutations
    // ---------------------------------------------------------------------
    var artifactLog = { cookiesSet: [], storageSet: [], storageCleared: false, requests: {}, dom: [] };
    var initialCookieNames = [];
    var initialStorage = { local: [], session: [] };
    function parseCookieName(v) {
      try {
        var s = String(v || '');
        var eq = s.indexOf('=');
        var name = (eq < 0 ? s : s.substring(0, eq)).split(';')[0].trim();
        return name.substring(0, 120);
      } catch (e) { return ''; }
    }
    function recordCookieSet(value) {
      if (paused || !CFG.captureArtifacts) { return; }
      try {
        var name = parseCookieName(value);
        if (name && artifactLog.cookiesSet.indexOf(name) === -1 && artifactLog.cookiesSet.length < 60) { artifactLog.cookiesSet.push(name); }
      } catch (e) { /* ignore */ }
    }
    try {
      if (CFG.captureArtifacts) {
        var cd = desc(Document.prototype, 'cookie');
        if (cd && cd.get && cd.set) {
          var origSetCookie = cd.set;
          var proxySetCookie = new Proxy(origSetCookie, {
            apply: function (target, thisArg, args) { record('storage', 'cookieSet'); recordCookieSet(args[0]); return Reflect.apply(target, thisArg, args); }
          });
          wrappedGetters.add(origSetCookie);
          wrappedGetters.add(proxySetCookie);
          var proxyGetCookie = new Proxy(cd.get, {
            apply: function (target, thisArg, args) { record('storage', 'cookieRead'); return Reflect.apply(target, thisArg, args); }
          });
          wrappedGetters.add(cd.get);
          wrappedGetters.add(proxyGetCookie);
          Object.defineProperty(Document.prototype, 'cookie', { get: proxyGetCookie, set: proxySetCookie, configurable: cd.configurable, enumerable: cd.enumerable });
        }
        if (window.Storage) {
          var origSetItem = Storage.prototype.setItem;
          if (typeof origSetItem === 'function') {
            var proxySetItem = new Proxy(origSetItem, {
              apply: function (target, thisArg, args) {
                try {
                  if (!paused) { record('storage', 'setItem'); }
                  if (!paused && artifactLog.storageSet.length < 80) {
                    var kind = 'storage';
                    try { if (thisArg === window.localStorage) { kind = 'local'; } else if (thisArg === window.sessionStorage) { kind = 'session'; } } catch (e2) { /* ignore */ }
                    var item = kind + ':' + String(args[0] || '').substring(0, 100);
                    if (artifactLog.storageSet.indexOf(item) === -1) { artifactLog.storageSet.push(item); }
                  }
                } catch (e) { /* ignore */ }
                return Reflect.apply(target, thisArg, args);
              }
            });
            wrappedFns.add(origSetItem);
            wrappedFns.add(proxySetItem);
            Storage.prototype.setItem = proxySetItem;
            var origGetItem = Storage.prototype.getItem;
            if (typeof origGetItem === 'function' && !wrappedFns.has(origGetItem)) {
              var proxyGetItem = new Proxy(origGetItem, {
                apply: function (target, thisArg, args) {
                  try { if (!paused) { record('storage', 'getItem'); } } catch (e) { /* ignore */ }
                  return Reflect.apply(target, thisArg, args);
                }
              });
              wrappedFns.add(origGetItem);
              wrappedFns.add(proxyGetItem);
              Storage.prototype.getItem = proxyGetItem;
            }
          }
        }
        paused = true;
        try {
          initialCookieNames = safe(function () { return doc.cookie ? doc.cookie.split(';').map(function (p) { return parseCookieName(p); }).filter(Boolean) : []; }, []);
          initialStorage.local = safe(function () { return Object.keys(window.localStorage || {}).slice(0, 100); }, []);
          initialStorage.session = safe(function () { return Object.keys(window.sessionStorage || {}).slice(0, 100); }, []);
        } finally {
          paused = false;
        }
      }
    } catch (e) { /* ignore */ }

    function bodyInfo(body) {
      try {
        if (body == null) { return { size: 0, type: '', terms: [] }; }
        if (typeof body === 'string') {
          var lower = body.toLowerCase();
          var terms = ['canvas', 'webgl', 'fingerprint', 'visitor', 'audio', 'font', 'screen', 'timezone', 'hardware', 'device', 'browser', 'token', 'sensor'].filter(function (t) { return lower.indexOf(t) !== -1; });
          return { size: body.length, type: 'string', terms: terms.slice(0, 8) };
        }
        if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) { return { size: body.toString().length, type: 'urlencoded', terms: [] }; }
        if (typeof FormData !== 'undefined' && body instanceof FormData) {
          var keys = [];
          try { body.forEach(function (v, k) { if (keys.length < 12) { keys.push(String(k).substring(0, 60)); } }); } catch (e) { /* ignore */ }
          return { size: -1, type: 'formdata', terms: keys };
        }
        if (typeof Blob !== 'undefined' && body instanceof Blob) { return { size: body.size, type: 'blob', terms: [] }; }
        if (typeof ArrayBuffer !== 'undefined' && (body instanceof ArrayBuffer || ArrayBuffer.isView(body))) { return { size: body.byteLength || body.length || 0, type: 'binary', terms: [] }; }
        return { size: 0, type: typeof body, terms: [] };
      } catch (e) { return { size: 0, type: '', terms: [] }; }
    }
    function resolveUrl(url) {
      try { return new URL(String(url), location.href).href.substring(0, 500); } catch (e) { return String(url || '').substring(0, 500); }
    }
    function recordRequest(transport, method, url, body) {
      if (paused || !CFG.captureNetwork) { return; }
      try {
        var abs = resolveUrl(url);
        if (!abs || abs.indexOf('data:') === 0 || abs.indexOf('blob:') === 0 || abs.indexOf('/__crimsonfingerprint__/') !== -1) { return; }
        var info = bodyInfo(body);
        var key = (method || 'GET').toUpperCase() + ' ' + abs;
        var r = artifactLog.requests[key];
        if (!r) {
          if (Object.keys(artifactLog.requests).length >= 150) { return; }
          r = artifactLog.requests[key] = { method: (method || 'GET').toUpperCase(), url: abs, transport: transport, count: 0, bytes: 0, params: [], terms: [] };
        }
        r.count++;
        if (info.size > 0) { r.bytes += info.size; }
        if (info.type === 'urlencoded' || info.type === 'formdata') {
          for (var i = 0; i < info.terms.length; i++) { if (r.params.length < 16 && r.params.indexOf(info.terms[i]) === -1) { r.params.push(info.terms[i]); } }
        }
        for (var j = 0; j < info.terms.length; j++) { if (r.terms.length < 10 && r.terms.indexOf(info.terms[j]) === -1) { r.terms.push(info.terms[j]); } }
      } catch (e) { /* ignore */ }
    }
    try {
      if (CFG.captureNetwork) {
        if (window.fetch && !wrappedFns.has(window.fetch)) {
          var origFetchForLog = window.fetch;
          var proxyFetch = new Proxy(origFetchForLog, {
            apply: function (target, thisArg, args) {
              try {
                var input = args[0];
                var init = args[1] || {};
                var url = (typeof input === 'string') ? input : (input && input.url ? input.url : '');
                var method = init.method || (input && input.method) || 'GET';
                recordRequest('fetch', method, url, init.body);
              } catch (e) { /* ignore */ }
              return Reflect.apply(target, thisArg, args);
            }
          });
          wrappedFns.add(origFetchForLog);
          wrappedFns.add(proxyFetch);
          window.fetch = proxyFetch;
        }
        if (window.XMLHttpRequest) {
          var origOpen = XMLHttpRequest.prototype.open;
          var origSend = XMLHttpRequest.prototype.send;
          XMLHttpRequest.prototype.open = new Proxy(origOpen, {
            apply: function (target, thisArg, args) {
              try { thisArg.__cfMethod = args[0]; thisArg.__cfUrl = args[1]; } catch (e) { /* ignore */ }
              return Reflect.apply(target, thisArg, args);
            }
          });
          XMLHttpRequest.prototype.send = new Proxy(origSend, {
            apply: function (target, thisArg, args) {
              try { recordRequest('xhr', thisArg.__cfMethod || 'GET', thisArg.__cfUrl || '', args[0]); } catch (e) { /* ignore */ }
              return Reflect.apply(target, thisArg, args);
            }
          });
        }
        if (navigator && typeof navigator.sendBeacon === 'function') {
          var beaconOwner = (window.Navigator && Navigator.prototype && typeof Navigator.prototype.sendBeacon === 'function') ? Navigator.prototype : navigator;
          if (!wrappedFns.has(beaconOwner.sendBeacon)) {
            var origBeaconFn = beaconOwner.sendBeacon;
            var proxyBeacon = new Proxy(origBeaconFn, {
              apply: function (target, thisArg, args) {
                try { recordRequest('beacon', 'POST', args[0], args[1]); } catch (e) { /* ignore */ }
                return Reflect.apply(target, thisArg || navigator, args);
              }
            });
            wrappedFns.add(origBeaconFn);
            wrappedFns.add(proxyBeacon);
            beaconOwner.sendBeacon = proxyBeacon;
          }
        }
        if (window.WebSocket) {
          wrapConstructor(window, 'WebSocket', 'webrtc', 'WebSocket');
        }
        if (window.HTMLImageElement) {
          var imgDesc = desc(HTMLImageElement.prototype, 'src');
          if (imgDesc && imgDesc.get && imgDesc.set) {
            var origImgSet = imgDesc.set;
            var proxyImgSet = new Proxy(origImgSet, {
              apply: function (target, thisArg, args) { recordRequest('img', 'GET', args[0], null); return Reflect.apply(target, thisArg, args); }
            });
            wrappedGetters.add(origImgSet);
            wrappedGetters.add(proxyImgSet);
            Object.defineProperty(HTMLImageElement.prototype, 'src', { get: imgDesc.get, set: proxyImgSet, configurable: imgDesc.configurable, enumerable: imgDesc.enumerable });
          }
        }
      }
    } catch (e) { /* ignore */ }

    // DOM additions (interesting elements only)
    try {
      if (CFG.captureArtifacts && window.MutationObserver && doc.documentElement) {
        var describeNode = function (el) {
          try {
            if (!el || el.nodeType !== 1) { return null; }
            var tag = (el.tagName || '').toLowerCase();
            if (['canvas', 'iframe', 'script', 'img', 'form', 'input', 'object', 'embed', 'link', 'meta'].indexOf(tag) === -1) { return null; }
            var attrs = el.attributes || [];
            var hidden = false;
            var interesting = '';
            for (var i = 0; i < attrs.length; i++) {
              var n = (attrs[i].name || '').toLowerCase();
              var v = String(attrs[i].value || '');
              if (n === 'hidden' || (n === 'aria-hidden' && v !== 'false')) { hidden = true; }
              if (n === 'style' && /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\D|$)|left\s*:\s*-\d{3,}/i.test(v)) { hidden = true; }
              if (['src', 'href', 'id', 'name', 'width', 'height', 'data-testid'].indexOf(n) !== -1 && interesting.length < 180) { interesting += (interesting ? ' ' : '') + n + '=' + v.substring(0, 80); }
            }
            return { tag: tag, hidden: hidden, info: interesting };
          } catch (e) { return null; }
        };
        var domLog = function (node) {
          try {
            if (artifactLog.dom.length >= 80 || probeNodes.has(node)) { return; }
            var d = describeNode(node);
            if (d) { artifactLog.dom.push(d); }
          } catch (e) { /* ignore */ }
        };
        var mo = new MutationObserver(function (mutations) {
          try {
            for (var i = 0; i < mutations.length; i++) {
              var added = mutations[i].addedNodes || [];
              for (var j = 0; j < added.length; j++) {
                var node = added[j];
                if (node && node.nodeType === 1) {
                  domLog(node);
                  var kids = node.querySelectorAll ? node.querySelectorAll('canvas,iframe,script,img,form,object,embed') : [];
                  for (var k = 0; k < kids.length && k < 10; k++) { domLog(kids[k]); }
                }
              }
            }
          } catch (e) { /* ignore */ }
        });
        mo.observe(doc.documentElement, { childList: true, subtree: true });
      }
    } catch (e) { /* ignore */ }

    // ---------------------------------------------------------------------
    // Environment and fingerprint collection
    // ---------------------------------------------------------------------
    function listNames(arr) {
      var out = [];
      try { for (var i = 0; i < arr.length && i < 30; i++) { out.push(String(arr[i].name || arr[i].type || '')); } } catch (e) { /* ignore */ }
      return out.join('|');
    }
    function hashString(str) {
      var h = 2166136261;
      for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
      return (h >>> 0).toString(16);
    }
    function hashBytes(bytes) {
      var h = 2166136261;
      for (var i = 0; i < bytes.length; i++) { h ^= bytes[i]; h = Math.imul(h, 16777619); }
      return (h >>> 0).toString(16);
    }
    function parseUa() {
      var ua = safe(function () { return navigator.userAgent; }, '');
      var m = /(HeadlessChrome|Chrome|Chromium|Firefox|Edg|OPR|Version)\/(\d+)/.exec(ua);
      var browser = 'unknown';
      var version = 0;
      if (/HeadlessChrome\//.test(ua)) { browser = 'HeadlessChrome'; }
      else if (/Edg\//.test(ua)) { browser = 'Edge'; }
      else if (/OPR\//.test(ua)) { browser = 'Opera'; }
      else if (/Chrome\//.test(ua)) { browser = 'Chrome'; }
      else if (/Firefox\//.test(ua)) { browser = 'Firefox'; }
      else if (/Safari\//.test(ua) && /Version\//.test(ua)) { browser = 'Safari'; }
      if (m) { version = parseInt(m[2], 10) || 0; }
      return { browser: browser, version: version, ua: ua };
    }
    function claimedPlatform(uaData) {
      try {
        if (uaData && uaData.platform) { return String(uaData.platform); }
      } catch (e) { /* ignore */ }
      var p = safe(function () { return navigator.platform; }, '');
      var ua = safe(function () { return navigator.userAgent; }, '');
      if (/Win/i.test(p) || /Windows/i.test(ua)) { return 'Windows'; }
      if (/Mac/i.test(p) || /Mac OS X/i.test(ua)) { return 'macOS'; }
      if (/Android/i.test(ua)) { return 'Android'; }
      if (/Linux/i.test(p) || /Linux/i.test(ua)) { return 'Linux'; }
      if (/iPhone|iPad|iPod/i.test(ua)) { return 'iOS'; }
      return p || 'unknown';
    }
    function readUA() {
      var out = { present: false, brands: [], mobile: null, platform: null, highEntropy: null };
      try {
        var uad = navigator.userAgentData;
        if (uad) {
          out.present = true;
          out.brands = safe(function () { return (uad.brands || []).map(function (b) { return { brand: b.brand, version: b.version }; }); }, []);
          out.mobile = safe(function () { return uad.mobile; }, null);
          out.platform = safe(function () { return uad.platform; }, null);
        }
      } catch (e) { /* ignore */ }
      return out;
    }
    function readWebGL() {
      var out = { webgl1: null, webgl2: null };
      function one(kind) {
        try {
          var c = doc.createElement('canvas');
          c.width = 16; c.height = 16;
          var gl = c.getContext(kind);
          if (!gl) { return null; }
          var ext = null;
          try { ext = gl.getExtension('WEBGL_debug_renderer_info'); } catch (e) { /* ignore */ }
          var get = function (p) { try { return gl.getParameter(p); } catch (e) { return null; } };
          var obj = {
            vendor: get(ext ? 37445 : 7936),
            renderer: get(ext ? 37446 : 7937),
            version: get(gl.VERSION),
            shadingLanguageVersion: get(gl.SHADING_LANGUAGE_VERSION),
            maxTextureSize: get(gl.MAX_TEXTURE_SIZE),
            extensionCount: safe(function () { return (gl.getSupportedExtensions() || []).length; }, 0)
          };
          return obj;
        } catch (e) { return null; }
      }
      out.webgl1 = one('webgl');
      out.webgl2 = one('webgl2');
      return out;
    }
    function readBasicEnv() {
      var ua = parseUa();
      var uaData = readUA();
      var tz = '';
      var locale = '';
      var calendar = '';
      var numbering = '';
      try {
        if (window.Intl && Intl.DateTimeFormat) {
          var ro = Intl.DateTimeFormat().resolvedOptions();
          tz = ro.timeZone || '';
          locale = ro.locale || '';
          calendar = ro.calendar || '';
          numbering = ro.numberingSystem || '';
        }
      } catch (e) { /* ignore */ }
      var langs = [];
      try { langs = Array.prototype.slice.call(navigator.languages || []); } catch (e) { /* ignore */ }
      var plugins = [];
      try {
        for (var i = 0; i < navigator.plugins.length && i < 12; i++) {
          plugins.push({ name: navigator.plugins[i].name, filename: navigator.plugins[i].filename, length: navigator.plugins[i].length });
        }
      } catch (e) { /* ignore */ }
      var screenObj = safe(function () {
        return { width: screen.width, height: screen.height, availWidth: screen.availWidth, availHeight: screen.availHeight, availLeft: screen.availLeft, availTop: screen.availTop, colorDepth: screen.colorDepth, pixelDepth: screen.pixelDepth };
      }, {});
      var winObj = safe(function () {
        return { innerWidth: window.innerWidth, innerHeight: window.innerHeight, outerWidth: window.outerWidth, outerHeight: window.outerHeight, devicePixelRatio: window.devicePixelRatio, screenX: window.screenX, screenY: window.screenY };
      }, {});
      var vv = safe(function () { return window.visualViewport ? { width: window.visualViewport.width, height: window.visualViewport.height, scale: window.visualViewport.scale } : null; }, null);
      var notification = safe(function () { return window.Notification ? Notification.permission : null; }, null);
      var connection = safe(function () {
        var c = navigator.connection;
        return c ? { effectiveType: c.effectiveType, downlink: c.downlink, rtt: c.rtt, saveData: c.saveData } : null;
      }, null);
      var match = safe(function () {
        return {
          coarse: window.matchMedia && window.matchMedia('(any-pointer: coarse)').matches,
          fine: window.matchMedia && window.matchMedia('(any-pointer: fine)').matches,
          noHover: window.matchMedia && window.matchMedia('(hover: none)').matches,
          prefersDark: window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches,
          reducedMotion: window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
        };
      }, null);
      return {
        page: safe(function () { return location.href; }, ''),
        referrer: safe(function () { return document.referrer; }, ''),
        userAgent: ua.ua,
        browser: ua.browser,
        browserVersion: ua.version,
        appVersion: safe(function () { return navigator.appVersion; }, ''),
        platform: safe(function () { return navigator.platform; }, ''),
        vendor: safe(function () { return navigator.vendor; }, ''),
        productSub: safe(function () { return navigator.productSub; }, ''),
        language: safe(function () { return navigator.language; }, ''),
        languages: langs,
        hardwareConcurrency: safe(function () { return navigator.hardwareConcurrency; }, null),
        deviceMemory: safe(function () { return navigator.deviceMemory; }, null),
        maxTouchPoints: safe(function () { return navigator.maxTouchPoints; }, null),
        webdriver: safe(function () { return navigator.webdriver; }, null),
        pdfViewerEnabled: safe(function () { return navigator.pdfViewerEnabled; }, null),
        cookieEnabled: safe(function () { return navigator.cookieEnabled; }, null),
        onLine: safe(function () { return navigator.onLine; }, null),
        doNotTrack: safe(function () { return navigator.doNotTrack; }, null),
        plugins: plugins,
        mimeTypesCount: safe(function () { return navigator.mimeTypes ? navigator.mimeTypes.length : -1; }, -1),
        uaData: uaData,
        claimedPlatform: claimedPlatform(uaData),
        screen: screenObj,
        window: winObj,
        visualViewport: vv,
        timezone: tz,
        locale: locale,
        calendar: calendar,
        numberingSystem: numbering,
        timezoneOffsetNow: safe(function () { return new Date().getTimezoneOffset(); }, null),
        windowChrome: !!(window.chrome),
        chromeRuntime: !!(window.chrome && window.chrome.runtime),
        notificationPermission: notification,
        connection: connection,
        media: match,
        hasTouchStart: ('ontouchstart' in window),
        outerZero: (window.outerWidth === 0 && window.outerHeight === 0),
        webgl: readWebGL(),
        evalLength: safe(function () { return eval.toString().length; }, null),
        perfMemory: safe(function () { return performance.memory ? { limit: performance.memory.jsHeapSizeLimit, total: performance.memory.totalJSHeapSize, used: performance.memory.usedJSHeapSize } : null; }, null),
        cookieNames: safe(function () { return document.cookie ? document.cookie.split(';').map(function (p) { return parseCookieName(p); }).filter(Boolean) : []; }, [])
      };
    }

    // ---------------------------------------------------------------------
    // Integrity / consistency checks
    // ---------------------------------------------------------------------
    function makeCanvas(w, h) {
      var c = doc.createElement('canvas');
      c.width = w || 220; c.height = h || 40;
      return c;
    }
    function drawScene(ctx, w, h, withText) {
      ctx.textBaseline = 'top';
      ctx.fillStyle = '#f60';
      ctx.fillRect(0, 0, w, h);
      ctx.fillStyle = '#069';
      ctx.font = '14px Arial';
      if (withText) { ctx.fillText('CrimsonFingerprint consistency probe', 2, 12); }
      ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
      ctx.beginPath(); ctx.arc(40, 20, 12, 0, Math.PI * 2, true); ctx.fill();
    }
    function canvasResult(withText) {
      var c = makeCanvas(220, 40);
      var ctx = c.getContext('2d');
      if (!ctx) { return null; }
      drawScene(ctx, 220, 40, withText);
      var url1 = safe(function () { return c.toDataURL(); }, '');
      var img1 = safe(function () { return ctx.getImageData(0, 0, 220, 40).data; }, null);
      var img2 = safe(function () { return ctx.getImageData(0, 0, 220, 40).data; }, null);
      var stable = url1 === safe(function () { return c.toDataURL(); }, '') && img1 && img2 && hashBytes(img1) === hashBytes(img2);
      return { hash: hashString(url1), stable: !!stable, bytes: img1 ? hashBytes(img1) : '' };
    }
    function solidFillExact() {
      var c = makeCanvas(16, 16);
      var ctx = c.getContext('2d');
      if (!ctx) { return null; }
      ctx.fillStyle = 'rgb(10, 200, 30)';
      ctx.fillRect(0, 0, 16, 16);
      var d = ctx.getImageData(0, 0, 16, 16).data;
      for (var i = 0; i < d.length; i += 4) {
        if (d[i] !== 10 || d[i + 1] !== 200 || d[i + 2] !== 30 || d[i + 3] !== 255) { return false; }
      }
      return true;
    }
    function offscreenScene() {
      try {
        if (!window.OffscreenCanvas) { return null; }
        var o = new OffscreenCanvas(64, 40);
        var ctx = o.getContext('2d');
        if (!ctx) { return null; }
        ctx.fillStyle = 'rgb(12, 34, 56)';
        ctx.fillRect(0, 0, 64, 40);
        ctx.fillStyle = 'rgb(200, 100, 50)';
        ctx.fillRect(10, 8, 20, 12);
        var d1 = ctx.getImageData(0, 0, 64, 40).data;
        var d2 = ctx.getImageData(0, 0, 64, 40).data;
        return { hash: hashBytes(d1), stable: hashBytes(d1) === hashBytes(d2) };
      } catch (e) { return null; }
    }
    function domScene() {
      try {
        var c = makeCanvas(64, 40);
        var ctx = c.getContext('2d');
        if (!ctx) { return null; }
        ctx.fillStyle = 'rgb(12, 34, 56)';
        ctx.fillRect(0, 0, 64, 40);
        ctx.fillStyle = 'rgb(200, 100, 50)';
        ctx.fillRect(10, 8, 20, 12);
        var d1 = ctx.getImageData(0, 0, 64, 40).data;
        var d2 = ctx.getImageData(0, 0, 64, 40).data;
        return { hash: hashBytes(d1), stable: hashBytes(d1) === hashBytes(d2) };
      } catch (e) { return null; }
    }
    function webglReadPixelsInfo() {
      try {
        var c = doc.createElement('canvas');
        c.width = 32; c.height = 32;
        var gl = c.getContext('webgl') || c.getContext('experimental-webgl');
        if (!gl) { return null; }
        gl.clearColor(1, 0, 0, 1);
        gl.clear(gl.COLOR_BUFFER_BIT);
        var a = new Uint8Array(4);
        var b = new Uint8Array(4);
        gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, a);
        gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, b);
        var exact = a[0] === 255 && a[1] === 0 && a[2] === 0 && a[3] === 255;
        var stable = a[0] === b[0] && a[1] === b[1] && a[2] === b[2] && a[3] === b[3];
        return { exact: exact, stable: stable, pixel: [a[0], a[1], a[2], a[3]] };
      } catch (e) { return null; }
    }
    function audioHash() {
      try {
        var Offline = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (!Offline) { return Promise.resolve(null); }
        var ctx = new Offline(1, 44100, 44100);
        var osc = ctx.createOscillator();
        osc.type = 'triangle';
        osc.frequency.value = 10000;
        var comp = ctx.createDynamicsCompressor();
        osc.connect(comp);
        comp.connect(ctx.destination);
        osc.start(0);
        return ctx.startRendering().then(function (buffer) { return quiet(function () {
          var data = buffer.getChannelData(0);
          var h = 2166136261;
          var n = Math.min(data.length, 5000);
          for (var i = 0; i < n; i++) {
            var v = Math.floor(data[i] * 10000);
            h ^= (v & 255); h = Math.imul(h, 16777619);
            h ^= ((v >> 8) & 255); h = Math.imul(h, 16777619);
          }
          return (h >>> 0).toString(16);
        }); }).catch(function () { return null; });
      } catch (e) { return Promise.resolve(null); }
    }
    function measureFont(family) {
      try {
        var c = makeCanvas(400, 40);
        var ctx = c.getContext('2d');
        if (!ctx) { return 0; }
        var text = 'mmmmmmmmmmlliWWQ@#';
        ctx.font = '72px monospace';
        var baseMono = ctx.measureText(text).width;
        ctx.font = '72px sans-serif';
        var baseSans = ctx.measureText(text).width;
        ctx.font = '72px "' + family + '", monospace';
        var wMono = ctx.measureText(text).width;
        ctx.font = '72px "' + family + '", sans-serif';
        var wSans = ctx.measureText(text).width;
        return (wMono !== baseMono || wSans !== baseSans) ? 1 : 0;
      } catch (e) { return 0; }
    }
    function detectedPlatformFonts() {
      var macOnly = ['Chalkboard', 'Geneva', 'Hoefler Text', 'Lucida Grande'];
      var winOnly = ['Bahnschrift', 'Ebrima', 'Segoe Print', 'Segoe UI', 'Segoe UI Emoji'];
      var out = { mac: [], win: [] };
      for (var i = 0; i < macOnly.length; i++) { if (measureFont(macOnly[i])) { out.mac.push(macOnly[i]); } }
      for (var j = 0; j < winOnly.length; j++) { if (measureFont(winOnly[j])) { out.win.push(winOnly[j]); } }
      return out;
    }
    function timezoneOffsetFromIntl(date) {
      try {
        if (!window.Intl || !Intl.DateTimeFormat) { return null; }
        var parts = new Intl.DateTimeFormat('en-US', { timeZoneName: 'longOffset' }).formatToParts(date);
        var name = '';
        for (var i = 0; i < parts.length; i++) { if (parts[i].type === 'timeZoneName') { name = parts[i].value; } }
        if (!name) { return null; }
        if (name === 'GMT' || name === 'UTC') { return 0; }
        var m = /GMT([+-])(\d{2}):?(\d{2})?/.exec(name);
        if (!m) { return null; }
        var mins = parseInt(m[2], 10) * 60 + (m[3] ? parseInt(m[3], 10) : 0);
        // Date.getTimezoneOffset is inverted: UTC+2 => -120
        return (m[1] === '+' ? -mins : mins);
      } catch (e) { return null; }
    }
    function cleanFrame() {
      var f = null;
      try {
        f = doc.createElement('iframe');
        probeNodes.add(f);
        f.style.cssText = 'display:none;width:0;height:0;border:0';
        f.setAttribute('aria-hidden', 'true');
        f.tabIndex = -1;
        (doc.documentElement || doc.body).appendChild(f);
        var w = f.contentWindow;
        if (!w) { return null; }
        return {
          win: w,
          cleanup: function () { try { if (f.parentNode) { f.parentNode.removeChild(f); } } catch (e) { /* ignore */ } }
        };
      } catch (e) {
        return null;
      }
    }
    function workerProbe() {
      return new Promise(function (resolve) {
        var settled = false;
        function done(v) { if (!settled) { settled = true; resolve(v); } }
        try {
          var src = 'try{postMessage(JSON.stringify({ua:navigator.userAgent,platform:navigator.platform,vendor:navigator.vendor,hc:navigator.hardwareConcurrency,dm:navigator.deviceMemory,langs:Array.prototype.slice.call(navigator.languages||[]),wd:navigator.webdriver,tz:(typeof Intl!=="undefined"&&Intl.DateTimeFormat)?Intl.DateTimeFormat().resolvedOptions().timeZone:"",offset:(new Date(2024,0,15)).getTimezoneOffset()}));}catch(e){postMessage("{}");}';
          var blob = new Blob([src], { type: 'application/javascript' });
          var url = URL.createObjectURL(blob);
          var w = new Worker(url);
          var timer = origSetTimeout(function () { try { w.terminate(); } catch (e) { /* ignore */ } done(null); }, 1500);
          w.onmessage = function (ev) {
            try { URL.revokeObjectURL(url); } catch (e) { /* ignore */ }
            try { clearTimeout(timer); } catch (e) { /* ignore */ }
            try { w.terminate(); } catch (e) { /* ignore */ }
            try { done(JSON.parse(ev.data)); } catch (e) { done(null); }
          };
          w.onerror = function () {
            try { URL.revokeObjectURL(url); } catch (e) { /* ignore */ }
            try { clearTimeout(timer); } catch (e) { /* ignore */ }
            done(null);
          };
        } catch (e) { done(null); }
      });
    }
    function indexedDBNames() {
      return new Promise(function (resolve) {
        try {
          if (!window.indexedDB || typeof indexedDB.databases !== 'function') { resolve([]); return; }
          var p = indexedDB.databases();
          if (!p || !p.then) { resolve([]); return; }
          var timer = origSetTimeout(function () { resolve([]); }, 800);
          p.then(function (list) {
            try { clearTimeout(timer); } catch (e) { /* ignore */ }
            resolve((list || []).map(function (d) { return String(d.name || ''); }).filter(Boolean).slice(0, 40));
          }).catch(function () { resolve([]); });
        } catch (e) { resolve([]); }
      });
    }

    function runChecks(env) {
      var checks = [];
      var details = { tamper: [] };
      function add(id, detail, evidence) { checks.push({ id: id, detail: detail || '', evidence: evidence || '' }); }
      var ua = env.userAgent || '';
      var uaData = env.uaData || {};
      var plat = env.claimedPlatform || 'unknown';
      var isChromeUA = /Chrome\//.test(ua) && !/HeadlessChrome/.test(ua);
      var isMobileUA = /Mobile|Android|iPhone|iPod/.test(ua);

      // -- automation ----------------------------------------------------
      if (env.webdriver === true && safe(function () { return navigator.webdriver; }, false) === true) {
        add('automation_webdriver', 'navigator.webdriver is true', 'navigator.webdriver=true');
      }
      var autoGlobals = ['__webdriver_evaluate', '__selenium_evaluate', '__webdriver_script_function', '__webdriver_script_func', '__webdriver_script_fn', '__fxdriver_evaluate', '__driver_unwrapped', '__webdriver_unwrapped', '__driver_evaluate', '__selenium_unwrapped', '__fxdriver_unwrapped', '_Selenium_IDE_Recorder', '_selenium', 'calledSelenium', '_WEBDRIVER_ELEM_CACHE', 'ChromeDriverw', 'driver-evaluate', 'webdriver-evaluate', 'webdriverCommand', 'webdriver-evaluate-response', '__webdriverFunc', '__webdriver_script_fn', '__$webdriverAsyncExecutor', '__lastWatirAlert', '__lastWatirConfirm', '__lastWatirPrompt', '$cdc_asdjflasutopfhvcZLmcfl_', '$wdc_', 'cdc_', '_phantom', 'callPhantom', 'phantom', '__nightmare', 'domAutomation', 'domAutomationController', '__playwright__binding__', '__pw_manual', '__pwInitScripts', '__installed'];
      var foundGlobals = [];
      for (var gi = 0; gi < autoGlobals.length; gi++) {
        try {
          if (autoGlobals[gi] in window) { foundGlobals.push(autoGlobals[gi]); }
        } catch (e) { /* ignore */ }
      }
      try {
        for (var key in document) {
          if (/^(\$cdc_|\$wdc_|cdc_)/.test(key)) { foundGlobals.push('document.' + key); break; }
        }
      } catch (e) { /* ignore */ }
      try {
        var htmlEl = doc.documentElement;
        if (htmlEl) {
          var attrs = ['webdriver', 'selenium', 'driver'];
          for (var ai = 0; ai < attrs.length; ai++) {
            if (htmlEl.hasAttribute(attrs[ai])) { foundGlobals.push('<html ' + attrs[ai] + '>'); }
          }
        }
      } catch (e) { /* ignore */ }
      if (foundGlobals.length > 0) { add('automation_globals', 'Automation globals: ' + foundGlobals.slice(0, 8).join(', '), foundGlobals.slice(0, 8).join(', ')); }
      try {
        var exposed = [];
        var names = Object.getOwnPropertyNames(window);
        for (var wi = 0; wi < names.length && wi < 4000; wi++) {
          try {
            var val = window[names[wi]];
            if (typeof val === 'function' && val.__installed === true) { exposed.push(names[wi]); }
          } catch (e) { /* ignore */ }
        }
        if (exposed.length > 0) { add('exposed_binding', 'Window functions with __installed marker: ' + exposed.slice(0, 6).join(', '), exposed.slice(0, 6).join(', ')); }
      } catch (e) { /* ignore */ }
      if (/HeadlessChrome|PhantomJS|SlimerJS/.test(ua)) { add('headless_user_agent', 'User agent contains a headless/automation token', ua.substring(0, 160)); }
      var headless = [];

      // -- canvas --------------------------------------------------------
      var c1 = canvasResult(true);
      var c2 = canvasResult(true);
      if (c1 && c2) {
        env.canvasFingerprint = c1.hash;
        if (!c1.stable || !c2.stable || c1.hash !== c2.hash) {
          add('canvas_unstable', 'Canvas output differs between repeated renders of the same scene', (c1.hash || '') + ' / ' + (c2.hash || ''));
        }
      }
      var solid = solidFillExact();
      if (solid === false) { add('canvas_noise', 'Solid-fill canvas readback is not pixel-exact (pixel perturbation)', 'expected rgb(10,200,30)'); }
      var domS = domScene();
      var offS = offscreenScene();
      if (domS && offS && domS.stable && offS.stable && domS.hash !== offS.hash) {
        add('canvas_realm_mismatch', 'DOM canvas and OffscreenCanvas produce different pixels for the same scene', 'dom=' + domS.hash + ' offscreen=' + offS.hash);
      }

      // -- WebGL ---------------------------------------------------------
      var wp = webglReadPixelsInfo();
      if (wp) {
        if (!wp.stable) { add('webgl_noise', 'WebGL readPixels differs between consecutive reads', 'pixels=' + wp.pixel.join(',')); }
        else if (!wp.exact) { add('webgl_noise', 'WebGL readPixels of a solid clear colour is not exact', 'pixels=' + wp.pixel.join(',')); }
      }
      var gl1 = env.webgl && env.webgl.webgl1;
      var gl2 = env.webgl && env.webgl.webgl2;
      if (gl1 && gl2 && (gl1.vendor !== gl2.vendor || gl1.renderer !== gl2.renderer)) {
        add('webgl_renderer_mismatch', 'WebGL1 and WebGL2 report different vendor/renderer strings', 'webgl1=' + gl1.vendor + '/' + gl1.renderer + ' webgl2=' + gl2.vendor + '/' + gl2.renderer);
      }
      var gpuStr = ((gl1 && (gl1.vendor + ' ' + gl1.renderer)) || '') + ' ' + ((gl1 && gl1.version) || '');
      if (/swiftshader|llvmpipe|softpipe|software rasterizer|basic render driver|mesa offscreen/i.test(gpuStr)) {
        add('software_renderer', 'WebGL reports a software renderer', gpuStr.trim().substring(0, 160));
      }
      if (/vmware|svga3d|virtualbox|humper|parallels|qxl|virgl|virtio|hyper-v|apple paravirtual|android emulator|opengl es translator/i.test(gpuStr)) {
        add('vm_renderer', 'WebGL reports a virtual machine/emulator adapter', gpuStr.trim().substring(0, 160));
      }
      var gpuIssues = [];
      if (/direct3d11|d3d11/i.test(gpuStr) && plat !== 'Windows') { gpuIssues.push('Direct3D renderer on ' + plat); }
      if (/metal/i.test(gpuStr) && plat !== 'macOS' && plat !== 'iOS') { gpuIssues.push('Metal renderer on ' + plat); }
      if (/apple m\d|apple gpu/i.test(gpuStr) && (plat === 'Windows' || plat === 'Android')) { gpuIssues.push('Apple GPU on ' + plat); }
      if (/adreno|mali|powervr/i.test(gpuStr) && plat === 'macOS') { gpuIssues.push('Mobile GPU on macOS'); }
      if (gpuIssues.length > 0) { add('gpu_inconsistent', gpuIssues.join('; '), gpuStr.trim().substring(0, 160)); }

      // -- navigator / UA / client hints -----------------------------------
      if (uaData.present) {
        var chIssues = [];
        try {
          var brands = uaData.brands || [];
          var chromiumBrand = null;
          var headlessBrand = false;
          for (var bi = 0; bi < brands.length; bi++) {
            if (/chromium/i.test(brands[bi].brand || '')) { chromiumBrand = brands[bi]; }
            if (/headless/i.test(brands[bi].brand || '')) { headlessBrand = true; }
          }
          if (headlessBrand) { chIssues.push('Headless brand'); }
          var chromeVer = /Chrome\/(\d+)/.exec(ua);
          if (chromiumBrand && chromeVer && parseInt(chromiumBrand.version, 10) !== parseInt(chromeVer[1], 10)) {
            chIssues.push('Chromium brand ' + chromiumBrand.version + ' vs UA Chrome ' + chromeVer[1]);
          }
          if (chromiumBrand && !/Chrome\/|Chromium\//.test(ua)) { chIssues.push('Chromium brand without Chrome UA token'); }
          var uaPlat = 'unknown';
          if (/Windows/i.test(ua)) { uaPlat = 'Windows'; }
          else if (/Android/i.test(ua)) { uaPlat = 'Android'; }
          else if (/CrOS/i.test(ua)) { uaPlat = 'Chrome OS'; }
          else if (/Mac OS X|Macintosh/i.test(ua)) { uaPlat = 'macOS'; }
          else if (/Linux/i.test(ua) && !/Android/i.test(ua)) { uaPlat = 'Linux'; }
          if (uaPlat !== 'unknown' && uaData.platform && uaData.platform !== uaPlat) {
            chIssues.push('UA-CH platform ' + uaData.platform + ' vs UA ' + uaPlat);
          }
          if (uaData.mobile != null && uaData.mobile !== isMobileUA) {
            chIssues.push('UA-CH mobile ' + uaData.mobile + ' vs UA mobile ' + isMobileUA);
          }
        } catch (e) { /* ignore */ }
        if (chIssues.length > 0) { add('ua_ch_mismatch', chIssues.join('; '), chIssues.join('; ').substring(0, 200)); }
      }
      // navigator.platform vs UA / UA-CH platform
      var platIssues = [];
      try {
        var np = String(env.platform || '');
        if (/Win/i.test(ua) && !/Win/i.test(np)) { platIssues.push('UA Windows vs navigator.platform ' + np); }
        if (/Mac OS X|Macintosh/i.test(ua) && !/Mac/i.test(np)) { platIssues.push('UA macOS vs navigator.platform ' + np); }
        if (/Linux/i.test(ua) && !/Android/i.test(ua) && !/Linux/i.test(np)) { platIssues.push('UA Linux vs navigator.platform ' + np); }
        if (/Android/i.test(ua) && !/Linux|Android/i.test(np)) { platIssues.push('UA Android vs navigator.platform ' + np); }
        if (uaData.present && uaData.platform === 'Windows' && !/Win/i.test(np)) { platIssues.push('UA-CH Windows vs navigator.platform ' + np); }
        if (uaData.present && uaData.platform === 'macOS' && !/Mac/i.test(np)) { platIssues.push('UA-CH macOS vs navigator.platform ' + np); }
        if (uaData.present && uaData.platform === 'Linux' && !/Linux/i.test(np) && !/Android/i.test(ua)) { platIssues.push('UA-CH Linux vs navigator.platform ' + np); }
        if (/Chrome\//.test(ua) && env.vendor && env.vendor !== 'Google Inc.') { platIssues.push('Chrome UA vs navigator.vendor ' + env.vendor); }
      } catch (e) { /* ignore */ }
      if (platIssues.length > 0) { add('platform_ua_mismatch', platIssues.join('; '), platIssues.join('; ').substring(0, 200)); }

      // engine mismatch: V8 eval source length 33, Gecko 37 (approx)
      try {
        var evalLen = env.evalLength;
        if (evalLen != null) {
          if (/Firefox\//.test(ua) && evalLen === 33) { add('engine_mismatch', 'Firefox UA but engine behaves like V8', 'eval.toString().length=' + evalLen); }
          if (/Chrome\/|Chromium\//.test(ua) && evalLen !== 33 && env.productSub !== '20100101') { add('engine_mismatch', 'Chromium UA but engine behaves like Gecko/WebKit', 'evalLen=' + evalLen + ' productSub=' + env.productSub); }
          if (/Chrome\/|Chromium\//.test(ua) && env.productSub === '20100101') { add('engine_mismatch', 'Chromium UA but navigator.productSub is Gecko', 'productSub=' + env.productSub); }
        }
      } catch (e) { /* ignore */ }
      // version vector check (Chrome claims vs modern features)
      try {
        var cv = /Chrome\/(\d+)/.exec(ua);
        if (cv && !/HeadlessChrome/.test(ua)) {
          var ver = parseInt(cv[1], 10);
          if (ver > 0) {
            var features = [
              ['Promise.allSettled', 76], ['String.prototype.replaceAll', 85], ['Array.prototype.at', 92],
              ['Object.hasOwn', 93], ['Array.prototype.findLast', 97], ['structuredClone', 98],
              ['Array.prototype.toSorted', 110], ['Object.groupBy', 117], ['Promise.withResolvers', 119],
              ['Set.prototype.union', 122], ['Array.fromAsync', 121]
            ];
            var vec = [];
            for (var fi = 0; fi < features.length; fi++) {
              var path = features[fi][0].split('.');
              var obj = window;
              var ok = true;
              for (var pi = 0; pi < path.length; pi++) { if (obj == null || !(path[pi] in Object(obj))) { ok = false; break; } obj = obj[path[pi]]; }
              // Polyfilled features do not count as the engine shipping the feature.
              if (ok) {
                try { ok = typeof obj === 'function' && /\{\s*\[native code\]\s*\}/.test(origToString.call(obj)); } catch (e) { ok = false; }
              }
              var release = features[fi][1];
              if (ok && ver + 2 < release) { vec.push(path[path.length - 1] + ' exists (Chrome ' + release + '+) but UA claims Chrome ' + ver); }
              if (!ok && ver - 2 > release) { vec.push(path[path.length - 1] + ' missing (Chrome ' + release + '+) but UA claims Chrome ' + ver); }
            }
            if (vec.length > 0) { add('version_vector_mismatch', vec.slice(0, 4).join('; '), vec.slice(0, 4).join('; ').substring(0, 240)); }
          }
        }
      } catch (e) { /* ignore */ }

      // hardware / geometry sanity
      try {
        var hc = navigator.hardwareConcurrency;
        if (hc != null && (typeof hc !== 'number' || hc < 1 || hc > 256 || Math.floor(hc) !== hc)) { add('impossible_hardware', 'hardwareConcurrency is not an integer 1-256', String(hc)); }
        var dm = navigator.deviceMemory;
        if (dm != null) {
          var validDm = [0.25, 0.5, 1, 2, 4, 8, 16, 32, 64];
          if (typeof dm !== 'number' || validDm.indexOf(dm) === -1) { add('impossible_hardware', 'deviceMemory is not a power of two 0.25-64', String(dm)); }
        }
      } catch (e) { /* ignore */ }
      try {
        var geo = [];
        if (screen.availWidth > screen.width + 1) { geo.push('availWidth > width'); }
        if (screen.availHeight > screen.height + 1) { geo.push('availHeight > height'); }
        if (window.outerWidth === 0 && window.outerHeight === 0) { headless.push('outerWidth/outerHeight are 0'); }
        if (!(screen.width > 0 && screen.height > 0)) { geo.push('non-positive screen size'); }
        if (!(window.devicePixelRatio > 0)) { geo.push('devicePixelRatio <= 0'); }
        if (!isFinite(screen.width) || !isFinite(screen.height)) { geo.push('non-finite screen size'); }
        if (geo.length > 0) { add('window_geometry_impossible', geo.join('; '), geo.join('; ')); }
      } catch (e) { /* ignore */ }
      if (isChromeUA && !env.windowChrome) { headless.push('desktop Chrome UA without window.chrome'); }
      if (headless.length > 0) { add('headless_markers', headless.join('; '), headless.join('; ')); }

      // timezone consistency
      try {
        var dJan = new Date(2024, 0, 15, 12, 0, 0);
        var dJul = new Date(2024, 6, 15, 12, 0, 0);
        var oJan = dJan.getTimezoneOffset();
        var iJan = timezoneOffsetFromIntl(dJan);
        var oJul = dJul.getTimezoneOffset();
        var iJul = timezoneOffsetFromIntl(dJul);
        if ((iJan != null && iJan !== oJan) || (iJul != null && iJul !== oJul)) {
          add('timezone_inconsistent', 'Intl time zone offset differs from Date.getTimezoneOffset()', 'Date=' + oJan + '/' + oJul + ' Intl=' + iJan + '/' + iJul);
        }
      } catch (e) { /* ignore */ }

      // plugins consistency
      try {
        var pa = navigator.plugins;
        var ma = navigator.mimeTypes;
        var pi = [];
        if (pa && !(pa instanceof PluginArray)) { pi.push('navigator.plugins is not a PluginArray'); }
        if (ma && !(ma instanceof MimeTypeArray)) { pi.push('navigator.mimeTypes is not a MimeTypeArray'); }
        if (pa && ma && Boolean(pa.length) !== Boolean(ma.length)) { pi.push('only one of plugins/mimeTypes is empty'); }
        if (pa && pa.length > 0 && ma && ma.length > 0) {
          for (var mi = 0; mi < ma.length; mi++) {
            try {
              var ep = ma[mi].enabledPlugin;
              var found = false;
              for (var pj = 0; pj < pa.length; pj++) { if (pa[pj] === ep) { found = true; break; } }
              if (!found) { pi.push('mimeType.enabledPlugin not in plugins'); break; }
            } catch (e) { /* ignore */ }
          }
        }
        if (pi.length > 0) { add('plugins_inconsistent', pi.join('; '), pi.join('; ')); }
      } catch (e) { /* ignore */ }

      // navigator own props & webdriver descriptor
      var ownProps = [];
      for (var npi = 0; npi < NAV_PROPS.length; npi++) {
        try { if (desc(navigator, NAV_PROPS[npi])) { ownProps.push(NAV_PROPS[npi]); } } catch (e) { /* ignore */ }
      }
      if (ownProps.length > 0) { add('navigator_own_property', 'Navigator properties defined on the instance: ' + ownProps.join(', '), ownProps.join(', ')); }
      try {
        var wdOwn = desc(navigator, 'webdriver');
        var wdProto = desc(Navigator.prototype, 'webdriver');
        var wdBad = false;
        if (wdOwn) { wdBad = true; }
        if (wdProto && (typeof wdProto.value !== 'undefined' || wdProto.writable === true || typeof wdProto.set === 'function')) { wdBad = true; }
        if (wdBad) { add('webdriver_writable', 'navigator.webdriver was redefined as an own/data/writable/setter property', wdOwn ? 'own property' : 'prototype descriptor modified'); }
      } catch (e) { /* ignore */ }

      // native tampering: before our probe (pre-existing) and currently
      var postNative = checkNativeTargets();
      var tampered = [];
      for (var tni = 0; tni < postNative.length; tni++) { tampered.push(postNative[tni]); }
      var pre = [];
      for (var pni = 0; pni < preNative.length; pni++) {
        if (tampered.indexOf(preNative[pni]) === -1) { pre.push(preNative[pni] + ' (pre-existing)'); }
      }
      if (pre.length > 0 || tampered.length > 0) {
        var list = pre.concat(tampered.filter(function (x) { return pre.map(function (p) { return p.replace(' (pre-existing)', ''); }).indexOf(x) === -1; }));
        add('native_tampering', 'Native browser functions/getters do not look native: ' + list.slice(0, 10).join(', '), list.slice(0, 10).join(', '));
        details.tamper.push({ kind: 'native', targets: list });
      }

      // prototype lie + iframe mismatch using a clean about:blank iframe
      try {
        var frame = cleanFrame();
        if (frame) {
          var fw = frame.win;
          try {
            var fToString = fw.Function.prototype.toString;
            var lies = [];
            for (var li = 0; li < NATIVE_TARGETS.length; li++) {
              try {
                var lt = NATIVE_TARGETS[li];
                if (!lt[1]) { continue; }
                var lfn = lt[1][lt[2]];
                if (typeof lfn !== 'function') { continue; }
                var src = fToString.call(lfn);
                if (!/\{\s*\[native code\]\s*\}/.test(src)) { lies.push(lt[0]); }
              } catch (e) { /* ignore */ }
            }
            // apply clean realm native getters to page objects
            var getterChecks = [
              [fw.Navigator && fw.Navigator.prototype, 'platform', navigator, env.platform],
              [fw.Navigator && fw.Navigator.prototype, 'userAgent', navigator, env.userAgent],
              [fw.Navigator && fw.Navigator.prototype, 'vendor', navigator, env.vendor],
              [fw.Navigator && fw.Navigator.prototype, 'hardwareConcurrency', navigator, navigator.hardwareConcurrency],
              [fw.Navigator && fw.Navigator.prototype, 'deviceMemory', navigator, navigator.deviceMemory],
              [fw.Navigator && fw.Navigator.prototype, 'webdriver', navigator, navigator.webdriver],
              [fw.Navigator && fw.Navigator.prototype, 'maxTouchPoints', navigator, navigator.maxTouchPoints],
              [fw.Navigator && fw.Navigator.prototype, 'languages', navigator, Array.prototype.slice.call(navigator.languages || [])],
              [fw.Screen && fw.Screen.prototype, 'width', screen, screen.width],
              [fw.Screen && fw.Screen.prototype, 'height', screen, screen.height],
              [fw.Screen && fw.Screen.prototype, 'availWidth', screen, screen.availWidth],
              [fw.Screen && fw.Screen.prototype, 'availHeight', screen, screen.availHeight],
              [fw.Screen && fw.Screen.prototype, 'colorDepth', screen, screen.colorDepth]
            ];
            for (var gc = 0; gc < getterChecks.length; gc++) {
              try {
                var gObj = getterChecks[gc][0];
                var gProp = getterChecks[gc][1];
                var gTarget = getterChecks[gc][2];
                var gExpected = getterChecks[gc][3];
                var gFn = gObj ? getter(gObj, gProp) : null;
                if (gFn) {
                  var realVal = gFn.call(gTarget);
                  var same = (gProp === 'languages') ? (JSON.stringify(Array.prototype.slice.call(realVal || [])) === JSON.stringify(gExpected)) : (realVal === gExpected);
                  if (!same) { lies.push('Navigator/Screen.' + gProp + ' getter overridden (reads ' + JSON.stringify(gExpected) + ', native getter returns ' + JSON.stringify(realVal) + ')'); }
                }
              } catch (e) { /* ignore */ }
            }
            function compareNativeList(prop, pageVal) {
              try {
                var gn = fw.Navigator && getter(fw.Navigator.prototype, prop);
                if (!gn) { return; }
                var realVal = gn.call(navigator);
                if (listNames(realVal) !== listNames(pageVal)) {
                  lies.push('Navigator.' + prop + ' getter overridden (page names differ from native getter)');
                }
              } catch (e) { /* ignore */ }
            }
            compareNativeList('plugins', navigator.plugins);
            compareNativeList('mimeTypes', navigator.mimeTypes);
            try {
              var dpDesc = fw.Object.getOwnPropertyDescriptor(fw.Window.prototype, 'devicePixelRatio');
              if (dpDesc && dpDesc.get) {
                var realDpr = dpDesc.get.call(window);
                if (realDpr !== window.devicePixelRatio) {
                  lies.push('Window.devicePixelRatio getter overridden (reads ' + window.devicePixelRatio + ', native getter returns ' + realDpr + ')');
                }
              }
            } catch (e) { /* ignore */ }
            if (lies.length > 0) {
              add('prototype_lie', 'Overrides hidden from the page realm detected via clean iframe: ' + lies.slice(0, 8).join('; '), lies.slice(0, 8).join('; ').substring(0, 300));
              details.tamper.push({ kind: 'prototype', targets: lies.slice(0, 10) });
            }
          } catch (e) { /* ignore */ }
          // iframe value mismatch
          try {
            var mism = [];
            var fnav = fw.navigator;
            function cmp(label, a, b) {
              var as = (Array.isArray(a) ? JSON.stringify(a) : String(a));
              var bs = (Array.isArray(b) ? JSON.stringify(b) : String(b));
              if (as !== bs) { mism.push(label + ': page=' + as + ' iframe=' + bs); }
            }
            cmp('userAgent', env.userAgent, fnav.userAgent);
            cmp('platform', env.platform, fnav.platform);
            cmp('vendor', env.vendor, fnav.vendor);
            cmp('language', env.language, fnav.language);
            cmp('languages', env.languages, Array.prototype.slice.call(fnav.languages || []));
            cmp('hardwareConcurrency', env.hardwareConcurrency, fnav.hardwareConcurrency);
            cmp('deviceMemory', env.deviceMemory, fnav.deviceMemory);
            cmp('webdriver', env.webdriver, fnav.webdriver);
            cmp('maxTouchPoints', env.maxTouchPoints, fnav.maxTouchPoints);
            cmp('plugins', listNames(navigator.plugins), listNames(fnav.plugins));
            cmp('mimeTypes', listNames(navigator.mimeTypes), listNames(fnav.mimeTypes));
            if (env.window && fw.devicePixelRatio != null) {
              cmp('devicePixelRatio', env.window.devicePixelRatio, fw.devicePixelRatio);
            }
            var ftz = '';
            try { ftz = fw.Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { /* ignore */ }
            if (ftz && env.timezone && ftz !== env.timezone) { mism.push('timeZone: page=' + env.timezone + ' iframe=' + ftz); }
            if (fw.screen && fw.screen.width > 0) {
              cmp('screen.width', env.screen && env.screen.width, fw.screen.width);
              cmp('screen.height', env.screen && env.screen.height, fw.screen.height);
              cmp('screen.availWidth', env.screen && env.screen.availWidth, fw.screen.availWidth);
              cmp('screen.availHeight', env.screen && env.screen.availHeight, fw.screen.availHeight);
              cmp('screen.colorDepth', env.screen && env.screen.colorDepth, fw.screen.colorDepth);
            }
            if (mism.length > 0) { add('iframe_mismatch', mism.slice(0, 6).join('; '), mism.slice(0, 6).join('; ').substring(0, 300)); }
          } catch (e) { /* ignore */ }
          frame.cleanup();
        }
      } catch (e) { /* ignore */ }

      // touch / mobile mismatch
      try {
        var claimsMobile = /Mobile|Android|iPhone|iPod/.test(ua) || (uaData.present && uaData.mobile === true);
        if (claimsMobile && navigator.maxTouchPoints === 0 && !('ontouchstart' in window)) {
          add('touch_platform_mismatch', 'Mobile UA/UA-CH claimed but no touch support and maxTouchPoints=0', 'maxTouchPoints=' + navigator.maxTouchPoints);
        }
      } catch (e) { /* ignore */ }

      // codec consistency
      try {
        if (window.MediaSource && typeof MediaSource.isTypeSupported === 'function') {
          var types = ['video/mp4; codecs="avc1.42E01E"', 'audio/mp4; codecs="mp4a.40.2"'];
          var codecIssues = [];
          for (var ci = 0; ci < types.length; ci++) {
            var el = doc.createElement('video');
            var cp = el.canPlayType ? el.canPlayType(types[ci]) : '';
            var ms = MediaSource.isTypeSupported(types[ci]);
            if ((cp === 'probably' && !ms) || (!cp && ms) || (cp === 'maybe' && ms === false)) { codecIssues.push(types[ci] + ': canPlayType="' + cp + '" MediaSource=' + ms); }
          }
          if (codecIssues.length > 0) { add('codec_inconsistent', 'canPlayType() and MediaSource.isTypeSupported() disagree', codecIssues.join('; ')); }
        }
      } catch (e) { /* ignore */ }

      // fonts platform mismatch
      try {
        var fonts = detectedPlatformFonts();
        env.detectedFonts = fonts;
        var fIssues = [];
        if ((plat === 'Windows' || plat === 'Linux') && fonts.mac.length >= 2) { fIssues.push(fonts.mac.length + ' macOS-only fonts on ' + plat + ': ' + fonts.mac.join(', ')); }
        if ((plat === 'macOS' || plat === 'Linux') && fonts.win.length >= 2) { fIssues.push(fonts.win.length + ' Windows-only fonts on ' + plat + ': ' + fonts.win.join(', ')); }
        if (fIssues.length > 0) { add('fonts_platform_mismatch', fIssues.join('; '), fIssues.join('; ').substring(0, 240)); }
      } catch (e) { /* ignore */ }

      // media query mismatch (screen spoofed without CSS engine)
      try {
        if (window.matchMedia && screen.width > 0 && screen.height > 0) {
          function largestMin(prop) {
            var lo = 1, hi = 10000, best = 0;
            for (var i = 0; i < 16; i++) {
              var mid = Math.floor((lo + hi) / 2);
              if (window.matchMedia('(min-' + prop + ': ' + mid + 'px)').matches) { best = mid; lo = mid + 1; } else { hi = mid - 1; }
            }
            return best;
          }
          var mw = largestMin('device-width');
          var mh = largestMin('device-height');
          function near(a, b) { return Math.abs(a - b) <= 1; }
          var swap = (near(mw, screen.height) && near(mh, screen.width));
          var zoomSteps = [0.5, 0.67, 0.75, 0.8, 0.9, 1.1, 1.25, 1.5, 1.75, 2, 2.5, 3];
          var zoomed = false;
          for (var z = 0; z < zoomSteps.length; z++) {
            if (near(mw * zoomSteps[z], screen.width) && near(mh * zoomSteps[z], screen.height)) { zoomed = true; break; }
          }
          if (mw > 0 && mh > 0 && !swap && !zoomed && (!near(mw, screen.width) && !near(mh, screen.height))) {
            add('media_query_mismatch', 'CSS device size disagrees with screen.width/height', 'matchMedia=' + mw + 'x' + mh + ' screen=' + screen.width + 'x' + screen.height);
          }
        }
      } catch (e) { /* ignore */ }

      // async checks: permissions, worker, audio, indexedDB, webgpu
      var asyncTasks = [];
      asyncTasks.push(new Promise(function (resolve) {
        try {
          if (window.Notification && navigator.permissions && navigator.permissions.query) {
            navigator.permissions.query({ name: 'notifications' }).then(function (st) {
              try {
                if (Notification.permission === 'denied' && st && st.state === 'prompt') { add('permissions_inconsistent', 'Notification.permission is denied while permissions.query says prompt'); }
              } catch (e) { /* ignore */ }
              resolve();
            }).catch(function () { resolve(); });
          } else { resolve(); }
        } catch (e) { resolve(); }
      }));
      asyncTasks.push(workerProbe().then(function (w) {
        if (!w) { return; }
        var diffs = [];
        function cmpw(label, a, b) { if (String(a) !== String(b)) { diffs.push(label + ': page=' + String(a) + ' worker=' + String(b)); } }
        cmpw('userAgent', env.userAgent, w.ua);
        cmpw('platform', env.platform, w.platform);
        cmpw('hardwareConcurrency', env.hardwareConcurrency, w.hc);
        cmpw('deviceMemory', env.deviceMemory, w.dm);
        cmpw('languages', JSON.stringify(env.languages || []), JSON.stringify(w.langs || []));
        if (w.wd === true || w.wd === false) { cmpw('webdriver', env.webdriver, w.wd); }
        if (w.tz && env.timezone && w.tz !== env.timezone) { diffs.push('timeZone: page=' + env.timezone + ' worker=' + w.tz); }
        if (diffs.length > 0) {
          add('worker_mismatch', diffs.slice(0, 6).join('; '), diffs.slice(0, 6).join('; ').substring(0, 260));
        }
      }).catch(function () { /* ignore */ }));
      asyncTasks.push(Promise.all([audioHash(), audioHash()]).then(function (hashes) {
        if (hashes[0] && hashes[1]) {
          env.audioFingerprint = hashes[0];
          if (hashes[0] !== hashes[1]) { add('audio_noise', 'OfflineAudioContext output differs between identical renders', hashes[0] + ' / ' + hashes[1]); }
        }
      }).catch(function () { /* ignore */ }));
      asyncTasks.push(new Promise(function (resolve) {
        try {
          if (navigator.gpu && typeof navigator.gpu.requestAdapter === 'function') {
            Promise.resolve(navigator.gpu.requestAdapter()).then(function (adapter) {
              try {
                if (!adapter) { resolve(); return; }
                var info = null;
                if (typeof adapter.requestAdapterInfo === 'function') {
                  Promise.resolve(quiet(function () { return adapter.requestAdapterInfo(); })).then(function (i) {
                    try {
                      info = i;
                      env.webgpu = { vendor: i.vendor || '', architecture: i.architecture || '', device: i.device || '', description: i.description || '' };
                      var gv = String(gl1 && gl1.vendor || '').toLowerCase();
                      var gpuV = String(i.vendor || '').toLowerCase();
                      if ((gpuV === 'apple' && /nvidia|amd|intel/.test(gv)) || (/apple/.test(String(gl1 && gl1.renderer || '').toLowerCase()) && gpuV && gpuV !== 'apple')) {
                        add('gpu_inconsistent', 'WebGPU adapter vendor contradicts WebGL renderer', 'webgpu=' + gpuV + ' webgl=' + gv);
                      }
                    } catch (e) { /* ignore */ }
                    resolve();
                  }).catch(function () { resolve(); });
                } else {
                  var ai = adapter.info || null;
                  if (ai) { env.webgpu = { vendor: ai.vendor || '', architecture: ai.architecture || '', device: ai.device || '', description: ai.description || '' }; }
                  resolve();
                }
              } catch (e) { resolve(); }
            }).catch(function () { resolve(); });
          } else { resolve(); }
        } catch (e) { resolve(); }
      }));
      asyncTasks.push(indexedDBNames().then(function (names) { env.indexedDB = names; }).catch(function () { /* ignore */ }));

      return Promise.all(asyncTasks).then(function () { return checks; }).catch(function () { return checks; });
    }

    // ---------------------------------------------------------------------
    // Report assembly and submission
    // ---------------------------------------------------------------------
    function captureArtifacts() {
      var out = { cookiesSet: [], storageSet: [], cookies: [], storage: { local: [], session: [] }, dom: [], requests: [], created: log.created };
      if (!CFG.captureArtifacts && !CFG.captureNetwork) { return out; }
      try {
        var curCookies = document.cookie ? document.cookie.split(';').map(function (p) { return parseCookieName(p); }).filter(Boolean) : [];
        out.cookies = curCookies.map(function (n) { return { name: n, length: 0 }; }).slice(0, 60);
        for (var ci = 0; ci < curCookies.length; ci++) {
          var pair = document.cookie.split(';').map(function (p) { return p.trim(); }).filter(function (p) { return p.indexOf(curCookies[ci] + '=') === 0; })[0] || '';
          if (pair) { out.cookies[ci].length = pair.length - curCookies[ci].length - 1; }
        }
        out.cookiesSet = artifactLog.cookiesSet.slice(0, 60);
        out.storageSet = artifactLog.storageSet.slice(0, 80);
        out.storage.local = safe(function () {
          var ls = window.localStorage; var arr = [];
          for (var i = 0; i < ls.length && i < 60; i++) { var k = ls.key(i); var v = ls.getItem(k) || ''; arr.push({ name: String(k).substring(0, 100), length: v.length, added: initialStorage.local.indexOf(k) === -1 }); }
          return arr;
        }, []);
        out.storage.session = safe(function () {
          var ss = window.sessionStorage; var arr = [];
          for (var i = 0; i < ss.length && i < 60; i++) { var k = ss.key(i); var v = ss.getItem(k) || ''; arr.push({ name: String(k).substring(0, 100), length: v.length, added: initialStorage.session.indexOf(k) === -1 }); }
          return arr;
        }, []);
        out.dom = artifactLog.dom.slice(0, 80);
        var reqs = [];
        for (var key in artifactLog.requests) {
          if (Object.prototype.hasOwnProperty.call(artifactLog.requests, key)) { reqs.push(artifactLog.requests[key]); }
        }
        reqs.sort(function (a, b) { return b.bytes - a.bytes; });
        out.requests = reqs.slice(0, 100);
        out.requestCount = Object.keys(artifactLog.requests).length;
      } catch (e) { /* ignore */ }
      return out;
    }
    function buildPayload(env, checks, phase) {
      var techniques = [];
      for (var id in log.techniques) {
        if (!Object.prototype.hasOwnProperty.call(log.techniques, id)) { continue; }
        var t = log.techniques[id];
        var apis = [];
        for (var api in t.apis) {
          if (Object.prototype.hasOwnProperty.call(t.apis, api)) { apis.push({ api: api, count: t.apis[api].count, sources: t.apis[api].sources }); }
        }
        techniques.push({ id: id, count: t.count, apis: apis, sources: t.sources });
      }
      var payload = {
        v: 1,
        token: CFG.token,
        phase: phase,
        sentAt: Date.now(),
        elapsedMs: now(),
        page: env.page,
        environment: env,
        techniques: techniques,
        checks: checks,
        artifacts: captureArtifacts()
      };
      return payload;
    }
    function trimPayload(payload) {
      try {
        var s = origJSONStringify(payload);
        if (s.length <= 400000) { return s; }
        // Drop bulky lists progressively while keeping summaries.
        if (payload.artifacts && payload.artifacts.dom) { payload.artifacts.dom = payload.artifacts.dom.slice(0, 20); }
        if (payload.artifacts && payload.artifacts.requests) { payload.artifacts.requests = payload.artifacts.requests.slice(0, 30); }
        for (var i = 0; i < payload.techniques.length; i++) {
          var t = payload.techniques[i];
          t.sources = (t.sources || []).slice(0, 4);
          for (var j = 0; j < t.apis.length; j++) { t.apis[j].sources = (t.apis[j].sources || []).slice(0, 3); }
        }
        s = origJSONStringify(payload);
        if (s.length <= 400000) { return s; }
        if (payload.artifacts) { payload.artifacts.dom = []; payload.artifacts.requests = (payload.artifacts.requests || []).slice(0, 10); }
        if (payload.environment) { delete payload.environment.plugins; delete payload.environment.cookieNames; }
        return origJSONStringify(payload);
      } catch (e) { return '{}'; }
    }
    // Browsers reject a beacon or a keepalive request over 64 KiB.
    var KEEPALIVE_LIMIT = 60000;
    function postReport(url, text, keepalive) {
      if (!origFetch) { return; }
      try {
        var request = origFetch(url, { method: 'POST', body: text, headers: { 'Content-Type': 'application/json' }, keepalive: keepalive, credentials: 'omit' });
        // A rejection must not reach the error handlers of the page.
        if (request && request.catch) { request.catch(function () { /* ignore */ }); }
      } catch (e) { /* ignore */ }
    }
    function sendPayload(payload) {
      try {
        var text = trimPayload(payload);
        var url = CFG.reportUrl + (CFG.reportUrl.indexOf('?') === -1 ? '?' : '&') + 't=' + encodeURIComponent(CFG.token);
        var blob = new Blob([text], { type: 'application/json' });
        if (blob.size > KEEPALIVE_LIMIT) {
          postReport(url, text, false);
          return;
        }
        if (origSendBeacon) {
          try {
            if (origSendBeacon(url, blob)) { return; }
          } catch (e) { /* fall through */ }
        }
        postReport(url, text, true);
      } catch (e) { /* ignore */ }
    }

    var sentPhases = {};
    var collecting = false;
    function collectAndSend(phase) {
      if (sentPhases[phase]) { return; }
      if (collecting) {
        origSetTimeout(function () { collectAndSend(phase); }, 250);
        return;
      }
      sentPhases[phase] = true;
      collecting = true;
      var finished = false;
      var fallback = null;
      // complete is false when the checks did not finish.
      function finish(env, checks, complete) {
        if (finished) { return; }
        finished = true;
        collecting = false;
        try { if (fallback) { clearTimeout(fallback); } } catch (e) { /* ignore */ }
        try {
          quiet(function () {
            var payload = buildPayload(env, checks || [], phase);
            // The server keeps the old checks when this value is false.
            if (complete === false) { payload.checksComplete = false; }
            sendPayload(payload);
          });
        } catch (e) { /* ignore */ }
      }
      try {
        var env = quiet(readBasicEnv);
        if (!CFG.runChecks) {
          finish(env, []);
          return;
        }
        fallback = origSetTimeout(function () {
          var lateEnv = env;
          try { lateEnv = quiet(readBasicEnv); } catch (e) { /* ignore */ }
          finish(lateEnv, [], false);
        }, 4000);
        quiet(function () { return runChecks(env); }).then(function (checks) {
          var finalEnv = env;
          try { finalEnv = quiet(readBasicEnv); } catch (e) { /* ignore */ }
          finish(finalEnv, checks || []);
        }).catch(function () {
          finish(env, [], false);
        });
      } catch (e) { finish(env || {}, [], false); }
    }

    function scheduleReports() {
      var start = function () {
        try {
          origSetTimeout(function () { collectAndSend('load'); }, CFG.settleMs);
          if (CFG.followUpMs > CFG.settleMs) {
            origSetTimeout(function () { collectAndSend('followup'); }, CFG.followUpMs);
          }
        } catch (e) { /* ignore */ }
      };
      try {
        if (document.readyState === 'complete') {
          start();
        } else {
          window.addEventListener('load', start, { once: true });
        }
      } catch (e) { /* ignore */ }
    }
    scheduleReports();
  } catch (e) {
    /* Never break the host page. */
  }
})();
