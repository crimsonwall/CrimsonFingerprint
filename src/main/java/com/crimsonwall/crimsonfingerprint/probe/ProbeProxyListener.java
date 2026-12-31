/*
 * CrimsonFingerprint - Browser Fingerprinting and Anti-Detect Integrity Testing for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonfingerprint.probe;

import com.crimsonwall.crimsonfingerprint.ExtensionCrimsonFingerprint;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.ScopeMode;
import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore.PendingProbe;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.proxy.ProxyListener;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpBody;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/**
 * Injects the CrimsonFingerprint probe into browser-bound HTML responses after ZAP has recorded
 * the original response in history and passive scanning. The proxy listener never changes history;
 * it only alters what the browser receives.
 */
public final class ProbeProxyListener implements ProxyListener {

    private static final Logger LOGGER = LogManager.getLogger(ProbeProxyListener.class);

    /** Runs after history capture (5000) and passive-scan wake-up (5001). */
    public static final int LISTENER_ORDER = 6000;

    public static final int MAX_BODY_SIZE = 5_000_000;

    private static final String[] STALE_HEADERS = {
        "Digest",
        "Content-Digest",
        "Repr-Digest",
        "Content-MD5",
        "ETag",
        "Last-Modified",
        "Expires",
        "Age",
        "Accept-Ranges"
    };

    private final ExtensionCrimsonFingerprint extension;
    private final ConcurrentMap<String, Long> lastDiagAt = new ConcurrentHashMap<>();

    public ProbeProxyListener(ExtensionCrimsonFingerprint extension) {
        this.extension = extension;
    }

    @Override
    public int getArrangeableListenerOrder() {
        return LISTENER_ORDER;
    }

    @Override
    public boolean onHttpRequestSend(HttpMessage msg) {
        try {
            FingerprintConfig config = snapshot();
            if (config == null || !config.isProbeEnabled() || msg == null) {
                return true;
            }
            HttpRequestHeader header = msg.getRequestHeader();
            String uri = header.getURI().toString();
            if (uri.contains(ProbeScriptBuilder.RESERVED_PREFIX)
                    || isExcluded(uri, config)
                    || !isInScope(config, uri)) {
                return true;
            }
            String method = header.getMethod();
            if ("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method)) {
                String accept = header.getHeader("Accept");
                String dest = header.getHeader("Sec-Fetch-Dest");
                boolean htmlLike =
                        (accept != null && accept.toLowerCase(Locale.ROOT).contains("text/html"))
                                || (dest != null && isDocumentDestination(dest));
                if (htmlLike) {
                    // Cached/304 responses have no body to inject, so bypass conditional requests.
                    header.setHeader("If-None-Match", null);
                    header.setHeader("If-Modified-Since", null);
                }
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Crimson Fingerprint request handling failed: {}", e.getMessage());
        }
        return true;
    }

    @Override
    public boolean onHttpResponseReceive(HttpMessage msg) {
        if (msg == null) {
            return true;
        }
        try {
            handleResponse(msg);
        } catch (RuntimeException e) {
            LOGGER.debug("Crimson Fingerprint could not inject probe: {}", e.getMessage());
        }
        return true;
    }

    private void handleResponse(HttpMessage msg) {
        FingerprintConfig config = snapshot();
        if (config == null || !config.isProbeEnabled()) {
            return;
        }
        String uri = safeUri(msg);
        if (uri == null || uri.contains(ProbeScriptBuilder.RESERVED_PREFIX)) {
            return;
        }
        if (isExcluded(uri, config)) {
            diagOnce("skipped-excluded", uri, "URL matches probe exclude patterns");
            return;
        }
        if (!isInScope(config, uri)) {
            diagOnce(
                    "skipped-scope",
                    uri,
                    "Target is not in a ZAP context/scope (probe scope is IN_SCOPE); add it to scope or use 'Probe all HTML responses'");
            return;
        }
        HttpResponseHeader header = msg.getResponseHeader();
        if (header == null || header.isEmpty()) {
            return;
        }
        int status = header.getStatusCode();
        if (status < 200 || status == 204 || status == 206 || status == 304) {
            return;
        }
        if (!isHtml(header) || isAttachment(header)) {
            return;
        }
        String dest = msg.getRequestHeader().getHeader("Sec-Fetch-Dest");
        // Scripts load HTML fragments with fetch or XHR. Those must not change.
        if (dest != null && !isDocumentDestination(dest)) {
            // A service worker also uses this path, so tell the user about the skip.
            diagOnce("skipped-destination", uri, "Sec-Fetch-Dest is '" + dest + "', not a document");
            return;
        }
        HttpBody body = msg.getResponseBody();
        if (body == null || body.length() == 0) {
            return;
        }
        if (body.length() > MAX_BODY_SIZE) {
            diag("skipped-large", uri, "HTML body exceeds " + MAX_BODY_SIZE + " bytes");
            return;
        }
        if (body.hasContentEncodingErrors()) {
            diag("skipped-encoding", uri, "Body could not be decoded");
            return;
        }
        String html = body.toString();
        if (html == null || html.isEmpty() || html.contains(ProbeScriptBuilder.INJECTION_MARKER)) {
            return;
        }
        // Without Sec-Fetch-Dest, only a full document gets the probe.
        if (dest == null && !isFullDocument(html)) {
            diagOnce(
                    "skipped-destination",
                    uri,
                    "No Sec-Fetch-Dest header and the body is not a full document");
            return;
        }
        if (!isLosslessWrite(body, html)) {
            diag("skipped-charset", uri, "HTML charset would not round-trip losslessly");
            return;
        }

        String pageUrl = uri;
        int historyId = -1;
        try {
            if (msg.getHistoryRef() != null) {
                historyId = msg.getHistoryRef().getHistoryId();
            }
        } catch (RuntimeException e) {
            // history id optional
        }
        PendingProbe pending =
                extension.getTokenStore().create(pageUrl, historyId, msg.getRequestHeader());
        String scriptBlock = ProbeScriptBuilder.buildScriptTag(pending.token);
        String modified = ProbeScriptBuilder.inject(html, scriptBlock);
        if (modified == null || modified.equals(html)) {
            return;
        }
        // Adjust a CSP set in a meta tag too. A meta policy can block the probe report.
        String page = pageUrl;
        modified =
                ProbeScriptBuilder.relaxMetaCsp(
                        modified,
                        config.getCspMode(),
                        () ->
                                diag(
                                        "meta-csp-kept",
                                        page,
                                        "A meta CSP tag has an unknown character reference."
                                                + " It was not changed and can block the probe"));
        boolean cspChanged = ProbeScriptBuilder.applyCsp(header, config.getCspMode());
        msg.setResponseBody(modified);
        header.setContentLength(msg.getResponseBody().length());
        for (String name : STALE_HEADERS) {
            header.setHeader(name, null);
        }
        header.setHeader(HttpHeader.CACHE_CONTROL, "no-store, no-cache, must-revalidate");
        header.setHeader("Pragma", "no-cache");
        if (ProbeScriptBuilder.sandboxBlocksProbe(header)) {
            diag(
                    "probe-blocked-sandbox",
                    pageUrl,
                    "The CSP sandbox directive can stop the probe or its report. It was not changed");
        }
        if (cspChanged) {
            LOGGER.debug("Crimson Fingerprint relaxed CSP on {} for probe injection", pageUrl);
        }
        diag(
                "injected",
                pageUrl,
                "token="
                        + pending.token.substring(0, 6)
                        + "..., csp="
                        + config.getCspMode()
                        + (cspChanged ? " (headers relaxed)" : ""));
        LOGGER.debug("Crimson Fingerprint injected probe into {} (token {})", pageUrl, pending.token);
    }

    private void diagOnce(String event, String url, String detail) {
        String key = event + "|" + hostOf(url);
        long now = System.currentTimeMillis();
        Long prev = lastDiagAt.get(key);
        if (prev != null && now - prev < 60_000L) {
            return;
        }
        lastDiagAt.put(key, now);
        diag(event, url, detail);
    }

    private static String hostOf(String url) {
        try {
            java.net.URI u = java.net.URI.create(url);
            return u.getHost() == null ? "" : u.getHost();
        } catch (RuntimeException e) {
            return "";
        }
    }

    private void diag(String event, String url, String detail) {
        if (extension != null && extension.getDiagnostics() != null) {
            extension.getDiagnostics().record(event, url, detail);
        }
    }

    private FingerprintConfig snapshot() {
        return extension == null ? null : extension.getConfig();
    }

    private static String safeUri(HttpMessage msg) {
        try {
            return msg.getRequestHeader().getURI().toString();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static boolean isExcluded(String uri, FingerprintConfig config) {
        return FingerprintConfig.matchesAny(uri, config.getProbeExcludePatterns());
    }

    private static boolean isInScope(FingerprintConfig config, String uri) {
        if (config.getProbeScopeMode() != ScopeMode.IN_SCOPE) {
            return true;
        }
        try {
            return Model.getSingleton().getSession().isInScope(uri);
        } catch (RuntimeException e) {
            return true;
        }
    }

    private static boolean isLosslessWrite(HttpBody body, String html) {
        try {
            byte[] received = body.getContent();
            String charset = body.getCharset();
            if (charset == null) {
                return Arrays.equals(received, html.getBytes(StandardCharsets.UTF_8));
            }
            Charset cs = Charset.forName(charset);
            byte[] decoded = html.getBytes(cs);
            return Arrays.equals(received, decoded);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean isHtml(HttpHeader header) {
        String contentType = header.getHeader(HttpHeader.CONTENT_TYPE);
        if (contentType == null) {
            return false;
        }
        int semi = contentType.indexOf(';');
        String media = (semi < 0 ? contentType : contentType.substring(0, semi)).trim().toLowerCase(Locale.ROOT);
        return "text/html".equals(media) || "application/xhtml+xml".equals(media);
    }

    /** A frame, an object and an embed element hold a document too. */
    private static boolean isDocumentDestination(String dest) {
        return dest.equalsIgnoreCase("document")
                || dest.equalsIgnoreCase("iframe")
                || dest.equalsIgnoreCase("frame")
                || dest.equalsIgnoreCase("object")
                || dest.equalsIgnoreCase("embed");
    }

    /** Matches the tags that only a full document usually has. */
    private static final Pattern DOCUMENT_TAG =
            Pattern.compile("(?i)<(?:!doctype|html|head|body)[\\s/>]");

    /** Looks for a document tag near the start, after any leading space and comments. */
    private static boolean isFullDocument(String html) {
        int i = html.startsWith("\uFEFF") ? 1 : 0;
        while (i < html.length()) {
            if (Character.isWhitespace(html.charAt(i))) {
                i++;
            } else if (html.startsWith("<!--", i)) {
                int end = html.indexOf("-->", i + 2);
                if (end < 0) {
                    return false;
                }
                i = end + 3;
            } else {
                break;
            }
        }
        String start = html.substring(i, (int) Math.min(html.length(), i + 4096L));
        return DOCUMENT_TAG.matcher(start).find();
    }

    private static boolean isAttachment(HttpHeader header) {
        String disposition = header.getHeader("Content-Disposition");
        return disposition != null && disposition.toLowerCase(Locale.ROOT).contains("attachment");
    }
}
