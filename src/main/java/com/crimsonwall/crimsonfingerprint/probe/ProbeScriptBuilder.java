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

import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.CspMode;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.parosproxy.paros.network.HttpHeader;

/**
 * Builds the per-response probe script and injects it at the top of an HTML document. All string
 * handling lives here so it can be unit tested without a running ZAP.
 */
public final class ProbeScriptBuilder {

    /** Marker attribute placed on the injected script element. */
    public static final String INJECTION_MARKER = "data-crimsonfingerprint";

    /** Reserved same-origin path prefix intercepted by {@link ReportOverrideListener}. */
    public static final String RESERVED_PREFIX = "/__crimsonfingerprint__/";

    /** Report endpoint path. */
    public static final String REPORT_PATH = RESERVED_PREFIX + "report";

    /** Marker query parameter that forces a probe refresh (used by the reserved test page). */
    public static final String RESOURCE_PATH = RESERVED_PREFIX + "probe.js";

    private static final List<String> ENFORCING_CSP_HEADERS =
            List.of(
                    "Content-Security-Policy",
                    "X-Content-Security-Policy",
                    "X-WebKit-CSP",
                    "WebKit-CSP");

    private static final String REPORT_ONLY_CSP = "Content-Security-Policy-Report-Only";

    // RELAX keeps these directives. Only "sandbox" can stop the probe. See sandboxBlocksProbe().
    private static final Set<String> KEPT_DIRECTIVES =
            Set.of("frame-ancestors", "sandbox", "form-action", "base-uri", "object-src",
                    "frame-src", "upgrade-insecure-requests", "block-all-mixed-content");

    private static volatile String template;

    private ProbeScriptBuilder() {}

    /** Loads and caches the bundled probe JavaScript template. */
    public static String template() {
        String t = template;
        if (t == null) {
            synchronized (ProbeScriptBuilder.class) {
                t = template;
                if (t == null) {
                    try (InputStream in =
                            ProbeScriptBuilder.class.getResourceAsStream(
                                    "/com/crimsonwall/crimsonfingerprint/probe.js")) {
                        if (in == null) {
                            throw new IllegalStateException("Bundled probe.js is missing from the add-on");
                        }
                        t = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                    } catch (IOException e) {
                        throw new IllegalStateException("Could not read bundled probe.js", e);
                    }
                    template = t;
                }
            }
        }
        return t;
    }

    /** Builds the personalised probe script content (without script tags). */
    public static String buildScript(FingerprintConfig config, String token) {
        FingerprintConfig safe = config == null ? new FingerprintConfig() : config;
        String js = template();
        js = js.replace("__CF_TOKEN__", jsEscape(token == null ? "" : token));
        js = js.replace("__CF_REPORT_URL__", jsEscape(REPORT_PATH));
        js = js.replace("__CF_SETTLE_MS__", String.valueOf(safe.getProbeSettleMs()));
        js = js.replace("__CF_FOLLOWUP_MS__", String.valueOf(safe.getProbeFollowUpMs()));
        js = js.replace("__CF_CAPTURE_NETWORK__", String.valueOf(safe.isCaptureNetwork()));
        js = js.replace("__CF_CAPTURE_ARTIFACTS__", String.valueOf(safe.isCaptureArtifacts()));
        js = js.replace("__CF_RUN_CHECKS__", String.valueOf(safe.isRunChecks()));
        // Never allow the probe source to terminate its own script element.
        js = js.replace("</", "<\\/");
        return js;
    }

    /** Builds the inline script block with the marker attribute. */
    public static String buildScriptBlock(FingerprintConfig config, String token) {
        return "<script "
                + INJECTION_MARKER
                + "=\"1\">\n"
                + buildScript(config, token)
                + "\n</script>";
    }

    /**
     * Builds a synchronous external script tag pointing at the proxy-intercepted probe resource.
     * Serving the probe from the reserved same-origin endpoint keeps injected HTML small and lets
     * browsers with a permissive same-origin CSP run it even in LEAVE mode.
     */
    public static String buildScriptTag(String token) {
        String safeToken = token == null ? "" : token.replaceAll("[^A-Za-z0-9_-]", "");
        return "<script "
                + INJECTION_MARKER
                + "=\"1\" src=\""
                + RESOURCE_PATH
                + "?t="
                + safeToken
                + "\"></script>";
    }

    /**
     * Injects the script block into HTML at the earliest safe point (after {@code <head>}, else
     * after {@code <html>}, else after the doctype, else at the start). Returns the original string
     * if it already contains the CrimsonFingerprint marker.
     */
    public static String inject(String html, String scriptBlock) {
        if (html == null || scriptBlock == null) {
            return html;
        }
        if (html.contains(INJECTION_MARKER)) {
            return html;
        }
        int index = insertionIndex(html);
        if (index < 0) {
            return scriptBlock + html;
        }
        return html.substring(0, index) + scriptBlock + html.substring(index);
    }

    /** Returns the index after the opening tag where the probe should be inserted, or -1. */
    public static int insertionIndex(String html) {
        int n = html.length();
        int i = 0;
        // Skip UTF-8 BOM
        if (n > 0 && html.charAt(0) == '\uFEFF') {
            i = 1;
        }
        int startFallback = i;
        int afterDoctype = -1;
        int afterHtml = -1;
        while (i < n) {
            int lt = html.indexOf('<', i);
            if (lt < 0) {
                break;
            }
            if (lt + 1 >= n) {
                break;
            }
            char next = html.charAt(lt + 1);
            if (next == '!') {
                if (html.startsWith("<!--", lt)) {
                    int end = html.indexOf("-->", lt + 4);
                    if (end < 0) {
                        break;
                    }
                    i = end + 3;
                    continue;
                }
                int end = findTagEnd(html, lt + 2);
                if (end < 0) {
                    break;
                }
                if (html.regionMatches(true, lt, "<!doctype", 0, 9)) {
                    afterDoctype = end + 1;
                }
                i = end + 1;
                continue;
            }
            if (next == '?') {
                int end = html.indexOf("?>", lt + 2);
                if (end < 0) {
                    break;
                }
                i = end + 2;
                continue;
            }
            if (next == '/') {
                int end = findTagEnd(html, lt + 2);
                if (end < 0) {
                    break;
                }
                i = end + 1;
                continue;
            }
            if (Character.isLetter(next)) {
                int nameEnd = lt + 1;
                while (nameEnd < n
                        && (Character.isLetterOrDigit(html.charAt(nameEnd)) || html.charAt(nameEnd) == '-')) {
                    nameEnd++;
                }
                String name = html.substring(lt + 1, nameEnd).toLowerCase(Locale.ROOT);
                int end = findTagEnd(html, nameEnd);
                if (end < 0) {
                    break;
                }
                if (name.equals("head")) {
                    return end + 1;
                }
                if (name.equals("html")) {
                    afterHtml = end + 1;
                    i = end + 1;
                    continue;
                }
                if (name.equals("body")) {
                    break;
                }
                // Skip content of raw-text elements before head (unusual but valid).
                if (name.equals("script")
                        || name.equals("style")
                        || name.equals("textarea")
                        || name.equals("title")
                        || name.equals("template")
                        || name.equals("noscript")
                        || name.equals("svg")) {
                    String close = "</" + name;
                    int closeIdx = indexOfIgnoreCase(html, close, end + 1);
                    if (closeIdx < 0) {
                        break;
                    }
                    int closeEnd = findTagEnd(html, closeIdx + close.length());
                    if (closeEnd < 0) {
                        break;
                    }
                    i = closeEnd + 1;
                    continue;
                }
                i = end + 1;
                continue;
            }
            i = lt + 1;
        }
        if (afterHtml >= 0) {
            return afterHtml;
        }
        if (afterDoctype >= 0) {
            return afterDoctype;
        }
        return startFallback;
    }

    private static int findTagEnd(String html, int from) {
        char quote = 0;
        for (int i = from; i < html.length(); i++) {
            char c = html.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
            } else if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '>') {
                return i;
            }
        }
        return -1;
    }

    private static int indexOfIgnoreCase(String haystack, String needle, int from) {
        int max = haystack.length() - needle.length();
        for (int i = Math.max(0, from); i <= max; i++) {
            if (haystack.regionMatches(true, i, needle, 0, needle.length())) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Applies the configured CSP mode to response headers. RELAX removes enforcing CSP headers
     * (keeping report-only), STRIP removes all CSP headers, LEAVE changes nothing.
     */
    public static boolean applyCsp(HttpHeader header, CspMode mode) {
        if (header == null || mode == null || mode == CspMode.LEAVE) {
            return false;
        }
        boolean changed = false;
        for (String name : ENFORCING_CSP_HEADERS) {
            List<String> values = header.getHeaderValues(name);
            if (!values.isEmpty()) {
                // Each policy stays separate. A browser enforces all of them.
                Set<String> kept = new LinkedHashSet<>();
                if (mode == CspMode.RELAX) {
                    for (String policy : policies(values)) {
                        String reduced = unrelatedDirectives(policy);
                        if (!reduced.isEmpty()) {
                            kept.add(reduced);
                        }
                    }
                }
                header.setHeader(name, null);
                for (String policy : kept) {
                    header.addHeader(name, policy);
                }
                changed = true;
            }
        }
        if (mode == CspMode.STRIP && !header.getHeaderValues(REPORT_ONLY_CSP).isEmpty()) {
            header.setHeader(REPORT_ONLY_CSP, null);
            changed = true;
        }
        return changed;
    }

    /**
     * Tells if a sandbox directive in a CSP header can stop the probe. The probe needs scripts and
     * the page origin. RELAX does not add these rights, because that weakens the page.
     */
    public static boolean sandboxBlocksProbe(HttpHeader header) {
        if (header == null) {
            return false;
        }
        for (String name : ENFORCING_CSP_HEADERS) {
            for (String policy : policies(header.getHeaderValues(name))) {
                for (String directive : policy.split(";")) {
                    List<String> words =
                            Arrays.asList(directive.trim().toLowerCase(Locale.ROOT).split("\\s+"));
                    if (words.get(0).equals("sandbox")) {
                        if (!words.contains("allow-scripts")
                                || !words.contains("allow-same-origin")) {
                            return true;
                        }
                        // The browser ignores a second sandbox directive in one policy.
                        break;
                    }
                }
            }
        }
        return false;
    }

    /** A comma separates two policies in one header value. */
    private static List<String> policies(List<String> values) {
        List<String> out = new ArrayList<>();
        for (String value : values) {
            out.addAll(Arrays.asList(value.split(",")));
        }
        return out;
    }

    /**
     * Adjusts a CSP policy set in an HTML meta tag, to match the header behaviour.
     *
     * <p>RELAX keeps only the directives that do not block the probe. STRIP removes the meta
     * policy. LEAVE changes nothing. The method edits real meta CSP tags only. It does not change
     * comments, scripts, templates or attribute values. A meta CSP can block the probe report, so
     * the header change alone is not enough.
     *
     * @param html the response body
     * @param mode the configured CSP mode
     * @return the body, with any meta CSP policy adjusted
     */
    public static String relaxMetaCsp(String html, CspMode mode) {
        return relaxMetaCsp(html, mode, () -> {});
    }

    /**
     * Adjusts the meta CSP tags and reports a tag that stays unchanged.
     *
     * @param html the response body
     * @param mode the configured CSP mode
     * @param onUnreadable runs when RELAX keeps a tag because it cannot decode the policy
     * @return the body, with any meta CSP policy adjusted
     */
    static String relaxMetaCsp(String html, CspMode mode, Runnable onUnreadable) {
        if (html == null || mode == null || mode == CspMode.LEAVE) {
            return html;
        }
        return MetaCspRewriter.rewrite(
                html,
                policy -> {
                    // STRIP removes each policy, also a policy that the class cannot read.
                    if (mode == CspMode.STRIP) {
                        return "";
                    }
                    // RELAX keeps an unreadable policy. A wrong split can block the page.
                    if (policy == null) {
                        onUnreadable.run();
                        return null;
                    }
                    return unrelatedDirectives(policy);
                });
    }

    /** Reduces one policy. The browser uses only the first directive of each name. */
    private static String unrelatedDirectives(String policy) {
        Map<String, String> kept = new LinkedHashMap<>();
        for (String directive : policy.split(";")) {
            String trimmed = directive.trim();
            String name = trimmed.split("\\s+", 2)[0].toLowerCase(Locale.ROOT);
            if (KEPT_DIRECTIVES.contains(name)) {
                kept.putIfAbsent(name, trimmed);
            }
        }
        return String.join("; ", kept.values());
    }

    private static String jsEscape(String value) {
        if (value == null) {
            return "";
        }
        return value
                .replace("\\", "\\\\")
                .replace("'", "\\'")
                .replace("\"", "\\\"")
                .replace("\r", "\\r")
                .replace("\n", "\\n")
                .replace("<", "\\x3c")
                .replace(">", "\\x3e");
    }
}
