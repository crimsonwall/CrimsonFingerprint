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
package com.crimsonwall.crimsonfingerprint.catalog;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.CompiledPattern;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.TechniqueDef;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.VendorDef;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpHeaderField;

/**
 * Matches responses (body, cookies and headers) against the fingerprinting catalog. Pure and
 * deterministic so it is cheap enough for proxy-speed passive scanning and easy to unit test.
 */
public final class PassiveAnalyzer {

    private static final int MAX_EVIDENCE = 180;

    /** Soft budget for scanning one body; keeps passive scanning responsive on huge bundles. */
    private static final long SCAN_BUDGET_NANOS = 150_000_000L;

    /** High-entropy Client Hints worth a finding when a site explicitly requests them. */
    public static final List<String> HIGH_ENTROPY_HINTS =
            List.of(
                    "sec-ch-ua-model",
                    "sec-ch-ua-platform-version",
                    "sec-ch-ua-architecture",
                    "sec-ch-ua-arch",
                    "sec-ch-ua-bitness",
                    "sec-ch-ua-full-version",
                    "sec-ch-ua-full-version-list",
                    "sec-ch-ua-wow64",
                    "sec-ch-ua-form-factors",
                    "sec-ch-device-memory",
                    "sec-ch-dpr",
                    "sec-ch-width",
                    "sec-ch-viewport-width");

    /** One vendor recognised in a response. */
    public static final class VendorHit {
        public final VendorDef vendor;
        public final List<String> evidence = new ArrayList<>();
        public final Set<String> kinds = new LinkedHashSet<>();

        VendorHit(VendorDef vendor) {
            this.vendor = vendor;
        }
    }

    /** One fingerprinting technique recognised in a response. */
    public static final class TechniqueHit {
        public final TechniqueDef technique;
        public int matchCount;
        public String evidence = "";

        TechniqueHit(TechniqueDef technique) {
            this.technique = technique;
        }
    }

    /** All passive findings for a single HTTP message. */
    public static final class PassiveScanResult {
        public final List<VendorHit> vendors = new ArrayList<>();
        public final List<TechniqueHit> techniques = new ArrayList<>();
        public final List<String> highEntropyHints = new ArrayList<>();

        public boolean hasBodyHits() {
            return !vendors.isEmpty() || !techniques.isEmpty();
        }
    }

    private PassiveAnalyzer() {}

    /** Runs the full analysis over a response body, response headers and request headers. */
    public static PassiveScanResult analyzeResponse(
            FingerprintCatalog catalog,
            String body,
            HttpHeader responseHeader,
            HttpHeader requestHeader) {
        PassiveScanResult result = new PassiveScanResult();
        if (catalog == null) {
            return result;
        }
        if (body != null && !body.isEmpty()) {
            analyzeBody(catalog, body, result);
        }
        if (responseHeader != null) {
            scanHeaders(catalog, responseHeader, "response header", result);
            scanCookieNames(catalog, cookieNames(responseHeader.getHeaderValues("Set-Cookie"), true), "response cookie", result);
            collectClientHints(responseHeader, result.highEntropyHints);
        }
        if (requestHeader != null) {
            scanHeaders(catalog, requestHeader, "request header", result);
            scanCookieNames(catalog, cookieNames(requestHeader.getHeaderValues("Cookie"), false), "request cookie", result);
        }
        return result;
    }

    /** Analyses a body alone (useful for script/asset responses and tests). */
    public static PassiveScanResult analyzeBody(FingerprintCatalog catalog, String body) {
        PassiveScanResult result = new PassiveScanResult();
        if (catalog != null && body != null && !body.isEmpty()) {
            analyzeBody(catalog, body, result);
        }
        return result;
    }

    private static void analyzeBody(
            FingerprintCatalog catalog, String body, PassiveScanResult result) {
        // Start the clock first, so that all work counts against the budget.
        long deadline = System.nanoTime() + SCAN_BUDGET_NANOS;
        String scanBody = maskVisibleHtmlText(body);
        String lower = scanBody.toLowerCase(Locale.ROOT);
        // One pattern can be slow. This view stops it inside the matcher.
        CharSequence bounded = new DeadlineText(scanBody, deadline);
        Map<String, VendorHit> vendorHits = new LinkedHashMap<>();
        try {
            for (VendorDef vendor : catalog.getVendors()) {
                if (System.nanoTime() > deadline) {
                    break;
                }
                for (CompiledPattern cp : vendor.getCompiledPatterns()) {
                    if (!cp.mayMatch(lower)) {
                        continue;
                    }
                    Matcher m = cp.getPattern().matcher(bounded);
                    if (m.find()) {
                        VendorHit hit = vendorHits.get(vendor.getId());
                        if (hit == null) {
                            hit = new VendorHit(vendor);
                            vendorHits.put(vendor.getId(), hit);
                        }
                        if (hit.kinds.size() < 6) {
                            hit.kinds.add("page/script content");
                        }
                        if (hit.evidence.size() < 3) {
                            hit.evidence.add(snippet(scanBody, m.start(), m.end()));
                        }
                        break;
                    }
                }
            }
        } catch (BudgetExceededException e) {
            // Keep the hits that were found in time.
        }
        result.vendors.addAll(vendorHits.values());

        Map<String, TechniqueHit> techHits = new LinkedHashMap<>();
        try {
            for (TechniqueDef technique : catalog.getTechniques()) {
                if (System.nanoTime() > deadline) {
                    break;
                }
                for (CompiledPattern cp : technique.getCompiledPatterns()) {
                    if (!cp.mayMatch(lower)) {
                        continue;
                    }
                    Matcher m = cp.getPattern().matcher(bounded);
                    while (m.find()) {
                        TechniqueHit hit = techHits.get(technique.getId());
                        if (hit == null) {
                            hit = new TechniqueHit(technique);
                            hit.evidence = snippet(scanBody, m.start(), m.end());
                            techHits.put(technique.getId(), hit);
                        }
                        hit.matchCount++;
                        if (hit.matchCount > 10000) {
                            break;
                        }
                    }
                }
            }
        } catch (BudgetExceededException e) {
            // Keep the hits that were found in time.
        }
        result.techniques.addAll(techHits.values());
    }

    /** Signals that the time budget for one body is used up. */
    private static final class BudgetExceededException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        BudgetExceededException() {
            super(null, null, false, false);
        }
    }

    /** A text view that stops a matcher when the time budget ends. */
    private static final class DeadlineText implements CharSequence {
        private final String text;
        private final long deadline;
        private int reads;

        DeadlineText(String text, long deadline) {
            this.text = text;
            this.deadline = deadline;
        }

        @Override
        public char charAt(int index) {
            if ((++reads & 0x3FF) == 0 && System.nanoTime() > deadline) {
                throw new BudgetExceededException();
            }
            return text.charAt(index);
        }

        @Override
        public int length() {
            return text.length();
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return text.substring(start, end);
        }

        @Override
        public String toString() {
            return text;
        }
    }

    /**
     * Masks visible HTML text nodes while keeping tags, attributes and script/style content, so
     * vendor names mentioned in prose/comments (eg. a privacy article about DataDome) do not produce
     * false positives. The output has the same length as the input so evidence offsets stay valid.
     * It reads each character a fixed number of times, so a hostile page cannot stall it.
     */
    static String maskVisibleHtmlText(String body) {
        if (body == null || body.isEmpty()) {
            return body;
        }
        String lower = body.toLowerCase(Locale.ROOT);
        if (!lower.contains("<html")
                && !lower.contains("<!doctype")
                && !lower.contains("<body")
                && !lower.contains("<head")) {
            return body;
        }
        char[] out = body.toCharArray();
        int n = out.length;
        // Remember a failed search, so that it does not run again.
        boolean noTagEnd = false;
        boolean noScriptClose = false;
        boolean noStyleClose = false;
        int i = 0;
        while (i < n) {
            if (out[i] != '<') {
                if (!Character.isWhitespace(out[i])) {
                    out[i] = ' ';
                }
                i++;
                continue;
            }
            int gt = noTagEnd ? -1 : body.indexOf('>', i);
            if (gt < 0) {
                noTagEnd = true;
                i++;
                continue;
            }
            int end = gt + 1;
            if (!noScriptClose && opensElement(body, i, "script")) {
                int close = indexOfIgnoreCase(body, "</script>", gt + 1);
                noScriptClose = close < 0;
                end = close < 0 ? end : close + "</script>".length();
            } else if (!noStyleClose && opensElement(body, i, "style")) {
                int close = indexOfIgnoreCase(body, "</style>", gt + 1);
                noStyleClose = close < 0;
                end = close < 0 ? end : close + "</style>".length();
            }
            i = end;
        }
        return new String(out);
    }

    private static boolean opensElement(String body, int lt, String name) {
        int after = lt + 1 + name.length();
        return body.regionMatches(true, lt + 1, name, 0, name.length())
                && after < body.length()
                && !Character.isLetterOrDigit(body.charAt(after));
    }

    private static int indexOfIgnoreCase(String text, String needle, int from) {
        for (int i = text.indexOf('<', from); i >= 0; i = text.indexOf('<', i + 1)) {
            if (text.regionMatches(true, i, needle, 0, needle.length())) {
                return i;
            }
        }
        return -1;
    }

    private static void scanHeaders(
            FingerprintCatalog catalog, HttpHeader header, String kind, PassiveScanResult result) {
        List<HttpHeaderField> fields;
        try {
            fields = header.getHeaders();
        } catch (RuntimeException e) {
            return;
        }
        if (fields == null || fields.isEmpty()) {
            return;
        }
        for (VendorDef vendor : catalog.getVendors()) {
            for (CompiledPattern cp : vendor.getCompiledHeaderPatterns()) {
                for (HttpHeaderField field : fields) {
                    String name = field.getName() == null ? "" : field.getName();
                    String value = field.getValue() == null ? "" : field.getValue();
                    String combined = name + ": " + value;
                    String lower = combined.toLowerCase(Locale.ROOT);
                    if (!cp.mayMatch(lower)) {
                        continue;
                    }
                    if (cp.getPattern().matcher(name).find()
                            || (!value.isEmpty() && cp.getPattern().matcher(combined).find())) {
                        addVendorHit(result, vendor, kind, name + ": " + truncate(value, 100));
                        break;
                    }
                }
            }
        }
    }

    private static void scanCookieNames(
            FingerprintCatalog catalog, List<String> names, String kind, PassiveScanResult result) {
        if (names.isEmpty()) {
            return;
        }
        for (VendorDef vendor : catalog.getVendors()) {
            for (CompiledPattern cp : vendor.getCompiledCookiePatterns()) {
                for (String name : names) {
                    if (!cp.mayMatch(name.toLowerCase(Locale.ROOT))) {
                        continue;
                    }
                    if (cp.getPattern().matcher(name).find()) {
                        addVendorHit(result, vendor, kind, name);
                        break;
                    }
                }
            }
        }
    }

    private static void addVendorHit(
            PassiveScanResult result, VendorDef vendor, String kind, String evidence) {
        VendorHit hit = null;
        for (VendorHit existing : result.vendors) {
            if (existing.vendor.getId().equals(vendor.getId())) {
                hit = existing;
                break;
            }
        }
        if (hit == null) {
            hit = new VendorHit(vendor);
            result.vendors.add(hit);
        }
        if (hit.kinds.size() < 6) {
            hit.kinds.add(kind);
        }
        if (hit.evidence.size() < 4 && !hit.evidence.contains(evidence)) {
            hit.evidence.add(truncate(evidence, MAX_EVIDENCE));
        }
    }

    /** Extracts cookie names from Set-Cookie or Cookie header values. */
    public static List<String> cookieNames(List<String> headerValues) {
        return cookieNames(headerValues, false);
    }

    /**
     * Extracts cookie names. For {@code setCookie} only the first name=value pair of each header is
     * parsed (attributes after ';' are ignored); for request Cookie headers every ';'-separated
     * pair is parsed so cookies legitimately named path/domain/secure are not dropped.
     */
    public static List<String> cookieNames(List<String> headerValues, boolean setCookie) {
        List<String> names = new ArrayList<>();
        if (headerValues == null) {
            return names;
        }
        for (String value : headerValues) {
            if (value == null) {
                continue;
            }
            String first = setCookie ? value.split(";", 2)[0] : value;
            for (String part : first.split(";")) {
                String pair = part.trim();
                if (pair.isEmpty()) {
                    continue;
                }
                int eq = pair.indexOf('=');
                String name = (eq < 0 ? pair : pair.substring(0, eq)).trim();
                if (!name.isEmpty() && name.length() <= 128 && names.size() < 100) {
                    names.add(name);
                }
            }
        }
        return names;
    }

    private static void collectClientHints(HttpHeader header, List<String> out) {
        for (String name : List.of("Accept-CH", "Critical-CH")) {
            List<String> values;
            try {
                values = header.getHeaderValues(name);
            } catch (RuntimeException e) {
                continue;
            }
            if (values == null) {
                continue;
            }
            for (String value : values) {
                if (value == null) {
                    continue;
                }
                for (String token : value.split(",")) {
                    String hint = token.trim().toLowerCase(Locale.ROOT);
                    if (HIGH_ENTROPY_HINTS.contains(hint) && !out.contains(hint)) {
                        out.add(hint);
                    }
                }
            }
        }
    }

    private static String snippet(String body, int start, int end) {
        int from = Math.max(0, start - 60);
        int to = Math.min(body.length(), end + 60);
        String s = body.substring(from, to).replaceAll("\\s+", " ").trim();
        return truncate(s, MAX_EVIDENCE);
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
