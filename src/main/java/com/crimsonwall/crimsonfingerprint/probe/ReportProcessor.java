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
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.CheckDef;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore.PendingProbe;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Validates and stores an incoming in-browser probe report, adds server-side checks that compare
 * the probe's JavaScript environment with the HTTP request headers ZAP observed, and raises
 * deduplicated runtime alerts.
 */
public final class ReportProcessor {

    private ReportProcessor() {}

    /** Processes one report for the given pending probe. Returns the updated page record or null. */
    public static FingerprintReport process(
            ExtensionCrimsonFingerprint extension, PendingProbe pending, JSONObject report) {
        if (extension == null || pending == null || report == null) {
            return null;
        }
        String probeToken = report.optString("token", "");
        if (!probeToken.isEmpty() && !probeToken.equals(pending.token)) {
            return null;
        }
        FingerprintCatalog catalog = extension.getCatalog();
        FingerprintConfig config = extension.getConfig();
        // The probe sets this to false when its checks did not finish in time.
        boolean checksComplete = report.optBoolean("checksComplete", true);
        // Defensive copy: bounds text/arrays/counts, strips the token and optionally redacts query values.
        JSONObject safeReport =
                ReportSanitizer.sanitize(report, config == null || config.isRedactQueryValues());
        report = safeReport;
        JSONObject env = report.optJSONObject("environment");
        if (env == null) {
            env = new JSONObject();
        }

        Map<String, CheckFinding> merged = new LinkedHashMap<>();
        for (CheckFinding c : mergedChecks(report, pending, env, catalog)) {
            merged.put(c.getId(), c);
        }

        String pageUrl = pending.pageUrl;
        if (pageUrl == null || pageUrl.isEmpty()) {
            pageUrl = env.optString("page", "");
        }
        if (pageUrl == null || pageUrl.isEmpty()) {
            return null;
        }
        String host = pending.host;
        if (host == null || host.isEmpty()) {
            host = hostOf(pageUrl);
        }
        long now = System.currentTimeMillis();
        // Replace the old checks only with a complete set, one time for each page load.
        boolean replaceChecks = checksComplete && !pending.checksReplaced;
        pending.checksReplaced |= checksComplete;
        extension.getTokenStore().markReported(pending);
        FingerprintReport page =
                extension
                        .getStore()
                        .applyProbeReport(
                                pageUrl,
                                host,
                                now,
                                report,
                                new ArrayList<>(merged.values()),
                                pending.historyId,
                                newCalls(pending, report.optJSONArray("techniques")),
                                catalog,
                                replaceChecks);
        if (page == null) {
            return null;
        }

        if (config != null && config.isRaiseAlerts()) {
            Severity threshold = config.getMinAlertSeverity();
            for (CheckFinding finding : merged.values()) {
                if (!finding.getSeverity().atLeast(threshold)) {
                    continue;
                }
                CheckDef def = catalog == null ? null : catalog.check(finding.getId()).orElse(null);
                extension
                        .getAlertHelper()
                        .raiseRuntimeCheck(pageUrl, host, pending.historyId, finding, def, catalog);
            }
            if (Severity.LOW.atLeast(threshold)) {
                extension
                        .getAlertHelper()
                        .raiseRuntimeTechniques(
                                pageUrl,
                                host,
                                pending.historyId,
                                alertableTechniques(report.optJSONArray("techniques"), catalog),
                                catalog);
            }
        }
        return page;
    }

    /**
     * The probe reports running totals. Returns a copy that holds only the calls since the last
     * report of the same page load.
     */
    static JSONArray newCalls(PendingProbe pending, JSONArray techniques) {
        JSONArray out = new JSONArray();
        if (techniques == null) {
            return out;
        }
        synchronized (pending.lastCounts) {
            for (int i = 0; i < techniques.length(); i++) {
                JSONObject t = techniques.optJSONObject(i);
                if (t == null) {
                    continue;
                }
                String id = t.optString("id", "");
                long total = Math.max(0, t.optLong("count", 1));
                Long last = pending.lastCounts.put(id, total);
                JSONObject copy = new JSONObject();
                copy.put("id", id);
                copy.put("count", Math.max(0, total - (last == null ? 0 : last)));
                copy.put("sources", t.optJSONArray("sources"));
                out.put(copy);
            }
        }
        return out;
    }

    /**
     * Merges trusted probe checks (catalog-whitelisted) with server-observed header checks. Server
     * checks always override any check with the same id supplied by the page.
     */
    static List<CheckFinding> mergedChecks(
            JSONObject report,
            PendingProbe pending,
            JSONObject env,
            FingerprintCatalog catalog) {
        Map<String, CheckFinding> merged = new LinkedHashMap<>();
        for (CheckFinding c : probeChecks(report, catalog)) {
            merged.put(c.getId(), c);
        }
        for (CheckFinding c : serverHeaderChecks(pending, env, catalog)) {
            merged.put(c.getId(), c);
        }
        return new ArrayList<>(merged.values());
    }

    /**
     * Filters runtime techniques down to high-signal ones (catalog {@code runtimeAlert=true}) so
     * ubiquitous date/storage/screen/navigator reads do not raise a runtime alert by themselves.
     */
    static JSONArray alertableTechniques(JSONArray techniques, FingerprintCatalog catalog) {
        JSONArray out = new JSONArray();
        if (techniques == null) {
            return out;
        }
        for (int i = 0; i < techniques.length(); i++) {
            JSONObject t = techniques.optJSONObject(i);
            if (t == null) {
                continue;
            }
            String id = t.optString("id", "");
            boolean alert =
                    catalog == null
                            || catalog.technique(id).map(x -> x.isRuntimeAlert()).orElse(false);
            if (alert && !id.isEmpty()) {
                out.put(t);
            }
        }
        return out;
    }

    /** Extracts probe-reported checks and enriches them with catalog metadata. */
    public static List<CheckFinding> probeChecks(JSONObject report, FingerprintCatalog catalog) {
        Map<String, CheckFinding> out = new LinkedHashMap<>();
        JSONArray arr = report == null ? null : report.optJSONArray("checks");
        if (arr == null) {
            return new ArrayList<>();
        }
        for (int i = 0; i < arr.length(); i++) {
            JSONObject c = arr.optJSONObject(i);
            if (c == null) {
                continue;
            }
            String id = ReportSanitizer.truncate(c.optString("id", "").trim(), 80);
            if (id.isEmpty()) {
                continue;
            }
            CheckDef def = catalog == null ? null : catalog.check(id).orElse(null);
            if (catalog != null && def == null) {
                // Ignore check ids that are not part of the trusted catalog.
                continue;
            }
            String name = def != null ? def.getName() : id;
            String category = def != null ? def.getCategory() : "";
            Severity severity = def != null ? def.getSeverity() : Severity.MEDIUM;
            String detail =
                    ReportSanitizer.truncate(
                            c.optString("detail", ""), ReportSanitizer.MAX_CHECK_DETAIL);
            String evidence =
                    ReportSanitizer.truncate(
                            c.optString("evidence", detail), ReportSanitizer.MAX_CHECK_EVIDENCE);
            out.put(
                    id,
                    new CheckFinding(id, name, category, severity, detail, evidence, "probe"));
        }
        return new ArrayList<>(out.values());
    }

    /** Compares HTTP request headers captured by ZAP with the probe's JavaScript environment. */
    public static List<CheckFinding> serverHeaderChecks(
            PendingProbe pending, JSONObject env, FingerprintCatalog catalog) {
        List<CheckFinding> out = new ArrayList<>();
        if (pending == null || env == null) {
            return out;
        }
        String jsUa = env.optString("userAgent", "").trim();
        String hdrUa = pending.userAgent == null ? "" : pending.userAgent.trim();
        if (!jsUa.isEmpty() && !hdrUa.isEmpty() && !jsUa.equals(hdrUa)) {
            out.add(
                    finding(
                            catalog,
                            "header_ua_mismatch",
                            "HTTP User-Agent differs from navigator.userAgent",
                            "header=" + truncate(hdrUa, 120) + " js=" + truncate(jsUa, 120),
                            hdrUa));
        }
        String hdrPlatform = stripQuotes(pending.secChUaPlatform);
        String jsPlatform = deriveJsPlatform(env);
        if (!hdrPlatform.isEmpty() && !jsPlatform.isEmpty() && !hdrPlatform.equalsIgnoreCase(jsPlatform)) {
            out.add(
                    finding(
                            catalog,
                            "header_platform_mismatch",
                            "Sec-CH-UA-Platform header differs from JavaScript platform",
                            "header=" + hdrPlatform + " js=" + jsPlatform,
                            hdrPlatform));
        }
        String hdrLang = primaryLanguageTag(pending.acceptLanguage);
        String jsLang = primaryJsLanguage(env);
        if (!hdrLang.isEmpty() && !jsLang.isEmpty() && !"*".equals(hdrLang) && !hdrLang.equalsIgnoreCase(jsLang)) {
            out.add(
                    finding(
                            catalog,
                            "header_language_mismatch",
                            "Accept-Language header differs from navigator.languages",
                            "header=" + hdrLang + " js=" + jsLang,
                            hdrLang));
        }
        String hdrMobile = stripQuotes(pending.secChUaMobile);
        if (hdrMobile.equals("?1") || hdrMobile.equals("?0")) {
            boolean hdrIsMobile = hdrMobile.equals("?1");
            JSONObject uad = env.optJSONObject("uaData");
            boolean jsIsMobile;
            if (uad != null && uad.has("mobile") && !uad.isNull("mobile")) {
                jsIsMobile = uad.optBoolean("mobile", false);
            } else {
                String ua = env.optString("userAgent", "");
                jsIsMobile = ua.contains("Mobile") || ua.contains("Android");
            }
            if (hdrIsMobile != jsIsMobile) {
                out.add(
                        finding(
                                catalog,
                                "header_mobile_mismatch",
                                "Sec-CH-UA-Mobile contradicts the User-Agent/UA-CH mobile flag",
                                "header=" + hdrMobile + " js=" + jsIsMobile,
                                hdrMobile));
            }
        }
        return out;
    }

    private static CheckFinding finding(
            FingerprintCatalog catalog, String id, String fallbackName, String detail, String evidence) {
        CheckDef def = catalog == null ? null : catalog.check(id).orElse(null);
        return new CheckFinding(
                id,
                def != null ? def.getName() : fallbackName,
                def != null ? def.getCategory() : "REQUEST_INCONSISTENCY",
                def != null ? def.getSeverity() : Severity.MEDIUM,
                detail,
                evidence,
                "headers");
    }

    static String deriveJsPlatform(JSONObject env) {
        JSONObject uad = env.optJSONObject("uaData");
        if (uad != null) {
            String p = uad.optString("platform", "");
            if (!p.isEmpty()) {
                return p;
            }
        }
        String platform = env.optString("platform", "");
        String ua = env.optString("userAgent", "");
        if (platform.contains("Win") || ua.contains("Windows")) {
            return "Windows";
        }
        if (platform.contains("Mac") || ua.contains("Mac OS X") || ua.contains("Macintosh")) {
            return "macOS";
        }
        if (ua.contains("Android")) {
            return "Android";
        }
        if (ua.contains("CrOS")) {
            return "Chrome OS";
        }
        if (platform.contains("Linux") || ua.contains("Linux")) {
            return "Linux";
        }
        if (ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod")) {
            return "iOS";
        }
        return "";
    }

    static String primaryLanguageTag(String acceptLanguage) {
        if (acceptLanguage == null || acceptLanguage.isBlank()) {
            return "";
        }
        String first = acceptLanguage.split(",")[0];
        int semi = first.indexOf(';');
        if (semi >= 0) {
            first = first.substring(0, semi);
        }
        return first.trim();
    }

    static String primaryJsLanguage(JSONObject env) {
        JSONArray langs = env.optJSONArray("languages");
        if (langs != null && langs.length() > 0) {
            String first = langs.optString(0, "");
            if (!first.isEmpty()) {
                return first;
            }
        }
        return env.optString("language", "");
    }

    private static String stripQuotes(String value) {
        if (value == null) {
            return "";
        }
        String v = value.trim();
        if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"")) {
            v = v.substring(1, v.length() - 1);
        }
        return v.trim();
    }

    private static String hostOf(String url) {
        try {
            String host = URI.create(url).getHost();
            return host == null ? "" : host.toLowerCase(Locale.ROOT);
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
