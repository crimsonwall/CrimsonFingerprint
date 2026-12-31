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
package com.crimsonwall.crimsonfingerprint.report;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.model.HostRecord;
import com.crimsonwall.crimsonfingerprint.store.FingerprintStore;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;

/** Versioned JSON and report-ready Markdown export for CrimsonFingerprint observations. */
public final class ReportExporter {

    public static final int SCHEMA_VERSION = 1;
    public static final String PLUGIN_NAME = "CrimsonFingerprint";
    public static final String PLUGIN_VERSION = "0.4.0";

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private ReportExporter() {}

    public static String toJson(FingerprintStore store, FingerprintCatalog catalog, FingerprintConfig config) {
        JSONObject root = new JSONObject();
        root.put("schemaVersion", SCHEMA_VERSION);
        root.put("plugin", PLUGIN_NAME);
        root.put("pluginVersion", PLUGIN_VERSION);
        root.put("exportedAt", Instant.now().toString());
        if (config != null) {
            JSONObject cfg = new JSONObject();
            cfg.put("passiveEnabled", config.isPassiveEnabled());
            cfg.put("probeEnabled", config.isProbeEnabled());
            cfg.put("probeScopeMode", config.getProbeScopeMode().name());
            cfg.put("cspMode", config.getCspMode().name());
            cfg.put("captureNetwork", config.isCaptureNetwork());
            cfg.put("captureArtifacts", config.isCaptureArtifacts());
            cfg.put("runChecks", config.isRunChecks());
            cfg.put("raiseAlerts", config.isRaiseAlerts());
            cfg.put("minAlertSeverity", config.getMinAlertSeverity().name());
            cfg.put("redactQueryValues", config.isRedactQueryValues());
            root.put("config", cfg);
        }
        JSONArray pages = new JSONArray();
        if (store != null) {
            for (FingerprintReport r : store.allPages()) {
                pages.put(r.toJson());
            }
        }
        root.put("pages", pages);
        JSONArray hosts = new JSONArray();
        if (store != null) {
            for (HostRecord h : store.allHosts()) {
                hosts.put(h.toJson());
            }
        }
        root.put("hosts", hosts);
        return root.toString(2);
    }

    public static String toMarkdown(FingerprintStore store, FingerprintCatalog catalog) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Crimson Fingerprint Report\n\n");
        sb.append("Generated: ").append(Instant.now().toString()).append("\n\n");
        List<FingerprintReport> pages = store == null ? List.of() : store.allPages();
        List<HostRecord> hosts = store == null ? List.of() : store.allHosts();
        sb.append("- Pages with runtime reports: ").append(pages.size()).append('\n');
        sb.append("- Hosts with detected technologies: ").append(hosts.size()).append('\n');
        int[] bySeverity = new int[4];
        for (FingerprintReport page : pages) {
            for (CheckFinding c : page.getChecks()) {
                bySeverity[c.getSeverity().ordinal()]++;
            }
        }
        sb.append("- Integrity findings: HIGH=")
                .append(bySeverity[3])
                .append(", MEDIUM=")
                .append(bySeverity[2])
                .append(", LOW=")
                .append(bySeverity[1])
                .append(", INFO=")
                .append(bySeverity[0])
                .append('\n');
        long baselines = pages.stream().filter(FingerprintReport::hasBaseline).count();
        sb.append("- Pages with baseline set: ").append(baselines).append("\n\n");

        if (!hosts.isEmpty()) {
            sb.append("## Detected Technologies\n\n");
            sb.append("| Host | Technology | Category | Techniques | Evidence | Last seen |\n");
            sb.append("| --- | --- | --- | --- | --- | --- |\n");
            for (HostRecord host : hosts) {
                for (HostRecord.VendorRecord v : host.getVendors().values()) {
                    sb.append("| ")
                            .append(cell(host.getHost()))
                            .append(" | ")
                            .append(cell(v.name))
                            .append(" | ")
                            .append(cell(v.category))
                            .append(" | ")
                            .append(cell(String.join(", ", v.techniques)))
                            .append(" | ")
                            .append(cell(String.join(" | ", v.evidence)))
                            .append(" | ")
                            .append(fmt(v.lastSeen))
                            .append(" |\n");
                }
            }
            sb.append("\n## Fingerprinting Techniques Observed\n\n");
            sb.append("| Host | Technique | Sources | Observations | Evidence |\n");
            sb.append("| --- | --- | --- | --- | --- |\n");
            for (HostRecord host : hosts) {
                for (HostRecord.TechniqueRecord t : host.getTechniques().values()) {
                    sb.append("| ")
                            .append(cell(host.getHost()))
                            .append(" | ")
                            .append(cell(t.name))
                            .append(" | ")
                            .append(cell(String.join(", ", t.sources)))
                            .append(" | ")
                            .append(t.count)
                            .append(" | ")
                            .append(cell(t.evidence))
                            .append(" |\n");
                }
            }
            sb.append('\n');
        }

        if (!pages.isEmpty()) {
            sb.append("## Runtime Page Reports\n\n");
            for (FingerprintReport page : pages) {
                appendPage(sb, page, catalog);
            }
        }
        if (hosts.isEmpty() && pages.isEmpty()) {
            sb.append("_No fingerprinting activity has been observed yet._\n");
        }
        return sb.toString();
    }

    private static void appendPage(StringBuilder sb, FingerprintReport page, FingerprintCatalog catalog) {
        sb.append("### ").append(md(page.getPageUrl())).append("\n\n");
        sb.append("- Host: ").append(md(page.getHost())).append('\n');
        sb.append("- First seen: ").append(fmt(page.getFirstSeen())).append('\n');
        sb.append("- Last seen: ").append(fmt(page.getLastSeen())).append('\n');
        sb.append("- Reports merged: ").append(page.getReportCount()).append('\n');
        JSONObject env = page.getEnvironment();
        sb.append("- User agent: ").append(code(truncate(env.optString("userAgent", ""), 220))).append('\n');
        sb.append("- Platform: ")
                .append(code(env.optString("platform", "")))
                .append(" / claimed: ")
                .append(code(env.optString("claimedPlatform", "")))
                .append('\n');
        sb.append("- History snapshots: ").append(page.getHistory().size()).append('\n');
        sb.append("\n**Environment**\n\n");
        sb.append("| Field | Value |\n| --- | --- |\n");
        String[][] envRows = {
            {"userAgent", env.optString("userAgent", "")},
            {"vendor", env.optString("vendor", "")},
            {"languages", joinStrings(env.optJSONArray("languages"))},
            {"timezone", env.optString("timezone", "") + " / " + env.optString("locale", "")},
            {"hardwareConcurrency", env.optString("hardwareConcurrency", "")},
            {"deviceMemory", env.optString("deviceMemory", "")},
            {"maxTouchPoints", env.optString("maxTouchPoints", "")},
            {"screen", env.optJSONObject("screen") == null ? "" : env.optJSONObject("screen").toString()},
            {"window", env.optJSONObject("window") == null ? "" : env.optJSONObject("window").toString()},
            {"webgl", env.optJSONObject("webgl") == null ? "" : env.optJSONObject("webgl").toString()},
            {"webgpu", env.optJSONObject("webgpu") == null ? "" : env.optJSONObject("webgpu").toString()},
            {"detectedFonts", env.optJSONObject("detectedFonts") == null ? "" : env.optJSONObject("detectedFonts").toString()},
            {"canvasFingerprint", env.optString("canvasFingerprint", "")},
            {"audioFingerprint", env.optString("audioFingerprint", "")}
        };
        for (String[] row : envRows) {
            sb.append("| ").append(row[0]).append(" | ").append(cell(truncate(row[1], 300))).append(" |\n");
        }
        sb.append('\n');

        JSONArray techniques = page.getTechniques();
        if (techniques.length() > 0) {
            sb.append("\n**Fingerprinting APIs executed at runtime**\n\n");
            for (int i = 0; i < techniques.length(); i++) {
                JSONObject t = techniques.optJSONObject(i);
                if (t == null) {
                    continue;
                }
                String id = t.optString("id", "");
                String name = catalog == null ? id : catalog.technique(id).map(x -> x.getName()).orElse(id);
                sb.append("- ").append(md(name)).append(" (").append(code(id)).append("), calls: ").append(t.optInt("count", 1));
                JSONArray sources = t.optJSONArray("sources");
                if (sources != null && sources.length() > 0) {
                    sb.append(", sources: ").append(code(sources.optString(0, "")));
                }
                sb.append('\n');
            }
        }

        List<CheckFinding> checks = page.getChecksSorted();
        if (!checks.isEmpty()) {
            sb.append("\n**Integrity / consistency findings**\n\n");
            sb.append("| Severity | Check | Detail |\n");
            sb.append("| --- | --- | --- |\n");
            for (CheckFinding c : checks) {
                sb.append("| ")
                        .append(c.getSeverity().name())
                        .append(" | ")
                        .append(cell(c.getName()))
                        .append(" | ")
                        .append(cell(c.getDetail()))
                        .append(" |\n");
            }
        }

        JSONObject artifacts = page.getArtifacts();
        sb.append("\n**Changes observed on the page**\n\n");
        JSONArray cookiesSet = artifacts.optJSONArray("cookiesSet");
        sb.append("- Cookies set by script: ")
                .append(cookiesSet == null || cookiesSet.length() == 0 ? "none" : md(joinStrings(cookiesSet)))
                .append('\n');
        JSONArray storageSet = artifacts.optJSONArray("storageSet");
        sb.append("- Storage keys written: ")
                .append(storageSet == null || storageSet.length() == 0 ? "none" : md(joinStrings(storageSet)))
                .append('\n');
        JSONArray dom = artifacts.optJSONArray("dom");
        if (dom != null && dom.length() > 0) {
            sb.append("- DOM elements added: ").append(dom.length()).append(" (first ")
                    .append(Math.min(8, dom.length()))
                    .append(")\n");
            for (int i = 0; i < dom.length() && i < 8; i++) {
                JSONObject d = dom.optJSONObject(i);
                if (d != null) {
                    sb.append("  - ").append(code(d.optString("tag", "")))
                            .append(d.optBoolean("hidden", false) ? " (hidden)" : "")
                            .append(" ").append(code(truncate(d.optString("info", ""), 140)))
                            .append('\n');
                }
            }
        }
        JSONArray requests = artifacts.optJSONArray("requests");
        if (requests != null && requests.length() > 0) {
            sb.append("\n**Outbound requests observed after probe installation**\n\n");
            sb.append("| Method | URL | Transport | Size | Fields / terms |\n");
            sb.append("| --- | --- | --- | --- | --- |\n");
            for (int i = 0; i < requests.length() && i < 40; i++) {
                JSONObject r = requests.optJSONObject(i);
                if (r == null) {
                    continue;
                }
                String fields = joinStrings(r.optJSONArray("params"));
                String terms = joinStrings(r.optJSONArray("terms"));
                String combined = fields.isEmpty() ? terms : terms.isEmpty() ? fields : fields + "; " + terms;
                sb.append("| ")
                        .append(cell(r.optString("method", "")))
                        .append(" | ")
                        .append(cell(r.optString("url", "")))
                        .append(" | ")
                        .append(cell(r.optString("transport", "")))
                        .append(" | ")
                        .append(r.optLong("bytes", 0))
                        .append(" | ")
                        .append(cell(combined))
                        .append(" |\n");
            }
        }

        if (page.hasBaseline()) {
            JSONObject diff = page.diff();
            sb.append("\n**Baseline diff**\n\n");
            appendDiff(sb, diff);
        }
        sb.append('\n');
    }

    private static void appendDiff(StringBuilder sb, JSONObject diff) {
        sb.append("- Changes detected: ").append(diff.optBoolean("hasChanges", false)).append('\n');
        appendDiffList(sb, "Checks added", diff.optJSONArray("addedChecks"));
        appendDiffList(sb, "Checks removed", diff.optJSONArray("removedChecks"));
        JSONArray changed = diff.optJSONArray("changedChecks");
        sb.append("- Checks changed: ").append(changed == null ? 0 : changed.length()).append('\n');
        if (changed != null) {
            for (int i = 0; i < changed.length(); i++) {
                JSONObject c = changed.optJSONObject(i);
                if (c != null) {
                    sb.append("  - ").append(md(c.optString("id", ""))).append('\n');
                }
            }
        }
        appendDiffList(sb, "Techniques added", diff.optJSONArray("addedTechniques"));
        appendDiffList(sb, "Techniques removed", diff.optJSONArray("removedTechniques"));
        appendDiffList(sb, "Requests added", diff.optJSONArray("addedRequests"));
        appendDiffList(sb, "Requests removed", diff.optJSONArray("removedRequests"));
        appendDiffList(sb, "Cookies added", diff.optJSONArray("addedCookies"));
        appendDiffList(sb, "Cookies removed", diff.optJSONArray("removedCookies"));
        appendDiffList(sb, "Storage keys added", diff.optJSONArray("addedStorage"));
        appendDiffList(sb, "Storage keys removed", diff.optJSONArray("removedStorage"));
        JSONObject env = diff.optJSONObject("environmentChanges");
        if (env != null && env.length() > 0) {
            sb.append("- Environment changes:\n");
            for (String k : env.keySet()) {
                JSONObject ch = env.optJSONObject(k);
                if (ch != null) {
                    sb.append("  - ")
                            .append(md(k))
                            .append(": ")
                            .append(cell(String.valueOf(ch.opt("baseline"))))
                            .append(" -> ")
                            .append(cell(String.valueOf(ch.opt("current"))))
                            .append('\n');
                }
            }
        }
    }

    private static void appendDiffList(StringBuilder sb, String label, JSONArray arr) {
        sb.append("- ").append(label).append(": ").append(arr == null ? 0 : arr.length()).append('\n');
        if (arr != null) {
            for (int i = 0; i < arr.length() && i < 30; i++) {
                Object v = arr.opt(i);
                if (v instanceof JSONObject) {
                    sb.append("  - ").append(md(((JSONObject) v).optString("id", v.toString()))).append('\n');
                } else {
                    sb.append("  - ").append(cell(String.valueOf(v))).append('\n');
                }
            }
        }
    }

    private static String joinStrings(JSONArray arr) {
        if (arr == null || arr.length() == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < arr.length() && i < 20; i++) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(arr.optString(i, ""));
        }
        return sb.toString();
    }

    private static String cell(String value) {
        if (value == null) {
            return "";
        }
        return md(value).trim();
    }

    /** Escapes text from traffic, so that a viewer shows it and does not run or load it. */
    private static String md(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '\\', '[', ']', '(', ')', '!', '`', '|' -> sb.append('\\').append(c);
                case '\r', '\n' -> sb.append(' ');
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String code(String value) {
        if (value == null) {
            return "` `";
        }
        String v = value.replace("`", "'").replace("\r", " ").replace("\n", " ");
        return "`" + v + "`";
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    private static String fmt(long ts) {
        return ts <= 0 ? "-" : TIME_FMT.format(Instant.ofEpochMilli(ts));
    }

    /** Exports detected vendor technologies as a CSV table (one row per host/vendor). */
    public static String toCsvTechnologies(FingerprintStore store) {
        StringBuilder sb = new StringBuilder();
        sb.append("host,vendor_id,technology,category,techniques,evidence,sources,last_seen\n");
        if (store != null) {
            for (HostRecord host : store.allHosts()) {
                for (HostRecord.VendorRecord v : host.getVendors().values()) {
                    sb.append(csv(host.getHost()))
                            .append(',')
                            .append(csv(v.vendorId))
                            .append(',')
                            .append(csv(v.name))
                            .append(',')
                            .append(csv(v.category))
                            .append(',')
                            .append(csv(String.join("; ", v.techniques)))
                            .append(',')
                            .append(csv(String.join(" | ", v.evidence)))
                            .append(',')
                            .append(csv(String.join(" | ", v.sourceUrls)))
                            .append(',')
                            .append(csv(fmt(v.lastSeen)))
                            .append('\n');
                }
            }
        }
        return sb.toString();
    }

    private static String csv(String value) {
        if (value == null) {
            return "";
        }
        String v = value.replace("\r", " ").replace("\n", " ");
        // A spreadsheet runs a cell that starts with one of these characters.
        if (!v.isEmpty() && "=+-@\t".indexOf(v.charAt(0)) >= 0) {
            v = "'" + v;
        }
        if (v.contains(",") || v.contains("\"") || v.contains("\n")) {
            return "\"" + v.replace("\"", "\"\"") + "\"";
        }
        return v;
    }

}
