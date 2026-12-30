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
package com.crimsonwall.crimsonfingerprint.model;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import com.crimsonwall.crimsonfingerprint.report.ReportDiff;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Aggregated runtime probe report for one page URL. Checks are merged across reports so earlier
 * evidence is never lost, a bounded run-history is kept, and an optional baseline snapshot can be
 * compared with the current state.
 */
public final class FingerprintReport {

    public static final int MAX_HISTORY = 10;

    private static final String[] SNAPSHOT_ENV_KEYS = {
        "userAgent",
        "platform",
        "vendor",
        "claimedPlatform",
        "timezone",
        "locale",
        "hardwareConcurrency",
        "deviceMemory",
        "maxTouchPoints",
        "screen",
        "window",
        "webgl",
        "webgpu",
        "detectedFonts",
        "canvasFingerprint",
        "audioFingerprint",
        "uaData"
    };

    private final String pageUrl;
    private final String host;
    private long firstSeen;
    private long lastSeen;
    private int historyId;
    private int reportCount;
    private String probePhase = "";
    private long elapsedMs;
    private JSONObject report = new JSONObject();
    private final Map<String, CheckFinding> checks = new LinkedHashMap<>();
    private final List<JSONObject> history = new ArrayList<>();
    private JSONObject baseline;

    public FingerprintReport(String pageUrl, String host, long timestamp) {
        this.pageUrl = pageUrl;
        this.host = host == null ? "" : host;
        this.firstSeen = timestamp;
        this.lastSeen = timestamp;
    }

    public String getPageUrl() {
        return pageUrl;
    }

    public String getHost() {
        return host;
    }

    public long getFirstSeen() {
        return firstSeen;
    }

    public long getLastSeen() {
        return lastSeen;
    }

    public int getHistoryId() {
        return historyId;
    }

    public int getReportCount() {
        return reportCount;
    }

    public String getProbePhase() {
        return probePhase;
    }

    public long getElapsedMs() {
        return elapsedMs;
    }

    public JSONObject getReport() {
        return report;
    }

    public JSONObject getEnvironment() {
        JSONObject env = report.optJSONObject("environment");
        return env == null ? new JSONObject() : env;
    }

    public JSONObject getArtifacts() {
        JSONObject a = report.optJSONObject("artifacts");
        return a == null ? new JSONObject() : a;
    }

    public JSONArray getTechniques() {
        JSONArray a = report.optJSONArray("techniques");
        return a == null ? new JSONArray() : a;
    }

    public Collection<CheckFinding> getChecks() {
        return checks.values();
    }

    public List<CheckFinding> getChecksSorted() {
        List<CheckFinding> list = new ArrayList<>(checks.values());
        list.sort((a, b) -> Integer.compare(b.getSeverity().ordinal(), a.getSeverity().ordinal()));
        return list;
    }

    public Severity getWorstSeverity() {
        Severity worst = Severity.INFO;
        for (CheckFinding c : checks.values()) {
            if (c.getSeverity().ordinal() > worst.ordinal()) {
                worst = c.getSeverity();
            }
        }
        return worst;
    }

    public List<JSONObject> getHistory() {
        return new ArrayList<>(history);
    }

    public JSONObject getBaseline() {
        return baseline;
    }

    public boolean hasBaseline() {
        return baseline != null;
    }

    public void setBaseline(JSONObject snapshot) {
        this.baseline = snapshot == null ? null : new JSONObject(snapshot.toString());
    }

    public void clearBaseline() {
        this.baseline = null;
    }

    /** Merges a fresh probe report plus server-side checks into this page record. */
    public void update(
            JSONObject probeReport, List<CheckFinding> mergedChecks, int historyId, long timestamp) {
        if (probeReport != null) {
            this.report = probeReport;
            this.probePhase = probeReport.optString("phase", "");
            this.elapsedMs = probeReport.optLong("elapsedMs", 0);
        }
        this.reportCount++;
        if (historyId > 0) {
            this.historyId = historyId;
        }
        this.lastSeen = Math.max(this.lastSeen, timestamp);
        if (mergedChecks != null) {
            for (CheckFinding c : mergedChecks) {
                if (c == null || c.getId() == null || c.getId().isEmpty()) {
                    continue;
                }
                CheckFinding existing = checks.get(c.getId());
                // Preserve the more severe finding; on equal severity keep the latest details.
                if (existing == null
                        || c.getSeverity().ordinal() >= existing.getSeverity().ordinal()) {
                    checks.put(c.getId(), c);
                }
            }
        }
        appendHistorySnapshot();
    }

    /** Removes all checks. A new page load starts without the old findings. */
    public void clearChecks() {
        checks.clear();
    }

    /** Returns a copy that does not share any list or map with this record. */
    public FingerprintReport copy() {
        FingerprintReport r = new FingerprintReport(pageUrl, host, firstSeen);
        r.lastSeen = lastSeen;
        r.historyId = historyId;
        r.reportCount = reportCount;
        r.probePhase = probePhase;
        r.elapsedMs = elapsedMs;
        r.report = report;
        r.checks.putAll(checks);
        r.history.addAll(history);
        r.baseline = baseline;
        return r;
    }

    /** A snapshot without the fields that differ in every report. */
    private static JSONObject stableParts(JSONObject snapshot) {
        JSONObject copy = new JSONObject();
        for (String key : snapshot.keySet()) {
            if (!"timestamp".equals(key) && !"phase".equals(key)) {
                copy.put(key, snapshot.get(key));
            }
        }
        return copy;
    }

    private void appendHistorySnapshot() {
        JSONObject snap = snapshot();
        if (!history.isEmpty()
                && stableParts(history.get(history.size() - 1)).similar(stableParts(snap))) {
            return;
        }
        history.add(snap);
        while (history.size() > MAX_HISTORY) {
            history.remove(0);
        }
    }

    /** Builds a compact snapshot of the current state for history, baseline and diffs. */
    public JSONObject snapshot() {
        JSONObject s = new JSONObject();
        s.put("timestamp", lastSeen);
        s.put("phase", probePhase);
        JSONArray checkArr = new JSONArray();
        for (CheckFinding c : getChecksSorted()) {
            checkArr.put(c.toJson());
        }
        s.put("checks", checkArr);
        JSONArray techArr = new JSONArray();
        for (String id : techniqueIds()) {
            techArr.put(id);
        }
        s.put("techniques", techArr);
        JSONObject artifacts = getArtifacts();
        JSONArray reqArr = new JSONArray();
        JSONArray requests = artifacts.optJSONArray("requests");
        if (requests != null) {
            for (int i = 0; i < requests.length(); i++) {
                JSONObject r = requests.optJSONObject(i);
                if (r != null && !r.optString("url", "").isEmpty()) {
                    reqArr.put(r.optString("url"));
                }
            }
        }
        s.put("requests", reqArr);
        s.put("cookiesSet", copyArray(artifacts.optJSONArray("cookiesSet")));
        s.put("storageSet", copyArray(artifacts.optJSONArray("storageSet")));
        JSONObject env = getEnvironment();
        JSONObject envSnap = new JSONObject();
        for (String key : SNAPSHOT_ENV_KEYS) {
            if (env.has(key)) {
                envSnap.put(key, env.opt(key));
            }
        }
        s.put("environment", envSnap);
        return s;
    }

    private static JSONArray copyArray(JSONArray src) {
        JSONArray out = new JSONArray();
        if (src != null) {
            for (int i = 0; i < src.length(); i++) {
                out.put(src.opt(i));
            }
        }
        return out;
    }

    /** Computes the diff between the stored baseline and the current snapshot. */
    public JSONObject diff() {
        return ReportDiff.compute(baseline, snapshot());
    }

    /** Convenience: technique ids present in the latest probe report. */
    public List<String> techniqueIds() {
        List<String> ids = new ArrayList<>();
        JSONArray arr = getTechniques();
        for (int i = 0; i < arr.length(); i++) {
            JSONObject t = arr.optJSONObject(i);
            if (t != null && !t.optString("id", "").isEmpty()) {
                ids.add(t.optString("id"));
            }
        }
        return ids;
    }

    public int getTechniqueIdsCount() {
        return getTechniques().length();
    }

    public int countArtifactList(String key) {
        JSONObject a = getArtifacts();
        JSONArray arr = a.optJSONArray(key);
        return arr == null ? 0 : arr.length();
    }

    public JSONObject toJson() {
        JSONObject o = new JSONObject();
        o.put("pageUrl", pageUrl);
        o.put("host", host);
        o.put("firstSeen", firstSeen);
        o.put("lastSeen", lastSeen);
        o.put("historyId", historyId);
        o.put("reportCount", reportCount);
        o.put("probePhase", probePhase);
        o.put("elapsedMs", elapsedMs);
        o.put("report", report);
        JSONArray ca = new JSONArray();
        for (CheckFinding c : checks.values()) {
            ca.put(c.toJson());
        }
        o.put("checks", ca);
        if (baseline != null) {
            o.put("baseline", baseline);
        }
        JSONArray ha = new JSONArray();
        for (JSONObject snap : history) {
            ha.put(snap);
        }
        o.put("history", ha);
        return o;
    }

    public static FingerprintReport fromJson(JSONObject o) {
        if (o == null) {
            return null;
        }
        String pageUrl = o.optString("pageUrl", "");
        if (pageUrl.isEmpty()) {
            return null;
        }
        FingerprintReport r =
                new FingerprintReport(pageUrl, o.optString("host", ""), o.optLong("firstSeen", 0));
        r.lastSeen = o.optLong("lastSeen", r.firstSeen);
        r.historyId = o.optInt("historyId", 0);
        r.reportCount = o.optInt("reportCount", 0);
        r.probePhase = o.optString("probePhase", "");
        r.elapsedMs = o.optLong("elapsedMs", 0);
        JSONObject rep = o.optJSONObject("report");
        r.report = rep == null ? new JSONObject() : rep;
        JSONArray ca = o.optJSONArray("checks");
        if (ca != null) {
            for (int i = 0; i < ca.length(); i++) {
                CheckFinding c = CheckFinding.fromJson(ca.optJSONObject(i));
                if (c != null) {
                    r.checks.put(c.getId(), c);
                }
            }
        }
        JSONObject base = o.optJSONObject("baseline");
        if (base != null) {
            r.baseline = base;
        }
        JSONArray ha = o.optJSONArray("history");
        if (ha != null) {
            for (int i = 0; i < ha.length() && i < MAX_HISTORY; i++) {
                JSONObject snap = ha.optJSONObject(i);
                if (snap != null) {
                    r.history.add(snap);
                }
            }
        }
        return r;
    }
}
