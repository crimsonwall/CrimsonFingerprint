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
package com.crimsonwall.crimsonfingerprint.store;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.TechniqueDef;
import com.crimsonwall.crimsonfingerprint.catalog.PassiveAnalyzer;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.model.HostRecord;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Thread-safe in-memory store of runtime page reports, per-host vendor detections and technique
 * observations. Listeners are always notified outside the store monitor.
 */
public final class FingerprintStore {

    private static final int MAX_EVIDENCE_PER_VENDOR = 8;
    private static final int MAX_SOURCE_URLS_PER_VENDOR = 25;
    private static final int MAX_TECHNIQUE_COUNT = 1_000_000;
    private static final int MAX_HOSTS = 2_000;
    private static final int MAX_PAGES_PER_HOST = 200;
    private static final int MAX_REPORT_CHARS = 512 * 1024;
    private static final long MAX_TOTAL_PAGE_CHARS = 64L * 1024 * 1024;

    private final Map<String, FingerprintReport> pages = new LinkedHashMap<>();
    private final Map<String, HostRecord> hosts = new LinkedHashMap<>();
    // Stored size of each page record, and the sum of all sizes.
    private final Map<String, Long> pageSizes = new HashMap<>();
    private long totalPageChars;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private volatile int maxPages = 500;

    public void setMaxPages(int maxPages) {
        this.maxPages = Math.max(10, maxPages);
    }

    public void addListener(Runnable listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public void removeListener(Runnable listener) {
        listeners.remove(listener);
    }

    private void notifyChanged() {
        for (Runnable l : listeners) {
            try {
                l.run();
            } catch (RuntimeException e) {
                // Listener failures must not break scanning.
            }
        }
    }

    // --- pages ---------------------------------------------------------------

    /** Returns a copy, so that the caller can read it without the store lock. */
    public synchronized FingerprintReport getPage(String pageUrl) {
        FingerprintReport page = pageUrl == null ? null : pages.get(pageUrl);
        return page == null ? null : page.copy();
    }

    public FingerprintReport putPage(FingerprintReport report) {
        if (report == null || report.getPageUrl() == null || report.getPageUrl().isEmpty()) {
            return null;
        }
        synchronized (this) {
            pages.put(report.getPageUrl(), report);
            measureLocked(report);
            enforcePageLimitLocked(report.getHost());
        }
        notifyChanged();
        return report;
    }

    /**
     * Atomically merges a probe report into its page record and updates the host's runtime
     * techniques under one lock, then notifies listeners once.
     */
    public FingerprintReport applyProbeReport(
            String pageUrl,
            String host,
            long timestamp,
            JSONObject probeReport,
            List<CheckFinding> checks,
            int historyId,
            JSONArray techniques,
            FingerprintCatalog catalog) {
        return applyProbeReport(pageUrl, host, timestamp, probeReport, checks, historyId,
                techniques, catalog, false);
    }

    /**
     * Same as above, with control of the old checks.
     *
     * @param replaceChecks true to remove the old checks before this report adds its own
     */
    public FingerprintReport applyProbeReport(
            String pageUrl,
            String host,
            long timestamp,
            JSONObject probeReport,
            List<CheckFinding> checks,
            int historyId,
            JSONArray techniques,
            FingerprintCatalog catalog,
            boolean replaceChecks) {
        if (pageUrl == null || pageUrl.isEmpty()) {
            return null;
        }
        if (probeReport != null && probeReport.toString().length() > MAX_REPORT_CHARS) {
            // The artifact lists are the large part. Keep the rest.
            probeReport.remove("artifacts");
        }
        FingerprintReport result;
        synchronized (this) {
            FingerprintReport page = pages.get(pageUrl);
            if (page == null) {
                page = new FingerprintReport(pageUrl, host == null ? "" : host, timestamp);
            }
            if (replaceChecks) {
                page.clearChecks();
            }
            page.update(probeReport, checks, historyId, timestamp);
            pages.put(pageUrl, page);
            measureLocked(page);
            enforcePageLimitLocked(page.getHost());
            recordRuntimeTechniquesLocked(host, pageUrl, techniques, catalog, timestamp);
            result = page;
        }
        notifyChanged();
        return result;
    }

    /** Applies a mutation (eg. setting/clearing a baseline) to an existing page atomically. */
    public FingerprintReport updatePage(String pageUrl, Consumer<FingerprintReport> updater) {
        if (pageUrl == null || updater == null) {
            return null;
        }
        FingerprintReport updated;
        synchronized (this) {
            updated = pages.get(pageUrl);
            if (updated == null) {
                return null;
            }
            updater.accept(updated);
            measureLocked(updated);
        }
        notifyChanged();
        return updated;
    }

    public boolean removePage(String pageUrl) {
        if (pageUrl == null) {
            return false;
        }
        boolean removed;
        synchronized (this) {
            removed = dropPageLocked(pageUrl);
        }
        if (removed) {
            notifyChanged();
        }
        return removed;
    }

    private void measureLocked(FingerprintReport page) {
        long size = page.toJson().toString().length();
        Long old = pageSizes.put(page.getPageUrl(), size);
        totalPageChars += size - (old == null ? 0 : old);
    }

    private boolean dropPageLocked(String pageUrl) {
        Long size = pageSizes.remove(pageUrl);
        if (size != null) {
            totalPageChars -= size;
        }
        return pages.remove(pageUrl) != null;
    }

    /** Applies the limits for one host, for all pages and for the stored size. */
    private void enforcePageLimitLocked(String changedHost) {
        long ofHost = pages.values().stream()
                .filter(p -> p.getHost().equals(changedHost)).count();
        while (ofHost > MAX_PAGES_PER_HOST) {
            dropPageLocked(oldestPageLocked(changedHost));
            ofHost--;
        }
        while (pages.size() > maxPages
                || (totalPageChars > MAX_TOTAL_PAGE_CHARS && pages.size() > 1)) {
            dropPageLocked(oldestPageLocked(null));
        }
    }

    private String oldestPageLocked(String host) {
        String oldestKey = null;
        long oldest = Long.MAX_VALUE;
        for (Map.Entry<String, FingerprintReport> e : pages.entrySet()) {
            long t = e.getValue().getLastSeen();
            if (t < oldest && (host == null || e.getValue().getHost().equals(host))) {
                oldest = t;
                oldestKey = e.getKey();
            }
        }
        return oldestKey;
    }

    public synchronized List<FingerprintReport> allPages() {
        List<FingerprintReport> list = new ArrayList<>(pages.size());
        for (FingerprintReport page : pages.values()) {
            list.add(page.copy());
        }
        list.sort(Comparator.comparingLong(FingerprintReport::getLastSeen).reversed());
        return list;
    }

    public synchronized int pageCount() {
        return pages.size();
    }

    public void clear() {
        synchronized (this) {
            pages.clear();
            pageSizes.clear();
            totalPageChars = 0;
            hosts.clear();
        }
        notifyChanged();
    }

    // --- hosts / technologies -------------------------------------------------

    private HostRecord hostRecordLocked(String host, long timestamp) {
        HostRecord record = hosts.get(host);
        if (record == null) {
            while (hosts.size() >= MAX_HOSTS) {
                hosts.values().stream()
                        .min(Comparator.comparingLong(HostRecord::getLastSeen))
                        .map(HostRecord::getHost)
                        .ifPresent(hosts::remove);
            }
            record = new HostRecord(host);
            hosts.put(host, record);
        }
        record.touch(timestamp);
        return record;
    }

    /** Records passive vendor and technique hits found in one response. */
    public boolean recordPassive(
            String host,
            String sourceUrl,
            PassiveAnalyzer.PassiveScanResult result,
            long timestamp) {
        if (host == null || host.isEmpty() || result == null) {
            return false;
        }
        boolean changed = false;
        synchronized (this) {
            HostRecord record = hostRecordLocked(host, timestamp);
            for (PassiveAnalyzer.VendorHit hit : result.vendors) {
                if (hit == null || hit.vendor == null) {
                    continue;
                }
                HostRecord.VendorRecord vendor = record.getVendors().get(hit.vendor.getId());
                if (vendor == null) {
                    vendor =
                            new HostRecord.VendorRecord(
                                    hit.vendor.getId(),
                                    hit.vendor.getName(),
                                    hit.vendor.getCategory());
                    record.getVendors().put(hit.vendor.getId(), vendor);
                }
                vendor.firstSeen = vendor.firstSeen == 0 ? timestamp : vendor.firstSeen;
                vendor.lastSeen = Math.max(vendor.lastSeen, timestamp);
                vendor.observations++;
                vendor.kinds.addAll(hit.kinds);
                vendor.techniques.addAll(hit.vendor.getTechniques());
                for (String ev : hit.evidence) {
                    if (vendor.evidence.size() < MAX_EVIDENCE_PER_VENDOR
                            && !vendor.evidence.contains(ev)) {
                        vendor.evidence.add(ev);
                    }
                }
                if (sourceUrl != null
                        && !sourceUrl.isEmpty()
                        && vendor.sourceUrls.size() < MAX_SOURCE_URLS_PER_VENDOR) {
                    vendor.sourceUrls.add(sourceUrl);
                }
                changed = true;
            }
            for (PassiveAnalyzer.TechniqueHit hit : result.techniques) {
                if (hit == null || hit.technique == null) {
                    continue;
                }
                HostRecord.TechniqueRecord tech = record.getTechniques().get(hit.technique.getId());
                if (tech == null) {
                    tech =
                            new HostRecord.TechniqueRecord(
                                    hit.technique.getId(), hit.technique.getName());
                    record.getTechniques().put(hit.technique.getId(), tech);
                }
                tech.firstSeen = tech.firstSeen == 0 ? timestamp : tech.firstSeen;
                tech.lastSeen = Math.max(tech.lastSeen, timestamp);
                tech.count = clampCount(tech.count + (long) Math.max(1, hit.matchCount));
                tech.sources.add("passive");
                if (sourceUrl != null && !sourceUrl.isEmpty()) {
                    tech.sourceUrl = sourceUrl;
                }
                if ((tech.evidence == null || tech.evidence.isEmpty()) && hit.evidence != null) {
                    tech.evidence = hit.evidence;
                }
                changed = true;
            }
        }
        if (changed) {
            notifyChanged();
        }
        return changed;
    }

    /** Records techniques executed at runtime as reported by the in-browser probe. */
    public void recordRuntimeTechniques(
            String host,
            String pageUrl,
            JSONArray techniques,
            FingerprintCatalog catalog,
            long timestamp) {
        if (host == null || host.isEmpty() || techniques == null || techniques.length() == 0) {
            return;
        }
        synchronized (this) {
            recordRuntimeTechniquesLocked(host, pageUrl, techniques, catalog, timestamp);
        }
        notifyChanged();
    }

    private void recordRuntimeTechniquesLocked(
            String host,
            String pageUrl,
            JSONArray techniques,
            FingerprintCatalog catalog,
            long timestamp) {
        if (host == null || host.isEmpty() || techniques == null || techniques.length() == 0) {
            return;
        }
        HostRecord record = hostRecordLocked(host, timestamp);
        int limit = Math.min(techniques.length(), 100);
        for (int i = 0; i < limit; i++) {
            JSONObject t = techniques.optJSONObject(i);
            if (t == null) {
                continue;
            }
            String id = t.optString("id", "");
            // The page controls the id. Accept only ids of the catalog.
            if (id.isEmpty() || id.length() > 80
                    || (catalog != null && catalog.technique(id).isEmpty())) {
                continue;
            }
            String name =
                    catalog == null
                            ? id
                            : catalog.technique(id).map(TechniqueDef::getName).orElse(id);
            HostRecord.TechniqueRecord tech = record.getTechniques().get(id);
            if (tech == null) {
                tech = new HostRecord.TechniqueRecord(id, name);
                record.getTechniques().put(id, tech);
            }
            tech.firstSeen = tech.firstSeen == 0 ? timestamp : tech.firstSeen;
            tech.lastSeen = Math.max(tech.lastSeen, timestamp);
            long add = Math.max(0, Math.min(t.optLong("count", 1), MAX_TECHNIQUE_COUNT));
            tech.count = clampCount(tech.count + add);
            tech.sources.add("runtime");
            if (pageUrl != null && !pageUrl.isEmpty()) {
                tech.sourceUrl = pageUrl;
            }
            JSONArray sources = t.optJSONArray("sources");
            if ((tech.evidence == null || tech.evidence.isEmpty())
                    && sources != null
                    && sources.length() > 0) {
                tech.evidence = truncate(sources.optString(0, ""), 500);
            }
        }
    }

    private static int clampCount(long value) {
        if (value < 0) {
            return 0;
        }
        return (int) Math.min(value, MAX_TECHNIQUE_COUNT);
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    public synchronized List<HostRecord> allHosts() {
        List<HostRecord> list = new ArrayList<>(hosts.size());
        for (HostRecord host : hosts.values()) {
            list.add(host.copy());
        }
        list.sort(Comparator.comparingLong(HostRecord::getLastSeen).reversed());
        return list;
    }

    public synchronized HostRecord getHost(String host) {
        return host == null ? null : hosts.get(host);
    }

    public synchronized int hostCount() {
        return hosts.size();
    }

    // --- persistence helpers --------------------------------------------------

    public synchronized JSONObject exportState() {
        JSONObject root = new JSONObject();
        JSONArray pageArr = new JSONArray();
        for (FingerprintReport r : pages.values()) {
            pageArr.put(r.toJson());
        }
        root.put("pages", pageArr);
        JSONArray hostArr = new JSONArray();
        for (HostRecord h : hosts.values()) {
            hostArr.put(h.toJson());
        }
        root.put("hosts", hostArr);
        return root;
    }

    public void importState(JSONObject root) {
        synchronized (this) {
            pages.clear();
            pageSizes.clear();
            totalPageChars = 0;
            hosts.clear();
            if (root != null) {
                JSONArray pageArr = root.optJSONArray("pages");
                if (pageArr != null) {
                    for (int i = 0; i < pageArr.length(); i++) {
                        FingerprintReport r = FingerprintReport.fromJson(pageArr.optJSONObject(i));
                        if (r != null) {
                            pages.put(r.getPageUrl(), r);
                            measureLocked(r);
                        }
                    }
                }
                JSONArray hostArr = root.optJSONArray("hosts");
                if (hostArr != null) {
                    for (int i = 0; i < hostArr.length(); i++) {
                        JSONObject ho = hostArr.optJSONObject(i);
                        if (ho != null) {
                            HostRecord h = HostRecord.fromJson(ho);
                            if (!h.getHost().isEmpty()) {
                                hosts.put(h.getHost(), h);
                            }
                        }
                    }
                }
            }
        }
        notifyChanged();
    }
}
