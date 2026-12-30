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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.catalog.PassiveAnalyzer;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.model.HostRecord;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

class FingerprintStoreTest {

    private static final FingerprintCatalog CATALOG = FingerprintCatalog.loadDefault();

    @Test
    void recordsPassiveVendorsAndTechniques() {
        FingerprintStore store = new FingerprintStore();
        AtomicInteger notifications = new AtomicInteger();
        store.addListener(notifications::incrementAndGet);
        PassiveAnalyzer.PassiveScanResult result =
                PassiveAnalyzer.analyzeBody(
                        CATALOG,
                        "<script src='https://cdn.jsdelivr.net/npm/fingerprintjs'></script>"
                                + "<script>c.getContext('2d').toDataURL()</script>");
        assertTrue(store.recordPassive("example.com", "https://example.com/page", result, 1000L));
        HostRecord host = store.getHost("example.com");
        assertNotNull(host);
        assertTrue(host.getVendors().containsKey("fingerprintjs"));
        assertTrue(host.getTechniques().containsKey("canvas"));
        HostRecord.VendorRecord vendor = host.getVendors().get("fingerprintjs");
        assertEquals("FingerprintJS / Fingerprint", vendor.name);
        assertTrue(vendor.sourceUrls.contains("https://example.com/page"));
        assertEquals(1, notifications.get());

        // Second identical observation increases count but does not duplicate evidence.
        store.recordPassive("example.com", "https://example.com/other", result, 2000L);
        assertEquals(2, vendor.observations);
        assertEquals(2, vendor.sourceUrls.size());
    }

    @Test
    void recordsRuntimeTechniques() {
        FingerprintStore store = new FingerprintStore();
        JSONArray techniques = new JSONArray();
        techniques.put(
                new JSONObject()
                        .put("id", "canvas")
                        .put("count", 5)
                        .put("sources", new JSONArray(List.of("https://example.com/app.js"))));
        store.recordRuntimeTechniques("example.com", "https://example.com/", techniques, CATALOG, 1000L);
        HostRecord.TechniqueRecord tech = store.getHost("example.com").getTechniques().get("canvas");
        assertNotNull(tech);
        assertEquals(5, tech.count);
        assertTrue(tech.sources.contains("runtime"));
        assertEquals("Canvas rendering", tech.name);
        assertEquals("https://example.com/app.js", tech.evidence);
    }

    @Test
    void pageReportsMergeAndRespectMaxPages() {
        FingerprintStore store = new FingerprintStore();
        store.setMaxPages(10);
        for (int i = 0; i < 12; i++) {
            String url = "https://example.com/page" + i;
            FingerprintReport r = new FingerprintReport(url, "example.com", 1000L + i);
            JSONObject probe = new JSONObject();
            probe.put("phase", "load");
            probe.put("environment", new JSONObject().put("userAgent", "UA"));
            r.update(
                    probe,
                    List.of(new CheckFinding("canvas_noise", "Canvas noise", "TAMPERING", Severity.MEDIUM, "detail", "ev", "probe")),
                    10 + i,
                    2000L + i);
            store.putPage(r);
        }
        assertEquals(10, store.pageCount());
        assertNull(store.getPage("https://example.com/page0"));
        FingerprintReport kept = store.getPage("https://example.com/page11");
        assertNotNull(kept);
        assertEquals(1, kept.getChecks().size());
        assertEquals(Severity.MEDIUM, kept.getWorstSeverity());
        assertEquals("load", kept.getProbePhase());

        // Updating replaces checks rather than accumulating stale ones.
        FingerprintReport updated = new FingerprintReport("https://example.com/page11", "example.com", 3000L);
        updated.update(kept.getReport(), List.of(), 11, 4000L);
        store.putPage(updated);
        assertEquals(0, store.getPage("https://example.com/page11").getChecks().size());
    }

    @Test
    void applyProbeReportMergesChecksHistoryAndBaseline() {
        FingerprintStore store = new FingerprintStore();
        JSONObject probe1 = new JSONObject();
        probe1.put("phase", "load");
        probe1.put("environment", new JSONObject().put("userAgent", "UA1").put("platform", "Linux"));
        JSONArray tech1 = new JSONArray().put(new JSONObject().put("id", "canvas").put("count", 3));
        probe1.put("techniques", tech1);
        CheckFinding noise =
                new CheckFinding("canvas_noise", "n", "TAMPERING", Severity.MEDIUM, "noise", "ev", "probe");
        store.applyProbeReport(
                "https://example.com/", "example.com", 1000L, probe1, List.of(noise), 1, tech1, CATALOG);

        // Set baseline after the spoofed run, then a clean follow-up arrives with no checks.
        store.updatePage("https://example.com/", r -> r.setBaseline(r.snapshot()));
        JSONObject probe2 = new JSONObject();
        probe2.put("phase", "followup");
        probe2.put("environment", new JSONObject().put("userAgent", "UA2").put("platform", "Linux"));
        store.applyProbeReport(
                "https://example.com/", "example.com", 2000L, probe2, List.of(), 1, new JSONArray(), CATALOG);

        FingerprintReport page = store.getPage("https://example.com/");
        assertNotNull(page);
        // Earlier evidence is retained when the follow-up has no checks.
        assertTrue(page.getChecks().stream().anyMatch(c -> c.getId().equals("canvas_noise")));
        assertEquals(2, page.getReportCount());
        assertTrue(page.getHistory().size() >= 2);
        assertTrue(page.hasBaseline());
        JSONObject diff = page.diff();
        assertTrue(diff.getJSONObject("environmentChanges").has("userAgent"));
        assertEquals(3, store.getHost("example.com").getTechniques().get("canvas").count);
    }

    @Test
    void exportAndImportRoundTrip() {
        FingerprintStore store = new FingerprintStore();
        FingerprintReport r = new FingerprintReport("https://example.com/", "example.com", 1L);
        JSONObject probe = new JSONObject();
        probe.put("environment", new JSONObject().put("userAgent", "UA"));
        probe.put("techniques", new JSONArray().put(new JSONObject().put("id", "canvas").put("count", 2)));
        r.update(probe, List.of(new CheckFinding("canvas_noise", "n", "TAMPERING", Severity.MEDIUM, "d", "e", "probe")), 5, 2L);
        store.putPage(r);
        PassiveAnalyzer.PassiveScanResult passive =
                PassiveAnalyzer.analyzeBody(CATALOG, "datadome dd_cookie_test canvas.toDataURL()");
        store.recordPassive("example.com", "https://example.com/", passive, 3L);

        JSONObject state = store.exportState();
        FingerprintStore restored = new FingerprintStore();
        restored.importState(state);
        assertEquals(1, restored.pageCount());
        assertEquals(1, restored.hostCount());
        assertNotNull(restored.getPage("https://example.com/"));
        assertEquals(1, restored.getPage("https://example.com/").getChecks().size());
        assertTrue(restored.getHost("example.com").getVendors().containsKey("datadome"));
        assertTrue(restored.getHost("example.com").getTechniques().containsKey("canvas"));
    }
}
