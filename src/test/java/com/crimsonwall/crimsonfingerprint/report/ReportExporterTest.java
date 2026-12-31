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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import com.crimsonwall.crimsonfingerprint.catalog.PassiveAnalyzer;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.store.FingerprintStore;
import java.nio.file.Path;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReportExporterTest {

    private static FingerprintStore sampleStore() {
        FingerprintCatalog catalog = FingerprintCatalog.loadDefault();
        FingerprintStore store = new FingerprintStore();
        JSONObject probe = new JSONObject();
        probe.put("phase", "load");
        probe.put("environment", new JSONObject().put("userAgent", "UA-Test").put("platform", "Linux x86_64"));
        JSONArray techniques = new JSONArray();
        techniques.put(
                new JSONObject()
                        .put("id", "canvas")
                        .put("count", 3)
                        .put("sources", new JSONArray(List.of("https://example.com/app.js"))));
        probe.put("techniques", techniques);
        JSONObject artifacts = new JSONObject();
        artifacts.put("cookiesSet", new JSONArray(List.of("_fp")));
        artifacts.put("storageSet", new JSONArray(List.of("local:fingerprint")));
        artifacts.put("dom", new JSONArray(List.of(new JSONObject().put("tag", "canvas").put("hidden", true).put("info", "width=16"))));
        artifacts.put("requests", new JSONArray(List.of(new JSONObject().put("method", "POST").put("url", "https://api.example.com/fp").put("transport", "beacon").put("bytes", 12))));
        probe.put("artifacts", artifacts);
        FingerprintReport report = new FingerprintReport("https://example.com/", "example.com", 1000L);
        report.update(
                probe,
                List.of(new CheckFinding("canvas_noise", "Canvas pixel noise on a solid fill", "TAMPERING", Severity.MEDIUM, "pixel mismatch", "solid fill", "probe")),
                42,
                2000L);
        store.putPage(report);
        PassiveAnalyzer.PassiveScanResult passive =
                PassiveAnalyzer.analyzeBody(catalog, "<script src='https://cdn.jsdelivr.net/npm/fingerprintjs'></script>");
        store.recordPassive("example.com", "https://example.com/", passive, 1500L);
        return store;
    }

    @Test
    void jsonExportIsVersionedAndComplete(@TempDir Path dir) {
        FingerprintConfig config = new FingerprintConfig(dir.toFile());
        String json = ReportExporter.toJson(sampleStore(), FingerprintCatalog.loadDefault(), config);
        JSONObject root = new JSONObject(json);
        assertEquals(ReportExporter.SCHEMA_VERSION, root.getInt("schemaVersion"));
        assertEquals("CrimsonFingerprint", root.getString("plugin"));
        assertEquals("0.4.0", root.getString("pluginVersion"));
        assertTrue(root.has("exportedAt"));
        assertEquals(1, root.getJSONArray("pages").length());
        assertEquals(1, root.getJSONArray("hosts").length());
        JSONObject page = root.getJSONArray("pages").getJSONObject(0);
        assertEquals("https://example.com/", page.getString("pageUrl"));
        assertEquals(1, page.getJSONArray("checks").length());
    }

    @Test
    void markdownExportIncludesFindingsTechnologiesAndChanges(@TempDir Path dir) {
        String md = ReportExporter.toMarkdown(sampleStore(), FingerprintCatalog.loadDefault());
        assertTrue(md.contains("# Crimson Fingerprint Report"));
        assertTrue(md.contains("## Detected Technologies"));
        assertTrue(md.contains("FingerprintJS / Fingerprint"));
        assertTrue(md.contains("### https://example.com/"));
        assertTrue(md.contains("Fingerprinting APIs executed at runtime"));
        assertTrue(md.contains("Integrity findings: HIGH="));
        assertTrue(md.contains("**Environment**"));
        assertTrue(md.contains("Canvas rendering"));
        assertTrue(md.contains("Canvas pixel noise on a solid fill"));
        assertTrue(md.contains("_fp"));
        assertTrue(md.contains("local:fingerprint"));
        assertTrue(md.contains("https://api.example.com/fp"));
        String csv = ReportExporter.toCsvTechnologies(sampleStore());
        assertTrue(csv.startsWith("host,vendor_id,technology,category,techniques,evidence,sources,last_seen"));
        assertTrue(csv.contains("fingerprintjs"));
    }

    /** A spreadsheet must not run a cell that comes from traffic. */
    @Test
    void csvCellsCannotBeFormulas() {
        FingerprintStore store = new FingerprintStore();
        store.recordPassive(
                "=CW-host",
                "@CW-source",
                PassiveAnalyzer.analyzeBody(
                        FingerprintCatalog.loadDefault(), "<script src=//fpjs.io/v3></script>"),
                1);
        String csv = ReportExporter.toCsvTechnologies(store);
        assertTrue(csv.contains("\n'=CW-host,"), csv);
        assertTrue(csv.contains(",'@CW-source,"), csv);
    }

    @Test
    void emptyStoreExportsPlaceholder(@TempDir Path dir) {
        String md = ReportExporter.toMarkdown(new FingerprintStore(), FingerprintCatalog.loadDefault());
        assertTrue(md.contains("_No fingerprinting activity has been observed yet._"));
        JSONObject root =
                new JSONObject(
                        ReportExporter.toJson(
                                new FingerprintStore(), FingerprintCatalog.loadDefault(), null));
        assertEquals(0, root.getJSONArray("pages").length());
        assertFalse(root.has("config"));
    }
}
