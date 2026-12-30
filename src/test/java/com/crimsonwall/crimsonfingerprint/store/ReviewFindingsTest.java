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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.catalog.PassiveAnalyzer;
import com.crimsonwall.crimsonfingerprint.report.ReportExporter;
import java.time.Duration;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

/** Regression tests for hostile page input. */
class ReviewFindingsTest {

    private static final FingerprintCatalog CATALOG = FingerprintCatalog.loadDefault();

    @Test
    void unclosedTagsDoNotStallThePassiveScan() {
        for (String body :
                List.of(
                        "<html>" + "<".repeat(200_000),
                        "<html>" + "<script>".repeat(30_000),
                        "<html>" + "<style>".repeat(30_000))) {
            assertTimeoutPreemptively(
                    Duration.ofSeconds(5), () -> PassiveAnalyzer.analyzeBody(CATALOG, body));
        }
    }

    @Test
    void inventedTechniqueIdsAreNotStored() {
        FingerprintStore store = new FingerprintStore();
        for (int report = 0; report < 20; report++) {
            JSONArray techniques = new JSONArray();
            for (int i = 0; i < 100; i++) {
                techniques.put(new JSONObject().put("id", "CW-" + report + "-" + i));
            }
            store.recordRuntimeTechniques(
                    "crimsonwall.com", "https://crimsonwall.com/", techniques, CATALOG, report);
        }
        assertEquals(0, store.getHost("crimsonwall.com").getTechniques().size());
    }

    @Test
    void oneHostCannotFillTheStore() {
        FingerprintStore store = new FingerprintStore();
        for (int i = 0; i < 300; i++) {
            store.applyProbeReport(
                    "https://crimsonwall.com/CW-" + i, "crimsonwall.com", i,
                    new JSONObject(), List.of(), 0, new JSONArray(), CATALOG);
        }
        assertTrue(store.pageCount() <= 200);
    }

    @Test
    void markdownDoesNotPassRawHtml() {
        FingerprintStore store = new FingerprintStore();
        store.recordPassive(
                "crimsonwall.com",
                "https://crimsonwall.com/",
                PassiveAnalyzer.analyzeBody(CATALOG, "<img src=x data-v=fpjs.io onerror=CW>"),
                1);
        String markdown = ReportExporter.toMarkdown(store, CATALOG);
        assertTrue(markdown.contains("fpjs.io"));
        assertFalse(markdown.contains("<img"));
    }

    @Test
    void commonWordsAreNotVendors() {
        var result =
                PassiveAnalyzer.analyzeBody(
                        CATALOG,
                        "<script src=panda.js></script><script src=radio_bb.js></script>"
                                + "<div class=Castle></div><script>var visitorId=1;</script>");
        assertTrue(result.vendors.isEmpty(), () -> result.vendors.get(0).vendor.getId());
    }
}
