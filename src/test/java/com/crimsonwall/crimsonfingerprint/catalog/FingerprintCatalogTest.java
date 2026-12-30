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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FingerprintCatalogTest {

    @Test
    void bundledCatalogLoadsWithoutWarnings() {
        FingerprintCatalog catalog = FingerprintCatalog.loadDefault();
        assertTrue(catalog.getWarnings().isEmpty(), () -> "warnings: " + catalog.getWarnings());
        assertTrue(catalog.getTechniques().size() >= 20);
        assertTrue(catalog.getVendors().size() >= 30);
        assertTrue(catalog.getChecks().size() >= 30);
        assertTrue(catalog.vendor("fingerprintjs").isPresent());
        assertTrue(catalog.vendor("datadome").isPresent());
        assertTrue(catalog.technique("canvas").isPresent());
        assertTrue(catalog.check("native_tampering").isPresent());
        assertEquals(Severity.HIGH, catalog.checkSeverity("automation_webdriver"));
        assertFalse(catalog.check("canvas_noise").get().getDescription().isEmpty());
        assertEquals(Severity.INFO, catalog.checkSeverity("software_renderer"));
        assertFalse(catalog.technique("storage").get().isRuntimeAlert());
        assertTrue(catalog.technique("canvas").get().isRuntimeAlert());
    }

    @Test
    void userOverrideReplacesAndExtendsEntries(@TempDir Path dir) throws Exception {
        Path override = dir.resolve("catalog.json");
        Files.writeString(
                override,
                "{"
                        + "\"techniques\":[{\"id\":\"canvas\",\"name\":\"Custom Canvas\",\"family\":\"TEST\",\"apiPatterns\":[\"customCanvasCall\"]}],"
                        + "\"vendors\":[{\"id\":\"custom-vendor\",\"name\":\"Custom Vendor\",\"category\":\"TEST\",\"patterns\":[\"customVendor\"]}],"
                        + "\"checks\":[{\"id\":\"custom_check\",\"name\":\"Custom check\",\"severity\":\"HIGH\"}]"
                        + "}");
        FingerprintCatalog catalog = FingerprintCatalog.loadWithOverrides(override);
        assertTrue(catalog.getWarnings().isEmpty(), () -> "warnings: " + catalog.getWarnings());
        assertEquals("Custom Canvas", catalog.technique("canvas").orElseThrow().getName());
        assertTrue(catalog.vendor("custom-vendor").isPresent());
        assertTrue(catalog.vendor("fingerprintjs").isPresent());
        assertEquals(Severity.HIGH, catalog.check("custom_check").orElseThrow().getSeverity());
    }

    @Test
    void literalHintsAreConservativeAndMandatory() {
        assertEquals("todataurl", FingerprintCatalog.literalHint("\\btoDataURL\\s*\\("));
        assertEquals("document.fonts", FingerprintCatalog.literalHint("document\\.fonts"));
        assertEquals(null, FingerprintCatalog.literalHint("(?:foo|bar)"));
        assertEquals(null, FingerprintCatalog.literalHint("https?://(?:x|y)"));
        assertEquals(null, FingerprintCatalog.literalHint("https?://example"));
    }

    @Test
    void invalidRegexProducesWarningInsteadOfFailing() {
        FingerprintCatalog catalog =
                FingerprintCatalog.fromJson(
                        "{\"techniques\":[{\"id\":\"x\",\"apiPatterns\":[\"[\"]}]}", "test");
        assertFalse(catalog.getWarnings().isEmpty());
        assertTrue(catalog.technique("x").isPresent());
    }
}
