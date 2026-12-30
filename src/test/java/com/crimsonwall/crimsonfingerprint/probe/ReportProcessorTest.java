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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore.PendingProbe;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

class ReportProcessorTest {

    private static final FingerprintCatalog CATALOG = FingerprintCatalog.loadDefault();

    private static PendingProbe pending(
            String ua, String lang, String platform, String mobile) {
        return new PendingProbe(
                "tok", "https://example.com/page", "example.com", 7, ua, lang, platform, mobile, "", 0L);
    }

    private static JSONObject env(String ua, String platform, String lang, String chPlatform, boolean chMobile) {
        JSONObject env = new JSONObject();
        env.put("userAgent", ua);
        env.put("platform", platform);
        env.put("language", lang);
        env.put("languages", new JSONArray(List.of(lang)));
        JSONObject uad = new JSONObject();
        uad.put("platform", chPlatform);
        uad.put("mobile", chMobile);
        env.put("uaData", uad);
        return env;
    }

    @Test
    void probeChecksAreEnrichedFromCatalog() {
        JSONObject report = new JSONObject();
        JSONArray checks = new JSONArray();
        checks.put(new JSONObject().put("id", "canvas_noise").put("detail", "solid fill not exact").put("evidence", "pixel"));
        checks.put(new JSONObject().put("id", "unknown_check").put("detail", "x"));
        report.put("checks", checks);
        List<CheckFinding> parsed = ReportProcessor.probeChecks(report, CATALOG);
        assertEquals(1, parsed.size());
        CheckFinding canvas = parsed.stream().filter(c -> c.getId().equals("canvas_noise")).findFirst().orElseThrow();
        assertEquals(Severity.MEDIUM, canvas.getSeverity());
        assertEquals("TAMPERING", canvas.getCategory());
        assertTrue(canvas.getName().toLowerCase().contains("canvas"));
    }

    @Test
    void serverHeaderChecksOverrideProbeSuppliedChecks() {
        String jsUa = "Mozilla/5.0 (X11; Linux x86_64) Chrome/158.0.0.0 Safari/537.36";
        String hdrUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0 Safari/537.36";
        JSONObject report = new JSONObject();
        JSONArray checks = new JSONArray();
        checks.put(
                new JSONObject()
                        .put("id", "header_ua_mismatch")
                        .put("detail", "FAKE from page")
                        .put("evidence", "fake"));
        checks.put(new JSONObject().put("id", "totally_unknown_check").put("detail", "x"));
        report.put("checks", checks);
        PendingProbe p = pending(hdrUa, "en-US", "\"Linux\"", "?0");
        JSONObject env = env(jsUa, "Linux x86_64", "en-US", "Linux", false);
        List<CheckFinding> merged = ReportProcessor.mergedChecks(report, p, env, CATALOG);
        CheckFinding ua =
                merged.stream()
                        .filter(c -> c.getId().equals("header_ua_mismatch"))
                        .findFirst()
                        .orElseThrow();
        assertEquals("headers", ua.getSource());
        assertTrue(ua.getDetail().startsWith("header=") && ua.getDetail().contains(" js="), ua.getDetail());
        assertTrue(!ua.getDetail().contains("FAKE"));
        assertTrue(merged.stream().noneMatch(c -> c.getId().equals("totally_unknown_check")));
    }

    @Test
    void matchingHeadersProduceNoChecks() {
        String ua = "Mozilla/5.0 (X11; Linux x86_64) Chrome/158.0.0.0 Safari/537.36";
        List<CheckFinding> checks =
                ReportProcessor.serverHeaderChecks(
                        pending(ua, "en-US,en;q=0.9", "\"Linux\"", "?0"),
                        env(ua, "Linux x86_64", "en-US", "Linux", false),
                        CATALOG);
        assertTrue(checks.isEmpty(), () -> checks.stream().map(CheckFinding::getId).collect(Collectors.joining(",")));
    }

    @Test
    void headerMismatchesDetected() {
        String jsUa = "Mozilla/5.0 (X11; Linux x86_64) Chrome/158.0.0.0 Safari/537.36";
        String hdrUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0 Safari/537.36";
        Set<String> ids =
                ReportProcessor.serverHeaderChecks(
                                pending(hdrUa, "de-DE", "\"Windows\"", "?1"),
                                env(jsUa, "Linux x86_64", "en-US", "Linux", false),
                                CATALOG)
                        .stream()
                        .map(CheckFinding::getId)
                        .collect(Collectors.toSet());
        assertTrue(ids.contains("header_ua_mismatch"));
        assertTrue(ids.contains("header_platform_mismatch"));
        assertTrue(ids.contains("header_language_mismatch"));
        assertTrue(ids.contains("header_mobile_mismatch"));
    }

    @Test
    void platformDerivationAndLanguageParsing() {
        JSONObject env = env("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Win32", "en-US", "", false);
        env.remove("uaData");
        assertEquals("Windows", ReportProcessor.deriveJsPlatform(env));
        assertEquals("en-US", ReportProcessor.primaryLanguageTag("en-US,en;q=0.9"));
        assertEquals("fr", ReportProcessor.primaryLanguageTag("fr;q=0.8, en;q=0.5"));
        assertEquals("", ReportProcessor.primaryLanguageTag(""));
        assertFalse(ReportProcessor.primaryJsLanguage(env).isEmpty());
    }
}
