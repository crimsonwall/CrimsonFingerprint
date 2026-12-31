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

import com.crimsonwall.crimsonfingerprint.ExtensionCrimsonFingerprint;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.ScopeMode;
import com.crimsonwall.crimsonfingerprint.diagnostics.DiagnosticsLog;
import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore.PendingProbe;
import com.crimsonwall.crimsonfingerprint.store.FingerprintStore;
import java.lang.reflect.Field;
import java.nio.file.Path;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

/** Checks that the listeners and the report processor call their helpers. */
class ListenerWiringTest {

    private static final String PAGE = "https://crimsonwall.com/CW-page";

    private ExtensionCrimsonFingerprint extension;
    private FingerprintConfig config;

    @BeforeEach
    void setUp(@TempDir Path dir) throws Exception {
        extension = new ExtensionCrimsonFingerprint();
        config = new FingerprintConfig(dir.toFile());
        config.setProbeScopeMode(ScopeMode.ALL);
        config.setRaiseAlerts(false);
        // hook() needs a running ZAP, so set the fields directly.
        set("config", config);
        set("catalog", FingerprintCatalog.loadDefault());
        set("store", new FingerprintStore());
        set("tokenStore", new ProbeTokenStore());
        set("diagnostics", new DiagnosticsLog());
    }

    private void set(String name, Object value) throws Exception {
        Field field = ExtensionCrimsonFingerprint.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(extension, value);
    }

    private boolean diagnosed(String event) {
        return extension.getDiagnostics().snapshot().stream().anyMatch(e -> e.event.equals(event));
    }

    private HttpMessage respond(String dest, String body, String csp) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                "GET "
                        + PAGE
                        + " HTTP/1.1\r\nHost: crimsonwall.com\r\n"
                        + (dest == null ? "" : "Sec-Fetch-Dest: " + dest + "\r\n")
                        + "\r\n");
        msg.setResponseHeader(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                        + (csp == null ? "" : "Content-Security-Policy: " + csp + "\r\n")
                        + "\r\n");
        msg.setResponseBody(body);
        new ProbeProxyListener(extension).onHttpResponseReceive(msg);
        return msg;
    }

    private static boolean injected(HttpMessage msg) {
        return msg.getResponseBody().toString().contains(ProbeScriptBuilder.INJECTION_MARKER);
    }

    @Test
    void theProxyListenerRewritesTheMetaPolicy() throws Exception {
        HttpMessage msg =
                respond(
                        "document",
                        "<html><head><meta http-equiv=\"Content-Security-Policy\""
                                + " content=\"default-src 'self'\"></head></html>",
                        null);
        assertTrue(injected(msg));
        assertFalse(msg.getResponseBody().toString().contains("default-src"));
    }

    @Test
    void aMetaPolicyThatStaysIsDiagnosed() throws Exception {
        String html =
                "<html><head><meta http-equiv=\"Content-Security-Policy\""
                        + " content=\"default-src &Hat;\"></head></html>";
        assertTrue(injected(respond("document", html, null)));
        assertTrue(diagnosed("meta-csp-kept"));
    }

    @Test
    void onlyDocumentsGetTheProbe() throws Exception {
        String html = "<html><body>CW</body></html>";
        for (String dest : new String[] {"document", "iframe", "frame", "object", "embed"}) {
            assertTrue(injected(respond(dest, html, null)), dest);
        }
        assertFalse(diagnosed("skipped-destination"));
        assertFalse(injected(respond("empty", html, null)));
        assertTrue(diagnosed("skipped-destination"));
    }

    @Test
    void withoutTheDestinationHeaderADocumentStartIsNeeded() throws Exception {
        for (String html :
                new String[] {
                    "<head></head>",
                    "<body>CW</body>",
                    "<!--" + "CW ".repeat(3_000) + "--><html></html>"
                }) {
            assertTrue(injected(respond(null, html, null)));
        }
        assertFalse(injected(respond(null, "<header>CW</header>", null)));
        assertTrue(diagnosed("skipped-destination"));
    }

    @Test
    void aBlockingSandboxIsDiagnosed() throws Exception {
        respond("document", "<html></html>", "sandbox allow-forms");
        assertTrue(diagnosed("probe-blocked-sandbox"));
    }

    private PendingProbe probe() throws Exception {
        return extension
                .getTokenStore()
                .create(PAGE, 1, new HttpRequestHeader("GET " + PAGE + " HTTP/1.1\r\n\r\n"));
    }

    private HttpMessage post(PendingProbe probe, String body) throws Exception {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                "POST https://crimsonwall.com"
                        + ProbeScriptBuilder.REPORT_PATH
                        + "?t="
                        + probe.token
                        + " HTTP/1.1\r\nHost: crimsonwall.com\r\n\r\n");
        msg.setRequestBody(body);
        msg.setResponseHeader(new HttpResponseHeader());
        assertTrue(new ReportOverrideListener(extension).onHttpRequestSend(msg));
        return msg;
    }

    @Test
    void theReportListenerAppliesTheReportLimit() throws Exception {
        PendingProbe probe = probe();
        for (int i = 0; i < 100 && !diagnosed("report-limit"); i++) {
            post(probe, "{}");
        }
        assertTrue(diagnosed("report-limit"));
    }

    @Test
    void aReportForADisabledProbeStaysInTheProxy() throws Exception {
        PendingProbe probe = probe();
        config.setProbeEnabled(false);
        assertEquals(204, post(probe, "{}").getResponseHeader().getStatusCode());
        assertEquals(0, extension.getStore().pageCount());
    }

    private static JSONObject report(int count, String check) {
        JSONObject report = new JSONObject();
        report.put(
                "techniques",
                new JSONArray()
                        .put(new JSONObject().put("id", "canvas").put("count", count)));
        JSONArray checks = new JSONArray();
        if (check != null) {
            checks.put(new JSONObject().put("id", check));
        }
        report.put("checks", checks);
        return report;
    }

    @Test
    void runningTotalsAreNotCountedTwice() throws Exception {
        PendingProbe probe = probe();
        ReportProcessor.process(extension, probe, report(5, null));
        ReportProcessor.process(extension, probe, report(7, null));
        assertEquals(
                7,
                extension
                        .getStore()
                        .getHost("crimsonwall.com")
                        .getTechniques()
                        .get("canvas")
                        .count);
    }

    @Test
    void unfinishedChecksDoNotRemoveEarlierChecks() throws Exception {
        ReportProcessor.process(extension, probe(), report(1, "canvas_noise"));
        // A new load sends the fallback report first. The old check must stay.
        PendingProbe next = probe();
        ReportProcessor.process(extension, next, report(1, null).put("checksComplete", false));
        assertEquals(1, extension.getStore().getPage(PAGE).getChecks().size());
        // The complete report of the same load replaces the old checks.
        ReportProcessor.process(extension, next, report(1, null));
        assertEquals(0, extension.getStore().getPage(PAGE).getChecks().size());
    }
}
