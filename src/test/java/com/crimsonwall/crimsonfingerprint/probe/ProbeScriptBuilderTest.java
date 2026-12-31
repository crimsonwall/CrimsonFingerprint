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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.CspMode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.network.HttpResponseHeader;

class ProbeScriptBuilderTest {

    private static FingerprintConfig config(@TempDir Path dir) {
        FingerprintConfig c = new FingerprintConfig(dir.toFile());
        c.setProbeSettleMs(1234);
        c.setProbeFollowUpMs(5678);
        c.setCaptureNetwork(false);
        c.setCaptureArtifacts(false);
        c.setRunChecks(false);
        return c;
    }

    @Test
    void buildsPersonalisedScriptWithoutClosingScriptTag(@TempDir Path dir) {
        FingerprintConfig c = config(dir);
        String script = ProbeScriptBuilder.buildScript(c, "a1b2c3d4");
        assertTrue(script.contains("a1b2c3d4"));
        assertTrue(script.contains("settleMs: 1234"));
        assertTrue(script.contains("followUpMs: 5678"));
        assertTrue(script.contains("captureNetwork: false"));
        assertTrue(script.contains("captureArtifacts: false"));
        assertTrue(script.contains("runChecks: false"));
        assertFalse(script.contains("__CF_TOKEN__"));
        assertFalse(script.contains("</script"));
        String block = ProbeScriptBuilder.buildScriptBlock(c, "a1b2c3d4");
        assertTrue(block.startsWith("<script data-crimsonfingerprint=\"1\">"));
        assertTrue(block.endsWith("</script>"));
        String tag = ProbeScriptBuilder.buildScriptTag("a1b2c3d4<>");
        assertEquals(
                "<script data-crimsonfingerprint=\"1\" src=\"/__crimsonfingerprint__/probe.js?t=a1b2c3d4\"></script>",
                tag);
    }

    @Test
    void injectsAfterHeadOpeningTag() {
        String html = "<!doctype html><html><head lang=\"en\"><title>x</title></head><body>hi</body></html>";
        String out = ProbeScriptBuilder.inject(html, "<script data-crimsonfingerprint=\"1\"></script>");
        int marker = out.indexOf("data-crimsonfingerprint");
        int title = out.indexOf("<title>");
        assertTrue(marker > 0);
        assertTrue(marker < title);
        assertTrue(out.startsWith("<!doctype html><html><head lang=\"en\"><script"));
    }

    @Test
    void skipsCommentedHeadAndUsesRealOne() {
        String html =
                "<!-- <head> fake --><!doctype html><html><head><script>var a='<head>';</script></head></html>";
        int idx = ProbeScriptBuilder.insertionIndex(html);
        assertEquals(html.indexOf("<head>", html.indexOf("-->")) + "<head>".length(), idx);
    }

    @Test
    void fallsBackToHtmlThenDoctypeThenStart() {
        assertEquals(
                "<html>".length(),
                ProbeScriptBuilder.insertionIndex("<html><body>hi</body></html>"));
        assertEquals(
                "<!doctype html>".length(),
                ProbeScriptBuilder.insertionIndex("<!doctype html><p>no html tag</p>"));
        assertEquals(0, ProbeScriptBuilder.insertionIndex("<p>bare fragment</p>"));
        String bom = "\uFEFF<!doctype html><html></html>";
        assertEquals(
                bom.indexOf("<html>") + "<html>".length(), ProbeScriptBuilder.insertionIndex(bom));
    }

    @Test
    void skipsTemplateNoscriptAndSvgContentBeforeHead() {
        String html =
                "<html><template><head>fake</head></template><noscript><head>fake</head></noscript>"
                        + "<svg><head>fake</head></svg><head><title>real</title></head></html>";
        int idx = ProbeScriptBuilder.insertionIndex(html);
        assertEquals(html.lastIndexOf("<head>") + "<head>".length(), idx);
    }

    @Test
    void doesNotInjectTwice() {
        String html = "<html><head></head><body></body></html>";
        String block = "<script data-crimsonfingerprint=\"1\"></script>";
        String once = ProbeScriptBuilder.inject(html, block);
        String twice = ProbeScriptBuilder.inject(once, block);
        assertEquals(once, twice);
    }

    @Test
    void cspModesBehaveAsDocumented() throws Exception {
        for (CspMode mode : CspMode.values()) {
            HttpResponseHeader header =
                    new HttpResponseHeader(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                                    + "Content-Security-Policy: default-src 'self'\r\n"
                                    + "Content-Security-Policy-Report-Only: default-src 'self'\r\n\r\n");
            boolean changed = ProbeScriptBuilder.applyCsp(header, mode);
            if (mode == CspMode.LEAVE) {
                assertFalse(changed);
                assertNotNull(header.getHeader("Content-Security-Policy"));
                assertNotNull(header.getHeader("Content-Security-Policy-Report-Only"));
            } else if (mode == CspMode.RELAX) {
                assertTrue(changed);
                assertEquals(null, header.getHeader("Content-Security-Policy"));
                assertNotNull(header.getHeader("Content-Security-Policy-Report-Only"));
            } else {
                assertTrue(changed);
                assertEquals(null, header.getHeader("Content-Security-Policy"));
                assertEquals(null, header.getHeader("Content-Security-Policy-Report-Only"));
            }
        }
    }

    @Test
    void relaxKeepsPoliciesSeparate() throws Exception {
        HttpResponseHeader header =
                new HttpResponseHeader(
                        "HTTP/1.1 200 OK\r\n"
                                + "Content-Security-Policy: frame-ancestors 'self'; default-src 'self'\r\n"
                                + "Content-Security-Policy: frame-ancestors 'none', object-src 'none'\r\n\r\n");
        ProbeScriptBuilder.applyCsp(header, CspMode.RELAX);
        assertEquals(
                List.of("frame-ancestors 'self'", "frame-ancestors 'none'", "object-src 'none'"),
                header.getHeaderValues("Content-Security-Policy"));
    }

    @Test
    void sandboxIsKeptAndReported() throws Exception {
        for (String[] test :
                new String[][] {
                    {"sandbox allow-forms", "true"},
                    {"sandbox allow-scripts", "true"},
                    {"sandbox", "true"},
                    {"sandbox allow-scripts allow-same-origin", "false"},
                    {"default-src 'self'", "false"}
                }) {
            HttpResponseHeader header =
                    new HttpResponseHeader(
                            "HTTP/1.1 200 OK\r\nContent-Security-Policy: " + test[0] + "\r\n\r\n");
            ProbeScriptBuilder.applyCsp(header, CspMode.RELAX);
            assertEquals(
                    Boolean.parseBoolean(test[1]),
                    ProbeScriptBuilder.sandboxBlocksProbe(header),
                    test[0]);
            if (test[0].startsWith("sandbox")) {
                assertEquals(test[0], header.getHeader("Content-Security-Policy"));
            }
        }
    }

    @Test
    void templateContainsAllPlaceholders() throws Exception {
        String template =
                Files.readString(
                        Path.of(
                                "src/main/resources/com/crimsonwall/crimsonfingerprint/probe.js"));
        for (String placeholder :
                new String[] {
                    "__CF_TOKEN__",
                    "__CF_REPORT_URL__",
                    "__CF_SETTLE_MS__",
                    "__CF_FOLLOWUP_MS__",
                    "__CF_CAPTURE_NETWORK__",
                    "__CF_CAPTURE_ARTIFACTS__",
                    "__CF_RUN_CHECKS__"
                }) {
            assertTrue(template.contains(placeholder), placeholder);
        }
    }
}
