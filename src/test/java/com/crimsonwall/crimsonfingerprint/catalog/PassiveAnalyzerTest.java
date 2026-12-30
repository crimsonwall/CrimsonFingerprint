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

import com.crimsonwall.crimsonfingerprint.catalog.PassiveAnalyzer.PassiveScanResult;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpResponseHeader;

class PassiveAnalyzerTest {

    private static final FingerprintCatalog CATALOG = FingerprintCatalog.loadDefault();

    @Test
    void detectsVendorTechniquesCookiesAndClientHints() throws Exception {
        String body =
                "<html><head>"
                        + "<script src=\"https://cdn.jsdelivr.net/npm/@fingerprintjs/fingerprintjs@4/dist/fp.min.js\"></script>"
                        + "<script>"
                        + "const c=document.createElement('canvas');"
                        + "const ctx=c.getContext('2d');ctx.fillText('x',1,1);ctx.measureText('x');"
                        + "const u=c.toDataURL();const gl=c.getContext('webgl');"
                        + "gl.getExtension('WEBGL_debug_renderer_info');"
                        + "navigator.hardwareConcurrency;"
                        + "</script></head><body>datadome</body></html>";
        HttpMessage msg = new HttpMessage();
        HttpRequestHeader req =
                new HttpRequestHeader(
                        "GET http://example.com/page HTTP/1.1\r\nHost: example.com\r\n"
                                + "Cookie: _abck=abc; sessionid=xyz\r\n\r\n");
        HttpResponseHeader resp =
                new HttpResponseHeader(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                                + "Set-Cookie: datadome=abc; Path=/\r\n"
                                + "Accept-CH: Sec-CH-UA-Platform-Version, Sec-CH-UA-Model\r\n"
                                + "Critical-CH: Sec-CH-UA-Arch\r\n\r\n");
        msg.setRequestHeader(req);
        msg.setResponseHeader(resp);
        msg.setResponseBody(body);

        PassiveScanResult result =
                PassiveAnalyzer.analyzeResponse(CATALOG, body, msg.getResponseHeader(), msg.getRequestHeader());
        Set<String> vendors = result.vendors.stream().map(h -> h.vendor.getId()).collect(Collectors.toSet());
        assertTrue(vendors.contains("fingerprintjs"), "fingerprintjs: " + vendors);
        assertTrue(vendors.contains("datadome"), "datadome: " + vendors);
        assertTrue(vendors.contains("akamai"), "akamai cookie: " + vendors);
        Set<String> techniques = result.techniques.stream().map(h -> h.technique.getId()).collect(Collectors.toSet());
        assertTrue(techniques.contains("canvas"), "canvas: " + techniques);
        assertTrue(techniques.contains("webgl"), "webgl: " + techniques);
        assertTrue(techniques.contains("fonts"), "fonts: " + techniques);
        assertTrue(techniques.contains("navigator"), "navigator: " + techniques);
        assertEquals(
                List.of("sec-ch-ua-platform-version", "sec-ch-ua-model", "sec-ch-ua-arch"),
                result.highEntropyHints);
        assertTrue(result.vendors.stream().anyMatch(h -> h.kinds.stream().anyMatch(k -> k.contains("cookie"))));
    }

    @Test
    void plainPageProducesNoHits() {
        PassiveScanResult result =
                PassiveAnalyzer.analyzeResponse(
                        CATALOG,
                        "<html><body><h1>Hello</h1><p>Just text.</p></body></html>",
                        header("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"),
                        headerRequest("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"));
        assertTrue(result.vendors.isEmpty());
        assertTrue(result.techniques.isEmpty());
        assertTrue(result.highEntropyHints.isEmpty());
    }

    @Test
    void masksVisibleHtmlTextButKeepsScriptsAndAttributes() {
        PassiveScanResult article =
                PassiveAnalyzer.analyzeResponse(
                        CATALOG,
                        "<html><body><p>We compared DataDome and Akamai Bot Manager.</p></body></html>",
                        header("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"),
                        headerRequest("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"));
        assertTrue(article.vendors.isEmpty(), () -> "vendors: " + article.vendors);

        PassiveScanResult script =
                PassiveAnalyzer.analyzeResponse(
                        CATALOG,
                        "<html><body><script src=\'https://cdn.jsdelivr.net/npm/fingerprintjs\'></script><p>DataDome</p></body></html>",
                        header("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"),
                        headerRequest("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"));
        assertTrue(script.vendors.stream().anyMatch(v -> v.vendor.getId().equals("fingerprintjs")));
        assertFalse(script.vendors.stream().anyMatch(v -> v.vendor.getId().equals("datadome")));
    }

    @Test
    void cookieNameExtractionHandlesSetCookieAndRequestCookies() {
        List<String> setCookie =
                PassiveAnalyzer.cookieNames(
                        List.of("a=1; Path=/; Secure; HttpOnly", "b=2; SameSite=Lax"), true);
        assertEquals(List.of("a", "b"), setCookie);
        List<String> request =
                PassiveAnalyzer.cookieNames(List.of("path=1; secure=2; session=3"), false);
        assertEquals(List.of("path", "secure", "session"), request);
    }

    @Test
    void clientHintsOnlyHighEntropyAreReported() throws Exception {
        HttpMessage msg = new HttpMessage();
        HttpResponseHeader resp =
                header(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                                + "Accept-CH: Sec-CH-UA, Sec-CH-UA-Mobile, Sec-CH-DPR\r\n\r\n");
        msg.setResponseHeader(resp);
        PassiveScanResult result =
                PassiveAnalyzer.analyzeResponse(CATALOG, null, msg.getResponseHeader(), null);
        assertFalse(result.highEntropyHints.contains("sec-ch-ua"));
        assertTrue(result.highEntropyHints.contains("sec-ch-dpr"));
    }

    private static HttpResponseHeader header(String raw) {
        try {
            return new HttpResponseHeader(raw);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static HttpRequestHeader headerRequest(String raw) {
        try {
            return new HttpRequestHeader(raw);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
