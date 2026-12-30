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

import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.CspMode;
import org.junit.jupiter.api.Test;

/** Checks that a CSP set in a meta tag is adjusted like a CSP header. */
class MetaCspTest {

    private static final String META =
            "<html><head>"
                    + "<meta http-equiv=\"Content-Security-Policy\""
                    + " content=\"default-src 'self'; connect-src https://api.crimsonwall.com;"
                    + " frame-ancestors 'none'\">"
                    + "</head><body>CW-page</body></html>";

    @Test
    void relaxKeepsOnlyFramingDirectives() {
        String out = ProbeScriptBuilder.relaxMetaCsp(META, CspMode.RELAX);
        // The probe-blocking directives are gone.
        assertFalse(out.contains("connect-src"), out);
        assertFalse(out.contains("default-src"), out);
        // The framing directive stays, so the page keeps that protection.
        assertTrue(out.contains("frame-ancestors 'none'"), out);
        // The tag is still a meta CSP tag.
        assertTrue(out.contains("http-equiv=\"Content-Security-Policy\""), out);
    }

    @Test
    void relaxRemovesTheTagWhenNothingIsKept() {
        String html =
                "<html><head><meta http-equiv=\"Content-Security-Policy\""
                        + " content=\"default-src 'self'\"></head><body>CW</body></html>";
        String out = ProbeScriptBuilder.relaxMetaCsp(html, CspMode.RELAX);
        assertFalse(out.contains("Content-Security-Policy"), out);
        assertTrue(out.contains("<body>CW</body>"), out);
    }

    @Test
    void stripRemovesTheMetaPolicy() {
        String out = ProbeScriptBuilder.relaxMetaCsp(META, CspMode.STRIP);
        assertFalse(out.contains("Content-Security-Policy"), out);
    }

    @Test
    void leaveChangesNothing() {
        assertEquals(META, ProbeScriptBuilder.relaxMetaCsp(META, CspMode.LEAVE));
    }

    @Test
    void aPageWithNoMetaCspIsUnchanged() {
        String html = "<html><head><title>CW</title></head><body>x</body></html>";
        assertEquals(html, ProbeScriptBuilder.relaxMetaCsp(html, CspMode.RELAX));
    }
}
