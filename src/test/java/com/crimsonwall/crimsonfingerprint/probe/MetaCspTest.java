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
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.CspMode;
import java.time.Duration;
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

    /** A page with unclosed tags must not stall the proxy thread. */
    @Test
    void unclosedMetaTagsAreReadInLinearTime() {
        for (String body :
                new String[] {
                    "<meta ".repeat(200_000),
                    "<meta " + "http-equiv=content-security-policy ".repeat(100_000),
                    "<!--a--!>".repeat(100_000) + "<script>" + "</".repeat(100_000),
                    "<meta http-equiv=content-security-policy content=\"".repeat(50_000),
                    "<script>" + "<!--<script></script>-->".repeat(50_000)
                }) {
            assertTimeoutPreemptively(
                    Duration.ofSeconds(5),
                    () -> ProbeScriptBuilder.relaxMetaCsp(body, CspMode.RELAX));
        }
    }

    /** A reference holds a semicolon. That semicolon must not split the policy. */
    @Test
    void characterReferencesAreDecodedBeforeTheSplit() {
        String html =
                "<meta http-equiv=\"Content-Security-Policy\""
                        + " content=\"form-action &#39;self&#x27;; default-src &apos;self&apos;\">";
        assertEquals(
                "<meta http-equiv=\"Content-Security-Policy\" content=\"form-action 'self'\">",
                ProbeScriptBuilder.relaxMetaCsp(html, CspMode.RELAX));
    }

    @Test
    void theResultIsEncodedForTheAttribute() {
        String html =
                "<meta http-equiv=Content-Security-Policy"
                        + " content='form-action https://crimsonwall.com/?a=1&amp;b=\"'>";
        assertEquals(
                "<meta http-equiv=Content-Security-Policy"
                        + " content=\"form-action https://crimsonwall.com/?a=1&amp;b=&quot;\">",
                ProbeScriptBuilder.relaxMetaCsp(html, CspMode.RELAX));
    }

    @Test
    void anUnknownReferenceKeepsTheTag() {
        String html =
                "<meta http-equiv=\"Content-Security-Policy\""
                        + " content=\"form-action &Hat; default-src 'self'\">";
        assertEquals(html, ProbeScriptBuilder.relaxMetaCsp(html, CspMode.RELAX));
    }

    @Test
    void stripAlsoRemovesAPolicyThatCannotBeRead() {
        String html =
                "<meta http-equiv=\"Content-Security-Policy\""
                        + " content=\"form-action &Hat; default-src 'self'\">CW";
        assertEquals("CW", ProbeScriptBuilder.relaxMetaCsp(html, CspMode.STRIP));
    }

    @Test
    void tabAndNewLineReferencesAreRead() {
        for (String reference : new String[] {"&Tab;", "&NewLine;"}) {
            String html =
                    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self';"
                            + reference
                            + "script-src 'none'; base-uri 'none'\">";
            assertEquals(
                    "<meta http-equiv=\"Content-Security-Policy\" content=\"base-uri 'none'\">",
                    ProbeScriptBuilder.relaxMetaCsp(html, CspMode.RELAX));
        }
    }

    /** The rewriter must end a comment or a script where a browser ends it. */
    @Test
    void commentsAndScriptsEndAsInABrowser() {
        String meta = "<meta http-equiv=content-security-policy content=\"script-src none\">";
        // Each prefix is complete markup, so the meta tag after it is a real tag.
        for (String prefix :
                new String[] {
                    "<!-->",
                    "<!--->",
                    "<!----!>",
                    "<!--!> x -->",
                    "<!---!> x -->",
                    "<!-- x --!>",
                    "<script><!--document.write('<script></script><a t=\"')--></script>",
                    "<script><!-- <script> --></script>",
                    "<script><!--></script>",
                    "<script>a = '<script>';</script>",
                    "<script><!-- x </script>"
                }) {
            assertEquals(prefix, ProbeScriptBuilder.relaxMetaCsp(prefix + meta, CspMode.STRIP));
        }
        // Here the tag is text of a comment or of a script, so it must stay.
        for (String html :
                new String[] {
                    "<!--!>" + meta + "-->",
                    "<script><!-- <script></script>" + meta + "</script>",
                    "<script><!-- <script>" + meta
                }) {
            assertEquals(html, ProbeScriptBuilder.relaxMetaCsp(html, CspMode.STRIP));
        }
    }

    /** Only a real meta tag of the page is a policy. */
    @Test
    void textThatIsNotAMetaTagIsUnchanged() {
        String meta = "<meta http-equiv='Content-Security-Policy' content='script-src none'>";
        for (String html :
                new String[] {
                    "<iframe srcdoc=\"" + meta + "\"></iframe>",
                    "<script>var a = \"" + meta + "\";</script>",
                    "<style>/* " + meta + " */</style>",
                    "<textarea>" + meta + "</textarea>",
                    "<title>" + meta + "</title>",
                    "<template><template></template>" + meta + "</template>",
                    "<!-- " + meta + " -->",
                    "<div title='" + meta.replace('\'', '"') + "'></div>"
                }) {
            assertEquals(html, ProbeScriptBuilder.relaxMetaCsp(html, CspMode.STRIP), html);
            // A real tag after the construct is still found.
            assertEquals(html, ProbeScriptBuilder.relaxMetaCsp(html + meta, CspMode.STRIP), html);
        }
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
