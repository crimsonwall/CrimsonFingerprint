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

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

class ReportSanitizerTest {

    @Test
    void stripsTokenCapsFieldsAndCounts() {
        JSONObject raw = new JSONObject();
        raw.put("token", "secret-token");
        raw.put("page", "x".repeat(5000));
        raw.put("deep", new JSONObject().put("count", 999999999));
        JSONArray arr = new JSONArray();
        for (int i = 0; i < 500; i++) {
            arr.put("item" + i);
        }
        raw.put("items", arr);
        JSONObject clean = ReportSanitizer.sanitize(raw, true);
        assertFalse(clean.has("token"));
        assertEquals(ReportSanitizer.MAX_STRING, clean.getString("page").length());
        assertEquals(ReportSanitizer.MAX_COUNT, clean.getJSONObject("deep").getInt("count"));
        assertEquals(ReportSanitizer.MAX_ARRAY, clean.getJSONArray("items").length());
    }

    @Test
    void redactsQueryValuesButKeepsKeysAndPath() {
        JSONObject raw = new JSONObject();
        JSONObject artifacts = new JSONObject();
        JSONArray requests = new JSONArray();
        requests.put(new JSONObject().put("url", "https://example.com/collect?fp=abc123&screen=1920&flag"));
        artifacts.put("requests", requests);
        raw.put("artifacts", artifacts);
        JSONObject clean = ReportSanitizer.sanitize(raw, true);
        String url = clean.getJSONObject("artifacts").getJSONArray("requests").getJSONObject(0).getString("url");
        assertEquals("https://example.com/collect?fp=[redacted]&screen=[redacted]&flag", url);

        JSONObject unredacted = ReportSanitizer.sanitize(raw, false);
        String rawUrl =
                unredacted.getJSONObject("artifacts").getJSONArray("requests").getJSONObject(0).getString("url");
        assertTrue(rawUrl.contains("fp=abc123"));
    }

    @Test
    void redactUrlQueryHandlesFragmentsAndNoQuery() {
        assertEquals("https://example.com/a", ReportSanitizer.redactUrlQuery("https://example.com/a"));
        assertEquals(
                "https://example.com/a?x=[redacted]#frag",
                ReportSanitizer.redactUrlQuery("https://example.com/a?x=1#frag"));
        assertEquals("", ReportSanitizer.redactUrlQuery(null));
    }
}
