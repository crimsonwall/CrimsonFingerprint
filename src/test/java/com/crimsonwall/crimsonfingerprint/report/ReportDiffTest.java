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

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;

class ReportDiffTest {

    private static JSONObject snapshot(long ts, String checkId, String technique, String request, String ua) {
        JSONObject s = new JSONObject();
        s.put("timestamp", ts);
        JSONArray checks = new JSONArray();
        checks.put(new JSONObject().put("id", checkId).put("severity", "MEDIUM").put("detail", "d").put("evidence", "e"));
        s.put("checks", checks);
        s.put("techniques", new JSONArray().put(technique));
        s.put("requests", new JSONArray().put(request));
        s.put("cookiesSet", new JSONArray().put("c1"));
        s.put("storageSet", new JSONArray());
        JSONObject env = new JSONObject();
        env.put("userAgent", ua);
        env.put("platform", "Linux x86_64");
        s.put("environment", env);
        return s;
    }

    @Test
    void detectsAddedRemovedAndEnvironmentChanges() {
        JSONObject baseline = snapshot(1000, "canvas_noise", "canvas", "https://example.com/a", "UA1");
        JSONObject current = snapshot(2000, "native_tampering", "canvas", "https://example.com/b", "UA2");
        current.put("techniques", new JSONArray().put("canvas").put("webgl"));
        JSONObject diff = ReportDiff.compute(baseline, current);
        assertTrue(diff.getBoolean("hasChanges"));
        assertEquals(1, diff.getJSONArray("addedChecks").length());
        assertEquals("native_tampering", diff.getJSONArray("addedChecks").getJSONObject(0).getString("id"));
        assertEquals(1, diff.getJSONArray("removedChecks").length());
        assertEquals("canvas_noise", diff.getJSONArray("removedChecks").getJSONObject(0).getString("id"));
        assertEquals(1, diff.getJSONArray("addedTechniques").length());
        assertEquals("webgl", diff.getJSONArray("addedTechniques").getString(0));
        assertEquals(1, diff.getJSONArray("addedRequests").length());
        assertEquals(1, diff.getJSONArray("removedRequests").length());
        JSONObject env = diff.getJSONObject("environmentChanges");
        assertTrue(env.has("userAgent"));
        assertFalse(env.has("platform"));
    }

    @Test
    void identicalSnapshotsHaveNoChanges() {
        JSONObject s = snapshot(1000, "canvas_noise", "canvas", "https://example.com/a", "UA");
        JSONObject diff = ReportDiff.compute(s, s);
        assertFalse(diff.getBoolean("hasChanges"));
        assertEquals(0, diff.getJSONArray("addedChecks").length());
    }
}
