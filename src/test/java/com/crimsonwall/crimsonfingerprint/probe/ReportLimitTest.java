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

import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore.PendingProbe;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpRequestHeader;

/** Limits for reports of one probe token. */
class ReportLimitTest {

    @Test
    void oneTokenCanSendOnlyAFewReports() throws Exception {
        ProbeTokenStore tokens = new ProbeTokenStore();
        PendingProbe pending =
                tokens.create(
                        "https://crimsonwall.com/",
                        1,
                        new HttpRequestHeader("GET https://crimsonwall.com/ HTTP/1.1\r\n\r\n"));
        for (int i = 0; i < 3; i++) {
            assertTrue(tokens.acceptReport(pending));
        }
        assertFalse(tokens.acceptReport(pending));
    }

    @Test
    void repeatedTotalsAreNotAddedTwice() {
        PendingProbe pending =
                new PendingProbe(
                        "CW-token", "https://crimsonwall.com/", "crimsonwall.com", 0,
                        "", "", "", "", "", 0L);
        JSONArray totals = new JSONArray().put(new JSONObject().put("id", "canvas").put("count", 5));
        ReportProcessor.newCalls(pending, totals);
        assertEquals(0, ReportProcessor.newCalls(pending, totals).getJSONObject(0).getInt("count"));
    }
}
