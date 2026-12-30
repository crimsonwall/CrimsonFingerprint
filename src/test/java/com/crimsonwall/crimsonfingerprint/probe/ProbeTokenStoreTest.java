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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore.PendingProbe;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpRequestHeader;

class ProbeTokenStoreTest {

    @Test
    void createsStoresAndReusesToken() throws Exception {
        ProbeTokenStore store = new ProbeTokenStore();
        HttpRequestHeader header =
                new HttpRequestHeader(
                        "GET http://example.com/page HTTP/1.1\r\nHost: example.com\r\n"
                                + "User-Agent: TestAgent/1.0\r\nAccept-Language: en-US,en;q=0.9\r\n"
                                + "Sec-CH-UA-Platform: \"Linux\"\r\nSec-CH-UA-Mobile: ?0\r\n\r\n");
        PendingProbe probe = store.create("http://example.com/page", 42, header);
        assertNotNull(probe.token);
        assertEquals(32, probe.token.length());
        assertEquals("example.com", probe.host);
        assertEquals(42, probe.historyId);
        assertEquals("TestAgent/1.0", probe.userAgent);
        assertEquals("en-US,en;q=0.9", probe.acceptLanguage);
        assertEquals("\"Linux\"", probe.secChUaPlatform);
        assertEquals("?0", probe.secChUaMobile);
        assertEquals(1, store.size());
        assertEquals(1, store.awaitingReportCount());
        store.markReported(probe);
        assertEquals(0, store.awaitingReportCount());
        assertEquals(1, store.size());
        PendingProbe again = store.get(probe.token);
        assertNotNull(again);
        assertEquals(probe.token, again.token);
        assertNull(store.get("missing"));
        store.clear();
        assertEquals(0, store.size());
    }

    @Test
    void tokensAreUnique() throws Exception {
        ProbeTokenStore store = new ProbeTokenStore();
        HttpRequestHeader header =
                new HttpRequestHeader("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n");
        String first = store.create("http://example.com/", -1, header).token;
        String second = store.create("http://example.com/", -1, header).token;
        assertTrue(!first.equals(second));
    }
}
