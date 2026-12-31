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
package com.crimsonwall.crimsonfingerprint.state;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.store.FingerprintStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SessionStateStoreTest {

    @Test
    void saveAndLoadRoundTrip(@TempDir Path dir) throws Exception {
        FingerprintStore store = new FingerprintStore();
        FingerprintReport r = new FingerprintReport("https://example.com/a", "example.com", 1000L);
        JSONObject probe = new JSONObject();
        probe.put("phase", "load");
        probe.put("environment", new JSONObject().put("userAgent", "UA"));
        r.update(probe, List.of(), 9, 2000L);
        store.putPage(r);

        Path file = dir.resolve("session-1.json");
        SessionStateStore.save(file, store);
        assertTrue(Files.isRegularFile(file));

        FingerprintStore restored = new FingerprintStore();
        SessionStateStore.load(file, restored);
        assertEquals(1, restored.pageCount());
        assertNotNull(restored.getPage("https://example.com/a"));
        assertEquals(9, restored.getPage("https://example.com/a").getHistoryId());
        assertEquals("load", restored.getPage("https://example.com/a").getProbePhase());
    }

    /** Saves from two threads share one temporary file. */
    @Test
    void parallelSavesKeepTheFileComplete(@TempDir Path dir) throws Exception {
        FingerprintStore store = new FingerprintStore();
        for (int i = 0; i < 100; i++) {
            store.putPage(
                    new FingerprintReport(
                            "https://crimsonwall.com/CW-" + i, "crimsonwall.com", i));
        }
        Path file = dir.resolve("session-1.json");
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Callable<Void>> saves = new ArrayList<>();
            for (int i = 0; i < 40; i++) {
                saves.add(
                        () -> {
                            SessionStateStore.save(file, store);
                            return null;
                        });
            }
            for (Future<Void> save : pool.invokeAll(saves)) {
                save.get();
            }
        } finally {
            pool.shutdown();
        }
        FingerprintStore restored = new FingerprintStore();
        SessionStateStore.load(file, restored);
        assertEquals(100, restored.pageCount());
    }

    @Test
    void missingOrUnsupportedFileIsIgnored(@TempDir Path dir) throws Exception {
        FingerprintStore restored = new FingerprintStore();
        SessionStateStore.load(dir.resolve("missing.json"), restored);
        assertEquals(0, restored.pageCount());

        Path bad = dir.resolve("bad.json");
        Files.writeString(bad, "{\"version\":99,\"pages\":[]}");
        SessionStateStore.load(bad, restored);
        assertEquals(0, restored.pageCount());
    }
}
