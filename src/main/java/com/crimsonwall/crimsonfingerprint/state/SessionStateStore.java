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

import com.crimsonwall.crimsonfingerprint.store.FingerprintStore;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONObject;

/** JSON persistence of per-session probe reports and detected technologies. */
public final class SessionStateStore {

    private static final Logger LOGGER = LogManager.getLogger(SessionStateStore.class);
    private static final int VERSION = 1;

    private SessionStateStore() {}

    /** Writes the state. The lock stops two saves from using the temporary file together. */
    public static synchronized void save(Path file, FingerprintStore store) throws IOException {
        JSONObject root = new JSONObject();
        root.put("version", VERSION);
        JSONObject state = store == null ? new JSONObject() : store.exportState();
        root.put("pages", state.optJSONArray("pages"));
        root.put("hosts", state.optJSONArray("hosts"));
        if (file.getParent() != null) {
            Files.createDirectories(file.getParent());
        }
        Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
        Files.writeString(tmp, root.toString(2), StandardCharsets.UTF_8);
        try {
            Files.move(
                    tmp,
                    file,
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    public static void load(Path file, FingerprintStore store) {
        if (file == null || store == null || !Files.isRegularFile(file)) {
            return;
        }
        try {
            JSONObject root = new JSONObject(Files.readString(file, StandardCharsets.UTF_8));
            if (root.optInt("version", 0) != VERSION) {
                LOGGER.warn("Ignoring Crimson Fingerprint session state with unsupported version");
                return;
            }
            store.importState(root);
        } catch (Exception e) {
            LOGGER.warn("Could not load Crimson Fingerprint session state from {}: {}", file, e.getMessage());
        }
    }
}
