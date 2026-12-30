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
package com.crimsonwall.crimsonfingerprint.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.CspMode;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.ScopeMode;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FingerprintConfigTest {

    @Test
    void defaultsAndPersistenceRoundTrip(@TempDir Path dir) {
        FingerprintConfig config = new FingerprintConfig(dir.toFile());
        assertTrue(config.isPassiveEnabled());
        assertTrue(config.isProbeEnabled());
        assertEquals(ScopeMode.IN_SCOPE, config.getProbeScopeMode());
        assertTrue(config.isRedactQueryValues());
        assertEquals(CspMode.RELAX, config.getCspMode());
        assertEquals(FingerprintConfig.DEFAULT_SETTLE_MS, config.getProbeSettleMs());
        assertEquals(Severity.LOW, config.getMinAlertSeverity());

        config.setPassiveEnabled(false);
        config.setProbeEnabled(false);
        config.setProbeScopeMode(ScopeMode.IN_SCOPE);
        config.setCspMode(CspMode.STRIP);
        config.setProbeSettleMs(5000);
        config.setProbeFollowUpMs(0);
        config.setCaptureNetwork(false);
        config.setCaptureArtifacts(false);
        config.setRunChecks(false);
        config.setRaiseAlerts(false);
        config.setMinAlertSeverity(Severity.HIGH);
        config.setMaxPages(123);
        config.setRedactQueryValues(false);
        config.setProbeExcludePatterns("logout\n/static/");
        config.save();

        FingerprintConfig reloaded = new FingerprintConfig(dir.toFile());
        assertFalse(reloaded.isPassiveEnabled());
        assertFalse(reloaded.isProbeEnabled());
        assertEquals(ScopeMode.IN_SCOPE, reloaded.getProbeScopeMode());
        assertEquals(CspMode.STRIP, reloaded.getCspMode());
        assertEquals(5000, reloaded.getProbeSettleMs());
        assertEquals(0, reloaded.getProbeFollowUpMs());
        assertFalse(reloaded.isCaptureNetwork());
        assertFalse(reloaded.isCaptureArtifacts());
        assertFalse(reloaded.isRunChecks());
        assertFalse(reloaded.isRaiseAlerts());
        assertEquals(Severity.HIGH, reloaded.getMinAlertSeverity());
        assertEquals(123, reloaded.getMaxPages());
        assertFalse(reloaded.isRedactQueryValues());
        assertEquals("logout\n/static/", reloaded.getProbeExcludePatterns());
    }

    @Test
    void clampsOutOfRangeValues(@TempDir Path dir) {
        FingerprintConfig config = new FingerprintConfig(dir.toFile());
        config.setProbeSettleMs(-5);
        assertEquals(0, config.getProbeSettleMs());
        config.setProbeSettleMs(999999);
        assertEquals(FingerprintConfig.MAX_SETTLE_MS, config.getProbeSettleMs());
        config.setMaxPages(-1);
        assertEquals(10, config.getMaxPages());
        config.setMaxPages(999999);
        assertEquals(FingerprintConfig.MAX_PAGES_LIMIT, config.getMaxPages());
        config.setProbeFollowUpMs(-10);
        assertEquals(0, config.getProbeFollowUpMs());
    }

    @Test
    void excludePatternValidation() {
        assertEquals("", FingerprintConfig.validateExcludePatterns("  \n "));
        assertEquals("a.*\nb", FingerprintConfig.validateExcludePatterns(" a.* \n\nb\n"));
        assertThrows(IllegalArgumentException.class, () -> FingerprintConfig.validateExcludePatterns("["));
        assertTrue(FingerprintConfig.matchesAny("https://example.com/logout", "logout"));
        assertFalse(FingerprintConfig.matchesAny("https://example.com/page", "logout"));
        assertFalse(FingerprintConfig.matchesAny("https://example.com/page", ""));
    }
}
