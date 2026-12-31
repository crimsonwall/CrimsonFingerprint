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

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.apache.commons.configuration.ConfigurationException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/**
 * CrimsonFingerprint configuration, persisted to {@code <zap home>/crimsonfingerprint/config.xml}.
 */
public final class FingerprintConfig {

    private static final Logger LOGGER = LogManager.getLogger(FingerprintConfig.class);

    private static final String CONFIG_DIR = "crimsonfingerprint";
    private static final String CONFIG_FILE = "config.xml";

    public enum ScopeMode {
        ALL,
        IN_SCOPE
    }

    public enum CspMode {
        RELAX,
        STRIP,
        LEAVE
    }

    public static final int DEFAULT_SETTLE_MS = 2000;
    public static final int DEFAULT_FOLLOWUP_MS = 8000;
    public static final int MAX_SETTLE_MS = 20000;
    public static final int DEFAULT_MAX_PAGES = 500;
    public static final int MAX_PAGES_LIMIT = 5000;

    private final File configFile;
    private final ZapXmlConfiguration config;

    private volatile boolean passiveEnabled = true;
    private volatile boolean passiveScanScripts = true;
    private volatile boolean passiveScopeOnly = false;
    private volatile String catalogOverridePath = "";
    private volatile boolean probeEnabled = true;
    private volatile ScopeMode probeScopeMode = ScopeMode.IN_SCOPE;
    private volatile String probeExcludePatterns = "";
    private volatile int probeSettleMs = DEFAULT_SETTLE_MS;
    private volatile int probeFollowUpMs = DEFAULT_FOLLOWUP_MS;
    private volatile boolean captureNetwork = true;
    private volatile boolean captureArtifacts = true;
    private volatile boolean runChecks = true;
    private volatile CspMode cspMode = CspMode.RELAX;
    private volatile boolean raiseAlerts = true;
    private volatile Severity minAlertSeverity = Severity.LOW;
    private volatile int maxPages = DEFAULT_MAX_PAGES;
    private volatile boolean redactQueryValues = true;

    public FingerprintConfig() {
        configFile = new File(new File(zapHome(), CONFIG_DIR), CONFIG_FILE);
        config = new ZapXmlConfiguration();
        config.setFile(configFile);
        config.setAutoSave(false);
        load();
    }

    public FingerprintConfig(File configDir) {
        configFile = new File(configDir, CONFIG_FILE);
        config = new ZapXmlConfiguration();
        config.setFile(configFile);
        config.setAutoSave(false);
        load();
    }

    private static String zapHome() {
        try {
            return Constant.getZapHome();
        } catch (RuntimeException e) {
            return ".";
        }
    }

    /** Loads configuration from disk, applying defaults for absent keys. */
    public void load() {
        try {
            if (configFile.isFile()) {
                config.load();
            }
        } catch (ConfigurationException e) {
            LOGGER.warn("Could not load Crimson Fingerprint config, using defaults", e);
        }
        passiveEnabled = config.getBoolean("passive.enabled", true);
        passiveScanScripts = config.getBoolean("passive.scanScripts", true);
        passiveScopeOnly = config.getBoolean("passive.scopeOnly", false);
        catalogOverridePath = config.getString("catalog.overridePath", "");
        probeEnabled = config.getBoolean("probe.enabled", true);
        probeScopeMode = parseEnum(ScopeMode.class, config.getString("probe.scopeMode", "IN_SCOPE"), ScopeMode.IN_SCOPE);
        probeExcludePatterns = config.getString("probe.excludePatterns", "");
        probeSettleMs = clamp(config.getInt("probe.settleMs", DEFAULT_SETTLE_MS), 0, MAX_SETTLE_MS);
        probeFollowUpMs = clamp(config.getInt("probe.followUpMs", DEFAULT_FOLLOWUP_MS), 0, 60000);
        captureNetwork = config.getBoolean("probe.captureNetwork", true);
        captureArtifacts = config.getBoolean("probe.captureArtifacts", true);
        runChecks = config.getBoolean("probe.runChecks", true);
        cspMode = parseEnum(CspMode.class, config.getString("probe.cspMode", "RELAX"), CspMode.RELAX);
        raiseAlerts = config.getBoolean("alerts.enabled", true);
        minAlertSeverity = parseEnum(Severity.class, config.getString("alerts.minSeverity", "LOW"), Severity.LOW);
        maxPages = clamp(config.getInt("store.maxPages", DEFAULT_MAX_PAGES), 10, MAX_PAGES_LIMIT);
        redactQueryValues = config.getBoolean("store.redactQueryValues", true);
    }

    /** Persists the current values atomically. */
    public void save() {
        try {
            config.setProperty("passive.enabled", passiveEnabled);
            config.setProperty("passive.scanScripts", passiveScanScripts);
            config.setProperty("passive.scopeOnly", passiveScopeOnly);
            config.setProperty("catalog.overridePath", catalogOverridePath == null ? "" : catalogOverridePath);
            config.setProperty("probe.enabled", probeEnabled);
            config.setProperty("probe.scopeMode", probeScopeMode.name());
            config.setProperty("probe.excludePatterns", probeExcludePatterns == null ? "" : probeExcludePatterns);
            config.setProperty("probe.settleMs", probeSettleMs);
            config.setProperty("probe.followUpMs", probeFollowUpMs);
            config.setProperty("probe.captureNetwork", captureNetwork);
            config.setProperty("probe.captureArtifacts", captureArtifacts);
            config.setProperty("probe.runChecks", runChecks);
            config.setProperty("probe.cspMode", cspMode.name());
            config.setProperty("alerts.enabled", raiseAlerts);
            config.setProperty("alerts.minSeverity", minAlertSeverity.name());
            config.setProperty("store.maxPages", maxPages);
            config.setProperty("store.redactQueryValues", redactQueryValues);
            File parent = configFile.getParentFile();
            if (parent != null && !parent.exists() && !parent.mkdirs()) {
                LOGGER.warn("Could not create Crimson Fingerprint config directory {}", parent);
            }
            config.save();
        } catch (ConfigurationException e) {
            LOGGER.warn("Could not save Crimson Fingerprint config: {}", e.getMessage());
        }
    }

    /** Validates and normalises a newline-separated regex exclusion list. */
    public static String validateExcludePatterns(String patterns) throws IllegalArgumentException {
        if (patterns == null || patterns.isBlank()) {
            return "";
        }
        List<String> clean = new ArrayList<>();
        for (String line : patterns.split("\\R")) {
            String p = line.trim();
            if (p.isEmpty()) {
                continue;
            }
            try {
                Pattern.compile(p);
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException("Invalid exclusion regex '" + p + "': " + e.getDescription());
            }
            clean.add(p);
        }
        return String.join("\n", clean);
    }

    public static boolean matchesAny(String value, String patterns) {
        if (value == null || patterns == null || patterns.isBlank()) {
            return false;
        }
        for (String line : patterns.split("\\R")) {
            String p = line.trim();
            if (p.isEmpty()) {
                continue;
            }
            try {
                if (Pattern.compile(p).matcher(value).find()) {
                    return true;
                }
            } catch (PatternSyntaxException e) {
                // Invalid patterns are rejected by the options panel; ignore defensively.
            }
        }
        return false;
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static <E extends Enum<E>> E parseEnum(Class<E> type, String raw, E fallback) {
        if (raw == null) {
            return fallback;
        }
        try {
            return Enum.valueOf(type, raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }

    public File getConfigFile() {
        return configFile;
    }

    public boolean isPassiveEnabled() {
        return passiveEnabled;
    }

    public void setPassiveEnabled(boolean passiveEnabled) {
        this.passiveEnabled = passiveEnabled;
    }

    public boolean isPassiveScanScripts() {
        return passiveScanScripts;
    }

    public void setPassiveScanScripts(boolean passiveScanScripts) {
        this.passiveScanScripts = passiveScanScripts;
    }

    public boolean isPassiveScopeOnly() {
        return passiveScopeOnly;
    }

    public void setPassiveScopeOnly(boolean passiveScopeOnly) {
        this.passiveScopeOnly = passiveScopeOnly;
    }

    public String getCatalogOverridePath() {
        return catalogOverridePath;
    }

    public void setCatalogOverridePath(String catalogOverridePath) {
        this.catalogOverridePath = catalogOverridePath == null ? "" : catalogOverridePath;
    }

    public boolean isProbeEnabled() {
        return probeEnabled;
    }

    public void setProbeEnabled(boolean probeEnabled) {
        this.probeEnabled = probeEnabled;
    }

    public ScopeMode getProbeScopeMode() {
        return probeScopeMode;
    }

    public void setProbeScopeMode(ScopeMode probeScopeMode) {
        this.probeScopeMode = probeScopeMode == null ? ScopeMode.ALL : probeScopeMode;
    }

    public String getProbeExcludePatterns() {
        return probeExcludePatterns;
    }

    public void setProbeExcludePatterns(String probeExcludePatterns) {
        this.probeExcludePatterns = probeExcludePatterns == null ? "" : probeExcludePatterns;
    }

    public int getProbeSettleMs() {
        return probeSettleMs;
    }

    public void setProbeSettleMs(int probeSettleMs) {
        this.probeSettleMs = clamp(probeSettleMs, 0, MAX_SETTLE_MS);
    }

    public int getProbeFollowUpMs() {
        return probeFollowUpMs;
    }

    public void setProbeFollowUpMs(int probeFollowUpMs) {
        this.probeFollowUpMs = clamp(probeFollowUpMs, 0, 60000);
    }

    public boolean isCaptureNetwork() {
        return captureNetwork;
    }

    public void setCaptureNetwork(boolean captureNetwork) {
        this.captureNetwork = captureNetwork;
    }

    public boolean isCaptureArtifacts() {
        return captureArtifacts;
    }

    public void setCaptureArtifacts(boolean captureArtifacts) {
        this.captureArtifacts = captureArtifacts;
    }

    public boolean isRunChecks() {
        return runChecks;
    }

    public void setRunChecks(boolean runChecks) {
        this.runChecks = runChecks;
    }

    public CspMode getCspMode() {
        return cspMode;
    }

    public void setCspMode(CspMode cspMode) {
        this.cspMode = cspMode == null ? CspMode.RELAX : cspMode;
    }

    public boolean isRaiseAlerts() {
        return raiseAlerts;
    }

    public void setRaiseAlerts(boolean raiseAlerts) {
        this.raiseAlerts = raiseAlerts;
    }

    public Severity getMinAlertSeverity() {
        return minAlertSeverity;
    }

    public void setMinAlertSeverity(Severity minAlertSeverity) {
        this.minAlertSeverity = minAlertSeverity == null ? Severity.LOW : minAlertSeverity;
    }

    public int getMaxPages() {
        return maxPages;
    }

    public void setMaxPages(int maxPages) {
        this.maxPages = clamp(maxPages, 10, MAX_PAGES_LIMIT);
    }

    public boolean isRedactQueryValues() {
        return redactQueryValues;
    }

    public void setRedactQueryValues(boolean redactQueryValues) {
        this.redactQueryValues = redactQueryValues;
    }
}
