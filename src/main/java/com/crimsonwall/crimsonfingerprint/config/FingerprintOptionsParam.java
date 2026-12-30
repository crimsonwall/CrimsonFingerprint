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
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.CspMode;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.ScopeMode;
import java.util.Locale;
import org.apache.commons.configuration.FileConfiguration;
import org.parosproxy.paros.common.AbstractParam;

/**
 * ZAP-native options parameter bridging the global ZAP configuration ({@code -config
 * crimsonfingerprint.*=...}, API option view/action, options export) to {@link FingerprintConfig}.
 */
public final class FingerprintOptionsParam extends AbstractParam {

    private static final String PREFIX = "crimsonfingerprint.";
    private static final String K_PASSIVE = PREFIX + "passive.enabled";
    private static final String K_PASSIVE_SCRIPTS = PREFIX + "passive.scanScripts";
    private static final String K_PASSIVE_SCOPE = PREFIX + "passive.scopeOnly";
    private static final String K_CATALOG_PATH = PREFIX + "catalog.overridePath";
    private static final String K_PROBE = PREFIX + "probe.enabled";
    private static final String K_PROBE_SCOPE = PREFIX + "probe.scopeMode";
    private static final String K_PROBE_EXCLUDE = PREFIX + "probe.excludePatterns";
    private static final String K_SETTLE = PREFIX + "probe.settleMs";
    private static final String K_FOLLOWUP = PREFIX + "probe.followUpMs";
    private static final String K_CAPTURE_NETWORK = PREFIX + "probe.captureNetwork";
    private static final String K_CAPTURE_ARTIFACTS = PREFIX + "probe.captureArtifacts";
    private static final String K_RUN_CHECKS = PREFIX + "probe.runChecks";
    private static final String K_CSP = PREFIX + "probe.cspMode";
    private static final String K_ALERTS = PREFIX + "alerts.enabled";
    private static final String K_MIN_SEVERITY = PREFIX + "alerts.minSeverity";
    private static final String K_MAX_PAGES = PREFIX + "store.maxPages";
    private static final String K_REDACT_QUERY = PREFIX + "store.redactQueryValues";

    private final FingerprintConfig config;

    public FingerprintOptionsParam(FingerprintConfig config) {
        this.config = config;
    }

    @Override
    protected void parse() {
        FileConfiguration c = getConfig();
        if (c == null) {
            return;
        }
        if (c.containsKey(K_PASSIVE)) {
            config.setPassiveEnabled(c.getBoolean(K_PASSIVE, config.isPassiveEnabled()));
        }
        if (c.containsKey(K_PASSIVE_SCRIPTS)) {
            config.setPassiveScanScripts(c.getBoolean(K_PASSIVE_SCRIPTS, config.isPassiveScanScripts()));
        }
        if (c.containsKey(K_PASSIVE_SCOPE)) {
            config.setPassiveScopeOnly(c.getBoolean(K_PASSIVE_SCOPE, config.isPassiveScopeOnly()));
        }
        if (c.containsKey(K_CATALOG_PATH)) {
            config.setCatalogOverridePath(c.getString(K_CATALOG_PATH, config.getCatalogOverridePath()));
        }
        if (c.containsKey(K_PROBE)) {
            config.setProbeEnabled(c.getBoolean(K_PROBE, config.isProbeEnabled()));
        }
        if (c.containsKey(K_PROBE_SCOPE)) {
            config.setProbeScopeMode(
                    enumValue(ScopeMode.class, c.getString(K_PROBE_SCOPE), config.getProbeScopeMode()));
        }
        if (c.containsKey(K_PROBE_EXCLUDE)) {
            try {
                config.setProbeExcludePatterns(
                        FingerprintConfig.validateExcludePatterns(c.getString(K_PROBE_EXCLUDE, "")));
            } catch (IllegalArgumentException e) {
                // Keep the existing valid value.
            }
        }
        if (c.containsKey(K_SETTLE)) {
            config.setProbeSettleMs(c.getInt(K_SETTLE, config.getProbeSettleMs()));
        }
        if (c.containsKey(K_FOLLOWUP)) {
            config.setProbeFollowUpMs(c.getInt(K_FOLLOWUP, config.getProbeFollowUpMs()));
        }
        if (c.containsKey(K_CAPTURE_NETWORK)) {
            config.setCaptureNetwork(c.getBoolean(K_CAPTURE_NETWORK, config.isCaptureNetwork()));
        }
        if (c.containsKey(K_CAPTURE_ARTIFACTS)) {
            config.setCaptureArtifacts(c.getBoolean(K_CAPTURE_ARTIFACTS, config.isCaptureArtifacts()));
        }
        if (c.containsKey(K_RUN_CHECKS)) {
            config.setRunChecks(c.getBoolean(K_RUN_CHECKS, config.isRunChecks()));
        }
        if (c.containsKey(K_CSP)) {
            config.setCspMode(enumValue(CspMode.class, c.getString(K_CSP), config.getCspMode()));
        }
        if (c.containsKey(K_ALERTS)) {
            config.setRaiseAlerts(c.getBoolean(K_ALERTS, config.isRaiseAlerts()));
        }
        if (c.containsKey(K_MIN_SEVERITY)) {
            config.setMinAlertSeverity(
                    enumValue(Severity.class, c.getString(K_MIN_SEVERITY), config.getMinAlertSeverity()));
        }
        if (c.containsKey(K_MAX_PAGES)) {
            config.setMaxPages(c.getInt(K_MAX_PAGES, config.getMaxPages()));
        }
        if (c.containsKey(K_REDACT_QUERY)) {
            config.setRedactQueryValues(
                    c.getBoolean(K_REDACT_QUERY, config.isRedactQueryValues()));
        }
    }

    /** Copies the current config values into the ZAP global config for options export/API. */
    public void syncFromConfig() {
        FileConfiguration c = getConfig();
        if (c == null) {
            return;
        }
        c.setProperty(K_PASSIVE, config.isPassiveEnabled());
        c.setProperty(K_PASSIVE_SCRIPTS, config.isPassiveScanScripts());
        c.setProperty(K_PASSIVE_SCOPE, config.isPassiveScopeOnly());
        c.setProperty(K_CATALOG_PATH, config.getCatalogOverridePath());
        c.setProperty(K_PROBE, config.isProbeEnabled());
        c.setProperty(K_PROBE_SCOPE, config.getProbeScopeMode().name());
        c.setProperty(K_PROBE_EXCLUDE, config.getProbeExcludePatterns());
        c.setProperty(K_SETTLE, config.getProbeSettleMs());
        c.setProperty(K_FOLLOWUP, config.getProbeFollowUpMs());
        c.setProperty(K_CAPTURE_NETWORK, config.isCaptureNetwork());
        c.setProperty(K_CAPTURE_ARTIFACTS, config.isCaptureArtifacts());
        c.setProperty(K_RUN_CHECKS, config.isRunChecks());
        c.setProperty(K_CSP, config.getCspMode().name());
        c.setProperty(K_ALERTS, config.isRaiseAlerts());
        c.setProperty(K_MIN_SEVERITY, config.getMinAlertSeverity().name());
        c.setProperty(K_MAX_PAGES, config.getMaxPages());
        c.setProperty(K_REDACT_QUERY, config.isRedactQueryValues());
    }

    private static <E extends Enum<E>> E enumValue(Class<E> type, String raw, E fallback) {
        if (raw == null) {
            return fallback;
        }
        try {
            return Enum.valueOf(type, raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }
}
