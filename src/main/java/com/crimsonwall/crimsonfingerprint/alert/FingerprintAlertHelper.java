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
package com.crimsonwall.crimsonfingerprint.alert;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.CheckDef;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import com.crimsonwall.crimsonfingerprint.catalog.PassiveAnalyzer;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.alert.ExtensionAlert;

/**
 * Raises CrimsonFingerprint alerts through ZAP's alert extension with per-session deduplication,
 * so repeated responses or follow-up probe reports do not flood the Alerts tab.
 */
public final class FingerprintAlertHelper {

    private static final Logger LOGGER = LogManager.getLogger(FingerprintAlertHelper.class);

    /** Stable ZAP plugin id for the CrimsonFingerprint passive/runtime rule family. */
    public static final int PLUGIN_ID = 60600;

    public static final String REF_VENDOR_PREFIX = PLUGIN_ID + "/vendor-";
    public static final String REF_APIS = PLUGIN_ID + "/apis";
    public static final String REF_CLIENT_HINTS = PLUGIN_ID + "/client-hints";
    public static final String REF_RUNTIME_TECHNIQUES = PLUGIN_ID + "/runtime-techniques";
    public static final String REF_CHECK_PREFIX = PLUGIN_ID + "/check-";

    private static final int MAX_EVIDENCE = 240;

    private final Set<String> raised = ConcurrentHashMap.newKeySet();

    public void clearDedup() {
        raised.clear();
    }

    public boolean hasRaised(String key) {
        return raised.contains(key);
    }

    private static ExtensionAlert alertExtension() {
        try {
            return Control.getSingleton().getExtensionLoader().getExtension(ExtensionAlert.class);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String msg(String key, Object... args) {
        try {
            return Constant.messages.getString(key, args);
        } catch (RuntimeException e) {
            return key;
        }
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    /**
     * ZAP 2.17 requires both a non-empty URI and an HTTP message on every alert. Passive alerts
     * already have the message; runtime alerts resolve the original page message from its history
     * id (or synthesise a minimal one from the page URL as a fallback).
     *
     * @return the resolved message (or null if none could be created)
     */
    private static HttpMessage attachMessage(Alert alert, HttpMessage message, int historyId, String uri) {
        HttpMessage effective = message;
        if (effective == null && historyId > 0) {
            try {
                effective = new HistoryReference(historyId).getHttpMessage();
            } catch (Exception e) {
                LOGGER.debug("Could not load history message {} for alert: {}", historyId, e.getMessage());
            }
        }
        if (effective == null && uri != null && !uri.isEmpty()) {
            try {
                effective = new HttpMessage(new org.apache.commons.httpclient.URI(uri, true));
            } catch (Exception e) {
                LOGGER.debug("Could not synthesise message for alert URI {}: {}", uri, e.getMessage());
            }
        }
        if (effective != null) {
            alert.setMessage(effective);
        }
        if (alert.getUri() == null || alert.getUri().isEmpty()) {
            alert.setUri(uri == null ? "" : uri);
        }
        return effective;
    }

    // --- passive / static findings -------------------------------------------

    /** Raises an informational alert for a recognised vendor on a message. */
    public boolean raiseVendor(HttpMessage msg, String host, PassiveAnalyzer.VendorHit hit, String sourceUrl) {
        if (msg == null || hit == null || hit.vendor == null) {
            return false;
        }
        String key = "vendor|" + host + "|" + hit.vendor.getId();
        if (!raised.add(key)) {
            return false;
        }
        ExtensionAlert ext = alertExtension();
        if (ext == null) {
            return false;
        }
        try {
            String techniques = String.join(", ", hit.vendor.getTechniques());
            String evidence = String.join(" | ", hit.evidence);
            Alert alert =
                    new Alert(
                            PLUGIN_ID,
                            Alert.RISK_INFO,
                            Alert.CONFIDENCE_MEDIUM,
                            msg("crimsonfingerprint.alert.vendor.name", hit.vendor.getName()));
            alert.setAlertRef(REF_VENDOR_PREFIX + hit.vendor.getId());
            alert.setDescription(
                    msg(
                            "crimsonfingerprint.alert.vendor.desc",
                            hit.vendor.getName(),
                            hit.vendor.getCategory(),
                            techniques,
                            hit.vendor.getNotes(),
                            evidence));
            alert.setSolution(msg("crimsonfingerprint.alert.vendor.sol"));
            alert.setReference(
                    hit.vendor.getReferences().isEmpty()
                            ? "https://github.com/crimsonwall/crimsonfingerprint"
                            : String.join("\n", hit.vendor.getReferences()));
            alert.setUri(sourceUrl == null ? "" : sourceUrl);
            HttpMessage effective = attachMessage(alert, msg, -1, sourceUrl);
            alert.setEvidence(truncate(evidence, MAX_EVIDENCE));
            alert.setOtherInfo(
                    "Kinds: "
                            + String.join(", ", hit.kinds)
                            + "\nTechniques: "
                            + techniques
                            + "\nCategory: "
                            + hit.vendor.getCategory());
            alert.setTags(
                    Map.of(
                            "crimsonfingerprint",
                            "vendor",
                            "vendor",
                            hit.vendor.getId(),
                            "category",
                            hit.vendor.getCategory()));
            ext.alertFound(alert, effective == null ? msg.getHistoryRef() : effective.getHistoryRef());
            return true;
        } catch (Exception e) {
            LOGGER.debug("Could not raise vendor alert: {}", e.getMessage());
            return false;
        }
    }

    /** Raises one alert per host/technique-set for fingerprinting APIs found passively. */
    public boolean raiseTechniques(
            HttpMessage msg, String host, List<PassiveAnalyzer.TechniqueHit> hits, String sourceUrl) {
        if (msg == null || hits == null || hits.isEmpty()) {
            return false;
        }
        List<String> ids = new ArrayList<>();
        List<String> names = new ArrayList<>();
        StringBuilder evidence = new StringBuilder();
        for (PassiveAnalyzer.TechniqueHit hit : hits) {
            if (hit == null || hit.technique == null) {
                continue;
            }
            ids.add(hit.technique.getId());
            names.add(hit.technique.getName());
            if (evidence.length() < 200 && hit.evidence != null && !hit.evidence.isEmpty()) {
                if (evidence.length() > 0) {
                    evidence.append(" | ");
                }
                evidence.append(hit.evidence);
            }
        }
        if (ids.isEmpty()) {
            return false;
        }
        java.util.Collections.sort(ids);
        String key = "apis|" + host + "|" + String.join(",", ids);
        if (!raised.add(key)) {
            return false;
        }
        ExtensionAlert ext = alertExtension();
        if (ext == null) {
            return false;
        }
        try {
            Alert alert =
                    new Alert(
                            PLUGIN_ID,
                            Alert.RISK_INFO,
                            Alert.CONFIDENCE_MEDIUM,
                            msg("crimsonfingerprint.alert.apis.name"));
            alert.setAlertRef(REF_APIS);
            alert.setDescription(
                    msg(
                            "crimsonfingerprint.alert.apis.desc",
                            String.join(", ", names)));
            alert.setSolution(msg("crimsonfingerprint.alert.apis.sol"));
            alert.setReference("https://www.w3.org/TR/fingerprinting-guidance/");
            alert.setUri(sourceUrl == null ? "" : sourceUrl);
            HttpMessage effective = attachMessage(alert, msg, -1, sourceUrl);
            alert.setEvidence(truncate(evidence.toString(), MAX_EVIDENCE));
            alert.setOtherInfo("Techniques: " + String.join(", ", names));
            alert.setTags(Map.of("crimsonfingerprint", "apis", "host", host));
            ext.alertFound(alert, effective == null ? msg.getHistoryRef() : effective.getHistoryRef());
            return true;
        } catch (Exception e) {
            LOGGER.debug("Could not raise technique alert: {}", e.getMessage());
            return false;
        }
    }

    /** Raises an alert when a site requests high-entropy User-Agent Client Hints. */
    public boolean raiseClientHints(HttpMessage msg, String host, List<String> hints, String sourceUrl) {
        if (msg == null || hints == null || hints.isEmpty()) {
            return false;
        }
        List<String> sorted = new ArrayList<>(hints);
        java.util.Collections.sort(sorted);
        String key = "client-hints|" + host + "|" + String.join(",", sorted);
        if (!raised.add(key)) {
            return false;
        }
        ExtensionAlert ext = alertExtension();
        if (ext == null) {
            return false;
        }
        try {
            Alert alert =
                    new Alert(
                            PLUGIN_ID,
                            Alert.RISK_LOW,
                            Alert.CONFIDENCE_HIGH,
                            msg("crimsonfingerprint.alert.clienthints.name"));
            alert.setAlertRef(REF_CLIENT_HINTS);
            alert.setDescription(msg("crimsonfingerprint.alert.clienthints.desc", String.join(", ", sorted)));
            alert.setSolution(msg("crimsonfingerprint.alert.clienthints.sol"));
            alert.setReference("https://www.w3.org/TR/fingerprinting-guidance/");
            alert.setUri(sourceUrl == null ? "" : sourceUrl);
            HttpMessage effective = attachMessage(alert, msg, -1, sourceUrl);
            alert.setEvidence(truncate(String.join(", ", sorted), MAX_EVIDENCE));
            alert.setOtherInfo("High-entropy Client Hints: " + String.join(", ", sorted));
            alert.setTags(Map.of("crimsonfingerprint", "client-hints", "host", host));
            ext.alertFound(alert, effective == null ? msg.getHistoryRef() : effective.getHistoryRef());
            return true;
        } catch (Exception e) {
            LOGGER.debug("Could not raise client hints alert: {}", e.getMessage());
            return false;
        }
    }

    // --- runtime probe findings ----------------------------------------------

    /** Raises an alert for a fired runtime integrity check, deduplicated per page and check id. */
    public boolean raiseRuntimeCheck(
            String pageUrl,
            String host,
            int historyId,
            CheckFinding finding,
            CheckDef def,
            FingerprintCatalog catalog) {
        if (finding == null) {
            return false;
        }
        String key = "check|" + pageUrl + "|" + finding.getId();
        if (!raised.add(key)) {
            return false;
        }
        ExtensionAlert ext = alertExtension();
        if (ext == null) {
            return false;
        }
        CheckDef effective = def;
        if (effective == null && catalog != null) {
            effective = catalog.check(finding.getId()).orElse(null);
        }
        String name = effective != null ? effective.getName() : finding.getName();
        String description = effective != null ? effective.getDescription() : "";
        String solution =
                effective != null && effective.getSolution() != null && !effective.getSolution().isEmpty()
                        ? effective.getSolution()
                        : msg("crimsonfingerprint.alert.check.sol");
        String reference =
                effective != null && !effective.getReferences().isEmpty()
                        ? String.join("\n", effective.getReferences())
                        : "https://github.com/crimsonwall/crimsonfingerprint";
        Severity severity = effective != null ? effective.getSeverity() : finding.getSeverity();
        try {
            // The tested page sends this data and can forge it, so the confidence is low.
            Alert alert = new Alert(PLUGIN_ID, riskFor(severity), Alert.CONFIDENCE_LOW, name);
            alert.setAlertRef(REF_CHECK_PREFIX + sanitizeRef(finding.getId()));
            alert.setDescription(
                    description
                            + "\n\nPage: "
                            + pageUrl
                            + (finding.getDetail().isEmpty() ? "" : "\nDetail: " + finding.getDetail()));
            alert.setSolution(solution);
            alert.setReference(reference);
            alert.setUri(pageUrl == null ? "" : pageUrl);
            alert.setEvidence(truncate(finding.getEvidence().isEmpty() ? finding.getDetail() : finding.getEvidence(), MAX_EVIDENCE));
            alert.setOtherInfo(
                    "Reported by the page under test. Confirm it by hand.\n" +
                    "Check: "
                            + finding.getId()
                            + "\nCategory: "
                            + (effective != null ? effective.getCategory() : finding.getCategory())
                            + "\nSeverity: "
                            + severity.name()
                            + "\nDetail: "
                            + finding.getDetail());
            if (historyId > 0) {
                alert.setSourceHistoryId(historyId);
            }
            HttpMessage alertMessage = attachMessage(alert, null, historyId, pageUrl);
            alert.setTags(
                    Map.of(
                            "crimsonfingerprint",
                            "integrity-check",
                            "check",
                            finding.getId(),
                            "host",
                            host == null ? "" : host,
                            "severity",
                            severity.name()));
            ext.alertFound(alert, alertMessage == null ? null : alertMessage.getHistoryRef());
            return true;
        } catch (Exception e) {
            LOGGER.debug("Could not raise runtime check alert: {}", e.getMessage());
            return false;
        }
    }

    /** Raises a low-risk informational alert listing fingerprinting APIs executed at runtime. */
    public boolean raiseRuntimeTechniques(
            String pageUrl, String host, int historyId, JSONArray techniques, FingerprintCatalog catalog) {
        if (techniques == null || techniques.length() == 0) {
            return false;
        }
        String key = "runtime-techniques|" + pageUrl;
        if (!raised.add(key)) {
            return false;
        }
        List<String> names = new ArrayList<>();
        for (int i = 0; i < techniques.length(); i++) {
            JSONObject t = techniques.optJSONObject(i);
            if (t == null) {
                continue;
            }
            String id = t.optString("id", "");
            String name = catalog == null ? id : catalog.technique(id).map(x -> x.getName()).orElse(id);
            names.add(name + " (" + t.optInt("count", 1) + ")");
        }
        if (names.isEmpty()) {
            return false;
        }
        ExtensionAlert ext = alertExtension();
        if (ext == null) {
            return false;
        }
        try {
            Alert alert =
                    new Alert(
                            PLUGIN_ID,
                            Alert.RISK_LOW,
                            Alert.CONFIDENCE_LOW,
                            msg("crimsonfingerprint.alert.runtime.name"));
            alert.setAlertRef(REF_RUNTIME_TECHNIQUES);
            alert.setDescription(msg("crimsonfingerprint.alert.runtime.desc", String.join(", ", names)));
            alert.setSolution(msg("crimsonfingerprint.alert.runtime.sol"));
            alert.setReference("https://github.com/crimsonwall/crimsonfingerprint");
            alert.setUri(pageUrl == null ? "" : pageUrl);
            alert.setEvidence(truncate(String.join(", ", names), MAX_EVIDENCE));
            alert.setOtherInfo("Reported by the page under test.\nPage: " + pageUrl + "\nTechniques: " + String.join(", ", names));
            if (historyId > 0) {
                alert.setSourceHistoryId(historyId);
            }
            HttpMessage alertMessage = attachMessage(alert, null, historyId, pageUrl);
            alert.setTags(
                    Map.of(
                            "crimsonfingerprint",
                            "runtime-techniques",
                            "host",
                            host == null ? "" : host));
            ext.alertFound(alert, alertMessage == null ? null : alertMessage.getHistoryRef());
            return true;
        } catch (Exception e) {
            LOGGER.debug("Could not raise runtime technique alert: {}", e.getMessage());
            return false;
        }
    }

    public static int riskFor(Severity severity) {
        if (severity == null) {
            return Alert.RISK_MEDIUM;
        }
        return switch (severity) {
            case HIGH -> Alert.RISK_HIGH;
            case MEDIUM -> Alert.RISK_MEDIUM;
            case LOW -> Alert.RISK_LOW;
            case INFO -> Alert.RISK_INFO;
        };
    }

    private static String sanitizeRef(String id) {
        return id == null ? "unknown" : id.replaceAll("[^A-Za-z0-9_-]", "-");
    }
}
