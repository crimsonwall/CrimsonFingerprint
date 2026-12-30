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
package com.crimsonwall.crimsonfingerprint.api;

import com.crimsonwall.crimsonfingerprint.ExtensionCrimsonFingerprint;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.CheckDef;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.TechniqueDef;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.VendorDef;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.CspMode;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.ScopeMode;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.model.HostRecord;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.nio.charset.StandardCharsets;
import net.sf.json.JSONObject;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiOther;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;

/**
 * ZAP API surface for CrimsonFingerprint: status, reports, detected technologies/techniques,
 * catalog inspection and configuration control for scripted workflows.
 */
public final class CrimsonFingerprintAPI extends ApiImplementor {

    public static final String PREFIX = "crimsonfingerprint";

    public static final String ACTION_SET_ENABLED = "setEnabled";
    public static final String ACTION_SET_PASSIVE_ENABLED = "setPassiveEnabled";
    public static final String ACTION_SET_OPTION = "setOption";
    public static final String ACTION_CLEAR = "clear";
    public static final String ACTION_RELOAD_CATALOG = "reloadCatalog";
    public static final String ACTION_SET_BASELINE = "setBaseline";
    public static final String ACTION_CLEAR_BASELINE = "clearBaseline";
    public static final String ACTION_REMOVE_PAGE = "removePage";

    public static final String VIEW_STATUS = "status";
    public static final String VIEW_REPORTS = "reports";
    public static final String VIEW_REPORT = "report";
    public static final String VIEW_TECHNOLOGIES = "technologies";
    public static final String VIEW_TECHNIQUES = "techniques";
    public static final String VIEW_CATALOG = "catalog";
    public static final String VIEW_CONFIG = "config";
    public static final String VIEW_DIFF = "diff";
    public static final String VIEW_HISTORY = "history";
    public static final String OTHER_REPORT = "report";
    public static final String OTHER_MARKDOWN = "markdown";

    private static final String PARAM_ENABLED = "enabled";
    private static final String PARAM_NAME = "name";
    private static final String PARAM_VALUE = "value";
    private static final String PARAM_URL = "url";
    private static final String PARAM_HOST = "host";

    private final transient ExtensionCrimsonFingerprint extension;

    public CrimsonFingerprintAPI(ExtensionCrimsonFingerprint extension) {
        this.extension = extension;
        addApiAction(new ApiAction(ACTION_SET_ENABLED, List.of(PARAM_ENABLED)));
        addApiAction(new ApiAction(ACTION_SET_PASSIVE_ENABLED, List.of(PARAM_ENABLED)));
        addApiAction(new ApiAction(ACTION_SET_OPTION, List.of(PARAM_NAME, PARAM_VALUE)));
        addApiAction(new ApiAction(ACTION_CLEAR));
        addApiAction(new ApiAction(ACTION_RELOAD_CATALOG));
        addApiAction(new ApiAction(ACTION_SET_BASELINE, List.of(PARAM_URL)));
        addApiAction(new ApiAction(ACTION_CLEAR_BASELINE, List.of(PARAM_URL)));
        addApiAction(new ApiAction(ACTION_REMOVE_PAGE, List.of(PARAM_URL)));

        addApiView(new ApiView(VIEW_STATUS));
        addApiView(new ApiView(VIEW_REPORTS, List.of(), List.of(PARAM_URL)));
        addApiView(new ApiView(VIEW_REPORT, List.of(PARAM_URL)));
        addApiView(new ApiView(VIEW_TECHNOLOGIES, List.of(), List.of(PARAM_HOST)));
        addApiView(new ApiView(VIEW_TECHNIQUES, List.of(), List.of(PARAM_HOST)));
        addApiView(new ApiView(VIEW_CATALOG));
        addApiView(new ApiView(VIEW_CONFIG));
        addApiView(new ApiView(VIEW_DIFF, List.of(PARAM_URL)));
        addApiView(new ApiView(VIEW_HISTORY, List.of(PARAM_URL)));
        addApiOthers(new ApiOther(OTHER_REPORT, List.of(PARAM_URL)));
        addApiOthers(new ApiOther(OTHER_MARKDOWN));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        FingerprintConfig config = extension.getConfig();
        switch (name) {
            case ACTION_SET_ENABLED:
                config.setProbeEnabled(parseBool(getParam(params, PARAM_ENABLED, "true"), PARAM_ENABLED));
                saveConfig();
                return ApiResponseElement.OK;
            case ACTION_SET_PASSIVE_ENABLED:
                config.setPassiveEnabled(parseBool(getParam(params, PARAM_ENABLED, "true"), PARAM_ENABLED));
                saveConfig();
                return ApiResponseElement.OK;
            case ACTION_SET_OPTION:
                setOption(getParam(params, PARAM_NAME, ""), getParam(params, PARAM_VALUE, ""));
                return ApiResponseElement.OK;
            case ACTION_CLEAR:
                extension.getStore().clear();
                extension.getAlertHelper().clearDedup();
                return ApiResponseElement.OK;
            case ACTION_RELOAD_CATALOG:
                extension.reloadCatalog();
                return new ApiResponseElement("warnings", String.valueOf(extension.getCatalog().getWarnings().size()));
            case ACTION_SET_BASELINE:
                {
                    String url = requireUrl(params);
                    FingerprintReport updated =
                            extension
                                    .getStore()
                                    .updatePage(
                                            url,
                                            r -> r.setBaseline(r.snapshot()));
                    if (updated == null) {
                        throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "No report for " + url);
                    }
                    return ApiResponseElement.OK;
                }
            case ACTION_CLEAR_BASELINE:
                {
                    String url = requireUrl(params);
                    FingerprintReport updated =
                            extension.getStore().updatePage(url, FingerprintReport::clearBaseline);
                    if (updated == null) {
                        throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "No report for " + url);
                    }
                    return ApiResponseElement.OK;
                }
            case ACTION_REMOVE_PAGE:
                {
                    String url = requireUrl(params);
                    if (!extension.getStore().removePage(url)) {
                        throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "No report for " + url);
                    }
                    return ApiResponseElement.OK;
                }
            default:
                throw new ApiException(ApiException.Type.BAD_ACTION, name);
        }
    }

    private void setOption(String name, String value) throws ApiException {
        FingerprintConfig config = extension.getConfig();
        String n = name == null ? "" : name.trim().toLowerCase(Locale.ROOT);
        try {
            switch (n) {
                case "probeenabled":
                case "enabled":
                    config.setProbeEnabled(parseBool(value, name));
                    break;
                case "passiveenabled":
                    config.setPassiveEnabled(parseBool(value, name));
                    break;
                case "passivescanscripts":
                    config.setPassiveScanScripts(parseBool(value, name));
                    break;
                case "passivescopeonly":
                    config.setPassiveScopeOnly(parseBool(value, name));
                    break;
                case "catalogoverridepath":
                    config.setCatalogOverridePath(value);
                    extension.reloadCatalog();
                    break;
                case "probescopemode":
                    config.setProbeScopeMode(enumValue(ScopeMode.class, value, name));
                    break;
                case "probeexcludepatterns":
                case "excludepatterns":
                    config.setProbeExcludePatterns(FingerprintConfig.validateExcludePatterns(value));
                    break;
                case "probesettlems":
                case "settlems":
                    config.setProbeSettleMs(parseInt(value, name));
                    break;
                case "probefollowupms":
                case "followupms":
                    config.setProbeFollowUpMs(parseInt(value, name));
                    break;
                case "capturenetwork":
                    config.setCaptureNetwork(parseBool(value, name));
                    break;
                case "captureartifacts":
                    config.setCaptureArtifacts(parseBool(value, name));
                    break;
                case "runchecks":
                    config.setRunChecks(parseBool(value, name));
                    break;
                case "cspmode":
                    config.setCspMode(enumValue(CspMode.class, value, name));
                    break;
                case "raisealerts":
                    config.setRaiseAlerts(parseBool(value, name));
                    break;
                case "minalertseverity":
                    config.setMinAlertSeverity(enumValue(Severity.class, value, name));
                    break;
                case "maxpages":
                    config.setMaxPages(parseInt(value, name));
                    break;
                case "redactqueryvalues":
                    config.setRedactQueryValues(parseBool(value, name));
                    break;
                default:
                    throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "Unknown option: " + name);
            }
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, e.getMessage());
        }
        saveConfig();
    }

    private void saveConfig() {
        FingerprintConfig config = extension.getConfig();
        config.save();
        extension.getStore().setMaxPages(config.getMaxPages());
        if (extension.getOptionsParam() != null) {
            extension.getOptionsParam().syncFromConfig();
        }
        extension.onConfigChanged();
    }

    private static boolean parseBool(String raw, String name) throws ApiException {
        if (raw == null) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, name + " must be true or false");
        }
        String v = raw.trim().toLowerCase(Locale.ROOT);
        if (v.equals("true") || v.equals("1") || v.equals("yes") || v.equals("on")) {
            return true;
        }
        if (v.equals("false") || v.equals("0") || v.equals("no") || v.equals("off")) {
            return false;
        }
        throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, name + " must be true or false");
    }

    private static int parseInt(String raw, String name) throws ApiException {
        try {
            return Integer.parseInt(raw == null ? "" : raw.trim());
        } catch (NumberFormatException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, name + " must be an integer");
        }
    }

    private static <E extends Enum<E>> E enumValue(Class<E> type, String raw, String name) throws ApiException {
        try {
            return Enum.valueOf(type, raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "Invalid value for " + name + ": " + raw);
        }
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        switch (name) {
            case VIEW_STATUS:
                return status();
            case VIEW_REPORTS:
                return reports(getParam(params, PARAM_URL, ""));
            case VIEW_REPORT:
                return report(getParam(params, PARAM_URL, ""));
            case VIEW_TECHNOLOGIES:
                return technologies(getParam(params, PARAM_HOST, ""));
            case VIEW_TECHNIQUES:
                return techniques(getParam(params, PARAM_HOST, ""));
            case VIEW_CATALOG:
                return catalogView();
            case VIEW_CONFIG:
                return configView();
            case VIEW_DIFF:
                return diffView(requireUrl(params));
            case VIEW_HISTORY:
                return historyView(requireUrl(params));
            default:
                throw new ApiException(ApiException.Type.BAD_VIEW, name);
        }
    }

    private ApiResponse status() {
        FingerprintConfig config = extension.getConfig();
        Map<String, String> map = new LinkedHashMap<>();
        map.put("probeEnabled", String.valueOf(config.isProbeEnabled()));
        map.put("passiveEnabled", String.valueOf(config.isPassiveEnabled()));
        map.put("raiseAlerts", String.valueOf(config.isRaiseAlerts()));
        map.put("pages", String.valueOf(extension.getStore().pageCount()));
        map.put("hosts", String.valueOf(extension.getStore().hostCount()));
        int activeTokens = extension.getTokenStore().size();
        int pending = extension.getTokenStore().awaitingReportCount();
        map.put("pendingProbes", String.valueOf(pending));
        map.put("activeTokens", String.valueOf(activeTokens));
        map.put("completedTokens", String.valueOf(Math.max(0, activeTokens - pending)));
        map.put("lastReportAt", String.valueOf(extension.getLastReportAt()));
        map.put("catalogWarnings", String.valueOf(extension.getCatalog().getWarnings().size()));
        map.put("version", "0.4.0");
        return new ApiResponseSet<>(VIEW_STATUS, map);
    }

    private ApiResponse reports(String filter) {
        ApiResponseList list = new ApiResponseList(VIEW_REPORTS);
        String f = filter == null ? "" : filter.toLowerCase(Locale.ROOT);
        for (FingerprintReport r : extension.getStore().allPages()) {
            if (!f.isEmpty() && !r.getPageUrl().toLowerCase(Locale.ROOT).contains(f)) {
                continue;
            }
            Map<String, String> map = new LinkedHashMap<>();
            map.put("url", r.getPageUrl());
            map.put("host", r.getHost());
            map.put("firstSeen", String.valueOf(r.getFirstSeen()));
            map.put("lastSeen", String.valueOf(r.getLastSeen()));
            map.put("reports", String.valueOf(r.getReportCount()));
            map.put("worstSeverity", r.getWorstSeverity().name());
            map.put("checks", String.valueOf(r.getChecks().size()));
            List<String> checkIds = new ArrayList<>();
            for (CheckFinding c : r.getChecksSorted()) {
                checkIds.add(c.getId());
            }
            map.put("checkIds", String.join(",", checkIds));
            map.put("techniques", String.join(",", r.techniqueIds()));
            map.put("cookiesSet", String.valueOf(r.countArtifactList("cookiesSet")));
            map.put("storageSet", String.valueOf(r.countArtifactList("storageSet")));
            map.put("domAdded", String.valueOf(r.countArtifactList("dom")));
            map.put("requests", String.valueOf(r.countArtifactList("requests")));
            map.put("hasBaseline", String.valueOf(r.hasBaseline()));
            map.put("history", String.valueOf(r.getHistory().size()));
            list.addItem(new ApiResponseSet<>("report", map));
        }
        return list;
    }

    private ApiResponse report(String url) throws ApiException {
        if (url == null || url.isEmpty()) {
            throw new ApiException(ApiException.Type.MISSING_PARAMETER, PARAM_URL);
        }
        FingerprintReport r = extension.getStore().getPage(url);
        if (r == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "No report for " + url);
        }
        Map<String, String> map = new LinkedHashMap<>();
        map.put("url", r.getPageUrl());
        map.put("host", r.getHost());
        map.put("json", r.toJson().toString());
        return new ApiResponseSet<>(VIEW_REPORT, map);
    }

    private ApiResponse technologies(String hostFilter) {
        ApiResponseList list = new ApiResponseList(VIEW_TECHNOLOGIES);
        String f = hostFilter == null ? "" : hostFilter.toLowerCase(Locale.ROOT);
        for (HostRecord host : extension.getStore().allHosts()) {
            if (!f.isEmpty() && !host.getHost().toLowerCase(Locale.ROOT).contains(f)) {
                continue;
            }
            for (HostRecord.VendorRecord v : host.getVendors().values()) {
                Map<String, String> map = new LinkedHashMap<>();
                map.put("host", host.getHost());
                map.put("vendorId", v.vendorId);
                map.put("name", v.name);
                map.put("category", v.category);
                map.put("techniques", String.join(",", v.techniques));
                map.put("kinds", String.join(",", v.kinds));
                map.put("evidence", String.join(" | ", v.evidence));
                map.put("sourceUrls", String.join(" | ", v.sourceUrls));
                map.put("observations", String.valueOf(v.observations));
                map.put("firstSeen", String.valueOf(v.firstSeen));
                map.put("lastSeen", String.valueOf(v.lastSeen));
                list.addItem(new ApiResponseSet<>("technology", map));
            }
        }
        return list;
    }

    private ApiResponse techniques(String hostFilter) {
        ApiResponseList list = new ApiResponseList(VIEW_TECHNIQUES);
        String f = hostFilter == null ? "" : hostFilter.toLowerCase(Locale.ROOT);
        for (HostRecord host : extension.getStore().allHosts()) {
            if (!f.isEmpty() && !host.getHost().toLowerCase(Locale.ROOT).contains(f)) {
                continue;
            }
            for (HostRecord.TechniqueRecord t : host.getTechniques().values()) {
                Map<String, String> map = new LinkedHashMap<>();
                map.put("host", host.getHost());
                map.put("techniqueId", t.techniqueId);
                map.put("name", t.name);
                map.put("sources", String.join(",", t.sources));
                map.put("count", String.valueOf(t.count));
                map.put("evidence", t.evidence == null ? "" : t.evidence);
                map.put("sourceUrl", t.sourceUrl == null ? "" : t.sourceUrl);
                map.put("lastSeen", String.valueOf(t.lastSeen));
                list.addItem(new ApiResponseSet<>("technique", map));
            }
        }
        return list;
    }

    private static String requireUrl(JSONObject params) throws ApiException {
        String url = params.optString(PARAM_URL, "");
        if (url == null || url.isEmpty()) {
            throw new ApiException(ApiException.Type.MISSING_PARAMETER, PARAM_URL);
        }
        return url;
    }

    private ApiResponse diffView(String url) throws ApiException {
        FingerprintReport r = extension.getStore().getPage(url);
        if (r == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "No report for " + url);
        }
        if (!r.hasBaseline()) {
            throw new ApiException(
                    ApiException.Type.ILLEGAL_PARAMETER, "No baseline set for " + url);
        }
        Map<String, String> map = new LinkedHashMap<>();
        map.put("url", url);
        map.put("json", r.diff().toString());
        return new ApiResponseSet<>(VIEW_DIFF, map);
    }

    private ApiResponse historyView(String url) throws ApiException {
        FingerprintReport r = extension.getStore().getPage(url);
        if (r == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "No report for " + url);
        }
        Map<String, String> map = new LinkedHashMap<>();
        map.put("url", url);
        map.put("json", new org.json.JSONArray(r.getHistory()).toString());
        return new ApiResponseSet<>(VIEW_HISTORY, map);
    }

    private ApiResponse catalogView() {
        FingerprintCatalog catalog = extension.getCatalog();
        ApiResponseList list = new ApiResponseList(VIEW_CATALOG);
        for (TechniqueDef t : catalog.getTechniques()) {
            Map<String, String> map = new LinkedHashMap<>();
            map.put("kind", "technique");
            map.put("id", t.getId());
            map.put("name", t.getName());
            map.put("family", t.getFamily());
            list.addItem(new ApiResponseSet<>("entry", map));
        }
        for (VendorDef v : catalog.getVendors()) {
            Map<String, String> map = new LinkedHashMap<>();
            map.put("kind", "vendor");
            map.put("id", v.getId());
            map.put("name", v.getName());
            map.put("category", v.getCategory());
            map.put("techniques", String.join(",", v.getTechniques()));
            list.addItem(new ApiResponseSet<>("entry", map));
        }
        for (CheckDef c : catalog.getChecks()) {
            Map<String, String> map = new LinkedHashMap<>();
            map.put("kind", "check");
            map.put("id", c.getId());
            map.put("name", c.getName());
            map.put("category", c.getCategory());
            map.put("severity", c.getSeverity().name());
            list.addItem(new ApiResponseSet<>("entry", map));
        }
        return list;
    }

    private ApiResponse configView() {
        FingerprintConfig c = extension.getConfig();
        Map<String, String> map = new LinkedHashMap<>();
        map.put("passiveEnabled", String.valueOf(c.isPassiveEnabled()));
        map.put("passiveScanScripts", String.valueOf(c.isPassiveScanScripts()));
        map.put("passiveScopeOnly", String.valueOf(c.isPassiveScopeOnly()));
        map.put("catalogOverridePath", c.getCatalogOverridePath());
        map.put("probeEnabled", String.valueOf(c.isProbeEnabled()));
        map.put("probeScopeMode", c.getProbeScopeMode().name());
        map.put("probeExcludePatterns", c.getProbeExcludePatterns());
        map.put("probeSettleMs", String.valueOf(c.getProbeSettleMs()));
        map.put("probeFollowUpMs", String.valueOf(c.getProbeFollowUpMs()));
        map.put("captureNetwork", String.valueOf(c.isCaptureNetwork()));
        map.put("captureArtifacts", String.valueOf(c.isCaptureArtifacts()));
        map.put("runChecks", String.valueOf(c.isRunChecks()));
        map.put("cspMode", c.getCspMode().name());
        map.put("raiseAlerts", String.valueOf(c.isRaiseAlerts()));
        map.put("minAlertSeverity", c.getMinAlertSeverity().name());
        map.put("maxPages", String.valueOf(c.getMaxPages()));
        map.put("redactQueryValues", String.valueOf(c.isRedactQueryValues()));
        return new ApiResponseSet<>(VIEW_CONFIG, map);
    }

    @Override
    public HttpMessage handleApiOther(HttpMessage msg, String name, JSONObject params)
            throws ApiException {
        if (OTHER_REPORT.equals(name)) {
            String url = requireUrl(params);
            FingerprintReport r = extension.getStore().getPage(url);
            if (r == null) {
                throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "No report for " + url);
            }
            sendOther(msg, "application/json; charset=utf-8", r.toJson().toString(2));
            return msg;
        }
        if (OTHER_MARKDOWN.equals(name)) {
            String url = params.optString(PARAM_URL, "");
            String markdown;
            if (url != null && !url.isEmpty()) {
                FingerprintReport r = extension.getStore().getPage(url);
                if (r == null) {
                    throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "No report for " + url);
                }
                markdown =
                        com.crimsonwall.crimsonfingerprint.report.ReportExporter.toMarkdown(
                                singleStore(r), extension.getCatalog());
            } else {
                markdown =
                        com.crimsonwall.crimsonfingerprint.report.ReportExporter.toMarkdown(
                                extension.getStore(), extension.getCatalog());
            }
            sendOther(msg, "text/markdown; charset=utf-8", markdown);
            return msg;
        }
        throw new ApiException(ApiException.Type.BAD_ACTION, name);
    }

    private static com.crimsonwall.crimsonfingerprint.store.FingerprintStore singleStore(
            FingerprintReport report) {
        com.crimsonwall.crimsonfingerprint.store.FingerprintStore store =
                new com.crimsonwall.crimsonfingerprint.store.FingerprintStore();
        store.putPage(report);
        return store;
    }

    private static void sendOther(HttpMessage msg, String contentType, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        String header =
                "HTTP/1.1 200 OK\r\n"
                        + "Content-Type: "
                        + contentType
                        + "\r\n"
                        + "Content-Length: "
                        + bytes.length
                        + "\r\n"
                        + "Cache-Control: no-store\r\n"
                        + "X-Content-Type-Options: nosniff\r\n\r\n";
        try {
            msg.setResponseHeader(header);
            msg.setResponseBody(bytes);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

}
