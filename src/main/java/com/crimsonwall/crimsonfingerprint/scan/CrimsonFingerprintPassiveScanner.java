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
package com.crimsonwall.crimsonfingerprint.scan;

import com.crimsonwall.crimsonfingerprint.ExtensionCrimsonFingerprint;
import com.crimsonwall.crimsonfingerprint.catalog.PassiveAnalyzer;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import java.util.Locale;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/**
 * Passive scan rule that catalogs fingerprinting/bot/fraud technologies and API usage from HTML,
 * script responses and headers without altering traffic. Runtime integrity checks are reported by
 * the in-browser probe and stored in the same extension store.
 */
public class CrimsonFingerprintPassiveScanner extends PluginPassiveScanner {

    public static final int PLUGIN_ID = 60600;

    private static final int MAX_BODY = 2_000_000;

    private volatile ExtensionCrimsonFingerprint extension;

    /** Instantiated by ZAP through the add-on manifest; the extension is resolved lazily. */
    public CrimsonFingerprintPassiveScanner() {}

    private ExtensionCrimsonFingerprint extension() {
        ExtensionCrimsonFingerprint ext = extension;
        if (ext == null) {
            ext =
                    (ExtensionCrimsonFingerprint)
                            Control.getSingleton()
                                    .getExtensionLoader()
                                    .getExtension(ExtensionCrimsonFingerprint.NAME);
            if (ext != null) {
                extension = ext;
            }
        }
        return ext;
    }

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString("crimsonfingerprint.pscan.name");
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {
        // Passive detection is response-side; request cookies/headers are inspected with the
        // matching response so a technology is attributed to the page that issued it.
    }

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        ExtensionCrimsonFingerprint ext = extension();
        if (ext == null || msg == null || msg.getResponseHeader() == null) {
            return;
        }
        FingerprintConfig config = ext.getConfig();
        if (config == null || !config.isPassiveEnabled()) {
            return;
        }
        HttpRequestHeader requestHeader = msg.getRequestHeader();
        String uri = "";
        String host = "";
        try {
            uri = requestHeader.getURI().toString();
            host = requestHeader.getURI().getHost();
        } catch (Exception e) {
            return;
        }
        if (host == null || host.isEmpty()) {
            return;
        }
        if (config.isPassiveScopeOnly() && !inScope(msg, uri)) {
            return;
        }
        HttpHeader responseHeader = msg.getResponseHeader();
        String contentType = responseHeader.getHeader(HttpHeader.CONTENT_TYPE);
        String lowerType = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        boolean isHtml = lowerType.contains("text/html") || lowerType.contains("application/xhtml+xml");
        boolean isScript =
                lowerType.contains("javascript")
                        || lowerType.contains("ecmascript")
                        || lowerType.contains("application/x-javascript");
        boolean bodyScannable = isHtml || (config.isPassiveScanScripts() && isScript);
        String body = null;
        if (bodyScannable && msg.getResponseBody() != null) {
            String candidate = msg.getResponseBody().toString();
            if (candidate != null && !candidate.isEmpty() && candidate.length() <= MAX_BODY) {
                body = candidate;
            }
        }
        PassiveAnalyzer.PassiveScanResult result =
                PassiveAnalyzer.analyzeResponse(
                        ext.getCatalog(), body, responseHeader, requestHeader);
        if (result.vendors.isEmpty()
                && result.techniques.isEmpty()
                && result.highEntropyHints.isEmpty()) {
            return;
        }
        long now = System.currentTimeMillis();
        // Record header/cookie-only hits as well as body hits (techniques are simply empty when
        // the response body was not scannable).
        ext.getStore().recordPassive(host.toLowerCase(Locale.ROOT), uri, result, now);
        for (PassiveAnalyzer.VendorHit hit : result.vendors) {
            ext.getAlertHelper().raiseVendor(msg, host.toLowerCase(Locale.ROOT), hit, uri);
        }
        if (!result.techniques.isEmpty()) {
            ext.getAlertHelper()
                    .raiseTechniques(msg, host.toLowerCase(Locale.ROOT), result.techniques, uri);
        }
        if (!result.highEntropyHints.isEmpty()) {
            ext.getAlertHelper()
                    .raiseClientHints(msg, host.toLowerCase(Locale.ROOT), result.highEntropyHints, uri);
        }
    }

    private static boolean inScope(HttpMessage msg, String uri) {
        try {
            return org.parosproxy.paros.model.Model.getSingleton()
                    .getSession()
                    .isInScope(uri);
        } catch (RuntimeException e) {
            return true;
        }
    }

    @Override
    public boolean appliesToHistoryType(int historyType) {
        return true;
    }
}
