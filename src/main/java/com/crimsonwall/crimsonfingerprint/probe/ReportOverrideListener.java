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

import com.crimsonwall.crimsonfingerprint.ExtensionCrimsonFingerprint;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore.PendingProbe;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONObject;
import org.parosproxy.paros.core.proxy.OverrideMessageProxyListener;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Serves CrimsonFingerprint's reserved same-origin report endpoint entirely inside the proxy. The
 * report request is never forwarded to the target and is not recorded in history.
 */
public final class ReportOverrideListener implements OverrideMessageProxyListener {

    private static final Logger LOGGER = LogManager.getLogger(ReportOverrideListener.class);

    private static final int MAX_REPORT_BYTES = 2_000_000;

    private final ExtensionCrimsonFingerprint extension;

    public ReportOverrideListener(ExtensionCrimsonFingerprint extension) {
        this.extension = extension;
    }

    @Override
    public int getArrangeableListenerOrder() {
        return 0;
    }

    @Override
    public boolean onHttpRequestSend(HttpMessage msg) {
        try {
            if (extension == null || msg == null) {
                return false;
            }
            String path = msg.getRequestHeader().getURI().getPath();
            if (path == null || !path.startsWith(ProbeScriptBuilder.RESERVED_PREFIX)) {
                return false;
            }
            FingerprintConfig config = extension.getConfig();
            if (config == null) {
                return false;
            }
            if (!config.isProbeEnabled()) {
                // A report from an open page must not reach the target. Other paths pass.
                String known = queryParam(msg.getRequestHeader().getURI().getQuery(), "t");
                if (extension.getTokenStore().get(known) == null) {
                    return false;
                }
                send(msg, 204, "No Content");
                return true;
            }
            String method = msg.getRequestHeader().getMethod();
            if ("GET".equalsIgnoreCase(method) && path.equals(ProbeScriptBuilder.RESOURCE_PATH)) {
                String token = queryParam(msg.getRequestHeader().getURI().getQuery(), "t");
                PendingProbe pending = extension.getTokenStore().get(token);
                if (pending == null) {
                    diag("probe-token-invalid", "", "unknown or expired probe token");
                    send(msg, 404, "Unknown or expired probe token");
                    return true;
                }
                String script =
                        ProbeScriptBuilder.buildScript(extension.getConfig(), pending.token);
                byte[] bytes = script.getBytes(StandardCharsets.UTF_8);
                String header =
                        "HTTP/1.1 200 OK\r\n"
                                + "Content-Type: application/javascript; charset=utf-8\r\n"
                                + "Content-Length: "
                                + bytes.length
                                + "\r\n"
                                + "Cache-Control: no-store, no-cache, must-revalidate\r\n"
                                + "X-Content-Type-Options: nosniff\r\n\r\n";
                msg.setResponseHeader(header);
                msg.setResponseBody(bytes);
                return true;
            }
            if (!"POST".equalsIgnoreCase(method)) {
                send(msg, 404, "Not Found");
                return true;
            }
            if (!path.equals(ProbeScriptBuilder.REPORT_PATH) && !path.startsWith(ProbeScriptBuilder.REPORT_PATH + "/")) {
                send(msg, 404, "Not Found");
                return true;
            }
            int length = msg.getRequestBody() == null ? 0 : msg.getRequestBody().length();
            if (length <= 0 || length > MAX_REPORT_BYTES) {
                send(msg, 400, "Bad Request");
                return true;
            }
            String token = queryParam(msg.getRequestHeader().getURI().getQuery(), "t");
            PendingProbe pending = extension.getTokenStore().get(token);
            if (pending == null) {
                diag("report-token-invalid", "", "unknown or expired probe token");
                send(msg, 404, "Unknown or expired probe token");
                return true;
            }
            if (!extension.getTokenStore().acceptReport(pending)) {
                diag("report-limit", pending.pageUrl, "too many reports for one token");
                send(msg, 204, "No Content");
                return true;
            }
            String raw = msg.getRequestBody().toString();
            JSONObject report;
            try {
                report = new JSONObject(raw);
            } catch (RuntimeException e) {
                diag("report-malformed", pending.pageUrl, e.getMessage());
                send(msg, 400, "Malformed JSON report");
                return true;
            }
            extension.processProbeReport(pending, report);
            send(msg, 204, "No Content");
            return true;
        } catch (Exception e) {
            LOGGER.debug("Crimson Fingerprint report endpoint error: {}", e.getMessage());
            try {
                send(msg, 400, "Bad Request");
            } catch (Exception ignored) {
                // ignore
            }
            return true;
        }
    }

    @Override
    public boolean onHttpResponseReceived(HttpMessage msg) {
        return false;
    }

    private void diag(String event, String url, String detail) {
        if (extension != null && extension.getDiagnostics() != null) {
            extension.getDiagnostics().record(event, url, detail);
        }
    }

    private static void send(HttpMessage msg, int status, String reason) {
        String body = "";
        String extra = "";
        if (status == 400 && reason != null) {
            body = reason;
            extra = "Content-Type: text/plain; charset=utf-8\r\n";
        }
        String header =
                "HTTP/1.1 "
                        + status
                        + " "
                        + reason
                        + "\r\n"
                        + extra
                        + "Content-Length: "
                        + body.getBytes(StandardCharsets.UTF_8).length
                        + "\r\n"
                        + "Cache-Control: no-store\r\n"
                        + "X-Content-Type-Options: nosniff\r\n"
                        + "Access-Control-Allow-Origin: *\r\n\r\n";
        try {
            msg.setResponseHeader(header);
            msg.setResponseBody(body);
        } catch (Exception e) {
            // ignore
        }
    }

    private static String queryParam(String query, String name) {
        if (query == null || query.isEmpty()) {
            return "";
        }
        for (String part : query.split("&")) {
            int eq = part.indexOf('=');
            String key = eq < 0 ? part : part.substring(0, eq);
            String value = eq < 0 ? "" : part.substring(eq + 1);
            if (name.equals(key)) {
                try {
                    return URLDecoder.decode(value, StandardCharsets.UTF_8);
                } catch (RuntimeException e) {
                    return value;
                }
            }
        }
        return "";
    }
}
