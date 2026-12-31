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

import java.security.SecureRandom;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import org.parosproxy.paros.network.HttpRequestHeader;

/**
 * Short-lived mapping between an injected probe token and the page request it belongs to. Tokens
 * allow the probe to submit its report to the same-origin proxy endpoint without recording it in
 * ZAP history or trusting arbitrary report content.
 */
public final class ProbeTokenStore {

    private static final long TTL_MS = 10 * 60 * 1000L;
    private static final int MAX_PENDING = 2000;
    private static final int TOKEN_BYTES = 16;
    // The probe sends a load report and a follow-up report. One more is a spare.
    private static final int MAX_REPORTS_PER_TOKEN = 3;

    private final SecureRandom random = new SecureRandom();
    private final Map<String, PendingProbe> pending = new LinkedHashMap<>();

    /** Metadata about one injected page request. */
    public static final class PendingProbe {
        public final String token;
        public final String pageUrl;
        public final String host;
        public final int historyId;
        public final String userAgent;
        public final String acceptLanguage;
        public final String secChUaPlatform;
        public final String secChUaMobile;
        public final String secChUa;
        public final long createdAt;
        public volatile boolean reported;
        private int reportCount;
        // True after a report with complete checks replaced the old checks.
        volatile boolean checksReplaced;
        // Last reported call count by technique id. Guarded by this object.
        final Map<String, Long> lastCounts = new LinkedHashMap<>();

        PendingProbe(
                String token,
                String pageUrl,
                String host,
                int historyId,
                String userAgent,
                String acceptLanguage,
                String secChUaPlatform,
                String secChUaMobile,
                String secChUa,
                long createdAt) {
            this.token = token;
            this.pageUrl = pageUrl;
            this.host = host;
            this.historyId = historyId;
            this.userAgent = userAgent;
            this.acceptLanguage = acceptLanguage;
            this.secChUaPlatform = secChUaPlatform;
            this.secChUaMobile = secChUaMobile;
            this.secChUa = secChUa;
            this.createdAt = createdAt;
        }
    }

    private String newToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        random.nextBytes(bytes);
        StringBuilder sb = new StringBuilder(TOKEN_BYTES * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    /** Registers a page probe and returns its token. */
    public synchronized PendingProbe create(String pageUrl, int historyId, HttpRequestHeader header) {
        cleanup();
        String token = newToken();
        while (pending.containsKey(token)) {
            token = newToken();
        }
        String host = "";
        try {
            host = header.getURI().getHost();
        } catch (Exception e) {
            // leave empty
        }
        PendingProbe probe =
                new PendingProbe(
                        token,
                        pageUrl,
                        host == null ? "" : host,
                        historyId,
                        headerValue(header, "User-Agent"),
                        headerValue(header, "Accept-Language"),
                        headerValue(header, "Sec-CH-UA-Platform"),
                        headerValue(header, "Sec-CH-UA-Mobile"),
                        headerValue(header, "Sec-CH-UA"),
                        System.currentTimeMillis());
        pending.put(token, probe);
        evictOldest();
        return probe;
    }

    private static String headerValue(HttpRequestHeader header, String name) {
        try {
            String v = header.getHeader(name);
            return v == null ? "" : v.trim();
        } catch (RuntimeException e) {
            return "";
        }
    }

    /** Counts one report. Returns false when the token has sent too many reports. */
    public synchronized boolean acceptReport(PendingProbe probe) {
        return probe != null && ++probe.reportCount <= MAX_REPORTS_PER_TOKEN;
    }

    /** Marks a probe as having submitted at least one report. */
    public void markReported(PendingProbe probe) {
        if (probe != null) {
            probe.reported = true;
        }
    }

    /** Returns the number of tokens that have not submitted a report yet. */
    public synchronized int awaitingReportCount() {
        cleanup();
        int awaiting = 0;
        for (PendingProbe p : pending.values()) {
            if (!p.reported) {
                awaiting++;
            }
        }
        return awaiting;
    }

    /** Looks up a still-valid token without consuming it (follow-up reports reuse it). */
    public synchronized PendingProbe get(String token) {
        if (token == null || token.isEmpty()) {
            return null;
        }
        cleanup();
        PendingProbe probe = pending.get(token);
        if (probe == null) {
            return null;
        }
        if (System.currentTimeMillis() - probe.createdAt > TTL_MS) {
            pending.remove(token);
            return null;
        }
        return probe;
    }

    private void cleanup() {
        long now = System.currentTimeMillis();
        Iterator<Map.Entry<String, PendingProbe>> it = pending.entrySet().iterator();
        while (it.hasNext()) {
            if (now - it.next().getValue().createdAt > TTL_MS) {
                it.remove();
            }
        }
    }

    private void evictOldest() {
        while (pending.size() > MAX_PENDING) {
            Iterator<Map.Entry<String, PendingProbe>> it = pending.entrySet().iterator();
            if (!it.hasNext()) {
                break;
            }
            it.next();
            it.remove();
        }
    }

    public synchronized int size() {
        cleanup();
        return pending.size();
    }

    public synchronized void clear() {
        pending.clear();
    }
}
