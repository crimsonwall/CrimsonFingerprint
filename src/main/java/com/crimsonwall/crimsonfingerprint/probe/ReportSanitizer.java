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

import java.util.Iterator;
import java.util.Locale;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Defensively copies and bounds an incoming probe report before it is stored, exported or shown.
 * Caps strings, arrays and numeric counts, strips the probe token and optionally redacts query
 * values in captured request URLs.
 */
public final class ReportSanitizer {

    public static final int MAX_STRING = 1200;
    public static final int MAX_ARRAY = 200;
    public static final int MAX_OBJECT_KEYS = 200;
    public static final int MAX_DEPTH = 12;
    public static final int MAX_COUNT = 1_000_000;
    public static final int MAX_CHECK_DETAIL = 600;
    public static final int MAX_CHECK_EVIDENCE = 400;

    private ReportSanitizer() {}

    public static JSONObject sanitize(JSONObject raw, boolean redactQueryValues) {
        if (raw == null) {
            return new JSONObject();
        }
        Object clean = sanitizeValue(raw, 0, "", redactQueryValues);
        JSONObject out = clean instanceof JSONObject ? (JSONObject) clean : new JSONObject();
        out.remove("token");
        return out;
    }

    private static Object sanitizeValue(Object value, int depth, String key, boolean redactQueries) {
        if (value == null || value == JSONObject.NULL) {
            return JSONObject.NULL;
        }
        if (depth > MAX_DEPTH) {
            return "";
        }
        if (value instanceof JSONObject) {
            JSONObject src = (JSONObject) value;
            JSONObject out = new JSONObject();
            int count = 0;
            Iterator<String> it = src.keys();
            while (it.hasNext() && count < MAX_OBJECT_KEYS) {
                String k = it.next();
                if (depth == 0 && "token".equals(k)) {
                    continue;
                }
                String childKey = key.isEmpty() ? k : key + "." + k;
                String lower = k.toLowerCase(Locale.ROOT);
                if ("url".equals(lower) && redactQueries) {
                    out.put(k, redactUrlQuery(src.optString(k, "")));
                } else {
                    out.put(k, sanitizeValue(src.opt(k), depth + 1, childKey, redactQueries));
                }
                count++;
            }
            return out;
        }
        if (value instanceof JSONArray) {
            JSONArray src = (JSONArray) value;
            JSONArray out = new JSONArray();
            int limit = Math.min(src.length(), MAX_ARRAY);
            for (int i = 0; i < limit; i++) {
                out.put(sanitizeValue(src.opt(i), depth + 1, key, redactQueries));
            }
            return out;
        }
        if (value instanceof String) {
            return truncate((String) value, MAX_STRING);
        }
        if (value instanceof Integer || value instanceof Long) {
            long n = ((Number) value).longValue();
            String lowerKey = key.toLowerCase(Locale.ROOT);
            if (lowerKey.endsWith("count") || lowerKey.contains(".count")) {
                return Math.max(0, Math.min(MAX_COUNT, n));
            }
            return n;
        }
        if (value instanceof Number) {
            return value;
        }
        if (value instanceof Boolean) {
            return value;
        }
        return truncate(String.valueOf(value), MAX_STRING);
    }

    /** Replaces query parameter values with [redacted] while keeping parameter names/path. */
    public static String redactUrlQuery(String url) {
        if (url == null || url.isEmpty()) {
            return "";
        }
        int hash = url.indexOf('#');
        String fragment = hash >= 0 ? url.substring(hash) : "";
        String beforeHash = hash >= 0 ? url.substring(0, hash) : url;
        int q = beforeHash.indexOf('?');
        if (q < 0) {
            return beforeHash + fragment;
        }
        String base = beforeHash.substring(0, q);
        String query = beforeHash.substring(q + 1);
        StringBuilder sb = new StringBuilder(base).append('?');
        String[] parts = query.split("&", -1);
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                sb.append('&');
            }
            String part = parts[i];
            int eq = part.indexOf('=');
            if (eq >= 0) {
                sb.append(part, 0, eq).append("=[redacted]");
            } else {
                sb.append(part);
            }
        }
        return sb.append(fragment).toString();
    }

    public static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
