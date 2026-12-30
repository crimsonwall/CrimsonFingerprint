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
package com.crimsonwall.crimsonfingerprint.model;

import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import org.json.JSONObject;

/** One fired integrity/consistency check on a page report. */
public final class CheckFinding {

    private final String id;
    private final String name;
    private final String category;
    private final Severity severity;
    private final String detail;
    private final String evidence;
    private final String source;

    public CheckFinding(
            String id,
            String name,
            String category,
            Severity severity,
            String detail,
            String evidence,
            String source) {
        this.id = id;
        this.name = name == null || name.isEmpty() ? id : name;
        this.category = category == null ? "" : category;
        this.severity = severity == null ? Severity.MEDIUM : severity;
        this.detail = detail == null ? "" : detail;
        this.evidence = evidence == null ? "" : evidence;
        this.source = source == null ? "probe" : source;
    }

    public String getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getCategory() {
        return category;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getDetail() {
        return detail;
    }

    public String getEvidence() {
        return evidence;
    }

    public String getSource() {
        return source;
    }

    public JSONObject toJson() {
        JSONObject o = new JSONObject();
        o.put("id", id);
        o.put("name", name);
        o.put("category", category);
        o.put("severity", severity.name());
        o.put("detail", detail);
        o.put("evidence", evidence);
        o.put("source", source);
        return o;
    }

    public static CheckFinding fromJson(JSONObject o) {
        if (o == null) {
            return null;
        }
        String id = o.optString("id", "");
        if (id.isEmpty()) {
            return null;
        }
        return new CheckFinding(
                id,
                o.optString("name", id),
                o.optString("category", ""),
                Severity.parse(o.optString("severity", "MEDIUM"), Severity.MEDIUM),
                o.optString("detail", ""),
                o.optString("evidence", ""),
                o.optString("source", "probe"));
    }
}
