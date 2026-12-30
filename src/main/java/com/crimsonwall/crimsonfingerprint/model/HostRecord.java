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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONObject;

/** Per-host aggregation of detected fingerprinting technologies and techniques. */
public final class HostRecord {

    /** A recognised fingerprinting/bot/fraud vendor on a host. */
    public static final class VendorRecord {
        public final String vendorId;
        public final String name;
        public final String category;
        public final Set<String> techniques = new LinkedHashSet<>();
        public final Set<String> kinds = new LinkedHashSet<>();
        public final List<String> evidence = new ArrayList<>();
        public final Set<String> sourceUrls = new LinkedHashSet<>();
        public long firstSeen;
        public long lastSeen;
        public int observations;

        public VendorRecord(String vendorId, String name, String category) {
            this.vendorId = vendorId;
            this.name = name;
            this.category = category == null ? "" : category;
        }

        public JSONObject toJson() {
            JSONObject o = new JSONObject();
            o.put("vendorId", vendorId);
            o.put("name", name);
            o.put("category", category);
            o.put("techniques", new JSONArray(new ArrayList<>(techniques)));
            o.put("kinds", new JSONArray(new ArrayList<>(kinds)));
            o.put("evidence", new JSONArray(evidence));
            o.put("sourceUrls", new JSONArray(new ArrayList<>(sourceUrls)));
            o.put("firstSeen", firstSeen);
            o.put("lastSeen", lastSeen);
            o.put("observations", observations);
            return o;
        }

        public static VendorRecord fromJson(JSONObject o) {
            VendorRecord r =
                    new VendorRecord(
                            o.optString("vendorId", ""),
                            o.optString("name", ""),
                            o.optString("category", ""));
            JSONArray t = o.optJSONArray("techniques");
            if (t != null) {
                for (int i = 0; i < t.length(); i++) {
                    r.techniques.add(t.optString(i));
                }
            }
            JSONArray k = o.optJSONArray("kinds");
            if (k != null) {
                for (int i = 0; i < k.length(); i++) {
                    r.kinds.add(k.optString(i));
                }
            }
            JSONArray e = o.optJSONArray("evidence");
            if (e != null) {
                for (int i = 0; i < e.length() && i < 10; i++) {
                    r.evidence.add(e.optString(i));
                }
            }
            JSONArray s = o.optJSONArray("sourceUrls");
            if (s != null) {
                for (int i = 0; i < s.length() && i < 20; i++) {
                    r.sourceUrls.add(s.optString(i));
                }
            }
            r.firstSeen = o.optLong("firstSeen", 0);
            r.lastSeen = o.optLong("lastSeen", 0);
            r.observations = o.optInt("observations", 1);
            return r;
        }
    }

    /** A technique observed passively or at runtime on a host. */
    public static final class TechniqueRecord {
        public final String techniqueId;
        public final String name;
        public final Set<String> sources = new LinkedHashSet<>();
        public long firstSeen;
        public long lastSeen;
        public int count;
        public String evidence = "";
        public String sourceUrl = "";

        public TechniqueRecord(String techniqueId, String name) {
            this.techniqueId = techniqueId;
            this.name = name;
        }

        public JSONObject toJson() {
            JSONObject o = new JSONObject();
            o.put("techniqueId", techniqueId);
            o.put("name", name);
            o.put("sources", new JSONArray(new ArrayList<>(sources)));
            o.put("firstSeen", firstSeen);
            o.put("lastSeen", lastSeen);
            o.put("count", count);
            o.put("evidence", evidence);
            o.put("sourceUrl", sourceUrl);
            return o;
        }

        public static TechniqueRecord fromJson(JSONObject o) {
            TechniqueRecord r =
                    new TechniqueRecord(o.optString("techniqueId", ""), o.optString("name", ""));
            JSONArray s = o.optJSONArray("sources");
            if (s != null) {
                for (int i = 0; i < s.length(); i++) {
                    r.sources.add(s.optString(i));
                }
            }
            r.firstSeen = o.optLong("firstSeen", 0);
            r.lastSeen = o.optLong("lastSeen", 0);
            r.count = o.optInt("count", 0);
            r.evidence = o.optString("evidence", "");
            r.sourceUrl = o.optString("sourceUrl", "");
            return r;
        }
    }

    private final String host;
    private long firstSeen;
    private long lastSeen;
    private final Map<String, VendorRecord> vendors = new LinkedHashMap<>();
    private final Map<String, TechniqueRecord> techniques = new LinkedHashMap<>();

    public HostRecord(String host) {
        this.host = host;
    }

    public String getHost() {
        return host;
    }

    public long getFirstSeen() {
        return firstSeen;
    }

    public void touch(long timestamp) {
        if (firstSeen == 0) {
            firstSeen = timestamp;
        }
        lastSeen = Math.max(lastSeen, timestamp);
    }

    public long getLastSeen() {
        return lastSeen;
    }

    public Map<String, VendorRecord> getVendors() {
        return vendors;
    }

    public Map<String, TechniqueRecord> getTechniques() {
        return techniques;
    }

    /** Returns a deep copy, so that readers do not need the store lock. */
    public HostRecord copy() {
        HostRecord h = new HostRecord(host);
        h.firstSeen = firstSeen;
        h.lastSeen = lastSeen;
        for (VendorRecord v : vendors.values()) {
            VendorRecord c = new VendorRecord(v.vendorId, v.name, v.category);
            c.techniques.addAll(v.techniques);
            c.kinds.addAll(v.kinds);
            c.evidence.addAll(v.evidence);
            c.sourceUrls.addAll(v.sourceUrls);
            c.firstSeen = v.firstSeen;
            c.lastSeen = v.lastSeen;
            c.observations = v.observations;
            h.vendors.put(c.vendorId, c);
        }
        for (TechniqueRecord t : techniques.values()) {
            TechniqueRecord c = new TechniqueRecord(t.techniqueId, t.name);
            c.sources.addAll(t.sources);
            c.firstSeen = t.firstSeen;
            c.lastSeen = t.lastSeen;
            c.count = t.count;
            c.evidence = t.evidence;
            c.sourceUrl = t.sourceUrl;
            h.techniques.put(c.techniqueId, c);
        }
        return h;
    }

    public JSONObject toJson() {
        JSONObject o = new JSONObject();
        o.put("host", host);
        o.put("firstSeen", firstSeen);
        o.put("lastSeen", lastSeen);
        JSONArray v = new JSONArray();
        for (VendorRecord r : vendors.values()) {
            v.put(r.toJson());
        }
        o.put("vendors", v);
        JSONArray t = new JSONArray();
        for (TechniqueRecord r : techniques.values()) {
            t.put(r.toJson());
        }
        o.put("techniques", t);
        return o;
    }

    public static HostRecord fromJson(JSONObject o) {
        HostRecord h = new HostRecord(o.optString("host", ""));
        h.firstSeen = o.optLong("firstSeen", 0);
        h.lastSeen = o.optLong("lastSeen", 0);
        JSONArray v = o.optJSONArray("vendors");
        if (v != null) {
            for (int i = 0; i < v.length(); i++) {
                JSONObject vo = v.optJSONObject(i);
                if (vo != null) {
                    VendorRecord r = VendorRecord.fromJson(vo);
                    if (!r.vendorId.isEmpty()) {
                        h.vendors.put(r.vendorId, r);
                    }
                }
            }
        }
        JSONArray t = o.optJSONArray("techniques");
        if (t != null) {
            for (int i = 0; i < t.length(); i++) {
                JSONObject to = t.optJSONObject(i);
                if (to != null) {
                    TechniqueRecord r = TechniqueRecord.fromJson(to);
                    if (!r.techniqueId.isEmpty()) {
                        h.techniques.put(r.techniqueId, r);
                    }
                }
            }
        }
        return h;
    }
}
