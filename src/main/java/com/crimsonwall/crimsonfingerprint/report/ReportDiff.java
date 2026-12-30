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
package com.crimsonwall.crimsonfingerprint.report;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONObject;

/** Computes a baseline-vs-current diff between two lightweight fingerprint snapshots. */
public final class ReportDiff {

    private ReportDiff() {}

    public static JSONObject compute(JSONObject baseline, JSONObject current) {
        JSONObject out = new JSONObject();
        JSONObject b = baseline == null ? new JSONObject() : baseline;
        JSONObject c = current == null ? new JSONObject() : current;
        out.put("baselineTimestamp", b.optLong("timestamp", 0));
        out.put("currentTimestamp", c.optLong("timestamp", 0));

        Map<String, JSONObject> bChecks = checksById(b.optJSONArray("checks"));
        Map<String, JSONObject> cChecks = checksById(c.optJSONArray("checks"));
        JSONArray addedChecks = new JSONArray();
        JSONArray removedChecks = new JSONArray();
        JSONArray changedChecks = new JSONArray();
        for (String id : cChecks.keySet()) {
            if (!bChecks.containsKey(id)) {
                addedChecks.put(cChecks.get(id));
            } else if (!bChecks.get(id).similar(cChecks.get(id))) {
                JSONObject change = new JSONObject();
                change.put("id", id);
                change.put("baseline", bChecks.get(id));
                change.put("current", cChecks.get(id));
                changedChecks.put(change);
            }
        }
        for (String id : bChecks.keySet()) {
            if (!cChecks.containsKey(id)) {
                removedChecks.put(bChecks.get(id));
            }
        }
        out.put("addedChecks", addedChecks);
        out.put("removedChecks", removedChecks);
        out.put("changedChecks", changedChecks);

        out.put("addedTechniques", difference(c.optJSONArray("techniques"), b.optJSONArray("techniques")));
        out.put("removedTechniques", difference(b.optJSONArray("techniques"), c.optJSONArray("techniques")));
        out.put("addedRequests", difference(c.optJSONArray("requests"), b.optJSONArray("requests")));
        out.put("removedRequests", difference(b.optJSONArray("requests"), c.optJSONArray("requests")));
        out.put("addedCookies", difference(c.optJSONArray("cookiesSet"), b.optJSONArray("cookiesSet")));
        out.put("removedCookies", difference(b.optJSONArray("cookiesSet"), c.optJSONArray("cookiesSet")));
        out.put("addedStorage", difference(c.optJSONArray("storageSet"), b.optJSONArray("storageSet")));
        out.put("removedStorage", difference(b.optJSONArray("storageSet"), c.optJSONArray("storageSet")));

        JSONObject bEnv = b.optJSONObject("environment");
        JSONObject cEnv = c.optJSONObject("environment");
        if (bEnv == null) {
            bEnv = new JSONObject();
        }
        if (cEnv == null) {
            cEnv = new JSONObject();
        }
        Set<String> keys = new LinkedHashSet<>();
        keys.addAll(bEnv.keySet());
        keys.addAll(cEnv.keySet());
        JSONObject envChanges = new JSONObject();
        for (String k : keys) {
            Object bv = bEnv.opt(k);
            Object cv = cEnv.opt(k);
            if (!String.valueOf(bv).equals(String.valueOf(cv))) {
                JSONObject change = new JSONObject();
                change.put("baseline", bv == null ? JSONObject.NULL : bv);
                change.put("current", cv == null ? JSONObject.NULL : cv);
                envChanges.put(k, change);
            }
        }
        out.put("environmentChanges", envChanges);
        out.put("hasChanges", !isEmpty(addedChecks, removedChecks, changedChecks, out, envChanges));
        return out;
    }

    private static boolean isEmpty(
            JSONArray addedChecks,
            JSONArray removedChecks,
            JSONArray changedChecks,
            JSONObject out,
            JSONObject envChanges) {
        return addedChecks.isEmpty()
                && removedChecks.isEmpty()
                && changedChecks.isEmpty()
                && out.optJSONArray("addedTechniques").isEmpty()
                && out.optJSONArray("removedTechniques").isEmpty()
                && out.optJSONArray("addedRequests").isEmpty()
                && out.optJSONArray("removedRequests").isEmpty()
                && out.optJSONArray("addedCookies").isEmpty()
                && out.optJSONArray("removedCookies").isEmpty()
                && out.optJSONArray("addedStorage").isEmpty()
                && out.optJSONArray("removedStorage").isEmpty()
                && envChanges.isEmpty();
    }

    private static Map<String, JSONObject> checksById(JSONArray arr) {
        Map<String, JSONObject> map = new LinkedHashMap<>();
        if (arr == null) {
            return map;
        }
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null) {
                continue;
            }
            String id = o.optString("id", "");
            if (!id.isEmpty()) {
                map.put(id, o);
            }
        }
        return map;
    }

    private static JSONArray difference(JSONArray left, JSONArray right) {
        Set<String> rightSet = new LinkedHashSet<>();
        if (right != null) {
            for (int i = 0; i < right.length(); i++) {
                Object v = right.opt(i);
                if (v != null) {
                    rightSet.add(String.valueOf(v));
                }
            }
        }
        JSONArray out = new JSONArray();
        Set<String> seen = new LinkedHashSet<>();
        if (left != null) {
            for (int i = 0; i < left.length(); i++) {
                Object v = left.opt(i);
                if (v == null) {
                    continue;
                }
                String s = String.valueOf(v);
                if (!rightSet.contains(s) && seen.add(s)) {
                    out.put(s);
                }
            }
        }
        return out;
    }
}
