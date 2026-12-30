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
package com.crimsonwall.crimsonfingerprint.catalog;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * The loaded fingerprinting catalog: bundled {@code fingerprint-catalog.json} merged with an
 * optional user-supplied file (same schema; entries with an existing {@code id} override the
 * bundled ones).
 */
public final class FingerprintCatalog {

    /** Ordered alert severity used for runtime check findings and alert thresholds. */
    public enum Severity {
        INFO,
        LOW,
        MEDIUM,
        HIGH;

        public boolean atLeast(Severity threshold) {
            return threshold == null || ordinal() >= threshold.ordinal();
        }

        public static Severity parse(String raw, Severity fallback) {
            if (raw == null) {
                return fallback;
            }
            try {
                return Severity.valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
            } catch (IllegalArgumentException e) {
                return fallback;
            }
        }
    }

    /** A compiled regex plus an optional mandatory literal used as a cheap prefilter. */
    public static final class CompiledPattern {
        public final Pattern pattern;
        public final String literal;

        CompiledPattern(Pattern pattern, String literal) {
            this.pattern = pattern;
            this.literal = literal;
        }

        public Pattern getPattern() {
            return pattern;
        }

        public String getLiteral() {
            return literal;
        }

        /**
         * Returns true when the regex could match the given lower-cased body. When a mandatory
         * literal was extracted, the body must contain it (all patterns are matched
         * case-insensitively).
         */
        public boolean mayMatch(String lowerBody) {
            return literal == null || lowerBody == null || lowerBody.contains(literal);
        }
    }

    /** A fingerprinting technique (API family) such as canvas, WebGL or fonts. */
    public static final class TechniqueDef {
        public final String id;
        public final String name;
        public final String family;
        public final String description;
        public final List<String> apiPatterns;
        public final List<CompiledPattern> compiledPatterns;
        public final List<String> references;
        public final boolean runtimeAlert;

        TechniqueDef(
                String id,
                String name,
                String family,
                String description,
                List<String> apiPatterns,
                List<String> references,
                List<CompiledPattern> compiledPatterns,
                boolean runtimeAlert) {
            this.id = id;
            this.name = name;
            this.family = family;
            this.description = description;
            this.apiPatterns = apiPatterns;
            this.compiledPatterns = compiledPatterns;
            this.references = references;
            this.runtimeAlert = runtimeAlert;
        }

        public boolean isRuntimeAlert() {
            return runtimeAlert;
        }

        public String getId() {
            return id;
        }

        public String getName() {
            return name;
        }

        public String getFamily() {
            return family;
        }

        public String getDescription() {
            return description;
        }

        public List<String> getApiPatterns() {
            return apiPatterns;
        }

        public List<CompiledPattern> getCompiledPatterns() {
            return compiledPatterns;
        }

        public List<String> getReferences() {
            return references;
        }
    }

    /** A known fingerprinting, bot-management, fraud or identity vendor. */
    public static final class VendorDef {
        public final String id;
        public final String name;
        public final String category;
        public final List<String> patterns;
        public final List<CompiledPattern> compiledPatterns;
        public final List<String> cookiePatterns;
        public final List<CompiledPattern> compiledCookiePatterns;
        public final List<String> headerPatterns;
        public final List<CompiledPattern> compiledHeaderPatterns;
        public final List<String> techniques;
        public final String notes;
        public final List<String> references;

        VendorDef(
                String id,
                String name,
                String category,
                List<String> patterns,
                List<CompiledPattern> compiledPatterns,
                List<String> cookiePatterns,
                List<CompiledPattern> compiledCookiePatterns,
                List<String> headerPatterns,
                List<CompiledPattern> compiledHeaderPatterns,
                List<String> techniques,
                String notes,
                List<String> references) {
            this.id = id;
            this.name = name;
            this.category = category;
            this.patterns = patterns;
            this.compiledPatterns = compiledPatterns;
            this.cookiePatterns = cookiePatterns;
            this.compiledCookiePatterns = compiledCookiePatterns;
            this.headerPatterns = headerPatterns;
            this.compiledHeaderPatterns = compiledHeaderPatterns;
            this.techniques = techniques;
            this.notes = notes;
            this.references = references;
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

        public List<String> getPatterns() {
            return patterns;
        }

        public List<CompiledPattern> getCompiledPatterns() {
            return compiledPatterns;
        }

        public List<String> getCookiePatterns() {
            return cookiePatterns;
        }

        public List<CompiledPattern> getCompiledCookiePatterns() {
            return compiledCookiePatterns;
        }

        public List<String> getHeaderPatterns() {
            return headerPatterns;
        }

        public List<CompiledPattern> getCompiledHeaderPatterns() {
            return compiledHeaderPatterns;
        }

        public List<String> getTechniques() {
            return techniques;
        }

        public String getNotes() {
            return notes;
        }

        public List<String> getReferences() {
            return references;
        }
    }

    /** A runtime integrity/consistency check emitted by the in-browser probe. */
    public static final class CheckDef {
        public final String id;
        public final String name;
        public final String category;
        public final Severity severity;
        public final String description;
        public final String solution;
        public final List<String> references;

        CheckDef(
                String id,
                String name,
                String category,
                Severity severity,
                String description,
                String solution,
                List<String> references) {
            this.id = id;
            this.name = name;
            this.category = category;
            this.severity = severity;
            this.description = description;
            this.solution = solution;
            this.references = references;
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

        public String getDescription() {
            return description;
        }

        public String getSolution() {
            return solution;
        }

        public List<String> getReferences() {
            return references;
        }
    }

    private final Map<String, TechniqueDef> techniques = new LinkedHashMap<>();
    private final Map<String, VendorDef> vendors = new LinkedHashMap<>();
    private final Map<String, CheckDef> checks = new LinkedHashMap<>();
    private final List<String> warnings = new ArrayList<>();

    private FingerprintCatalog() {}

    /** Problems encountered while loading the bundled/user catalog (empty when clean). */
    public List<String> getWarnings() {
        return new ArrayList<>(warnings);
    }

    /** Loads the bundled catalog from the add-on resources. */
    public static FingerprintCatalog loadDefault() {
        FingerprintCatalog catalog = new FingerprintCatalog();
        try (InputStream in =
                FingerprintCatalog.class.getResourceAsStream(
                        "/com/crimsonwall/crimsonfingerprint/fingerprint-catalog.json")) {
            if (in == null) {
                catalog.warnings.add("Bundled fingerprint-catalog.json is missing from the add-on");
            } else {
                String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                catalog.mergeJson(json, "bundled fingerprint-catalog.json");
            }
        } catch (IOException | RuntimeException e) {
            catalog.warnings.add("Could not load bundled fingerprint catalog: " + e.getMessage());
        }
        return catalog;
    }

    /** Loads the bundled catalog merged with an optional user override file. */
    public static FingerprintCatalog loadWithOverrides(Path userFile) {
        FingerprintCatalog catalog = loadDefault();
        if (userFile != null && Files.isRegularFile(userFile)) {
            try {
                catalog.mergeJson(Files.readString(userFile, StandardCharsets.UTF_8), userFile.toString());
            } catch (IOException | RuntimeException e) {
                catalog.warnings.add(
                        "Could not load user catalog file " + userFile + ": " + e.getMessage());
            }
        } else if (userFile != null && !userFile.toString().isBlank()) {
            catalog.warnings.add("User catalog file does not exist: " + userFile);
        }
        return catalog;
    }

    public static FingerprintCatalog fromJson(String json, String source) {
        FingerprintCatalog catalog = new FingerprintCatalog();
        catalog.mergeJson(json, source == null ? "json" : source);
        return catalog;
    }

    private void mergeJson(String json, String source) {
        JSONObject root;
        try {
            root = new JSONObject(json);
        } catch (RuntimeException e) {
            warnings.add("Malformed JSON in " + source + ": " + e.getMessage());
            return;
        }
        mergeTechniques(root.optJSONArray("techniques"), source);
        mergeVendors(root.optJSONArray("vendors"), source);
        mergeChecks(root.optJSONArray("checks"), source);
    }

    private void mergeTechniques(JSONArray arr, String source) {
        if (arr == null) {
            return;
        }
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null || !o.has("id")) {
                warnings.add("Skipped technique entry #" + i + " in " + source + " (missing id)");
                continue;
            }
            String id = o.optString("id").trim();
            List<String> raw = strings(o.optJSONArray("apiPatterns"));
            List<CompiledPattern> compiled = compileAll(raw, "technique " + id, source);
            techniques.put(
                    id,
                    new TechniqueDef(
                            id,
                            o.optString("name", id),
                            o.optString("family", ""),
                            o.optString("description", ""),
                            raw,
                            strings(o.optJSONArray("references")),
                            compiled,
                            o.optBoolean("runtimeAlert", true)));
        }
    }

    private void mergeVendors(JSONArray arr, String source) {
        if (arr == null) {
            return;
        }
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null || !o.has("id")) {
                warnings.add("Skipped vendor entry #" + i + " in " + source + " (missing id)");
                continue;
            }
            String id = o.optString("id").trim();
            List<String> raw = strings(o.optJSONArray("patterns"));
            List<String> cookies = strings(o.optJSONArray("cookiePatterns"));
            List<String> headers = strings(o.optJSONArray("headerPatterns"));
            vendors.put(
                    id,
                    new VendorDef(
                            id,
                            o.optString("name", id),
                            o.optString("category", ""),
                            raw,
                            compileAll(raw, "vendor " + id, source),
                            cookies,
                            compileAll(cookies, "vendor " + id + " cookies", source),
                            headers,
                            compileAll(headers, "vendor " + id + " headers", source),
                            strings(o.optJSONArray("techniques")),
                            o.optString("notes", ""),
                            strings(o.optJSONArray("references"))));
        }
    }

    private void mergeChecks(JSONArray arr, String source) {
        if (arr == null) {
            return;
        }
        for (int i = 0; i < arr.length(); i++) {
            JSONObject o = arr.optJSONObject(i);
            if (o == null || !o.has("id")) {
                warnings.add("Skipped check entry #" + i + " in " + source + " (missing id)");
                continue;
            }
            String id = o.optString("id").trim();
            checks.put(
                    id,
                    new CheckDef(
                            id,
                            o.optString("name", id),
                            o.optString("category", ""),
                            Severity.parse(o.optString("severity", "LOW"), Severity.LOW),
                            o.optString("description", ""),
                            o.optString("solution", ""),
                            strings(o.optJSONArray("references"))));
        }
    }

    private List<CompiledPattern> compileAll(List<String> raw, String owner, String source) {
        List<CompiledPattern> compiled = new ArrayList<>();
        for (String p : raw) {
            try {
                compiled.add(
                        new CompiledPattern(
                                Pattern.compile(p, Pattern.CASE_INSENSITIVE), literalHint(p)));
            } catch (PatternSyntaxException e) {
                warnings.add("Invalid regex in " + owner + " (" + source + "): " + e.getDescription());
            }
        }
        return compiled;
    }

    /**
     * Extracts a mandatory literal substring from a simple regex for cheap prefiltering. Returns
     * null whenever the pattern contains constructs (groups, alternation, optional quantifiers,
     * classes, anchors) that could make a literal non-mandatory, so the prefilter can never skip a
     * real match.
     */
    static String literalHint(String regex) {
        if (regex == null || regex.isEmpty()) {
            return null;
        }
        StringBuilder best = new StringBuilder();
        StringBuilder cur = new StringBuilder();
        int n = regex.length();
        for (int i = 0; i < n; i++) {
            char c = regex.charAt(i);
            if (c == '\\') {
                if (i + 1 >= n) {
                    return null;
                }
                char next = regex.charAt(i + 1);
                if (next == 'b' || next == 'B') {
                    i++;
                    if (cur.length() > best.length()) {
                        best = new StringBuilder(cur);
                    }
                    cur.setLength(0);
                    continue;
                }
                if (next == 'd' || next == 'D' || next == 's' || next == 'S' || next == 'w' || next == 'W') {
                    // Skip a shorthand class and an immediately following greedy * or +.
                    i++;
                    if (i + 1 < n && (regex.charAt(i + 1) == '*' || regex.charAt(i + 1) == '+')) {
                        i++;
                    } else if (i + 1 < n && regex.charAt(i + 1) == '?') {
                        return null;
                    }
                    if (cur.length() > best.length()) {
                        best = new StringBuilder(cur);
                    }
                    cur.setLength(0);
                    continue;
                }
                if (Character.isLetterOrDigit(next)) {
                    // \d-style classes, hex/unicode escapes and backreferences are not literals.
                    return null;
                }
                cur.append(Character.toLowerCase(next));
                i++;
                continue;
            }
            if (Character.isLetterOrDigit(c) || c == '_' || c == '.' || c == '-' || c == '/' || c == ':') {
                cur.append(Character.toLowerCase(c));
                continue;
            }
            if (c == ' ' && cur.length() == 0) {
                continue;
            }
            return null;
        }
        if (cur.length() > best.length()) {
            best = new StringBuilder(cur);
        }
        return best.length() >= 3 ? best.toString() : null;
    }

    private static List<String> strings(JSONArray arr) {
        List<String> out = new ArrayList<>();
        if (arr == null) {
            return out;
        }
        for (int i = 0; i < arr.length(); i++) {
            Object v = arr.opt(i);
            if (v != null) {
                out.add(String.valueOf(v));
            }
        }
        return out;
    }

    public List<TechniqueDef> getTechniques() {
        return new ArrayList<>(techniques.values());
    }

    public List<VendorDef> getVendors() {
        return new ArrayList<>(vendors.values());
    }

    public List<CheckDef> getChecks() {
        return new ArrayList<>(checks.values());
    }

    public Optional<TechniqueDef> technique(String id) {
        return Optional.ofNullable(techniques.get(id));
    }

    public Optional<VendorDef> vendor(String id) {
        return Optional.ofNullable(vendors.get(id));
    }

    public Optional<CheckDef> check(String id) {
        return Optional.ofNullable(checks.get(id));
    }

    public String techniqueName(String id) {
        TechniqueDef def = techniques.get(id);
        return def == null ? id : def.getFamily().isEmpty() ? def.getName() : def.getName();
    }

    public String checkName(String id) {
        CheckDef def = checks.get(id);
        return def == null ? id : def.getName();
    }

    public Severity checkSeverity(String id) {
        CheckDef def = checks.get(id);
        return def == null ? Severity.MEDIUM : def.getSeverity();
    }
}
