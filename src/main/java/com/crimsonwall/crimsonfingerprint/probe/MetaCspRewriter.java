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

import java.util.List;
import java.util.Locale;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds the meta CSP tags of an HTML page and rewrites them.
 *
 * <p>The class reads the markup one time, from start to end. The run time is linear, also for
 * hostile input. It skips comments, raw-text elements and templates. It reads a quoted attribute
 * value as one unit. Thus it changes only real meta tags.
 */
final class MetaCspRewriter {

    /** The browser reads the content of these elements as text, not as markup. */
    private static final List<String> RAW_TEXT =
            List.of(
                    "script", "style", "textarea", "title", "xmp", "iframe", "noembed",
                    "noframes", "noscript");

    /** Matches one character reference. All quantifiers have a limit. */
    private static final Pattern REFERENCE =
            Pattern.compile("&(?:#[xX]([0-9a-fA-F]{1,8})|#([0-9]{1,9})|([a-zA-Z][a-zA-Z0-9]{1,31}));?");

    /** One attribute of a tag. The start and end positions include the name and the value. */
    private static final class Attribute {
        int start = -1;
        int end;
        String value = "";
    }

    /** One start tag or end tag. */
    private static final class Tag {
        /** Index after the closing bracket, or -1 when the tag has no end. */
        int end = -1;

        Attribute httpEquiv;
        Attribute content;
    }

    private MetaCspRewriter() {}

    /**
     * Rewrites each meta CSP tag.
     *
     * @param html the page
     * @param policy gets the decoded policy and gives the new policy. An empty result removes the
     *     tag. It gets null when the class cannot decode the policy. A null result keeps the tag.
     * @return the new page, or the same object when nothing changed
     */
    static String rewrite(String html, UnaryOperator<String> policy) {
        int n = html.length();
        StringBuilder out = new StringBuilder();
        int copied = 0;
        int templateDepth = 0;
        int i = 0;
        while (i < n) {
            int lt = html.indexOf('<', i);
            if (lt < 0 || lt + 1 >= n) {
                break;
            }
            char next = html.charAt(lt + 1);
            if (html.startsWith("<!--", lt)) {
                i = commentEnd(html, lt + 2);
            } else if (next == '!' || next == '?') {
                i = bracketEnd(html, lt + 2);
            } else if (next == '/') {
                if (lt + 2 < n && isAsciiLetter(html.charAt(lt + 2))) {
                    int nameEnd = nameEnd(html, lt + 2);
                    if (templateDepth > 0
                            && "template".equalsIgnoreCase(html.substring(lt + 2, nameEnd))) {
                        templateDepth--;
                    }
                    i = readTag(html, nameEnd).end;
                } else {
                    i = bracketEnd(html, lt + 2);
                }
            } else if (isAsciiLetter(next)) {
                int nameEnd = nameEnd(html, lt + 1);
                String name = html.substring(lt + 1, nameEnd).toLowerCase(Locale.ROOT);
                Tag tag = readTag(html, nameEnd);
                i = tag.end;
                if (i < 0) {
                    break;
                }
                if (name.equals("plaintext")) {
                    break;
                }
                if (name.equals("template")) {
                    templateDepth++;
                } else if (RAW_TEXT.contains(name)) {
                    i = rawTextEnd(html, i, name);
                } else if (name.equals("meta") && templateDepth == 0 && isCsp(tag)) {
                    String replacement = rewriteTag(html, lt, tag, policy);
                    if (replacement != null) {
                        out.append(html, copied, lt).append(replacement);
                        copied = tag.end;
                    }
                }
            } else {
                i = lt + 1;
            }
            // A negative index means that the construct has no end.
            if (i < 0) {
                break;
            }
        }
        if (copied == 0) {
            return html;
        }
        return out.append(html, copied, n).toString();
    }

    private static boolean isCsp(Tag tag) {
        return tag.httpEquiv != null
                && "content-security-policy".equalsIgnoreCase(decode(tag.httpEquiv.value));
    }

    /** Returns the new tag text, or null to keep the tag. */
    private static String rewriteTag(String html, int lt, Tag tag, UnaryOperator<String> policy) {
        String decoded = tag.content == null ? "" : decode(tag.content.value);
        // A reference can be unknown. Then the policy function decides what to do.
        String kept = policy.apply(decoded);
        if (kept == null) {
            return null;
        }
        if (kept.isEmpty()) {
            return "";
        }
        if (tag.content == null) {
            return null;
        }
        return html.substring(lt, tag.content.start)
                + "content=\""
                + kept.replace("&", "&amp;").replace("\"", "&quot;")
                + "\""
                + html.substring(tag.content.end, tag.end);
    }

    /**
     * Decodes the numeric references and the named references that a policy can use.
     *
     * @return the decoded text, or null when a named reference is not known
     */
    private static String decode(String value) {
        if (value.indexOf('&') < 0) {
            return value;
        }
        Matcher m = REFERENCE.matcher(value);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String text;
            if (m.group(3) == null) {
                String digits = m.group(1) != null ? m.group(1) : m.group(2);
                long code = Long.parseLong(digits, m.group(1) != null ? 16 : 10);
                text =
                        code > 0 && code <= Character.MAX_CODE_POINT
                                ? new String(Character.toChars((int) code))
                                : "\uFFFD";
            } else {
                text = named(m.group(3));
                if (text == null) {
                    // Without a semicolon this is usual text, for example in a URL query.
                    if (m.group().endsWith(";")) {
                        return null;
                    }
                    text = m.group();
                }
            }
            m.appendReplacement(out, Matcher.quoteReplacement(text));
        }
        m.appendTail(out);
        return out.toString();
    }

    private static String named(String name) {
        switch (name) {
            case "amp":
                return "&";
            case "lt":
                return "<";
            case "gt":
                return ">";
            case "quot":
                return "\"";
            case "apos":
                return "'";
            case "semi":
                return ";";
            case "colon":
                return ":";
            case "comma":
                return ",";
            case "period":
                return ".";
            case "sol":
                return "/";
            case "ast":
                return "*";
            case "nbsp":
                return "\u00A0";
            case "Tab":
                return "\t";
            case "NewLine":
                return "\n";
            default:
                return null;
        }
    }

    /** Returns the index after the comment that starts before {@code from}, or -1. */
    private static int commentEnd(String html, int from) {
        for (int at = html.indexOf("--", from); at >= 0; at = html.indexOf("--", at + 1)) {
            if (html.startsWith(">", at + 2)) {
                return at + 3;
            }
            // "!>" ends a comment only after dashes that are not part of the opening "<!--".
            if (at >= from + 2 && html.startsWith("!>", at + 2)) {
                return at + 4;
            }
        }
        return -1;
    }

    private static int bracketEnd(String html, int from) {
        int gt = html.indexOf('>', from);
        return gt < 0 ? -1 : gt + 1;
    }

    /** Returns the index after the end tag of a raw-text element, or -1. */
    private static int rawTextEnd(String html, int from, String name) {
        if (name.equals("script")) {
            return scriptEnd(html, from);
        }
        for (int at = html.indexOf("</", from); at >= 0; at = html.indexOf("</", at + 2)) {
            int after = at + 2 + name.length();
            if (after < html.length()
                    && html.regionMatches(true, at + 2, name, 0, name.length())
                    && endsName(html.charAt(after))) {
                return readTag(html, after).end;
            }
        }
        return -1;
    }

    /**
     * Returns the index after the end tag of a script element, or -1. The browser does not end the
     * script at an end tag that is in a {@code <script>} pair inside {@code <!--}.
     */
    private static int scriptEnd(String html, int from) {
        // 0 is usual text. 1 is text after "<!--". 2 is text after "<!--" and "<script".
        int state = 0;
        for (int i = from; i < html.length(); i++) {
            char c = html.charAt(i);
            if (c == '<') {
                if (isTagAt(html, i, "</script")) {
                    if (state != 2) {
                        return readTag(html, i + "</script".length()).end;
                    }
                    state = 1;
                } else if (state == 0 && html.startsWith("<!--", i)) {
                    state = 1;
                } else if (state == 1 && isTagAt(html, i, "<script")) {
                    state = 2;
                }
            } else if (c == '-' && state != 0 && html.startsWith("-->", i)) {
                state = 0;
            }
        }
        return -1;
    }

    // Returns whether the tag start is at the index and the tag name ends there.
    private static boolean isTagAt(String html, int at, String start) {
        int after = at + start.length();
        return after < html.length()
                && html.regionMatches(true, at, start, 0, start.length())
                && endsName(html.charAt(after));
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private static boolean isSpace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f';
    }

    private static boolean endsName(char c) {
        return isSpace(c) || c == '/' || c == '>';
    }

    private static int nameEnd(String html, int from) {
        int i = from;
        while (i < html.length() && !endsName(html.charAt(i))) {
            i++;
        }
        return i;
    }

    private static int skipSpace(String html, int from) {
        int i = from;
        while (i < html.length() && isSpace(html.charAt(i))) {
            i++;
        }
        return i;
    }

    /** Reads the attributes of one tag, with the browser rules for quotes. */
    private static Tag readTag(String html, int from) {
        Tag tag = new Tag();
        int n = html.length();
        int i = from;
        while (i < n) {
            char c = html.charAt(i);
            if (c == '>') {
                tag.end = i + 1;
                return tag;
            }
            if (isSpace(c) || c == '/') {
                i++;
                continue;
            }
            Attribute attribute = new Attribute();
            attribute.start = i;
            // The first character is part of the name, also when it is an equals sign.
            i++;
            while (i < n && !endsName(html.charAt(i)) && html.charAt(i) != '=') {
                i++;
            }
            String name = html.substring(attribute.start, i).toLowerCase(Locale.ROOT);
            attribute.end = i;
            int equals = skipSpace(html, i);
            if (equals < n && html.charAt(equals) == '=') {
                int start = skipSpace(html, equals + 1);
                if (start >= n) {
                    break;
                }
                char quote = html.charAt(start);
                if (quote == '"' || quote == '\'') {
                    int close = html.indexOf(quote, start + 1);
                    if (close < 0) {
                        break;
                    }
                    attribute.value = html.substring(start + 1, close);
                    i = close + 1;
                } else {
                    i = start;
                    while (i < n && !isSpace(html.charAt(i)) && html.charAt(i) != '>') {
                        i++;
                    }
                    attribute.value = html.substring(start, i);
                }
                attribute.end = i;
            }
            // The browser uses the first attribute of one name.
            if (name.equals("http-equiv") && tag.httpEquiv == null) {
                tag.httpEquiv = attribute;
            } else if (name.equals("content") && tag.content == null) {
                tag.content = attribute;
            }
        }
        return tag;
    }
}
