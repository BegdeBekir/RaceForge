package io.github.begdebekir.burp.raceforge;

import io.github.begdebekir.burp.common.MiniJson;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Reads a numeric piece of state (a balance, a use counter, an attempt counter…) out of a read-back response.
 *
 * <p>Expressions:</p>
 * <ul>
 *   <li>{@code $.cart.discountUses}, {@code $.items[0].qty}, {@code $['key']} — a JSON path;</li>
 *   <li>{@code discountUses} — a bare name: the first JSON field with that name at any depth (or, for non-JSON
 *       bodies, {@code name: 12} / {@code name=12} / {@code "name":"12"} in the text);</li>
 *   <li>{@code regex:Uses left: (\d+)} — a regular expression; group 1 (or the whole match) must contain a number.</li>
 * </ul>
 * Booleans read as 1 / 0 and arrays as their length, so "applied: true" or a list of redemptions are state too.
 * All input is untrusted response text; nothing is evaluated.
 */
public final class StateProbe {

    private StateProbe() {}

    private static final Pattern NUMBER = Pattern.compile("-?\\d+(?:\\.\\d+)?");
    private static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_\\-]*");

    /** Extract the value, or null when the expression does not resolve to a number. */
    public static Double extract(String body, String expr) {
        if (body == null || expr == null || expr.isBlank()) return null;
        String e = expr.trim();
        if (e.regionMatches(true, 0, "regex:", 0, 6)) return regex(body, e.substring(6));
        if (e.startsWith("$")) {
            Object root = MiniJson.tryParse(body);
            if (root == null) return null;
            List<Object> path = parsePath(e);
            if (path == null) return null;
            Object node = root;
            for (Object step : path) {
                node = step(node, step);
                if (node == null) return null;
            }
            return number(node);
        }
        if (NAME.matcher(e).matches()) {
            Object root = MiniJson.tryParse(body);
            if (root != null) {
                Object v = findKey(root, e, 0);
                return v == null ? null : number(v);
            }
            return regex(body, "(?i)[\"']?" + Pattern.quote(e) + "[\"']?\\s*[:=]\\s*[\"']?(-?\\d+(?:\\.\\d+)?)");
        }
        return regex(body, e);
    }

    private static Double regex(String body, String re) {
        try {
            Matcher m = Pattern.compile(re).matcher(body);
            if (!m.find()) return null;
            String g = m.groupCount() >= 1 && m.group(1) != null ? m.group(1) : m.group();
            Matcher n = NUMBER.matcher(g);
            return n.find() ? Double.valueOf(n.group()) : null;
        } catch (PatternSyntaxException | IndexOutOfBoundsException ex) {
            return null;
        }
    }

    /** Parse {@code $.a.b[0]['c d']} into steps (String keys and Integer indexes); null when malformed. */
    static List<Object> parsePath(String expr) {
        List<Object> out = new ArrayList<>();
        String s = expr.trim();
        if (!s.startsWith("$")) return null;
        int i = 1;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '.') {
                int j = i + 1;
                while (j < s.length() && s.charAt(j) != '.' && s.charAt(j) != '[') j++;
                if (j == i + 1) return null;
                out.add(s.substring(i + 1, j));
                i = j;
            } else if (c == '[') {
                int close = s.indexOf(']', i);
                if (close < 0) return null;
                String inner = s.substring(i + 1, close).trim();
                if (inner.length() >= 2 && (inner.startsWith("'") && inner.endsWith("'") || inner.startsWith("\"") && inner.endsWith("\""))) {
                    out.add(inner.substring(1, inner.length() - 1));
                } else {
                    try { out.add(Integer.parseInt(inner)); } catch (NumberFormatException ex) { return null; }
                }
                i = close + 1;
            } else {
                return null;
            }
        }
        return out;
    }

    private static Object step(Object node, Object key) {
        if (key instanceof String k) {
            Map<String, Object> o = MiniJson.asObject(node);
            return o == null ? null : o.get(k);
        }
        List<Object> l = MiniJson.asList(node);
        int idx = (Integer) key;
        if (l == null) return null;
        if (idx < 0) idx += l.size();
        return idx >= 0 && idx < l.size() ? l.get(idx) : null;
    }

    private static Object findKey(Object node, String key, int depth) {
        if (depth > 20) return null;
        Map<String, Object> o = MiniJson.asObject(node);
        if (o != null) {
            for (Map.Entry<String, Object> e : o.entrySet()) if (e.getKey().equalsIgnoreCase(key) && number(e.getValue()) != null) return e.getValue();
            for (Object v : o.values()) { Object r = findKey(v, key, depth + 1); if (r != null) return r; }
            return null;
        }
        List<Object> l = MiniJson.asList(node);
        if (l != null) for (Object v : l) { Object r = findKey(v, key, depth + 1); if (r != null) return r; }
        return null;
    }

    static Double number(Object v) {
        if (v instanceof Number n) return n.doubleValue();
        if (v instanceof Boolean b) return b ? 1.0 : 0.0;
        if (v instanceof List<?> l) return (double) l.size();
        if (v instanceof String s && NUMBER.matcher(s.trim()).matches()) return Double.valueOf(s.trim());
        return null;
    }

    // ------------------------------------------------------------------ auto-detection

    /**
     * Suggest an expression for a read-back body: the JSON path of the numeric field whose name looks most like a
     * counter or balance. Returns null when nothing counter-like is found (then the user must give an expression).
     */
    public static String suggest(String body) {
        Object root = MiniJson.tryParse(body);
        if (root == null) return null;
        List<String[]> found = new ArrayList<>();   // {path, name}
        collect(root, "$", found, 0);
        String best = null;
        int bestRank = Integer.MAX_VALUE;
        for (String[] f : found) {
            int r = rank(f[1]);
            if (r < bestRank) { bestRank = r; best = f[0]; }
        }
        return best;
    }

    /** The name of a counter-like numeric field in a JSON body, or null (used by candidate scoring). */
    static String counterField(String body) {
        if (body == null || body.length() > 200_000) return null;
        Object root = MiniJson.tryParse(body);
        if (root == null) return null;
        List<String[]> found = new ArrayList<>();
        collect(root, "$", found, 0);
        String best = null;
        int bestRank = Integer.MAX_VALUE;
        for (String[] f : found) {
            int r = rank(f[1]);
            if (r < bestRank) { bestRank = r; best = f[1]; }
        }
        return best;
    }

    private static void collect(Object node, String path, List<String[]> out, int depth) {
        if (depth > 6 || out.size() > 200) return;
        Map<String, Object> o = MiniJson.asObject(node);
        if (o != null) {
            for (Map.Entry<String, Object> e : o.entrySet()) {
                String k = e.getKey();
                String p = NAME.matcher(k).matches() && !k.contains("-") ? path + "." + k : path + "['" + k.replace("'", "") + "']";
                Object v = e.getValue();
                if (v instanceof Number && rank(k) < Integer.MAX_VALUE) out.add(new String[]{p, k});
                else if (v instanceof Map || v instanceof List) collect(v, p, out, depth + 1);
            }
            return;
        }
        List<Object> l = MiniJson.asList(node);
        if (l != null && !l.isEmpty()) collect(l.get(0), path + "[0]", out, depth + 1);
    }

    /** Lower = more counter-like; MAX_VALUE = not a counter name. */
    static int rank(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        if (n.equals("id") || n.endsWith("_id") || n.endsWith("id") && name.endsWith("Id") || n.contains("time") || n.contains("date")
                || n.equals("ts") || n.contains("version") || n.contains("status")) return Integer.MAX_VALUE;
        List<String> w = Candidates.COUNTER_WORDS;
        for (int i = 0; i < w.size(); i++) if (n.equals(w.get(i))) return i;
        for (int i = 0; i < w.size(); i++) if (n.contains(w.get(i))) return 100 + i;
        List<String> weak = Candidates.WEAK_COUNTER_WORDS;
        for (int i = 0; i < weak.size(); i++) if (n.contains(weak.get(i))) return 200 + i;
        return Integer.MAX_VALUE;
    }

    /** Format a state value: integral values without a decimal point. */
    public static String fmt(Double v) {
        if (v == null) return "unreadable";
        if (v == Math.rint(v) && Math.abs(v) < 1e15) return String.valueOf(v.longValue());
        return String.valueOf(Math.round(v * 10000) / 10000.0);
    }

    // ------------------------------------------------------------------ read-back specification

    /** True when the read-back setting holds a full raw request (first line "METHOD target HTTP/x"). */
    public static boolean isRawRequest(String spec) {
        if (spec == null) return false;
        String first = spec.strip().split("\r?\n", 2)[0];
        return first.matches("[A-Z]+ \\S+ HTTP/\\d(\\.\\d)?");
    }

    /** The path (with query) of an absolute URL, or the input when it is already a path. */
    public static String pathFromUrl(String url) {
        String u = url.trim();
        int s = u.indexOf("://");
        if (s < 0) return u.startsWith("/") ? u : "/" + u;
        int slash = u.indexOf('/', s + 3);
        return slash < 0 ? "/" : u.substring(slash);
    }

    /** Normalise a raw request typed into a text area to CRLF line endings with a terminating blank line. */
    public static String normaliseRaw(String spec) {
        String s = spec.strip().replace("\r\n", "\n");
        int blank = s.indexOf("\n\n");
        String head = blank < 0 ? s : s.substring(0, blank);
        String body = blank < 0 ? "" : s.substring(blank + 2);
        return head.replace("\n", "\r\n") + "\r\n\r\n" + body;
    }
}
