package io.github.begdebekir.burp.raceforge;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Checks the settings that can be malformed. Each method returns a short problem text, or null when the value is
 * usable. Used when settings change or are saved (shown in red next to the settings) and again when a test starts:
 * a test whose settings are invalid is reported as UNVERIFIABLE in the results and sends nothing, so a bad setting is
 * never silently ignored. Pure logic, no Burp objects, unit tested offline.
 */
public final class Validation {

    private Validation() {}

    private static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_\\-]*");
    private static final Pattern REQUEST_LINE_START = Pattern.compile("(?i)(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\\s+\\S.*");

    /** The read-back setting: blank, a path, an http(s) URL or a full raw request. */
    public static String readBack(String spec) {
        String sp = spec == null ? "" : spec.strip();
        if (sp.isEmpty()) return null;
        if (StateProbe.isRawRequest(sp)) return null;
        String first = sp.split("\r?\n", 2)[0].trim();
        if (REQUEST_LINE_START.matcher(first).matches())
            return "the first line of a raw read-back request must be \"GET /path HTTP/1.1\"";
        if (sp.contains("\n")) return "use one URL or path, or a full raw request starting with \"GET /path HTTP/1.1\"";
        int s = sp.indexOf("://");
        if (s >= 0) {
            String scheme = sp.substring(0, s).toLowerCase(java.util.Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https")) return "the URL must start with http:// or https://";
            int slash = sp.indexOf('/', s + 3);
            String authority = slash < 0 ? sp.substring(s + 3) : sp.substring(s + 3, slash);
            if (authority.contains("@")) return "the URL must not contain credentials (user@host)";
            String host = authority;
            int colon = authority.lastIndexOf(':');
            if (colon >= 0 && !authority.endsWith("]")) {
                host = authority.substring(0, colon);
                String port = authority.substring(colon + 1);
                int p = -1;
                try { p = Integer.parseInt(port); } catch (NumberFormatException e) { p = -1; } // parsing fallback: reported below
                if (p < 1 || p > 65535) return "invalid port \"" + port + "\" in the URL";
            }
            if (host.isEmpty()) return "the URL has no host";
            if (sp.chars().anyMatch(Character::isWhitespace)) return "the URL must not contain spaces";
            return null;
        }
        if (sp.chars().anyMatch(Character::isWhitespace)) return "a path must not contain spaces";
        return null;
    }

    /** The state expression: blank (automatic), a JSON path, a field name, {@code regex:...} or a bare regex. */
    public static String expression(String expr) {
        String e = expr == null ? "" : expr.trim();
        if (e.isEmpty()) return null;
        if (e.regionMatches(true, 0, "regex:", 0, 6)) {
            String re = e.substring(6);
            if (re.isEmpty()) return "\"regex:\" needs a pattern, e.g. regex:Uses: (\\d+)";
            return regexProblem(re);
        }
        if (e.startsWith("$")) {
            return StateProbe.parsePath(e) == null ? "invalid JSON path (use $.a.b, $.items[0].qty or $['a b'])" : null;
        }
        if (NAME.matcher(e).matches()) return null;
        return regexProblem(e);
    }

    private static String regexProblem(String re) {
        try {
            Pattern.compile(re);
            return null;
        } catch (PatternSyntaxException ex) {
            return "invalid regex: " + ex.getDescription();
        }
    }

    /** "Change per application": blank, or a non-zero number. */
    public static String unit(String unit) {
        if (unit == null || unit.isBlank()) return null;
        return Double.isNaN(RaceJudge.parseUnit(unit)) ? "must be a non-zero number (blank = the request's amount / qty, else 1)" : null;
    }

    /** "Attempt parameter": blank (detect) or a parameter name without spaces. */
    public static String attemptParam(String name) {
        if (name == null || name.isBlank()) return null;
        return name.trim().chars().anyMatch(Character::isWhitespace) ? "a parameter name cannot contain spaces" : null;
    }

    /** "Wrong test values": at least one value. */
    public static String wrongValues(String text) {
        return RaceJudge.values(text == null ? "" : text).isEmpty()
                ? "no wrong test values: the attempt-limit race will send \"000000\"" : null;
    }

    /** Every problem, keyed by the label of the setting (insertion order = order in the tab). */
    public static Map<String, String> all(String readBack, String expr, String unit, String attemptParam, String wrong) {
        Map<String, String> m = new LinkedHashMap<>();
        put(m, "Read-back", readBack(readBack));
        put(m, "State expression", expression(expr));
        put(m, "Change per application", unit(unit));
        put(m, "Attempt parameter", attemptParam(attemptParam));
        put(m, "Wrong test values", wrongValues(wrong));
        return m;
    }

    /** Problems that make the state-verified race impossible to judge. */
    public static Map<String, String> forStateRace(String readBack, String expr, String unit) {
        Map<String, String> m = new LinkedHashMap<>();
        put(m, "Read-back", readBack(readBack));
        put(m, "State expression", expression(expr));
        put(m, "Change per application", unit(unit));
        return m;
    }

    /** One line for a label or a result row. */
    public static String text(Map<String, String> problems) {
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, String> e : problems.entrySet()) parts.add(e.getKey() + ": " + e.getValue());
        return String.join("; ", parts);
    }

    private static void put(Map<String, String> m, String k, String v) {
        if (v != null) m.put(k, v);
    }
}
