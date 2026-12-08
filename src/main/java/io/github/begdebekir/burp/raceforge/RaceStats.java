package io.github.begdebekir.burp.raceforge;

import io.github.begdebekir.burp.common.Text;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Groups race results by response "shape" so anomalies stand out. */
public final class RaceStats {
    private RaceStats() {}

    public record Result(int index, int status, int length, long millis, String body) {}

    /** Status + length + a hash of the body with digits removed (timestamps/ids differ per response). */
    public static String signature(Result r) {
        if (r.status() < 0) return "ERROR";
        String norm = r.body() == null ? "" : r.body().replaceAll("\\d+", "0");
        return r.status() + " / " + Text.hash("SHA-256", norm).substring(0, 8);
    }

    public static Map<String, List<Result>> group(List<Result> results) {
        Map<String, List<Result>> g = new LinkedHashMap<>();
        for (Result r : results) g.computeIfAbsent(signature(r), k -> new ArrayList<>()).add(r);
        return g;
    }

    /** e.g. "200 / 1a2b3c4d ×1, 409 / 9f8e7d6c ×19". */
    public static String summary(List<Result> results) {
        List<String> parts = new ArrayList<>();
        group(results).entrySet().stream()
                .sorted((a, b) -> Integer.compare(b.getValue().size(), a.getValue().size()))
                .forEach(e -> parts.add(e.getKey() + " ×" + e.getValue().size()));
        return String.join(",  ", parts);
    }

    /** True when more than one distinct response shape came back: the hallmark of a race window. */
    public static boolean anomalous(List<Result> results) {
        Map<String, List<Result>> g = group(results);
        g.remove("ERROR");
        return g.size() > 1;
    }

    /**
     * Splits a race of several different requests (each sent {@code copies} times, in order) into one list per request.
     * Different endpoints naturally answer differently, so responses are only compared with copies of the same request.
     */
    public static List<List<Result>> perRequest(List<Result> results, int copies) {
        List<List<Result>> out = new ArrayList<>();
        for (int i = 0; i < results.size(); i++) {
            int r = copies <= 0 ? 0 : i / copies;
            while (out.size() <= r) out.add(new ArrayList<>());
            out.get(r).add(results.get(i));
        }
        return out;
    }

    /** True when any single request got more than one response shape back. */
    public static boolean anomalous(List<Result> results, int copies) {
        for (List<Result> g : perRequest(results, copies)) if (anomalous(g)) return true;
        return false;
    }

    /** "req 1: 200 / … ×1, 409 / … ×19  |  req 2: …" (plain summary for a single request). */
    public static String summary(List<Result> results, int copies) {
        List<List<Result>> groups = perRequest(results, copies);
        if (groups.size() <= 1) return summary(results);
        List<String> parts = new ArrayList<>();
        for (int r = 0; r < groups.size(); r++) parts.add("req " + (r + 1) + ": " + summary(groups.get(r)));
        return String.join("  |  ", parts);
    }

    /** Signature of the most common group. */
    public static String majority(List<Result> results) {
        String best = null;
        int max = -1;
        for (Map.Entry<String, List<Result>> e : group(results).entrySet()) {
            if (e.getValue().size() > max) {
                max = e.getValue().size();
                best = e.getKey();
            }
        }
        return best;
    }

    /** Spread between first and last response time (ms). Small spread = good synchronisation. */
    public static long spread(List<Result> results) {
        long min = Long.MAX_VALUE, max = Long.MIN_VALUE;
        for (Result r : results) {
            if (r.millis() < 0) continue;
            min = Math.min(min, r.millis());
            max = Math.max(max, r.millis());
        }
        return min == Long.MAX_VALUE ? 0 : max - min;
    }

    /**
     * Compares the race with a follow-up request sent afterwards, one at a time. For single-use actions (coupons,
     * transfers, votes) every parallel copy may succeed while the follow-up is rejected: the responses are then all
     * identical, but the action was performed several times. Returns a human-readable verdict, or null if the
     * follow-up looks like the race responses.
     */
    public static String followUpVerdict(List<Result> race, Result followUp) {
        if (followUp == null || followUp.status() < 0 || race.isEmpty()) return null;
        String major = majority(race);
        if (major == null || major.equals("ERROR")) return null;
        String fs = signature(followUp);
        if (fs.equals(major)) return null;
        int n = group(race).get(major).size();
        boolean raceOk = major.startsWith("2") || major.startsWith("3");
        boolean followRejected = followUp.status() >= 400 || !fs.substring(0, 1).equals(major.substring(0, 1));
        if (n > 1 && raceOk && followRejected)
            return n + " parallel copies were accepted (" + major + ") but a later request was rejected (" + fs
                    + "): the action was probably performed " + n + " times — race condition.";
        return "The follow-up request differs from the race responses (" + fs + " vs " + major + "): compare them.";
    }

    /** Replaces %i% (1-based index) and %rand% placeholders in a raw request. */
    public static String expand(String raw, int index) {
        String out = raw.replace("%i%", Integer.toString(index));
        while (out.contains("%rand%")) out = out.replaceFirst("%rand%", Text.rand(8));
        return out;
    }

    /** "race won in 3 of 5 rounds (60%)" */
    public static String reproducibility(int won, int ran) {
        if (ran <= 0) return "no rounds";
        return "race won in " + won + " of " + ran + " rounds (" + Math.round(100.0 * won / ran) + "%)";
    }
}
