package io.github.begdebekir.burp.common;

import java.util.HashMap;
import java.util.Map;

/**
 * Response comparison used to decide whether two responses are "the same page".
 * Combines a token multiset overlap with a length ratio, and ignores volatile
 * tokens (long numbers, hex ids, CSRF-looking values) so that timestamps and
 * nonces do not make identical pages look different.
 */
public final class Similarity {
    private static final int MAX_TOKENS = 30000;

    private Similarity() {}

    /** 0.0 (completely different) .. 1.0 (identical). */
    public static double score(String a, String b) {
        if (a == null) a = "";
        if (b == null) b = "";
        if (a.equals(b)) return 1.0;
        if (a.isEmpty() || b.isEmpty()) return 0.0;
        Map<String, Integer> ta = tokens(a);
        Map<String, Integer> tb = tokens(b);
        long inter = 0, union = 0;
        for (Map.Entry<String, Integer> e : ta.entrySet()) {
            int other = tb.getOrDefault(e.getKey(), 0);
            inter += Math.min(e.getValue(), other);
            union += Math.max(e.getValue(), other);
        }
        for (Map.Entry<String, Integer> e : tb.entrySet()) {
            if (!ta.containsKey(e.getKey())) union += e.getValue();
        }
        double jac = union == 0 ? 1.0 : (double) inter / union;
        double len = (double) Math.min(a.length(), b.length()) / Math.max(a.length(), b.length());
        return 0.85 * jac + 0.15 * len;
    }

    /** Same status and very similar body. */
    public static boolean samePage(int s1, String b1, int s2, String b2, double threshold) {
        return s1 == s2 && score(b1, b2) >= threshold;
    }

    static Map<String, Integer> tokens(String s) {
        Map<String, Integer> m = new HashMap<>();
        int count = 0;
        StringBuilder cur = new StringBuilder();
        for (int i = 0; i <= s.length() && count < MAX_TOKENS; i++) {
            char c = i < s.length() ? s.charAt(i) : ' ';
            if (Character.isLetterOrDigit(c) || c == '_') {
                cur.append(c);
            } else if (cur.length() > 0) {
                String t = cur.toString();
                cur.setLength(0);
                if (volatileToken(t)) continue;
                m.merge(t, 1, Integer::sum);
                count++;
            }
        }
        return m;
    }

    private static boolean volatileToken(String t) {
        if (t.length() >= 6 && t.chars().allMatch(Character::isDigit)) return true;          // timestamps, ids
        if (t.length() >= 16 && t.matches("[0-9a-fA-F]+")) return true;                      // hashes, nonces
        return t.length() >= 24 && t.matches("[A-Za-z0-9_]+") && t.matches(".*\\d.*");      // tokens
    }
}
