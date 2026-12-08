package io.github.begdebekir.burp.common;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/** Small, dependency-free string helpers shared by all extensions. */
public final class Text {
    private static final SecureRandom RND = new SecureRandom();
    private static final char[] ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789".toCharArray();

    private Text() {}

    /** Random lowercase alphanumeric token that always starts with a letter. */
    public static String rand(int len) {
        StringBuilder sb = new StringBuilder(len);
        sb.append((char) ('a' + RND.nextInt(26)));
        for (int i = 1; i < len; i++) sb.append(ALNUM[RND.nextInt(ALNUM.length)]);
        return sb.toString();
    }

    public static int randInt(int lo, int hi) {
        return lo + RND.nextInt(hi - lo + 1);
    }

    /** All start offsets of needle in hay (case sensitive), at most max results. */
    public static List<Integer> indexesOf(String hay, String needle, int max) {
        List<Integer> out = new ArrayList<>();
        if (hay == null || needle == null || needle.isEmpty()) return out;
        int i = hay.indexOf(needle);
        while (i >= 0 && out.size() < max) {
            out.add(i);
            i = hay.indexOf(needle, i + needle.length());
        }
        return out;
    }

    /** Context window around an index, with newlines flattened. */
    public static String snippet(String hay, int idx, int radius) {
        if (hay == null) return "";
        int s = Math.max(0, idx - radius);
        int e = Math.min(hay.length(), idx + radius);
        return (s > 0 ? "…" : "") + hay.substring(s, e).replaceAll("[\\r\\n\\t]+", " ") + (e < hay.length() ? "…" : "");
    }

    public static String html(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '&' -> sb.append("&amp;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    public static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

    public static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty();
    }

    /** Lines of a text area, trimmed, without blanks or # comments. */
    public static List<String> lines(String s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        for (String l : s.split("\\r?\\n")) {
            String t = l.trim();
            if (!t.isEmpty() && !t.startsWith("#")) out.add(t);
        }
        return out;
    }

    /** Hex SHA-256 / MD5 helpers used for response fingerprints and markers. */
    public static String hash(String algo, String s) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance(algo);
            byte[] d = md.digest(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
