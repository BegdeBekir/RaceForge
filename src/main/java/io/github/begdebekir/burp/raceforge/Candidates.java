package io.github.begdebekir.burp.raceforge;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Passive race-candidate discovery: decides from a request/response pair already seen in Proxy whether it is a
 * state-changing, limit-bound action worth racing. Pure logic: no network access, no Burp objects, so it is unit
 * tested offline and is cheap enough to run on every Proxy response.
 *
 * <p>Scoring: a keyword of a limit-bound action in the path (+4) or in a parameter name (+3), plus a readable
 * counter / balance in the response (+2) or a lockout hint for attempt-type actions (+1). A request is a candidate
 * when it is state-changing and scores at least {@link #THRESHOLD}; a keyword hit is always required, so a counter in
 * the response alone never makes a candidate.</p>
 */
public final class Candidates {

    private Candidates() {}

    /** Minimum score for a candidate (one path keyword, or a parameter keyword plus a counter). */
    public static final int THRESHOLD = 4;

    /** The kinds of limit-bound actions. {@code attempt} kinds are tested with the attempt-limit race. */
    public enum Kind {
        COUPON("coupon / voucher redemption", false),
        VOTE("vote / like / rating", false),
        TRANSFER("transfer / withdrawal / payment", false),
        INVITE("invite / claim / reward", false),
        OTP("OTP / 2FA verification", true),
        LOGIN("login / password attempt", true);

        public final String label;
        public final boolean attempt;

        Kind(String label, boolean attempt) {
            this.label = label;
            this.attempt = attempt;
        }

        public String suggestedTest() {
            return attempt ? "attempt-limit race" : "state-verified race";
        }
    }

    /** A discovered candidate. */
    public record Candidate(Kind kind, int score, List<String> reasons) {
        public String reasonText() { return String.join("; ", reasons); }
    }

    // Keywords per kind. Long keywords match as a token prefix ("coupons", "redeemed"); short ones only exactly.
    private static final Map<Kind, List<String>> WORDS = new LinkedHashMap<>();
    static {
        WORDS.put(Kind.COUPON, List.of("coupon", "voucher", "promo", "promocode", "discount", "redeem", "redemption",
                "giftcard", "gift", "referral"));
        WORDS.put(Kind.VOTE, List.of("vote", "voting", "upvote", "downvote", "like", "likes", "rate", "rating", "poll",
                "favorite", "favourite", "follow", "star", "review"));
        WORDS.put(Kind.TRANSFER, List.of("transfer", "withdraw", "withdrawal", "payout", "pay", "payment", "checkout",
                "purchase", "buy", "refund", "deposit", "cashout", "redeem-points", "spend", "topup"));
        WORDS.put(Kind.INVITE, List.of("invite", "invitation", "accept", "claim", "reward", "bonus", "enroll",
                "enrol", "join", "referral-bonus"));
        WORDS.put(Kind.OTP, List.of("otp", "2fa", "mfa", "totp", "verify", "verification", "passcode", "pin", "sms",
                "code"));
        WORDS.put(Kind.LOGIN, List.of("login", "signin", "logon", "authenticate", "password", "passwd", "pwd"));
    }

    /** Parameter names that alone suggest an attempt (only matched in parameter names, never in paths). */
    private static final Set<String> PARAM_ONLY = Set.of("code", "pin", "password", "passwd", "pwd");

    /** Names of response fields that expose readable state (strongest first). */
    static final List<String> COUNTER_WORDS = List.of("balance", "uses", "used", "usage", "count", "remaining", "left",
            "attempts", "tries", "credits", "credit", "points", "stock", "quantity", "qty", "votes", "likes",
            "redeemed", "redemptions", "wallet", "invites", "claimed");
    /** Weaker state names (often prices or configuration rather than a counter). */
    static final List<String> WEAK_COUNTER_WORDS = List.of("total", "amount", "discount", "limit");

    private static final List<String> LOCK_HINTS = List.of("attempt", "remaining", "locked", "tries", "too many");

    private static final Set<String> STATIC_EXT = Set.of("js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico",
            "woff", "woff2", "ttf", "map", "webp", "mp4", "pdf");

    /**
     * Score one request.
     * @param method      HTTP method
     * @param path        path without query
     * @param paramNames  names of body / query / JSON parameters (not cookies)
     * @param respBody    response body (may be null)
     * @return the candidate, or null when the request is not a race candidate
     */
    public static Candidate score(String method, String path, Collection<String> paramNames, String respBody) {
        if (method == null || path == null) return null;
        String m = method.toUpperCase(Locale.ROOT);
        if (m.equals("GET") || m.equals("HEAD") || m.equals("OPTIONS") || m.equals("TRACE") || m.equals("CONNECT")) return null;
        if (STATIC_EXT.contains(extension(path))) return null;

        List<String> pathTokens = tokens(path);
        List<String> params = new ArrayList<>();
        if (paramNames != null) for (String p : paramNames) params.addAll(tokens(p));

        Kind best = null;
        int bestScore = 0;
        List<String> bestReasons = new ArrayList<>();
        for (Map.Entry<Kind, List<String>> e : WORDS.entrySet()) {
            int s = 0;
            List<String> reasons = new ArrayList<>();
            String hit = firstHit(pathTokens, e.getValue(), true);
            if (hit != null) { s += 4; reasons.add("path keyword \"" + hit + "\" (" + e.getKey().label + ")"); }
            String phit = firstHit(params, e.getValue(), false);
            if (phit != null) { s += 3; reasons.add("parameter \"" + phit + "\""); }
            if (s > bestScore) { bestScore = s; best = e.getKey(); bestReasons = reasons; }
        }
        if (best == null) return null;

        String counter = StateProbe.counterField(respBody);
        if (counter != null) {
            bestScore += 2;
            bestReasons.add("response exposes readable state \"" + counter + "\"");
        } else if (best.attempt && respBody != null) {
            String lower = respBody.toLowerCase(Locale.ROOT);
            for (String h : LOCK_HINTS) {
                if (lower.contains(h)) { bestScore += 1; bestReasons.add("response mentions \"" + h + "\""); break; }
            }
        }
        if (bestScore < THRESHOLD) return null;
        bestReasons.add(0, "state-changing " + m);
        return new Candidate(best, bestScore, bestReasons);
    }

    /** Lower-case word tokens of a path or name; camelCase is split ("applyCoupon" → apply, coupon). */
    static List<String> tokens(String s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        String split = s.replaceAll("([a-z])([A-Z])", "$1 $2").toLowerCase(Locale.ROOT);
        for (String t : split.split("[^a-z0-9]+")) if (!t.isEmpty()) out.add(t);
        // Also keep the joined form of the whole name, so "promo_code" can match "promocode".
        String joined = String.join("", out);
        if (out.size() > 1 && joined.length() <= 24) out.add(joined);
        return out;
    }

    private static String firstHit(List<String> tokens, List<String> words, boolean path) {
        for (String t : tokens) {
            for (String w : words) {
                if (w.contains("-")) continue;                    // multi-word keys are matched on joined tokens
                if (path && PARAM_ONLY.contains(w)) continue;
                boolean hit = w.length() >= 5 ? t.startsWith(w) : t.equals(w);
                if (hit) return t;
            }
        }
        return null;
    }

    static String extension(String path) {
        int slash = path.lastIndexOf('/');
        int dot = path.lastIndexOf('.');
        return dot > slash ? path.substring(dot + 1).toLowerCase(Locale.ROOT) : "";
    }

    /** Dedup key from a method and a full URL: query dropped, scheme/host lower-cased, numeric and uuid path
     *  segments collapsed, so /orders/17/pay and /orders/18/pay are one candidate. */
    public static String key(String method, String url) {
        String u = url == null ? "" : url;
        int q = u.indexOf('?');
        if (q >= 0) u = u.substring(0, q);
        int s = u.indexOf("://");
        int slash = s < 0 ? u.indexOf('/') : u.indexOf('/', s + 3);
        String origin = slash < 0 ? u : u.substring(0, slash);
        String path = slash < 0 ? "/" : u.substring(slash);
        path = path.replaceAll("/[0-9]+(?=/|$)", "/{n}")
                .replaceAll("/[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}(?=/|$)", "/{id}");
        return (method == null ? "" : method.toUpperCase(Locale.ROOT)) + " " + origin.toLowerCase(Locale.ROOT) + path;
    }
}
