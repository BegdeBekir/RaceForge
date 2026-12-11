package io.github.begdebekir.burp.raceforge;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The verdict logic of both RaceForge tests. Pure functions over numbers and (status, body) pairs, so every rule is
 * unit tested offline.
 *
 * <ul>
 *   <li>{@link #judgeState}: state before (read twice) and after a burst → how many times the action took effect,
 *       compared with how many times it may.</li>
 *   <li>{@link #judgeLimit}: the responses of a burst of wrong attempts plus one sequential follow-up → how many
 *       attempts the server actually evaluated before the lockout took hold.</li>
 * </ul>
 */
public final class RaceJudge {

    private RaceJudge() {}

    public static final int MIN_BURST = 2;
    public static final int MAX_BURST = 30;

    /** The verdicts. */
    public enum Verdict {
        RACE_CONFIRMED("RACE CONFIRMED", true),
        LIMIT_BYPASSED("LIMIT BYPASSED BY RACE", true),
        NO_RACE("NO RACE", false),
        LIMIT_ENFORCED("LIMIT ENFORCED", false),
        UNVERIFIABLE("UNVERIFIABLE", false);

        public final String label;
        public final boolean finding;

        Verdict(String label, boolean finding) {
            this.label = label;
            this.finding = finding;
        }
    }

    /** A verdict with its one-line explanation. */
    public record Outcome(Verdict verdict, String detail) {
        public String cell() { return verdict.label + " · " + detail; }
    }

    /** One HTTP reply reduced to what the verdict needs; status -1 = no response. */
    public record Reply(int status, String body) {}

    public static int clampBurst(int n) {
        return Math.max(MIN_BURST, Math.min(MAX_BURST, n));
    }

    // ------------------------------------------------------------------ state-verified race

    /** Why the baseline cannot be trusted, or null when it is readable and stable. */
    public static String baselineProblem(Double s0a, Double s0b) {
        if (s0a == null || s0b == null) return "state not readable in the read-back response (check the read-back request and the expression)";
        if (Math.abs(s0a - s0b) > 1e-9) return "baseline unstable: two reads before the burst gave "
                + StateProbe.fmt(s0a) + " and " + StateProbe.fmt(s0b) + " (the value changes on its own)";
        return null;
    }

    /**
     * Decide a state-verified race.
     * @param s0a,s0b       the state read twice before the burst
     * @param s1            the state after the burst
     * @param unit          the change one application of the action makes (sign ignored); must be non-zero
     * @param unitExplicit  whether the unit came from the user or from a request parameter (vs. the default 1)
     * @param allowed       how many applications are allowed (normally 1)
     * @param accepted      how many burst requests got a 2xx response
     * @param sent          how many requests the burst had
     */
    public static Outcome judgeState(Double s0a, Double s0b, Double s1, double unit, boolean unitExplicit,
                                     int allowed, int accepted, int sent) {
        String base = baselineProblem(s0a, s0b);
        if (base != null) return new Outcome(Verdict.UNVERIFIABLE, base);
        if (s1 == null) return new Outcome(Verdict.UNVERIFIABLE, "state not readable after the burst");
        double u = Math.abs(unit);
        if (u < 1e-12 || Double.isNaN(u)) u = 1;
        double delta = s1 - s0a;
        double applied = Math.round(Math.abs(delta) / u * 100) / 100.0;
        String change = StateProbe.fmt(s0a) + " → " + StateProbe.fmt(s1);
        if (Math.abs(delta) < 1e-9) {
            return new Outcome(Verdict.UNVERIFIABLE, "state unchanged (" + change + ") after " + sent
                    + " requests: the action had no effect at all (already used up, or the read-back does not reflect it)");
        }
        String times = StateProbe.fmt(applied) + " application(s) of " + StateProbe.fmt(u) + ", " + allowed + " allowed";
        if (applied > allowed + 0.01) {
            if (!unitExplicit && accepted <= allowed) {
                return new Outcome(Verdict.UNVERIFIABLE, "state changed by " + StateProbe.fmt(Math.abs(delta)) + " (" + change
                        + ") but only " + accepted + " burst request(s) were accepted; set \"Change per application\" if one "
                        + "application changes the state by more than 1");
            }
            return new Outcome(Verdict.RACE_CONFIRMED, change + " = " + times + " (" + accepted + "/" + sent + " accepted)");
        }
        return new Outcome(Verdict.NO_RACE, change + " = " + times + " (" + accepted + "/" + sent + " accepted)");
    }

    /** Parse the user's "change per application" setting; NaN when blank or not a non-zero number. */
    public static double parseUnit(String s) {
        if (s == null || s.isBlank()) return Double.NaN;
        try {
            double d = Double.parseDouble(s.trim().replace(",", "."));
            return Math.abs(d) < 1e-12 ? Double.NaN : Math.abs(d);
        } catch (NumberFormatException e) {
            return Double.NaN;
        }
    }

    private static final List<String> AMOUNT_NAMES = List.of("amount", "value", "qty", "quantity", "points", "credits", "sum", "count");

    /** The change one application makes, read from a request parameter such as {@code amount=25}; NaN when none. */
    public static double autoUnit(Map<String, String> params) {
        if (params == null) return Double.NaN;
        for (String want : AMOUNT_NAMES) {
            for (Map.Entry<String, String> e : params.entrySet()) {
                if (!e.getKey().equalsIgnoreCase(want)) continue;
                double d = parseUnit(e.getValue());
                if (!Double.isNaN(d)) return d;
            }
        }
        return Double.NaN;
    }

    // ------------------------------------------------------------------ attempt-limit race

    private static final List<String> LOCK_WORDS = List.of("locked", "lockout", "lock out", "too many", "blocked",
            "exceeded", "try again later", "rate limit", "rate-limit", "ratelimit", "maximum number of attempts",
            "max attempts", "temporarily disabled", "suspended");

    /** Whether a reply is recognisably a lockout / throttling answer. */
    public static boolean looksLocked(Reply r) {
        if (r == null || r.status() < 0) return false;
        if (r.status() == 423 || r.status() == 429) return true;
        String b = r.body() == null ? "" : r.body().toLowerCase(Locale.ROOT);
        for (String w : LOCK_WORDS) if (b.contains(w)) return true;
        return false;
    }

    private static final Pattern DIGITS = Pattern.compile("\\d+");
    private static final Pattern SPACE = Pattern.compile("\\s+");

    /** Response class: status + body with the attempted values removed, digits masked and whitespace collapsed. */
    public static String signature(Reply r, Collection<String> strip) {
        if (r == null || r.status() < 0) return "no response";
        String b = r.body() == null ? "" : r.body();
        if (strip != null) for (String s : strip) if (s != null && s.length() >= 2) b = b.replace(s, "");
        b = DIGITS.matcher(b).replaceAll("#");
        b = SPACE.matcher(b).replaceAll(" ").trim();
        if (b.length() > 300) b = b.substring(0, 300);
        return r.status() + " " + b;
    }

    /**
     * Decide an attempt-limit race.
     * @param limit     the number of attempts the application allows before locking (user setting)
     * @param burst     the replies to the burst, in send order
     * @param followUp  one more wrong attempt sent alone after the burst (shows the lockout answer)
     * @param values    the wrong values that were sent (removed from bodies before comparing)
     */
    public static Outcome judgeLimit(int limit, List<Reply> burst, Reply followUp, Collection<String> values) {
        int sent = burst.size();
        int answered = 0;
        for (Reply r : burst) if (r != null && r.status() >= 0) answered++;
        if (answered == 0) return new Outcome(Verdict.UNVERIFIABLE, "no response to the burst");

        String lockSig = null;
        boolean followLocked = looksLocked(followUp);
        if (followUp != null && followUp.status() >= 0) {
            String fs = signature(followUp, values);
            boolean distinct = false;
            for (Reply r : burst) if (r != null && r.status() >= 0 && !signature(r, values).equals(fs)) distinct = true;
            if (followLocked || distinct) lockSig = fs;
        }
        int locked = 0, evaluated = 0, errors = 0;
        Map<String, Integer> classes = new HashMap<>();
        for (Reply r : burst) {
            if (r == null || r.status() < 0) continue;
            String sig = signature(r, values);
            classes.merge(sig, 1, Integer::sum);
            if (looksLocked(r) || sig.equals(lockSig)) locked++;
            else if (r.status() >= 500) errors++;
            else evaluated++;
        }
        String counts = evaluated + " of " + sent + " attempts evaluated, " + locked + " locked" + (errors > 0 ? ", " + errors + " server errors" : "")
                + "; limit " + limit;
        if (lockSig == null && locked == 0) {
            return new Outcome(Verdict.UNVERIFIABLE, "no lockout observed (" + counts + "): every attempt and the follow-up got the same answer"
                    + " — the limit may be higher than " + limit + " or not enforced at all (not a race)");
        }
        if (evaluated == 0) {
            return new Outcome(Verdict.UNVERIFIABLE, "already locked before the test (" + counts + ") — reset the test account and retry");
        }
        if (evaluated > limit) return new Outcome(Verdict.LIMIT_BYPASSED, counts + "; follow-up " + (followLocked ? "locked" : "rejected differently"));
        return new Outcome(Verdict.LIMIT_ENFORCED, counts);
    }

    /** The wrong values typed by the user, one per line, blanks and comments dropped. */
    public static List<String> values(String text) {
        List<String> out = new ArrayList<>();
        if (text != null) for (String l : text.split("\r?\n")) {
            String t = l.trim();
            if (!t.isEmpty() && !t.startsWith("#")) out.add(t);
        }
        return out;
    }
    private static final List<String> ATTEMPT_NAMES = List.of("otp", "code", "pin", "totp", "mfa", "passcode", "password",
            "passwd", "pwd", "token", "verification");

    /**
     * Index of the parameter that carries the attempted secret: the one named {@code wanted} (case-insensitive) when
     * given, otherwise the first whose name is or contains an OTP / code / PIN / password word; -1 when none.
     */
    public static int pickAttemptParam(List<String> names, String wanted) {
        if (names == null) return -1;
        if (wanted != null && !wanted.isBlank()) {
            for (int i = 0; i < names.size(); i++) if (names.get(i).equalsIgnoreCase(wanted.trim())) return i;
            return -1;
        }
        for (String w : ATTEMPT_NAMES) for (int i = 0; i < names.size(); i++) if (names.get(i).equalsIgnoreCase(w)) return i;
        for (String w : List.of("otp", "passcode", "password", "verification", "mfa", "totp", "code"))
            for (int i = 0; i < names.size(); i++) if (names.get(i).toLowerCase(Locale.ROOT).contains(w)) return i;
        return -1;
    }
}
