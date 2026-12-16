package io.github.begdebekir.burp.raceforge;

import io.github.begdebekir.burp.test.T;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Offline unit tests of the pure logic: candidate scoring, state extraction, read-back parsing and both verdicts.
 *  Request-level behaviour (bursts against a racy lab) is covered by the end-to-end test. */
public final class SelfTest {

    public static void main(String[] args) {
        candidates();
        stateProbe();
        stateVerdicts();
        limitVerdicts();
        helpers();
        validation();
        boundedKeys();
        naming();
        T.done();
    }

    static void candidates() {
        Candidates.Candidate c = Candidates.score("POST", "/coupon/apply", List.of("code"), "{\"ok\":true,\"discountUses\":1}");
        T.check("coupon apply is a candidate", c != null);
        T.eq("coupon apply kind", Candidates.Kind.COUPON, c.kind());
        T.check("coupon reasons mention the path keyword", c.reasonText().contains("coupon"));
        T.check("coupon reasons mention the readable counter", c.reasonText().contains("discountUses"));
        T.eq("coupon suggests the state race", "state-verified race", c.kind().suggestedTest());

        Candidates.Candidate otp = Candidates.score("POST", "/otp/verify", List.of("code"), "{\"error\":\"invalid code\",\"attemptsLeft\":2}");
        T.check("otp verify is a candidate", otp != null);
        T.eq("otp kind", Candidates.Kind.OTP, otp.kind());
        T.eq("otp suggests the attempt-limit race", "attempt-limit race", otp.kind().suggestedTest());

        T.check("camelCase path is split (applyCoupon)", Candidates.score("POST", "/api/applyCoupon", List.of(), null) != null);
        T.check("vote is a candidate", Candidates.score("POST", "/posts/12/vote", List.of(), "{}") != null);
        T.eq("transfer kind", Candidates.Kind.TRANSFER, Candidates.score("POST", "/wallet/transfer", List.of("amount", "to"), "{\"balance\":90}").kind());
        T.eq("login kind", Candidates.Kind.LOGIN, Candidates.score("POST", "/login", List.of("username", "password"), "").kind());
        T.check("GET is never a candidate", Candidates.score("GET", "/coupon/apply", List.of(), "{\"uses\":1}") == null);
        T.check("static file is never a candidate", Candidates.score("POST", "/static/coupon.js", List.of(), null) == null);
        T.check("search is not a candidate", Candidates.score("POST", "/search", List.of("q"), "{\"total\":42}") == null);
        T.check("profile update is not a candidate", Candidates.score("POST", "/api/profile", List.of("name", "bio"), "{\"ok\":true}") == null);
        T.check("a counter in the response alone is not enough", Candidates.score("POST", "/api/cart/items", List.of("sku"), "{\"count\":3}") == null);
        T.check("'code' in a path is not an OTP keyword", Candidates.score("POST", "/api/code/format", List.of("src"), "{}") == null);
        T.check("a 'code' parameter plus a counter is a candidate", Candidates.score("POST", "/api/check", List.of("code"), "{\"remaining\":2}") != null);
        T.check("short keywords match exactly only (likelihood ≠ like)", Candidates.score("POST", "/api/likelihood", List.of(), "{}") == null);
        T.eq("tokens split camelCase", List.of("apply", "coupon", "applycoupon"), Candidates.tokens("applyCoupon"));
        T.eq("dedup key collapses ids and drops the query", "POST http://h:1/orders/{n}/pay", Candidates.key("post", "http://H:1/orders/17/pay?x=1"));
        T.eq("dedup key equal for two ids", Candidates.key("POST", "http://h/orders/1/pay"), Candidates.key("POST", "http://h/orders/2/pay"));
    }

    static void stateProbe() {
        String cart = "{\"items\":2,\"total\":100,\"discountUses\":3,\"user\":{\"wallet\":{\"balance\":12.5}},\"list\":[{\"qty\":4}],\"ok\":true}";
        T.eq("json path", 3.0, StateProbe.extract(cart, "$.discountUses"));
        T.eq("nested json path", 12.5, StateProbe.extract(cart, "$.user.wallet.balance"));
        T.eq("array index path", 4.0, StateProbe.extract(cart, "$.list[0].qty"));
        T.eq("bracket key path", 2.0, StateProbe.extract(cart, "$['items']"));
        T.eq("bare name finds nested field", 12.5, StateProbe.extract(cart, "balance"));
        T.eq("boolean reads as 1", 1.0, StateProbe.extract(cart, "$.ok"));
        T.eq("array reads as its length", 1.0, StateProbe.extract(cart, "$.list"));
        T.check("missing path is null", StateProbe.extract(cart, "$.nope.x") == null);
        T.check("malformed path is null", StateProbe.extract(cart, "$..[") == null);
        T.eq("regex group", 7.0, StateProbe.extract("<p>Uses left: 7</p>", "regex:Uses left: (\\d+)"));
        T.check("bad regex is null, not an exception", StateProbe.extract("x", "regex:(") == null);
        T.eq("bare name in an HTML / text body", 42.0, StateProbe.extract("<span>credits: 42</span>", "credits"));
        T.eq("numeric string in JSON", 5.0, StateProbe.extract("{\"uses\":\"5\"}", "uses"));
        T.check("blank expression is null", StateProbe.extract(cart, " ") == null);
        T.eq("suggest picks the counter-like field", "$.discountUses", StateProbe.suggest("{\"items\":2,\"total\":100,\"discountUses\":0}"));
        T.eq("suggest prefers an exact counter name", "$.user.wallet.balance", StateProbe.suggest(cart));
        T.eq("suggest skips ids and timestamps", "$.data.remaining", StateProbe.suggest("{\"id\":9,\"updatedAt\":1700000000,\"data\":{\"remaining\":3}}"));
        T.check("suggest returns null without counters", StateProbe.suggest("{\"id\":1,\"name\":\"x\"}") == null);
        T.check("suggest returns null for HTML", StateProbe.suggest("<html>uses: 1</html>") == null);
        T.eq("fmt integral", "10", StateProbe.fmt(10.0));
        T.eq("fmt decimal", "12.5", StateProbe.fmt(12.5));
        T.eq("fmt null", "unreadable", StateProbe.fmt(null));
    }

    static void stateVerdicts() {
        RaceJudge.Outcome race = RaceJudge.judgeState(0.0, 0.0, 10.0, 1, false, 1, 10, 10);
        T.eq("10 uses of a single-use coupon = RACE CONFIRMED", RaceJudge.Verdict.RACE_CONFIRMED, race.verdict());
        T.check("race detail shows before → after", race.detail().contains("0 → 10"));
        T.eq("one use = NO RACE", RaceJudge.Verdict.NO_RACE, RaceJudge.judgeState(0.0, 0.0, 1.0, 1, false, 1, 1, 10).verdict());
        T.eq("decreasing balance by one unit = NO RACE", RaceJudge.Verdict.NO_RACE, RaceJudge.judgeState(100.0, 100.0, 75.0, 25, true, 1, 1, 10).verdict());
        T.eq("balance drained 3x the amount = RACE", RaceJudge.Verdict.RACE_CONFIRMED, RaceJudge.judgeState(100.0, 100.0, 25.0, 25, true, 1, 3, 10).verdict());
        T.eq("allowed 3, applied 3 = NO RACE", RaceJudge.Verdict.NO_RACE, RaceJudge.judgeState(0.0, 0.0, 3.0, 1, false, 3, 3, 10).verdict());
        T.eq("allowed 3, applied 5 = RACE", RaceJudge.Verdict.RACE_CONFIRMED, RaceJudge.judgeState(0.0, 0.0, 5.0, 1, false, 3, 5, 10).verdict());
        T.eq("unreadable baseline = UNVERIFIABLE", RaceJudge.Verdict.UNVERIFIABLE, RaceJudge.judgeState(null, 0.0, 1.0, 1, false, 1, 1, 10).verdict());
        RaceJudge.Outcome unstable = RaceJudge.judgeState(5.0, 6.0, 9.0, 1, false, 1, 10, 10);
        T.eq("unstable baseline = UNVERIFIABLE", RaceJudge.Verdict.UNVERIFIABLE, unstable.verdict());
        T.check("unstable baseline is explained", unstable.detail().contains("unstable"));
        T.eq("unreadable after = UNVERIFIABLE", RaceJudge.Verdict.UNVERIFIABLE, RaceJudge.judgeState(0.0, 0.0, null, 1, false, 1, 1, 10).verdict());
        T.eq("no change at all = UNVERIFIABLE (already used)", RaceJudge.Verdict.UNVERIFIABLE, RaceJudge.judgeState(1.0, 1.0, 1.0, 1, false, 1, 0, 10).verdict());
        T.eq("big change with default unit but one acceptance = UNVERIFIABLE (unit unknown)", RaceJudge.Verdict.UNVERIFIABLE,
                RaceJudge.judgeState(100.0, 100.0, 90.0, 1, false, 1, 1, 10).verdict());
        T.eq("same with an explicit unit of 10 = NO RACE", RaceJudge.Verdict.NO_RACE,
                RaceJudge.judgeState(100.0, 100.0, 90.0, 10, true, 1, 1, 10).verdict());
        T.check("only findings are RACE CONFIRMED and LIMIT BYPASSED",
                RaceJudge.Verdict.RACE_CONFIRMED.finding && RaceJudge.Verdict.LIMIT_BYPASSED.finding && !RaceJudge.Verdict.NO_RACE.finding
                        && !RaceJudge.Verdict.LIMIT_ENFORCED.finding && !RaceJudge.Verdict.UNVERIFIABLE.finding);
        T.eq("parseUnit", 10.0, RaceJudge.parseUnit(" -10 "));
        T.check("parseUnit blank is NaN", Double.isNaN(RaceJudge.parseUnit("")));
        T.check("parseUnit zero is NaN", Double.isNaN(RaceJudge.parseUnit("0")));
        T.eq("autoUnit from amount", 25.0, RaceJudge.autoUnit(Map.of("to", "bob", "amount", "25")));
        T.check("autoUnit none", Double.isNaN(RaceJudge.autoUnit(Map.of("code", "SAVE20"))));
    }

    static List<RaceJudge.Reply> replies(int evaluated, int locked, String wrongBody, String lockBody) {
        List<RaceJudge.Reply> l = new ArrayList<>();
        for (int i = 0; i < evaluated; i++) l.add(new RaceJudge.Reply(401, wrongBody.replace("N", String.valueOf(i))));
        for (int i = 0; i < locked; i++) l.add(new RaceJudge.Reply(429, lockBody));
        return l;
    }

    static void limitVerdicts() {
        String wrong = "{\"error\":\"invalid code\",\"attemptsLeft\":N}";
        String lock = "{\"error\":\"account locked\"}";
        RaceJudge.Reply follow = new RaceJudge.Reply(429, lock);
        List<String> vals = List.of("000000", "111111");
        RaceJudge.Outcome by = RaceJudge.judgeLimit(3, replies(10, 0, wrong, lock), follow, vals);
        T.eq("10 evaluated, limit 3 = LIMIT BYPASSED", RaceJudge.Verdict.LIMIT_BYPASSED, by.verdict());
        T.check("bypass detail counts attempts", by.detail().startsWith("10 of 10 attempts evaluated"));
        T.eq("3 evaluated + 7 locked = LIMIT ENFORCED", RaceJudge.Verdict.LIMIT_ENFORCED, RaceJudge.judgeLimit(3, replies(3, 7, wrong, lock), follow, vals).verdict());
        T.eq("5 evaluated, limit 3 = LIMIT BYPASSED", RaceJudge.Verdict.LIMIT_BYPASSED, RaceJudge.judgeLimit(3, replies(5, 5, wrong, lock), follow, vals).verdict());
        T.eq("all locked = UNVERIFIABLE (already locked)", RaceJudge.Verdict.UNVERIFIABLE, RaceJudge.judgeLimit(3, replies(0, 10, wrong, lock), follow, vals).verdict());
        RaceJudge.Outcome none = RaceJudge.judgeLimit(3, replies(10, 0, wrong, lock), new RaceJudge.Reply(401, wrong.replace("N", "0")), vals);
        T.eq("no lockout anywhere = UNVERIFIABLE", RaceJudge.Verdict.UNVERIFIABLE, none.verdict());
        T.check("no lockout is explained", none.detail().contains("no lockout"));
        // A lockout answer without lock words is recognised through the follow-up's distinct signature.
        List<RaceJudge.Reply> quiet = new ArrayList<>();
        for (int i = 0; i < 3; i++) quiet.add(new RaceJudge.Reply(200, "{\"result\":\"wrong\"}"));
        for (int i = 0; i < 7; i++) quiet.add(new RaceJudge.Reply(403, "{\"result\":\"denied\"}"));
        T.eq("plain-worded lockout learned from the follow-up", RaceJudge.Verdict.LIMIT_ENFORCED,
                RaceJudge.judgeLimit(3, quiet, new RaceJudge.Reply(403, "{\"result\":\"denied\"}"), vals).verdict());
        List<RaceJudge.Reply> errs = replies(2, 0, wrong, lock);
        for (int i = 0; i < 8; i++) errs.add(new RaceJudge.Reply(500, "boom"));
        T.eq("server errors are not evaluations", RaceJudge.Verdict.LIMIT_ENFORCED, RaceJudge.judgeLimit(3, errs, follow, vals).verdict());
        List<RaceJudge.Reply> lost = new ArrayList<>();
        for (int i = 0; i < 5; i++) lost.add(new RaceJudge.Reply(-1, ""));
        T.eq("no responses = UNVERIFIABLE", RaceJudge.Verdict.UNVERIFIABLE, RaceJudge.judgeLimit(3, lost, follow, vals).verdict());

        T.check("429 looks locked", RaceJudge.looksLocked(new RaceJudge.Reply(429, "")));
        T.check("'too many attempts' looks locked", RaceJudge.looksLocked(new RaceJudge.Reply(200, "Too many attempts, try again later")));
        T.check("'invalid code' does not look locked", !RaceJudge.looksLocked(new RaceJudge.Reply(401, wrong)));
        T.eq("signature masks digits and strips the attempted value", "401 {\"error\":\"bad \",\"left\":#}",
                RaceJudge.signature(new RaceJudge.Reply(401, "{\"error\":\"bad 123456\",\"left\":2}"), List.of("123456")));
        T.eq("wrong values parsed", List.of("000000", "111111"), RaceJudge.values("000000\n# comment\n\n 111111 \n"));
        T.eq("attempt param auto: code", 1, RaceJudge.pickAttemptParam(List.of("email", "code"), ""));
        T.eq("attempt param auto prefers exact otp over csrf_token", 1, RaceJudge.pickAttemptParam(List.of("csrf_token", "otp"), null));
        T.eq("attempt param auto: contains", 0, RaceJudge.pickAttemptParam(List.of("verification_code", "x"), ""));
        T.eq("attempt param explicit, case-insensitive", 0, RaceJudge.pickAttemptParam(List.of("Pin", "code"), "pin"));
        T.eq("attempt param explicit missing", -1, RaceJudge.pickAttemptParam(List.of("code"), "pin"));
        T.eq("attempt param none", -1, RaceJudge.pickAttemptParam(List.of("shipping", "q"), ""));
    }

    static void helpers() {
        T.eq("burst clamped to the maximum", 30, RaceJudge.clampBurst(500));
        T.eq("burst clamped to the minimum", 2, RaceJudge.clampBurst(0));
        T.eq("burst default kept", 10, RaceJudge.clampBurst(10));
        T.check("raw request detected", StateProbe.isRawRequest("GET /cart HTTP/1.1\nHost: x\n"));
        T.check("path is not a raw request", !StateProbe.isRawRequest("/cart"));
        T.check("URL is not a raw request", !StateProbe.isRawRequest("https://x/cart"));
        T.eq("path from URL", "/cart?x=1", StateProbe.pathFromUrl("https://h.example:8443/cart?x=1"));
        T.eq("path from host-only URL", "/", StateProbe.pathFromUrl("http://h.example"));
        T.eq("relative path gets a slash", "/cart", StateProbe.pathFromUrl("cart"));
        T.eq("raw request normalised to CRLF", "GET /cart HTTP/1.1\r\nHost: x\r\n\r\n", StateProbe.normaliseRaw("GET /cart HTTP/1.1\nHost: x\n"));
        T.check("JSON path parse", StateProbe.parsePath("$.a[2]['b c']").equals(List.of("a", 2, "b c")));
    }

    static void validation() {
        T.check("blank read-back is valid (derived)", Validation.readBack("") == null);
        T.check("path read-back is valid", Validation.readBack("/cart") == null);
        T.check("http URL read-back is valid", Validation.readBack("http://127.0.0.1:18122/cart") == null);
        T.check("https URL without path is valid", Validation.readBack("https://shop.example") == null);
        T.check("raw read-back request is valid", Validation.readBack("GET /cart HTTP/1.1\nHost: x\n") == null);
        T.check("ftp URL is rejected", Validation.readBack("ftp://x/cart") != null);
        T.check("URL with a bad port is rejected", Validation.readBack("http://x:99999/cart").contains("port"));
        T.check("URL without host is rejected", Validation.readBack("http:///cart") != null);
        T.check("raw request without HTTP version is rejected", Validation.readBack("GET /cart\nHost: x").contains("HTTP/1.1"));
        T.check("several lines that are not a request are rejected", Validation.readBack("/cart\n/wallet") != null);
        T.check("path with a space is rejected", Validation.readBack("/my cart") != null);

        T.check("blank expression is valid (automatic)", Validation.expression("") == null);
        T.check("JSON path is valid", Validation.expression("$.cart.discountUses") == null);
        T.check("field name is valid", Validation.expression("balance") == null);
        T.check("regex: expression is valid", Validation.expression("regex:Uses: (\\d+)") == null);
        T.check("broken regex: is rejected", Validation.expression("regex:(").contains("invalid regex"));
        T.check("empty regex: is rejected", Validation.expression("regex:") != null);
        T.check("broken JSON path is rejected", Validation.expression("$.a[").contains("JSON path"));
        T.check("broken bare regex is rejected", Validation.expression("Uses: (\\d+").contains("invalid regex"));

        T.check("blank unit is valid", Validation.unit("") == null);
        T.check("decimal unit with comma is valid", Validation.unit("2,5") == null);
        T.check("text unit is rejected", Validation.unit("abc") != null);
        T.check("zero unit is rejected", Validation.unit("0") != null);
        T.check("parameter with a space is rejected", Validation.attemptParam("my code") != null);
        T.check("parameter name is valid", Validation.attemptParam("otp") == null);
        T.check("empty wrong values are reported", Validation.wrongValues("# none\n\n") != null);
        T.check("wrong values are valid", Validation.wrongValues("000000") == null);

        java.util.Map<String, String> all = Validation.all("ftp://x", "regex:(", "abc", "a b", "");
        T.eq("every bad setting is listed", 5, all.size());
        T.check("problem text names the setting", Validation.text(all).startsWith("Read-back: "));
        T.check("state-race problems ignore the attempt settings", Validation.forStateRace("/cart", "", "").isEmpty());
        T.eq("state-race problems list read-back, expression and unit", 3, Validation.forStateRace("ftp://x", "$.[", "x").size());
    }

    static void boundedKeys() {
        BoundedKeys k = new BoundedKeys(2);
        T.eq("first key added", BoundedKeys.Result.ADDED, k.add("a"));
        T.eq("same key is a duplicate", BoundedKeys.Result.DUPLICATE, k.add("a"));
        T.eq("second key added", BoundedKeys.Result.ADDED, k.add("b"));
        T.eq("third key refused at the cap", BoundedKeys.Result.FULL, k.add("c"));
        T.check("cap reached", k.full() && k.size() == 2 && k.refused() == 1);
        T.eq("known key still a duplicate when full", BoundedKeys.Result.DUPLICATE, k.add("b"));
        k.clear();
        T.check("cleared", k.size() == 0 && !k.contains("a") && k.refused() == 0);
        T.check("candidate cap is bounded", RaceForgeExtension.MAX_CANDIDATES > 0 && RaceForgeExtension.MAX_CANDIDATES <= 10_000);
        T.check("discovery queue is bounded", RaceForgeExtension.DISCOVERY_QUEUE > 0 && RaceForgeExtension.DISCOVERY_QUEUE <= 1_000);
    }

    static void naming() {
        T.eq("descriptive extension name", "RaceForge \u2013 Race Condition Finder & Verifier", RaceForgeExtension.NAME);
        T.eq("short tab name", "RaceForge", RaceForgeExtension.TAB);
        T.check("GET is never queued for discovery", !RaceForgeExtension.mayBeCandidate("GET") && !RaceForgeExtension.mayBeCandidate("options"));
        T.check("POST and PATCH are queued for discovery", RaceForgeExtension.mayBeCandidate("POST") && RaceForgeExtension.mayBeCandidate("patch"));
    }
}
