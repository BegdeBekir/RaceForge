package io.github.begdebekir.burp.raceforge;

import io.github.begdebekir.burp.test.T;

import java.util.ArrayList;
import java.util.List;

public class SelfTest {
    public static void main(String[] args) {
        List<RaceStats.Result> same = new ArrayList<>();
        for (int i = 1; i <= 10; i++) same.add(new RaceStats.Result(i, 409, 30, 100 + i, "{\"error\":\"coupon already used\",\"ts\":17336" + i + "}"));
        T.check("identical responses (timestamps ignored) are not anomalous", !RaceStats.anomalous(same));
        T.eq("one group", 1, RaceStats.group(same).size());

        List<RaceStats.Result> race = new ArrayList<>(same);
        race.add(new RaceStats.Result(11, 200, 25, 105, "{\"ok\":true}"));
        race.add(new RaceStats.Result(12, 200, 25, 106, "{\"ok\":true}"));
        T.check("two response shapes are anomalous", RaceStats.anomalous(race));
        T.check("summary lists majority first", RaceStats.summary(race).startsWith("409"));
        T.check("majority is the 409 group", RaceStats.majority(race).startsWith("409"));
        T.eq("spread", 9L, RaceStats.spread(race));

        List<RaceStats.Result> errs = new ArrayList<>(same);
        errs.add(new RaceStats.Result(11, -1, -1, -1, ""));
        T.check("network errors alone are not an anomaly", !RaceStats.anomalous(errs));

        T.eq("expand %i%", "POST /redeem?n=7 HTTP/1.1", RaceStats.expand("POST /redeem?n=%i% HTTP/1.1", 7));
        String r = RaceStats.expand("key=%rand%&k2=%rand%", 1);
        T.check("expand %rand% twice gives different values", !r.substring(4, 12).equals(r.substring(16, 24)));
        List<RaceStats.Result> allOk = new java.util.ArrayList<>();
        for (int i = 1; i <= 5; i++) allOk.add(new RaceStats.Result(i, 200, 11, 100, "{\"ok\":true}"));
        String fv = RaceStats.followUpVerdict(allOk, new RaceStats.Result(6, 409, 30, 100, "{\"error\":\"used\"}"));
        T.check("all-success race + rejected follow-up = race condition", fv != null && fv.contains("race condition") && fv.startsWith("5 "));
        T.check("follow-up same as race = no verdict", RaceStats.followUpVerdict(allOk, new RaceStats.Result(6, 200, 11, 100, "{\"ok\":true}")) == null);
        T.check("missing follow-up = no verdict", RaceStats.followUpVerdict(allOk, null) == null);
        List<RaceStats.Result> allBad = new java.util.ArrayList<>();
        for (int i = 1; i <= 5; i++) allBad.add(new RaceStats.Result(i, 409, 30, 100, "{\"error\":\"used\"}"));
        String fb = RaceStats.followUpVerdict(allBad, new RaceStats.Result(6, 200, 11, 100, "{\"ok\":true}"));
        T.check("rejected race + accepted follow-up is not a race claim", fb == null || !fb.contains("race condition"));
        // Two different endpoints raced together: each answers consistently, so no anomaly.
        java.util.List<RaceStats.Result> multi = new java.util.ArrayList<>();
        for (int i = 1; i <= 3; i++) multi.add(new RaceStats.Result(i, 200, 10, 100, "cart updated"));
        for (int i = 4; i <= 6; i++) multi.add(new RaceStats.Result(i, 302, 0, 100, ""));
        T.check("different endpoints alone are not a race", !RaceStats.anomalous(multi, 3));
        T.check("but the old global comparison would have flagged it", RaceStats.anomalous(multi));
        T.eq("split into two requests", 2, RaceStats.perRequest(multi, 3).size());
        multi.set(5, new RaceStats.Result(6, 200, 10, 100, "paid"));
        T.check("a copy of one request answering differently is a race", RaceStats.anomalous(multi, 3));
        T.check("per-request summary names the requests", RaceStats.summary(multi, 3).startsWith("req 1: ") && RaceStats.summary(multi, 3).contains("|  req 2: "));
        T.done();
    }
}
