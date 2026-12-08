package com.begdebekir.burp.raceforge;

import com.begdebekir.burp.test.T;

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
        T.done();
    }
}
