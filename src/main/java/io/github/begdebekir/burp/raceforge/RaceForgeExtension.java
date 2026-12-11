package io.github.begdebekir.burp.raceforge;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * RaceForge 2 — race conditions found and confirmed by reading the state back.
 *
 * <ol>
 *   <li><b>Discovery</b> (passive): Proxy traffic is scored for state-changing, limit-bound actions (coupons, votes,
 *       transfers, invites, OTP / login attempts); candidates are listed with the reasons. No request is sent.</li>
 *   <li><b>State-verified race</b> (explicit action): read the state twice, send the request N times in one burst,
 *       read the state again, and compare the effect with what one application is allowed to do.</li>
 *   <li><b>Attempt-limit race</b> (explicit action): send more wrong attempts than the limit in one burst and count
 *       how many the server evaluated before the lockout took hold.</li>
 * </ol>
 */
public class RaceForgeExtension implements BurpExtension {
    static final String NAME = "RaceForge";
    static final String[] MODES = {"Burp parallel (single packet over HTTP/2 when available)", "Burp parallel, force HTTP/2",
            "Burp parallel, force HTTP/1.1", "Thread barrier (N connections released together)"};
    static final String MENU_STATE = "RaceForge: state-verified race";
    static final String MENU_LIMIT = "RaceForge: attempt-limit race";
    static final String MENU_PIN = "RaceForge: use this as the read-back";

    private MontoyaApi api;
    private ExecutorService pool;       // race tests, one at a time so tests never overlap
    private ExecutorService scanPool;   // passive discovery
    private ResultsTable table;
    private ResultsTable candidates;
    private final Set<String> seen = ConcurrentHashMap.newKeySet();
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger candCounter = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private volatile boolean discoveryOn = true;
    private volatile boolean scopeOnlyOn = true;

    private JTextArea readBack;
    private JTextField stateExpr;
    private JTextField unitChange;
    private JSpinner allowed;
    private JSpinner burstSize;
    private JComboBox<String> burstMode;
    private JSpinner settleMs;
    private JSpinner attemptLimit;
    private JTextField attemptParam;
    private JTextArea wrongValues;
    private JCheckBox discovery;
    private JCheckBox scopeOnly;
    private JCheckBox reportIssues;
    private JLabel stats;

    /** Settings captured on the EDT when a test starts, so workers never touch Swing components. */
    record Settings(String readBack, String expr, String unit, int allowed, int burst, int mode, int settle,
                    int limit, String attemptParam, List<String> wrong, boolean scopeOnly, boolean issues) {}

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "raceforge", 1);
        scanPool = Workers.pool(api, "raceforge-discovery", 1);
        discoveryOn = Ui.prefBool(api, "rf2.discovery", true);
        scopeOnlyOn = Ui.prefBool(api, "rf2.scope", true);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.http().registerHttpHandler(new Discovery());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            discoveryOn = false;
            if (pool != null) pool.shutdownNow();
            if (scanPool != null) scanPool.shutdownNow();
            try {
                if (table != null) table.saveNow();
                if (candidates != null) candidates.saveNow();
            } catch (Throwable t) {
                api.logging().logToError("RaceForge: could not save results on unload: " + t, t);
            }
        });
        api.logging().logToOutput(NAME + " 2.0 loaded — race candidates appear in the RaceForge tab as you browse; "
                + "right-click a request → \"" + MENU_STATE + "\" or \"" + MENU_LIMIT + "\".");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        readBack = Ui.area(4, Ui.pref(api, "rf2.readback", ""), mono);
        readBack.setToolTipText("The request that shows the state: a URL, a path (sent as GET with the tested request's headers) "
                + "or a full raw request. Right-click any request → \"" + MENU_PIN + "\" to fill it in.");
        stateExpr = new JTextField(Ui.pref(api, "rf2.expr", ""), 24);
        stateExpr.setToolTipText("JSON path ($.cart.discountUses), a field name (balance) or regex:Uses: (\\d+). "
                + "Blank = pick the counter-like numeric field of the read-back automatically.");
        unitChange = new JTextField(Ui.pref(api, "rf2.unit", ""), 8);
        unitChange.setToolTipText("How much ONE application changes the state (e.g. 1 use, 10 credits). "
                + "Blank = the request's amount/qty parameter, or 1.");
        allowed = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "rf2.allowed", "1"), 1), 1, 1000, 1));
        burstSize = new JSpinner(new SpinnerNumberModel(RaceJudge.clampBurst(parseInt(Ui.pref(api, "rf2.burst", "10"), 10)),
                RaceJudge.MIN_BURST, RaceJudge.MAX_BURST, 1));
        burstMode = new JComboBox<>(MODES);
        burstMode.setSelectedIndex(Math.max(0, Math.min(MODES.length - 1, parseInt(Ui.pref(api, "rf2.mode", "0"), 0))));
        settleMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "rf2.settle", "300"), 300), 0, 10000, 50));
        settleMs.setToolTipText("Wait this long after the burst before reading the state back (for asynchronous processing).");
        attemptLimit = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "rf2.limit", "3"), 3), 1, 25, 1));
        attemptParam = new JTextField(Ui.pref(api, "rf2.param", ""), 12);
        attemptParam.setToolTipText("Parameter that carries the attempted secret (OTP, PIN, password). Blank = detect otp/code/pin/password.");
        wrongValues = Ui.area(3, Ui.pref(api, "rf2.wrong", "000000\n111111\n222222"), mono);
        wrongValues.setToolTipText("Deliberately WRONG values for the attempt parameter (one per line, cycled). Use a lab / test account.");
        discovery = new JCheckBox("Discover race candidates in Proxy traffic (passive, no requests)", discoveryOn);
        discovery.addActionListener(e -> { discoveryOn = discovery.isSelected(); Ui.savePrefBool(api, "rf2.discovery", discoveryOn); });
        scopeOnly = new JCheckBox("In-scope targets only", scopeOnlyOn);
        scopeOnly.addActionListener(e -> { scopeOnlyOn = scopeOnly.isSelected(); Ui.savePrefBool(api, "rf2.scope", scopeOnlyOn); });
        reportIssues = new JCheckBox("Report confirmed races as Burp issues", Ui.prefBool(api, "rf2.issues", true));
        stats = new JLabel("Candidates: 0 | Tests: 0 | Confirmed: 0");
        JButton save = Ui.button("Save settings", e -> saveSettings());

        JPanel stateBox = Ui.stack(
                Ui.titled("Read-back request (URL, path or raw request)", Ui.scroll(readBack)),
                Ui.field("State expression: ", stateExpr),
                Ui.row(new JLabel("Change per application:"), unitChange, new JLabel("Allowed applications:"), allowed));
        JPanel burstBox = Ui.stack(
                Ui.row(new JLabel("Burst size:"), burstSize, new JLabel("Settle (ms):"), settleMs),
                Ui.field("Burst engine: ", burstMode),
                Ui.row(new JLabel("Attempt limit:"), attemptLimit, new JLabel("Attempt parameter:"), attemptParam),
                Ui.titled("Wrong test values for attempt-limit races", Ui.scroll(wrongValues)));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(stateBox);
        config.add(burstBox);

        table = new ResultsTable(api,
                new String[]{"#", "Test", "Method", "URL", "Burst", "Before", "After", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, Integer.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("RaceForge — state-verified race conditions");
        table.setColumnWidths(40, 120, 60, 360, 50, 80, 80, 420);

        candidates = new ResultsTable(api,
                new String[]{"#", "Score", "Kind", "Method", "URL", "Suggested test", "Why"},
                new Class<?>[]{Integer.class, Integer.class, String.class, String.class, String.class, String.class, String.class});
        candidates.persistIn("candidates");
        candidates.setReportTitle("RaceForge — race candidates");
        candidates.setColumnWidths(40, 50, 170, 60, 360, 140, 420);
        candidates.addToolbarComponent(Ui.button("Scan Proxy history", e -> scanHistory()));
        // Rebuild the duplicate filter from candidates restored from the project file (rows are added on the EDT).
        SwingUtilities.invokeLater(() -> {
            for (ResultsTable.Row r : candidates.rows()) {
                seen.add(Candidates.key(String.valueOf(r.value(3)), String.valueOf(r.value(4))));
                candCounter.incrementAndGet();
            }
            for (int i = 0; i < table.rowCount(); i++) counter.incrementAndGet();
            updateStats();
        });

        JPanel testsTab = new JPanel(new BorderLayout());
        JPanel top = Ui.stack(config, Ui.row(discovery, scopeOnly, reportIssues, save, stats));
        testsTab.add(top, BorderLayout.NORTH);
        testsTab.add(table, BorderLayout.CENTER);

        JPanel candTab = new JPanel(new BorderLayout());
        candTab.add(Ui.plainLabel("Limit-bound, state-changing requests seen in Proxy. Select one, then right-click the request "
                + "in the viewer below → \"" + MENU_STATE + "\" (or \"" + MENU_LIMIT + "\" for OTP / login)."), BorderLayout.NORTH);
        candTab.add(candidates, BorderLayout.CENTER);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Race tests", testsTab);
        tabs.addTab("Candidates", candTab);

        JPanel root = new JPanel(new BorderLayout());
        root.add(Ui.header("RaceForge — race conditions confirmed by reading the state back",
                "Finds limit-bound actions in your traffic, fires a single burst and reads the state before and after. "
                        + "<b>RACE CONFIRMED</b> = the action took effect more often than allowed; "
                        + "<b>LIMIT BYPASSED BY RACE</b> = more attempts were evaluated than the lockout allows."), BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
        return root;
    }

    private void saveSettings() {
        Ui.savePref(api, "rf2.readback", readBack.getText());
        Ui.savePref(api, "rf2.expr", stateExpr.getText());
        Ui.savePref(api, "rf2.unit", unitChange.getText());
        Ui.savePref(api, "rf2.allowed", String.valueOf(allowed.getValue()));
        Ui.savePref(api, "rf2.burst", String.valueOf(burstSize.getValue()));
        Ui.savePref(api, "rf2.mode", String.valueOf(burstMode.getSelectedIndex()));
        Ui.savePref(api, "rf2.settle", String.valueOf(settleMs.getValue()));
        Ui.savePref(api, "rf2.limit", String.valueOf(attemptLimit.getValue()));
        Ui.savePref(api, "rf2.param", attemptParam.getText());
        Ui.savePref(api, "rf2.wrong", wrongValues.getText());
        Ui.savePrefBool(api, "rf2.issues", reportIssues.isSelected());
    }

    /** Must run on the EDT. */
    private Settings snapshot() {
        saveSettings();
        return new Settings(readBack.getText(), stateExpr.getText().trim(), unitChange.getText(), (Integer) allowed.getValue(),
                RaceJudge.clampBurst((Integer) burstSize.getValue()), burstMode.getSelectedIndex(), (Integer) settleMs.getValue(),
                (Integer) attemptLimit.getValue(), attemptParam.getText().trim(), RaceJudge.values(wrongValues.getText()),
                scopeOnly.isSelected(), reportIssues.isSelected());
    }

    private void updateStats() {
        Ui.later(() -> stats.setText("Candidates: " + candCounter.get() + " | Tests: " + counter.get() + " | Confirmed: " + findings.get()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    // ------------------------------------------------------------------ discovery (passive)

    private final class Discovery implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
            return RequestToBeSentAction.continueWith(request);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
            if (discoveryOn && response.toolSource().isFromTool(ToolType.PROXY)) {
                HttpRequest req = response.initiatingRequest();
                // Scoring is cheap, but the handler must never block Burp's traffic: hand it to the worker.
                Workers.run(api, scanPool, () -> consider(req, response));
            }
            return ResponseReceivedAction.continueWith(response);
        }
    }

    /** Score one request/response pair and list it when it is a new candidate. Never sends anything. */
    void consider(HttpRequest req, HttpResponse resp) {
        if (req == null) return;
        String method = req.method();
        String m = method.toUpperCase(Locale.ROOT);
        if (m.equals("GET") || m.equals("HEAD") || m.equals("OPTIONS")) return;
        String key = Candidates.key(method, req.url());
        if (seen.contains(key)) return;
        if (scopeOnlyOn && !inScope(req)) return;
        List<String> names = new ArrayList<>();
        for (ParsedHttpParameter p : req.parameters()) if (p.type() != HttpParameterType.COOKIE) names.add(p.name());
        String body = resp == null ? null : resp.bodyToString();
        Candidates.Candidate c = Candidates.score(method, req.pathWithoutQuery(), names, body);
        if (c == null || !seen.add(key)) return;
        candCounter.incrementAndGet();
        HttpRequestResponse rr = HttpRequestResponse.httpRequestResponse(req, resp);
        LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
        msgs.put("Proxy request", rr);
        candidates.add(new Object[]{candCounter.get(), c.score(), c.kind().label, method, req.url(), c.kind().suggestedTest(),
                c.reasonText()}, c.score() >= 6 ? ResultsTable.YELLOW : null, msgs);
        updateStats();
    }

    private void scanHistory() {
        Workers.run(api, scanPool, () -> {
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            int from = Math.max(0, history.size() - 20_000);   // large projects: only the most recent items
            int before = candCounter.get();
            for (int i = from; i < history.size(); i++) {
                if (Thread.currentThread().isInterrupted()) return;
                ProxyHttpRequestResponse p = history.get(i);
                if (p == null || !p.hasResponse()) continue;
                consider(p.finalRequest(), p.response());
            }
            log("Proxy history scanned (" + (history.size() - from) + " items): " + (candCounter.get() - before) + " new candidate(s).");
        });
    }

    private boolean inScope(HttpRequest req) {
        try {
            return api.scope().isInScope(req.url());
        } catch (RuntimeException e) {
            return false;
        }
    }

    // ------------------------------------------------------------------ state-verified race

    /** Runs on the worker pool. */
    void stateRace(HttpRequestResponse base, Settings s) {
        HttpRequest req = base.request();
        try {
            if (s.scopeOnly() && !inScope(req)) {
                addRow("state race", req, 0, null, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        "target is out of scope (untick \"In-scope targets only\" or add it to the scope)"), null, base);
                return;
            }
            HttpRequest rb = readBackRequest(req, s.readBack());
            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            msgs.put("Tested request", base);
            HttpRequestResponse r0a = Net.sendOnce(api.http(), rb);
            HttpRequestResponse r0b = Net.sendOnce(api.http(), rb);
            msgs.put("Read-back before (1)", r0a);
            msgs.put("Read-back before (2)", r0b);
            String expr = s.expr();
            String exprNote = "";
            if (expr.isEmpty()) {
                expr = StateProbe.suggest(Net.body(r0a));
                if (expr == null) {
                    addRow("state race", req, 0, null, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                            "no counter-like value in the read-back response (status " + Net.status(r0a) + "): set the read-back "
                                    + "request and/or a state expression; the burst was not sent"), msgs, base);
                    return;
                }
                exprNote = " [auto: " + expr + "]";
            }
            Double s0a = StateProbe.extract(Net.body(r0a), expr);
            Double s0b = StateProbe.extract(Net.body(r0b), expr);
            String problem = RaceJudge.baselineProblem(s0a, s0b);
            if (problem != null) {
                // Never spend the action when the result could not be judged.
                addRow("state race", req, 0, s0a, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        problem + exprNote + "; the burst was not sent"), msgs, base);
                return;
            }

            List<HttpRequest> batch = new ArrayList<>();
            for (int i = 0; i < s.burst(); i++) batch.add(fixLength(req));
            List<HttpRequestResponse> out = burst(batch, s.mode());
            int accepted = 0;
            HttpRequestResponse firstAccepted = null;
            for (int i = 0; i < out.size(); i++) {
                HttpRequestResponse rr = out.get(i);
                msgs.put("Burst #" + (i + 1), rr);
                int st = Net.status(rr);
                if (st >= 200 && st < 300) { accepted++; if (firstAccepted == null) firstAccepted = rr; }
            }
            if (s.settle() > 0) Workers.sleep(s.settle());
            HttpRequestResponse r1 = Net.sendOnce(api.http(), rb);
            msgs.put("Read-back after", r1);
            Double s1 = StateProbe.extract(Net.body(r1), expr);

            double unit = RaceJudge.parseUnit(s.unit());
            boolean explicit = !Double.isNaN(unit);
            if (!explicit) {
                unit = RaceJudge.autoUnit(params(req));
                explicit = !Double.isNaN(unit);
                if (!explicit) unit = 1;
            }
            RaceJudge.Outcome o = RaceJudge.judgeState(s0a, s0b, s1, unit, explicit, s.allowed(), accepted, batch.size());
            o = new RaceJudge.Outcome(o.verdict(), o.detail() + exprNote);
            addRow("state race", req, batch.size(), s0a, s1, o, msgs, base);
            if (o.verdict().finding) {
                findings.incrementAndGet();
                if (s.issues()) reportState(base, o, expr, s0a, s1, batch.size(), accepted, r0a, firstAccepted, r1);
            }
            updateStats();
        } catch (Throwable t) {
            log("error racing " + req.url() + ": " + t);
            api.logging().logToError(trace(t));
        }
    }

    // ------------------------------------------------------------------ attempt-limit race

    /** Runs on the worker pool. */
    void limitRace(HttpRequestResponse base, Settings s) {
        HttpRequest req = base.request();
        try {
            if (s.scopeOnly() && !inScope(req)) {
                addRow("attempt-limit race", req, 0, null, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        "target is out of scope (untick \"In-scope targets only\" or add it to the scope)"), null, base);
                return;
            }
            int limit = s.limit();
            int n = RaceJudge.clampBurst(Math.max(s.burst(), limit + 2));
            List<ParsedHttpParameter> ps = new ArrayList<>();
            for (ParsedHttpParameter p : req.parameters()) if (p.type() != HttpParameterType.COOKIE) ps.add(p);
            List<String> names = new ArrayList<>();
            for (ParsedHttpParameter p : ps) names.add(p.name());
            int idx = RaceJudge.pickAttemptParam(names, s.attemptParam());
            ParsedHttpParameter param = idx < 0 ? null : ps.get(idx);
            List<String> values = s.wrong().isEmpty() ? List.of("000000") : s.wrong();
            if (param == null && !s.attemptParam().isEmpty()) {
                addRow("attempt-limit race", req, 0, null, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        "attempt parameter \"" + s.attemptParam() + "\" not found in the request; nothing was sent"), null, base);
                return;
            }
            String paramNote = param == null ? "request sent unchanged (no OTP/code/PIN/password parameter found — make sure it carries a wrong value)"
                    : "wrong values in \"" + param.name() + "\"";

            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            msgs.put("Tested request", base);
            // Optional: an attempt counter read back before and after (supporting evidence only).
            boolean counterOn = !s.readBack().isBlank() && !s.expr().isEmpty();
            HttpRequest rb = counterOn ? readBackRequest(req, s.readBack()) : null;
            Double c0 = null, c1 = null;
            if (counterOn) {
                HttpRequestResponse r0 = Net.sendOnce(api.http(), rb);
                msgs.put("Counter before", r0);
                c0 = StateProbe.extract(Net.body(r0), s.expr());
            }

            List<HttpRequest> batch = new ArrayList<>();
            List<String> sentValues = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                String v = values.get(i % values.size());
                sentValues.add(v);
                batch.add(param == null ? fixLength(req) : Net.withParamValue(req, param, v));
            }
            List<HttpRequestResponse> out = burst(batch, s.mode());
            List<RaceJudge.Reply> replies = new ArrayList<>();
            for (int i = 0; i < out.size(); i++) {
                HttpRequestResponse rr = out.get(i);
                msgs.put("Attempt #" + (i + 1), rr);
                replies.add(reply(rr));
            }
            if (s.settle() > 0) Workers.sleep(s.settle());
            HttpRequest follow = param == null ? fixLength(req) : Net.withParamValue(req, param, values.get(0));
            HttpRequestResponse fr = Net.sendOnce(api.http(), follow);
            msgs.put("Follow-up attempt (alone, after the burst)", fr);
            if (counterOn) {
                HttpRequestResponse r1 = Net.sendOnce(api.http(), rb);
                msgs.put("Counter after", r1);
                c1 = StateProbe.extract(Net.body(r1), s.expr());
            }
            RaceJudge.Outcome o = RaceJudge.judgeLimit(limit, replies, reply(fr), sentValues);
            String counterNote = counterOn && c0 != null && c1 != null
                    ? "; server counter " + StateProbe.fmt(c0) + " → " + StateProbe.fmt(c1) : "";
            o = new RaceJudge.Outcome(o.verdict(), o.detail() + counterNote + "; " + paramNote);
            addRow("attempt-limit race", req, batch.size(), c0, c1, o, msgs, base);
            if (o.verdict().finding) {
                findings.incrementAndGet();
                HttpRequestResponse evidence = null;
                for (int i = out.size() - 1; i >= 0 && evidence == null; i--) {
                    RaceJudge.Reply r = replies.get(i);
                    if (r.status() >= 0 && !RaceJudge.looksLocked(r)) evidence = out.get(i);
                }
                if (s.issues()) reportLimit(base, o, limit, batch.size(), evidence, fr);
            }
            updateStats();
        } catch (Throwable t) {
            log("error racing attempts on " + req.url() + ": " + t);
            api.logging().logToError(trace(t));
        }
    }

    private static RaceJudge.Reply reply(HttpRequestResponse rr) {
        return Net.ok(rr) ? new RaceJudge.Reply(rr.response().statusCode(), rr.response().bodyToString()) : new RaceJudge.Reply(-1, "");
    }

    // ------------------------------------------------------------------ sending

    private static HttpRequest fixLength(HttpRequest r) {
        return r.hasHeader("Content-Length") ? r.withBody(r.body()) : r;
    }

    /** Send the batch as one burst; falls back to a thread barrier if Burp's parallel send is unavailable. */
    List<HttpRequestResponse> burst(List<HttpRequest> batch, int mode) {
        if (mode == 3) return barrier(batch);
        HttpMode hm = mode == 1 ? HttpMode.HTTP_2 : mode == 2 ? HttpMode.HTTP_1 : HttpMode.AUTO;
        try {
            List<HttpRequestResponse> out = mode == 0 ? api.http().sendRequests(batch) : api.http().sendRequests(batch, hm);
            if (out == null || out.size() != batch.size()) return barrier(batch);
            return out;
        } catch (Exception e) {
            log("parallel send failed (" + e + "); falling back to a thread barrier.");
            return barrier(batch);
        }
    }

    /** Opens N threads, waits until all are ready, then releases them at once. */
    private List<HttpRequestResponse> barrier(List<HttpRequest> batch) {
        int size = batch.size();
        HttpRequestResponse[] out = new HttpRequestResponse[size];
        ExecutorService ex = Executors.newFixedThreadPool(size, r -> {
            Thread t = new Thread(r, "raceforge-barrier");
            t.setDaemon(true);
            return t;
        });
        CyclicBarrier gate = new CyclicBarrier(size);
        CountDownLatch done = new CountDownLatch(size);
        for (int i = 0; i < size; i++) {
            int k = i;
            ex.submit(() -> {
                try {
                    gate.await(10, TimeUnit.SECONDS);
                    out[k] = Net.sendOnce(api.http(), batch.get(k));
                } catch (Exception e) {
                    out[k] = null;
                } finally {
                    done.countDown();
                }
            });
        }
        try {
            done.await(120, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        ex.shutdownNow();
        List<HttpRequestResponse> l = new ArrayList<>();
        Collections.addAll(l, out);
        return l;
    }

    /** Build the read-back request from the setting: a raw request, a URL, a path, or (blank) the Referer / same path. */
    static HttpRequest readBackRequest(HttpRequest tested, String spec) {
        String sp = spec == null ? "" : spec.trim();
        if (StateProbe.isRawRequest(sp)) return HttpRequest.httpRequest(tested.httpService(), StateProbe.normaliseRaw(sp));
        String path;
        HttpService svc = null;
        if (!sp.isEmpty()) {
            path = StateProbe.pathFromUrl(sp);
            if (sp.contains("://")) {
                int slash = sp.indexOf('/', sp.indexOf("://") + 3);
                HttpService u = HttpService.httpService(slash < 0 ? sp : sp.substring(0, slash));
                HttpService t = tested.httpService();
                if (!u.host().equalsIgnoreCase(t.host()) || u.port() != t.port() || u.secure() != t.secure()) svc = u;
            }
        } else {
            String ref = tested.headerValue("Referer");
            String host = tested.headerValue("Host");
            path = ref != null && host != null && ref.contains("://" + host + "/") ? StateProbe.pathFromUrl(ref) : tested.pathWithoutQuery();
        }
        HttpRequest r = tested.withMethod("GET").withPath(path).withBody("");
        r = Net.removeHeaderAll(r, "Content-Type");
        r = Net.removeHeaderAll(r, "Content-Length");
        if (svc != null) {
            boolean dflt = svc.secure() ? svc.port() == 443 : svc.port() == 80;
            r = r.withService(svc);
            r = Net.setHeader(r, "Host", svc.host() + (dflt ? "" : ":" + svc.port()));
        }
        return r;
    }

    private static Map<String, String> params(HttpRequest req) {
        Map<String, String> m = new LinkedHashMap<>();
        for (ParsedHttpParameter p : req.parameters()) if (p.type() != HttpParameterType.COOKIE) m.putIfAbsent(p.name(), p.value());
        return m;
    }

    // ------------------------------------------------------------------ results

    private void addRow(String test, HttpRequest req, int burst, Double before, Double after, RaceJudge.Outcome o,
                        LinkedHashMap<String, HttpRequestResponse> msgs, HttpRequestResponse base) {
        LinkedHashMap<String, HttpRequestResponse> m = msgs != null ? msgs : new LinkedHashMap<>();
        if (msgs == null && base != null) m.put("Tested request", base);
        Color color = o.verdict().finding ? ResultsTable.RED : o.verdict() == RaceJudge.Verdict.UNVERIFIABLE ? ResultsTable.YELLOW : null;
        table.add(new Object[]{counter.incrementAndGet(), test, req.method(), req.url(), burst,
                before == null ? "—" : StateProbe.fmt(before), after == null ? "—" : StateProbe.fmt(after), o.cell()}, color, m);
        log(test + " " + req.method() + " " + req.url() + " → " + o.cell());
        updateStats();
    }

    private void reportState(HttpRequestResponse base, RaceJudge.Outcome o, String expr, Double s0, Double s1, int sent,
                             int accepted, HttpRequestResponse before, HttpRequestResponse acceptedRr, HttpRequestResponse after) {
        String detail = "RaceForge sent <b>" + sent + "</b> copies of <b>" + Text.html(base.request().method() + " " + base.request().url())
                + "</b> in a single burst and read the application state before and after.<br><br>"
                + "State (<code>" + Text.html(expr) + "</code>): <b>" + Text.html(StateProbe.fmt(s0)) + " → " + Text.html(StateProbe.fmt(s1)) + "</b>. "
                + Text.html(o.detail()) + "<br><br>"
                + "The state was read twice before the burst and was stable, so the change was caused by the burst: the action "
                + "took effect more times than it is allowed to. This is a limit-overrun race condition (TOCTOU). "
                + accepted + " of " + sent + " burst requests were accepted.<br><br>"
                + "Evidence: the read-back before, one accepted burst request, and the read-back after.";
        try {
            api.siteMap().add(Issues.issue(
                    "Race condition: limit overrun confirmed by state read-back (RaceForge)",
                    detail,
                    "Make the check and the update one atomic operation: use a database transaction with row locking "
                            + "(SELECT … FOR UPDATE), a conditional update (UPDATE … WHERE uses &lt; limit), a unique constraint, or an "
                            + "idempotency key. Do not rely on a read followed by a separate write.",
                    "A race condition lets an attacker apply a single-use or limited action (coupon, gift card, vote, transfer, "
                            + "invite) several times by sending the requests at the same moment, so they all pass the check before any "
                            + "of them records its effect.",
                    base, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, base, before, acceptedRr, after));
        } catch (Exception e) {
            // Burp Community: scanner issues are unavailable; the results table still holds the evidence.
        }
    }

    private void reportLimit(HttpRequestResponse base, RaceJudge.Outcome o, int limit, int sent, HttpRequestResponse evaluated,
                             HttpRequestResponse follow) {
        String detail = "RaceForge sent <b>" + sent + "</b> deliberately wrong attempts to <b>"
                + Text.html(base.request().method() + " " + base.request().url()) + "</b> in a single burst. The application allows <b>"
                + limit + "</b> attempts before locking.<br><br>" + Text.html(o.detail()) + "<br><br>"
                + "More attempts were evaluated than the limit allows, because the attempt counter is checked before it is "
                + "updated. An attacker can repeat bursts to multiply the number of guesses (OTP / PIN / password brute force) "
                + "despite the lockout. A follow-up attempt sent alone after the burst shows the lockout answer for comparison.";
        try {
            api.siteMap().add(Issues.issue(
                    "Race condition: attempt limit bypassed (RaceForge)",
                    detail,
                    "Count the attempt atomically before evaluating it (increment-and-check in one operation, e.g. an atomic "
                            + "counter or UPDATE … SET attempts = attempts + 1 … RETURNING attempts), and reject the attempt when the "
                            + "returned count exceeds the limit.",
                    "Attempt limits protect one-time passwords, PINs and passwords against guessing. If the limit is enforced "
                            + "with a non-atomic check-then-increment, concurrent attempts all pass the check, so the effective "
                            + "number of guesses is much higher than the limit.",
                    base, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, base, evaluated, follow));
        } catch (Exception e) {
            // Burp Community: scanner issues are unavailable; the results table still holds the evidence.
        }
    }

    private void log(String s) { api.logging().logToOutput(NAME + ": " + s); }

    private static String trace(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    // ------------------------------------------------------------------ context menu

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>();
            for (HttpRequestResponse rr : event.selectedRequestResponses()) if (rr != null) sel.add(rr);
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            List<HttpRequestResponse> writes = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (isStateChanging(rr.request())) writes.add(rr);
            List<Component> items = new ArrayList<>();
            if (!writes.isEmpty()) {
                int n = RaceJudge.clampBurst((Integer) burstSize.getValue());
                JMenuItem state = new JMenuItem(MENU_STATE + " (" + writes.size() + " request(s), burst " + n + ")");
                state.addActionListener(e -> {
                    Settings s = snapshot();
                    for (HttpRequestResponse rr : writes) Workers.run(api, pool, () -> stateRace(rr, s));
                });
                JMenuItem limit = new JMenuItem(MENU_LIMIT + " (" + writes.size() + " request(s), limit " + attemptLimit.getValue() + ")");
                limit.addActionListener(e -> {
                    Settings s = snapshot();
                    for (HttpRequestResponse rr : writes) Workers.run(api, pool, () -> limitRace(rr, s));
                });
                items.add(state);
                items.add(limit);
            }
            if (sel.size() == 1) {
                JMenuItem pin = new JMenuItem(MENU_PIN + " (" + sel.get(0).request().method() + ")");
                pin.addActionListener(e -> {
                    readBack.setText(sel.get(0).request().url());
                    Ui.savePref(api, "rf2.readback", readBack.getText());
                    log("read-back set to " + sel.get(0).request().url());
                });
                items.add(pin);
            }
            return items;
        }
    }

    static boolean isStateChanging(HttpRequest req) {
        switch (req.method().toUpperCase(Locale.ROOT)) {
            case "POST": case "PUT": case "PATCH": case "DELETE": return true;
            default: return false;
        }
    }
}
