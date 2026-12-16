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
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * RaceForge 2 — finds race-condition candidates in your traffic and confirms a race by reading the state back.
 *
 * <ol>
 *   <li><b>Discovery</b> (passive, sends nothing): state-changing, limit-bound actions (coupons, votes, transfers,
 *       invites, OTP / login attempts) are scored and listed in the Candidates tab with the reasons. Discovery runs
 *       in Burp's passive scanner ({@link PassiveScanCheck}) for the traffic Burp audits, and for live Proxy traffic
 *       through an {@link HttpHandler} that only takes the method and a de-duplication key and hands the response to
 *       a bounded discovery worker; nothing is parsed or scanned inside the handler.</li>
 *   <li><b>State-verified race</b> (explicit action): read the state twice (stability check), send the request N
 *       times in one burst, read the state again, and compare the effect with what one application is allowed to do.</li>
 *   <li><b>Attempt-limit race</b> (explicit action): send more wrong attempts than the limit in one burst and count
 *       how many the server evaluated before the lockout took hold.</li>
 * </ol>
 *
 * <p><b>Why the race tests are manual and not an active scan check.</b> Both race tests spend something real: the
 * state-verified race redeems a coupon, casts votes or moves a balance several times, and the attempt-limit race
 * locks the test account. They need a user decision that the action is fresh and may be spent (an unused coupon, a
 * test account), a read-back request and expression chosen for that action, and wrong test values for a lab account.
 * None of this can be decided for an arbitrary request the scanner audits, and running them on every audited POST
 * would be destructive. They therefore run only from the context menu, with settings captured on the event thread;
 * their confirmed findings are added to the site map (failures are logged, the result always stays in the table).
 * The passive discovery, which sends nothing, is a passive scan check.</p>
 */
public class RaceForgeExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab and log prefix keep the short name. */
    static final String NAME = "RaceForge – Race Condition Finder & Verifier";
    static final String TAB = "RaceForge";
    static final String[] MODES = {"Burp parallel (single packet over HTTP/2 when available)", "Burp parallel, force HTTP/2",
            "Burp parallel, force HTTP/1.1", "Thread barrier (N connections released together)"};
    static final String MENU_STATE = "RaceForge: state-verified race";
    static final String MENU_LIMIT = "RaceForge: attempt-limit race";
    static final String MENU_PIN = "RaceForge: use this as the read-back";
    /** Most candidates kept (and de-duplication keys remembered) per project. */
    static final int MAX_CANDIDATES = 5_000;
    /** Proxy responses waiting for the discovery worker; more are skipped (and counted) instead of piling up. */
    static final int DISCOVERY_QUEUE = 500;
    /** Response bodies larger than this are scored without looking for a counter in them. */
    static final int MAX_SCORED_BODY = 200_000;

    /**
     * Every setting the engine needs, read from the Swing components on the event thread only. Workers, the passive
     * check and the Proxy handler receive this immutable snapshot, so no Swing component is read off the EDT.
     */
    record Settings(String readBack, String expr, String unit, int allowed, int burst, int mode, int settle,
                    int limit, String attemptParam, List<String> wrong, boolean discovery, boolean scopeOnly, boolean issues) {}

    /** Latest snapshot, refreshed on the EDT whenever a setting changes; read by the handler, the passive check and the menu. */
    private volatile Settings current;

    private MontoyaApi api;
    private ExecutorService pool;          // race tests, one at a time so tests never overlap
    private ExecutorService scanPool;      // on-demand Proxy history scan
    private ThreadPoolExecutor discoveryPool; // live Proxy discovery, bounded queue
    private volatile ResultsTable table;
    private volatile ResultsTable candidates;
    private final BoundedKeys seen = new BoundedKeys(MAX_CANDIDATES);
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger candCounter = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private final AtomicInteger failures = new AtomicInteger();
    private final AtomicInteger dropped = new AtomicInteger();
    private volatile boolean unloaded;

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
    private JLabel problem;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        current = prefSettings();
        pool = Workers.pool(api, "raceforge", 1);
        scanPool = Workers.pool(api, "raceforge-history", 1);
        AtomicInteger n = new AtomicInteger();
        discoveryPool = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(DISCOVERY_QUEUE), r -> {
            Thread t = new Thread(r, "raceforge-discovery-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
        });
        api.http().registerHttpHandler(new ProxyDiscovery());
        api.scanner().registerPassiveScanCheck(new PassiveDiscovery(), ScanCheckType.PER_REQUEST);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            unloaded = true;
            pool.shutdownNow();
            scanPool.shutdownNow();
            discoveryPool.shutdownNow();
            try {
                ResultsTable t = table, c = candidates;
                if (t != null) t.saveNow();
                if (c != null) c.saveNow();
            } catch (RuntimeException e) {
                api.logging().logToError(TAB + ": could not save results on unload: " + e, e);
            }
            seen.clear();
        });
        api.logging().logToOutput(NAME + " 2.0 loaded — race candidates appear in the RaceForge tab as you browse; "
                + "right-click a request → \"" + MENU_STATE + "\" or \"" + MENU_LIMIT + "\".");
    }

    /** Settings from the saved preferences, used until the tab is built. */
    private Settings prefSettings() {
        return new Settings(Ui.pref(api, "rf2.readback", ""), Ui.pref(api, "rf2.expr", "").trim(), Ui.pref(api, "rf2.unit", ""),
                Math.max(1, parseInt(Ui.pref(api, "rf2.allowed", "1"), 1)),
                RaceJudge.clampBurst(parseInt(Ui.pref(api, "rf2.burst", "10"), 10)),
                Math.max(0, Math.min(MODES.length - 1, parseInt(Ui.pref(api, "rf2.mode", "0"), 0))),
                Math.max(0, parseInt(Ui.pref(api, "rf2.settle", "300"), 300)),
                Math.max(1, parseInt(Ui.pref(api, "rf2.limit", "3"), 3)), Ui.pref(api, "rf2.param", "").trim(),
                RaceJudge.values(Ui.pref(api, "rf2.wrong", "000000\n111111\n222222")),
                Ui.prefBool(api, "rf2.discovery", true), Ui.prefBool(api, "rf2.scope", true), Ui.prefBool(api, "rf2.issues", true));
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        Settings p = current;
        readBack = Ui.area(4, p.readBack(), mono);
        readBack.setToolTipText("The request that shows the state: a URL, a path (sent as GET with the tested request's headers) "
                + "or a full raw request. Right-click any request → \"" + MENU_PIN + "\" to fill it in.");
        stateExpr = new JTextField(p.expr(), 24);
        stateExpr.setToolTipText("JSON path ($.cart.discountUses), a field name (balance) or regex:Uses: (\\d+). "
                + "Blank = pick the counter-like numeric field of the read-back automatically.");
        unitChange = new JTextField(p.unit(), 8);
        unitChange.setToolTipText("How much ONE application changes the state (e.g. 1 use, 10 credits). "
                + "Blank = the request's amount/qty parameter, or 1.");
        allowed = new JSpinner(new SpinnerNumberModel(Math.min(1000, p.allowed()), 1, 1000, 1));
        burstSize = new JSpinner(new SpinnerNumberModel(p.burst(), RaceJudge.MIN_BURST, RaceJudge.MAX_BURST, 1));
        burstMode = new JComboBox<>(MODES);
        burstMode.setSelectedIndex(p.mode());
        settleMs = new JSpinner(new SpinnerNumberModel(Math.min(10000, p.settle()), 0, 10000, 50));
        settleMs.setToolTipText("Wait this long after the burst before reading the state back (for asynchronous processing).");
        attemptLimit = new JSpinner(new SpinnerNumberModel(Math.min(25, p.limit()), 1, 25, 1));
        attemptParam = new JTextField(p.attemptParam(), 12);
        attemptParam.setToolTipText("Parameter that carries the attempted secret (OTP, PIN, password). Blank = detect otp/code/pin/password.");
        wrongValues = Ui.area(3, Ui.pref(api, "rf2.wrong", "000000\n111111\n222222"), mono);
        wrongValues.setToolTipText("Deliberately WRONG values for the attempt parameter (one per line, cycled). Use a lab / test account.");
        discovery = new JCheckBox("Discover race candidates in Proxy traffic (passive, no requests)", p.discovery());
        discovery.addActionListener(e -> Ui.savePrefBool(api, "rf2.discovery", discovery.isSelected()));
        scopeOnly = new JCheckBox("In-scope targets only", p.scopeOnly());
        scopeOnly.addActionListener(e -> Ui.savePrefBool(api, "rf2.scope", scopeOnly.isSelected()));
        reportIssues = new JCheckBox("Report confirmed races as Burp issues", p.issues());
        stats = new JLabel(" ");
        problem = Ui.plainLabel(" ");
        problem.setForeground(new Color(0xC0, 0x30, 0x30));
        JButton save = Ui.button("Save settings", e -> saveSettings());

        // Keep the snapshot and the inline validation current whenever a setting changes (all on the EDT).
        Runnable refresh = () -> { current = settings(); showProblems(); };
        DocumentListener dl = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { refresh.run(); }
            @Override public void removeUpdate(DocumentEvent e) { refresh.run(); }
            @Override public void changedUpdate(DocumentEvent e) { refresh.run(); }
        };
        for (javax.swing.text.JTextComponent c : List.of(readBack, stateExpr, unitChange, attemptParam, wrongValues))
            c.getDocument().addDocumentListener(dl);
        for (JSpinner sp : List.of(allowed, burstSize, settleMs, attemptLimit)) sp.addChangeListener(e -> refresh.run());
        burstMode.addItemListener(e -> refresh.run());
        for (JCheckBox b : List.of(discovery, scopeOnly, reportIssues)) b.addItemListener(e -> refresh.run());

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

        ResultsTable t = new ResultsTable(api,
                new String[]{"#", "Test", "Method", "URL", "Burst", "Before", "After", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, Integer.class, String.class, String.class, String.class});
        t.persistIn("table");
        t.setReportTitle("RaceForge — state-verified race conditions");
        t.setColumnWidths(40, 120, 60, 360, 50, 80, 80, 420);

        ResultsTable c = new ResultsTable(api,
                new String[]{"#", "Score", "Kind", "Method", "URL", "Suggested test", "Why"},
                new Class<?>[]{Integer.class, Integer.class, String.class, String.class, String.class, String.class, String.class});
        c.persistIn("candidates");
        c.setReportTitle("RaceForge — race candidates");
        c.setColumnWidths(40, 50, 170, 60, 360, 140, 420);
        c.addToolbarComponent(Ui.button("Scan Proxy history", e -> scanHistory(settings())));
        // Rebuild the duplicate filter from candidates restored from the project file (rows are added on the EDT).
        SwingUtilities.invokeLater(() -> {
            for (ResultsTable.Row r : c.rows()) {
                seen.add(Candidates.key(String.valueOf(r.value(3)), String.valueOf(r.value(4))));
                candCounter.incrementAndGet();
            }
            for (int i = 0; i < t.rowCount(); i++) counter.incrementAndGet();
            updateStats();
        });
        table = t;
        candidates = c;

        JPanel testsTab = new JPanel(new BorderLayout());
        JPanel top = Ui.stack(config, Ui.row(discovery, scopeOnly, reportIssues, save, stats), problem);
        testsTab.add(top, BorderLayout.NORTH);
        testsTab.add(t, BorderLayout.CENTER);

        JPanel candTab = new JPanel(new BorderLayout());
        candTab.add(Ui.plainLabel("Limit-bound, state-changing requests found in your traffic (nothing is sent to find them). "
                + "Select one, then right-click the request in the viewer below → \"" + MENU_STATE + "\" (or \""
                + MENU_LIMIT + "\" for OTP / login)."), BorderLayout.NORTH);
        candTab.add(c, BorderLayout.CENTER);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Race tests", testsTab);
        tabs.addTab("Candidates", candTab);

        JPanel root = new JPanel(new BorderLayout());
        root.add(Ui.header("RaceForge — finds race candidates and proves a race by reading the state back",
                "Lists limit-bound actions found in your traffic, then confirms a race from the application state: read twice "
                        + "before the burst (stability check), once after. "
                        + "<b>RACE CONFIRMED</b> = the action took effect more often than allowed; "
                        + "<b>LIMIT BYPASSED BY RACE</b> = more attempts were evaluated than the lockout allows; "
                        + "<b>UNVERIFIABLE</b> = the state could not prove it either way."), BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);

        current = settings();
        showProblems();
        updateStats();
        return root;
    }

    /** Reads every setting from the Swing components. Must be called on the EDT. */
    private Settings settings() {
        return new Settings(readBack.getText(), stateExpr.getText().trim(), unitChange.getText(), (Integer) allowed.getValue(),
                RaceJudge.clampBurst((Integer) burstSize.getValue()), burstMode.getSelectedIndex(), (Integer) settleMs.getValue(),
                (Integer) attemptLimit.getValue(), attemptParam.getText().trim(), RaceJudge.values(wrongValues.getText()),
                discovery.isSelected(), scopeOnly.isSelected(), reportIssues.isSelected());
    }

    /** Shows every malformed setting in red under the settings. Must be called on the EDT. */
    private void showProblems() {
        Map<String, String> p = Validation.all(readBack.getText(), stateExpr.getText(), unitChange.getText(),
                attemptParam.getText(), wrongValues.getText());
        problem.setText(p.isEmpty() ? " " : "Check the settings — " + Validation.text(p));
    }

    /** Must run on the EDT. */
    private void saveSettings() {
        showProblems();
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
        Ui.savePrefBool(api, "rf2.discovery", discovery.isSelected());
        Ui.savePrefBool(api, "rf2.scope", scopeOnly.isSelected());
        Ui.savePrefBool(api, "rf2.issues", reportIssues.isSelected());
    }

    /** Saves and captures the settings for a test. Must run on the EDT. */
    private Settings snapshot() {
        if (readBack == null) return current;   // the tab is still being built
        saveSettings();
        Settings s = settings();
        current = s;
        return s;
    }

    private void updateStats() {
        Ui.later(() -> {
            if (stats == null) return;
            StringBuilder sb = new StringBuilder("Candidates: " + candCounter.get() + " | Tests: " + counter.get()
                    + " | Confirmed: " + findings.get() + " | Failures: " + failures.get());
            if (dropped.get() > 0) sb.append(" | Discovery skipped while busy: ").append(dropped.get());
            if (seen.full()) sb.append(" | Candidate list full (").append(MAX_CANDIDATES).append(")");
            stats.setText(sb.toString());
            stats.setForeground(failures.get() > 0 ? new Color(0xC0, 0x30, 0x30) : null);
        });
    }

    /** Logs a failure with its context to the Errors tab and counts it in the tab's status line. */
    private void error(String context, Throwable t) {
        failures.incrementAndGet();
        api.logging().logToError(TAB + ": " + context + ": " + t, t);
        updateStats();
    }

    /** Counts requests that got no response and logs them with their context (the tab shows the count). */
    private void fail(int count, String context) {
        failures.addAndGet(count);
        api.logging().logToError(TAB + ": " + context + " (see the Errors tab and Logger for the request)");
        updateStats();
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    // ------------------------------------------------------------------ discovery (passive)

    /**
     * Live Proxy traffic (Burp Community and Professional). Only lightweight facts are taken here — the method and the
     * de-duplication key — and the response is handed to the bounded discovery worker. Nothing is parsed or scanned
     * inside the handler, and when the worker is busy the response is skipped and counted, never queued without bound.
     */
    private final class ProxyDiscovery implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
            return RequestToBeSentAction.continueWith(request);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
            Settings s = current;
            if (!unloaded && s.discovery() && response.toolSource().isFromTool(ToolType.PROXY)) {
                HttpRequest req = response.initiatingRequest();
                if (req != null && mayBeCandidate(req.method()) && !seen.contains(Candidates.key(req.method(), req.url()))) {
                    try {
                        discoveryPool.execute(() -> discover(req, response, s, "Proxy"));
                    } catch (RejectedExecutionException e) {
                        if (!unloaded && dropped.incrementAndGet() == 1)
                            api.logging().logToError(TAB + ": discovery is busy; Proxy responses are being skipped "
                                    + "(use \"Scan Proxy history\" later to catch up). First skipped: " + req.url());
                        updateStats();
                    }
                }
            }
            return ResponseReceivedAction.continueWith(response);
        }
    }

    /**
     * Burp's passive scanner (Burp Suite Professional): scores the traffic Burp audits, from any tool. Discovery is not
     * a vulnerability, so no issue is returned; candidates are listed in the Candidates tab. Never sends a request.
     */
    private final class PassiveDiscovery implements PassiveScanCheck {
        @Override public String checkName() { return "RaceForge race-candidate discovery"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            Settings s = current;
            if (s.discovery() && !unloaded && rr != null && rr.request() != null)
                discover(rr.request(), rr.response(), s, "passive scan");
            return AuditResult.auditResult();
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue existing, AuditIssue newIssue) {
            return Issues.consolidate(existing, newIssue);
        }
    }

    private void discover(HttpRequest req, HttpResponse resp, Settings s, String source) {
        try {
            consider(req, resp, s);
        } catch (RuntimeException e) {
            error("candidate discovery (" + source + ") failed for " + req.method() + " " + req.url(), e);
        }
    }

    static boolean mayBeCandidate(String method) {
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        return !(m.isEmpty() || m.equals("GET") || m.equals("HEAD") || m.equals("OPTIONS") || m.equals("TRACE") || m.equals("CONNECT"));
    }

    /** Score one request/response pair and list it when it is a new candidate. Never sends anything. */
    void consider(HttpRequest req, HttpResponse resp, Settings s) {
        ResultsTable c = candidates;
        if (req == null || c == null) return;
        String method = req.method();
        if (!mayBeCandidate(method)) return;
        String key = Candidates.key(method, req.url());
        if (seen.contains(key)) return;
        if (s.scopeOnly() && !inScope(req)) return;
        List<String> names = new ArrayList<>();
        for (ParsedHttpParameter p : req.parameters()) if (p.type() != HttpParameterType.COOKIE) names.add(p.name());
        String body = resp == null || resp.body().length() > MAX_SCORED_BODY ? null : resp.bodyToString();
        Candidates.Candidate cand = Candidates.score(method, req.pathWithoutQuery(), names, body);
        if (cand == null) return;
        switch (seen.add(key)) {
            case DUPLICATE: return;
            case FULL:
                if (seen.refused() == 1) log("the candidate list is full (" + MAX_CANDIDATES + "); new candidates are no longer listed "
                        + "— export and clear the list, then reload the extension to continue.");
                updateStats();
                return;
            default: break;
        }
        int n = candCounter.incrementAndGet();
        LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
        msgs.put("Request seen", HttpRequestResponse.httpRequestResponse(req, resp));
        c.add(new Object[]{n, cand.score(), cand.kind().label, method, req.url(), cand.kind().suggestedTest(),
                cand.reasonText()}, cand.score() >= 6 ? ResultsTable.YELLOW : null, msgs);
        updateStats();
    }

    /** On-demand scan of the most recent Proxy history items (works in Burp Community too). */
    private void scanHistory(Settings s) {
        Workers.run(api, scanPool, () -> {
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            int from = Math.max(0, history.size() - 20_000);   // large projects: only the most recent items
            int before = candCounter.get();
            for (int i = from; i < history.size(); i++) {
                if (Thread.currentThread().isInterrupted() || unloaded) return;
                ProxyHttpRequestResponse p = history.get(i);
                if (p == null || !p.hasResponse()) continue;
                discover(p.finalRequest(), p.response(), s, "Proxy history");
            }
            log("Proxy history scanned (" + (history.size() - from) + " items): " + (candCounter.get() - before) + " new candidate(s).");
        });
    }

    private boolean inScope(HttpRequest req) {
        try {
            return api.scope().isInScope(req.url());
        } catch (RuntimeException e) {
            error("could not check whether " + req.url() + " is in scope (treated as out of scope)", e);
            return false;
        }
    }

    // ------------------------------------------------------------------ state-verified race

    /** Runs on the worker pool with settings captured on the EDT. */
    void stateRace(HttpRequestResponse base, Settings s) {
        HttpRequest req = base.request();
        try {
            if (s.scopeOnly() && !inScope(req)) {
                addRow("state race", req, 0, null, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        "target is out of scope (untick \"In-scope targets only\" or add it to the scope)"), null, base);
                return;
            }
            Map<String, String> bad = Validation.forStateRace(s.readBack(), s.expr(), s.unit());
            if (!bad.isEmpty()) {
                addRow("state race", req, 0, null, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        "invalid setting — " + Validation.text(bad) + "; nothing was sent"), null, base);
                return;
            }
            HttpRequest rb = readBackRequest(req, s.readBack());
            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            msgs.put("Tested request", base);
            HttpRequestResponse r0a = Net.sendOnce(api.http(), rb);
            HttpRequestResponse r0b = r0a == null ? null : Net.sendOnce(api.http(), rb);
            if (r0a == null || r0b == null) {
                fail(1, "state race on " + req.url() + ": the read-back request " + rb.method() + " " + rb.url() + " got no response");
                addRow("state race", req, 0, null, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        "the read-back request " + rb.method() + " " + rb.url() + " got no response (see the Errors tab); "
                                + "the burst was not sent"), msgs, base);
                return;
            }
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
            String problemText = RaceJudge.baselineProblem(s0a, s0b);
            if (problemText != null) {
                // Never spend the action when the result could not be judged.
                addRow("state race", req, 0, s0a, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        problemText + exprNote + "; the burst was not sent"), msgs, base);
                return;
            }

            List<HttpRequest> batch = new ArrayList<>();
            for (int i = 0; i < s.burst(); i++) batch.add(fixLength(req));
            List<HttpRequestResponse> out = burst(batch, s.mode());
            int accepted = 0, lost = 0;
            HttpRequestResponse firstAccepted = null;
            for (int i = 0; i < out.size(); i++) {
                HttpRequestResponse rr = out.get(i);
                if (rr == null) { lost++; continue; }
                msgs.put("Burst #" + (i + 1), rr);
                int st = Net.status(rr);
                if (st >= 200 && st < 300) { accepted++; if (firstAccepted == null) firstAccepted = rr; }
            }
            if (lost > 0) fail(lost, "state race on " + req.url() + ": " + lost + " of " + batch.size() + " burst requests got no response");
            if (s.settle() > 0) Workers.sleep(s.settle());
            HttpRequestResponse r1 = Net.sendOnce(api.http(), rb);
            if (r1 == null) fail(1, "state race on " + req.url() + ": the read-back after the burst got no response");
            else msgs.put("Read-back after", r1);
            Double s1 = StateProbe.extract(Net.body(r1), expr);

            double unit = RaceJudge.parseUnit(s.unit());
            boolean explicit = !Double.isNaN(unit);
            if (!explicit) {
                unit = RaceJudge.autoUnit(params(req));
                explicit = !Double.isNaN(unit);
                if (!explicit) unit = 1;
            }
            RaceJudge.Outcome o = RaceJudge.judgeState(s0a, s0b, s1, unit, explicit, s.allowed(), accepted, batch.size());
            String lostNote = lost > 0 ? "; " + lost + " of " + batch.size() + " burst requests got no response" : "";
            o = new RaceJudge.Outcome(o.verdict(), o.detail() + exprNote + lostNote);
            addRow("state race", req, batch.size(), s0a, s1, o, msgs, base);
            if (o.verdict().finding) {
                findings.incrementAndGet();
                if (s.issues()) reportState(base, o, expr, s0a, s1, batch.size(), accepted, r0a, firstAccepted, r1);
            }
            updateStats();
        } catch (RuntimeException e) {
            error("state-verified race on " + req.method() + " " + req.url() + " failed", e);
        }
    }

    // ------------------------------------------------------------------ attempt-limit race

    /** Runs on the worker pool with settings captured on the EDT. */
    void limitRace(HttpRequestResponse base, Settings s) {
        HttpRequest req = base.request();
        try {
            if (s.scopeOnly() && !inScope(req)) {
                addRow("attempt-limit race", req, 0, null, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        "target is out of scope (untick \"In-scope targets only\" or add it to the scope)"), null, base);
                return;
            }
            String paramProblem = Validation.attemptParam(s.attemptParam());
            if (paramProblem != null) {
                addRow("attempt-limit race", req, 0, null, null, new RaceJudge.Outcome(RaceJudge.Verdict.UNVERIFIABLE,
                        "invalid setting — Attempt parameter: " + paramProblem + "; nothing was sent"), null, base);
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
            if (s.wrong().isEmpty()) paramNote += " (no wrong test values set: \"000000\" was used)";

            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            msgs.put("Tested request", base);
            // Optional: an attempt counter read back before and after (supporting evidence only).
            boolean counterWanted = !s.readBack().isBlank() && !s.expr().isEmpty();
            Map<String, String> counterBad = counterWanted ? Validation.forStateRace(s.readBack(), s.expr(), "") : Map.of();
            boolean counterOn = counterWanted && counterBad.isEmpty();
            String skipNote = counterWanted && !counterOn ? "; server counter not read (invalid setting — " + Validation.text(counterBad) + ")" : "";
            HttpRequest rb = counterOn ? readBackRequest(req, s.readBack()) : null;
            Double c0 = null, c1 = null;
            if (counterOn) {
                HttpRequestResponse r0 = Net.sendOnce(api.http(), rb);
                if (r0 == null) fail(1, "attempt-limit race on " + req.url() + ": the counter read-back before the burst got no response");
                else msgs.put("Counter before", r0);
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
            int lost = 0;
            for (int i = 0; i < out.size(); i++) {
                HttpRequestResponse rr = out.get(i);
                if (rr == null) lost++;
                else msgs.put("Attempt #" + (i + 1), rr);
                replies.add(reply(rr));
            }
            if (lost > 0) fail(lost, "attempt-limit race on " + req.url() + ": " + lost + " of " + batch.size() + " attempts got no response");
            if (s.settle() > 0) Workers.sleep(s.settle());
            HttpRequest follow = param == null ? fixLength(req) : Net.withParamValue(req, param, values.get(0));
            HttpRequestResponse fr = Net.sendOnce(api.http(), follow);
            if (fr == null) fail(1, "attempt-limit race on " + req.url() + ": the follow-up attempt got no response");
            else msgs.put("Follow-up attempt (alone, after the burst)", fr);
            if (counterOn) {
                HttpRequestResponse r1 = Net.sendOnce(api.http(), rb);
                if (r1 == null) fail(1, "attempt-limit race on " + req.url() + ": the counter read-back after the burst got no response");
                else msgs.put("Counter after", r1);
                c1 = StateProbe.extract(Net.body(r1), s.expr());
            }
            RaceJudge.Outcome o = RaceJudge.judgeLimit(limit, replies, reply(fr), sentValues);
            String counterNote = counterOn && c0 != null && c1 != null
                    ? "; server counter " + StateProbe.fmt(c0) + " → " + StateProbe.fmt(c1) : "";
            String lostNote = lost > 0 ? "; " + lost + " of " + batch.size() + " attempts got no response" : "";
            o = new RaceJudge.Outcome(o.verdict(), o.detail() + counterNote + skipNote + lostNote + "; " + paramNote);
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
        } catch (RuntimeException e) {
            error("attempt-limit race on " + req.method() + " " + req.url() + " failed", e);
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
            if (out == null || out.size() != batch.size()) {
                log("Burp's parallel send returned " + (out == null ? "nothing" : out.size() + " of " + batch.size() + " responses")
                        + " for " + batch.get(0).url() + "; using a thread barrier instead.");
                return barrier(batch);
            }
            List<HttpRequestResponse> clean = new ArrayList<>(out.size());
            for (HttpRequestResponse rr : out) clean.add(Net.ok(rr) ? rr : null);
            return clean;
        } catch (RuntimeException e) {
            error("parallel send of " + batch.size() + " requests to " + batch.get(0).url() + " failed (" + MODES[mode]
                    + "); falling back to a thread barrier", e);
            return barrier(batch);
        }
    }

    /** Opens N threads, waits until all are ready, then releases them at once. Failed slots are null. */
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
        AtomicInteger gateFailures = new AtomicInteger();
        for (int i = 0; i < size; i++) {
            int k = i;
            ex.submit(() -> {
                try {
                    gate.await(10, TimeUnit.SECONDS);
                    out[k] = Net.sendOnce(api.http(), batch.get(k));
                } catch (Exception e) {
                    out[k] = null;
                    // One broken barrier breaks it for every thread: log the first one only.
                    if (gateFailures.incrementAndGet() == 1)
                        error("burst request #" + (k + 1) + " to " + batch.get(k).url() + " could not be released together with the others", e);
                } finally {
                    done.countDown();
                }
            });
        }
        try {
            if (!done.await(120, TimeUnit.SECONDS))
                error("burst to " + batch.get(0).url() + " did not finish", new java.util.concurrent.TimeoutException("120 s"));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();   // unloading: the worker stops after this test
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
        int n = counter.incrementAndGet();
        log(test + " " + req.method() + " " + req.url() + " → " + o.cell());
        ResultsTable t = table;
        if (t == null) {
            api.logging().logToError(TAB + ": the results tab is not built yet; result #" + n + " is only in this log.");
            return;
        }
        t.add(new Object[]{n, test, req.method(), req.url(), burst,
                before == null ? "—" : StateProbe.fmt(before), after == null ? "—" : StateProbe.fmt(after), o.cell()}, color, m);
        updateStats();
    }

    private void addToSiteMap(AuditIssue issue, String url) {
        try {
            // A manual test is not a scanner task, so its confirmed findings are added to the site map.
            api.siteMap().add(issue);
        } catch (RuntimeException e) {
            api.logging().logToError(TAB + ": could not add the issue for " + url + " to the site map (Burp issues need "
                    + "Burp Suite Professional; the result is still in the RaceForge table): " + e, e);
        }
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
        addToSiteMap(Issues.issue(
                "Race condition: limit overrun confirmed by state read-back (RaceForge)",
                detail,
                "Make the check and the update one atomic operation: use a database transaction with row locking "
                        + "(SELECT … FOR UPDATE), a conditional update (UPDATE … WHERE uses &lt; limit), a unique constraint, or an "
                        + "idempotency key. Do not rely on a read followed by a separate write.",
                "A race condition lets an attacker apply a single-use or limited action (coupon, gift card, vote, transfer, "
                        + "invite) several times by sending the requests at the same moment, so they all pass the check before any "
                        + "of them records its effect.",
                base, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, base, before, acceptedRr, after), base.request().url());
    }

    private void reportLimit(HttpRequestResponse base, RaceJudge.Outcome o, int limit, int sent, HttpRequestResponse evaluated,
                             HttpRequestResponse follow) {
        String detail = "RaceForge sent <b>" + sent + "</b> deliberately wrong attempts to <b>"
                + Text.html(base.request().method() + " " + base.request().url()) + "</b> in a single burst. The application allows <b>"
                + limit + "</b> attempts before locking.<br><br>" + Text.html(o.detail()) + "<br><br>"
                + "More attempts were evaluated than the limit allows, because the attempt counter is checked before it is "
                + "updated. An attacker can repeat bursts to multiply the number of guesses (OTP / PIN / password brute force) "
                + "despite the lockout. A follow-up attempt sent alone after the burst shows the lockout answer for comparison.";
        addToSiteMap(Issues.issue(
                "Race condition: attempt limit bypassed (RaceForge)",
                detail,
                "Count the attempt atomically before evaluating it (increment-and-check in one operation, e.g. an atomic "
                        + "counter or UPDATE … SET attempts = attempts + 1 … RETURNING attempts), and reject the attempt when the "
                        + "returned count exceeds the limit.",
                "Attempt limits protect one-time passwords, PINs and passwords against guessing. If the limit is enforced "
                        + "with a non-atomic check-then-increment, concurrent attempts all pass the check, so the effective "
                        + "number of guesses is much higher than the limit.",
                base, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, base, evaluated, follow), base.request().url());
    }

    private void log(String s) { api.logging().logToOutput(TAB + ": " + s); }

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
            Settings now = current;
            List<Component> items = new ArrayList<>();
            if (!writes.isEmpty()) {
                JMenuItem state = new JMenuItem(MENU_STATE + " (" + writes.size() + " request(s), burst " + now.burst() + ")");
                state.addActionListener(e -> {
                    // Runs on the EDT: capture every setting here; the worker never touches Swing components.
                    Settings s = snapshot();
                    for (HttpRequestResponse rr : writes) Workers.run(api, pool, () -> stateRace(rr, s));
                });
                JMenuItem limit = new JMenuItem(MENU_LIMIT + " (" + writes.size() + " request(s), limit " + now.limit() + ")");
                limit.addActionListener(e -> {
                    Settings s = snapshot();
                    for (HttpRequestResponse rr : writes) Workers.run(api, pool, () -> limitRace(rr, s));
                });
                items.add(state);
                items.add(limit);
            }
            if (sel.size() == 1) {
                JMenuItem pin = new JMenuItem(MENU_PIN + " (" + sel.get(0).request().method() + ")");
                pin.setEnabled(readBack != null);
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
