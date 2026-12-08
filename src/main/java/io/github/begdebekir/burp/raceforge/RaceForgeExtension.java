package io.github.begdebekir.burp.raceforge;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** RaceForge — fire one or more requests concurrently and spot race-condition windows. */
public class RaceForgeExtension implements BurpExtension {
    static final String NAME = "RaceForge";
    static final String[] MODES = {"Burp parallel (auto HTTP version)", "Burp parallel (force HTTP/2 – single packet)",
            "Burp parallel (force HTTP/1.1)", "Thread barrier (N threads released together)"};

    private MontoyaApi api;
    private ExecutorService pool;
    private final JTabbedPane requests = new JTabbedPane();
    private final List<HttpRequestEditor> editors = new ArrayList<>();
    private final List<HttpService> services = new ArrayList<>();
    private JSpinner count, rounds;
    private JComboBox<String> mode;
    private JButton go;
    private JLabel summary;
    private JCheckBox followUp;
    private JCheckBox setup;
    private JCheckBox measure;
    private ResultsTable table;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "raceforge", 1);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.logging().logToOutput(NAME + " loaded — right-click a request → Send to RaceForge.");
    }

    private JComponent buildUi() {
        count = new JSpinner(new SpinnerNumberModel(20, 2, 500, 1));
        rounds = new JSpinner(new SpinnerNumberModel(1, 1, 50, 1));
        rounds.setToolTipText("Races are probabilistic: repeat the race until a difference appears (stops at the first hit).");
        mode = new JComboBox<>(MODES);
        mode.setSelectedIndex(1);
        go = Ui.button("Race!", e -> race());
        followUp = new JCheckBox("Send a follow-up control request after the race", Ui.prefBool(api, "rf.followup", true));
        followUp.setToolTipText("Detects single-use actions that succeeded several times even when all race responses look the same.");
        followUp.addActionListener(e -> Ui.savePrefBool(api, "rf.followup", followUp.isSelected()));
        setup = new JCheckBox("Tab 1 is a setup request (sent alone before every round)", Ui.prefBool(api, "rf.setup", false));
        setup.setToolTipText("E.g. a request that resets the coupon, restores the balance or logs in again, so every round starts from the same state.");
        setup.addActionListener(e -> Ui.savePrefBool(api, "rf.setup", setup.isSelected()));
        measure = new JCheckBox("Measure reproducibility (run all rounds)", Ui.prefBool(api, "rf.measure", false));
        measure.setToolTipText("Do not stop at the first hit: run every round and report in how many of them the race was won.");
        measure.addActionListener(e -> Ui.savePrefBool(api, "rf.measure", measure.isSelected()));
        summary = new JLabel("Send a request here from any Burp tool (right-click → Send to RaceForge).");
        JButton remove = Ui.button("Remove selected request", e -> {
            int i = requests.getSelectedIndex();
            if (i >= 0) {
                requests.removeTabAt(i);
                editors.remove(i);
                services.remove(i);
            }
        });
        table = new ResultsTable(api, new String[]{"#", "Request", "Status", "Length", "Time (ms)", "Response group"},
                new Class<?>[]{Integer.class, String.class, Integer.class, Integer.class, Long.class, String.class});
        table.persistIn("table");
        table.setColumnWidths(50, 300, 60, 80, 80, 260);

        JPanel controls = Ui.stack(
                Ui.row(new JLabel("Copies of each request:"), count, new JLabel("Rounds:"), rounds, new JLabel("Mode:"), mode, followUp, go, remove),
                Ui.row(setup, measure),
                Ui.row(new JLabel("<html>Placeholders: <b>%i%</b> = copy number, <b>%rand%</b> = random string (e.g. unique idempotency keys).</html>")),
                Ui.row(summary));
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("RaceForge — race condition tester",
                "Limit-overrun, double-spend, TOCTOU: queue one or several requests, release them at the same moment and compare the responses. "
                        + "More than one response group usually means the race window was hit."), BorderLayout.NORTH);
        top.add(controls, BorderLayout.SOUTH);
        requests.setPreferredSize(new Dimension(400, 260));
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, requests, table);
        split.setResizeWeight(0.35);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);
        return root;
    }

    void add(HttpRequestResponse rr) {
        Ui.later(() -> {
            HttpRequestEditor ed = api.userInterface().createHttpRequestEditor();
            ed.setRequest(rr.request());
            editors.add(ed);
            services.add(rr.request().httpService());
            requests.addTab((editors.size()) + ": " + rr.request().method() + " " + Text.truncate(rr.request().pathWithoutQuery(), 30), ed.uiComponent());
            requests.setSelectedIndex(requests.getTabCount() - 1);
            summary.setText(editors.size() + " request(s) queued. Press Race!");
        });
    }

    private void race() {
        if (editors.isEmpty()) {
            summary.setText("No request queued: right-click a request → Send to RaceForge.");
            return;
        }
        int copies = (Integer) count.getValue();
        int maxRounds = (Integer) rounds.getValue();
        int m = mode.getSelectedIndex();
        List<String> raws = new ArrayList<>();
        for (HttpRequestEditor ed : editors) raws.add(ed.getRequest().toString());
        List<HttpService> svcs = new ArrayList<>(services);
        String setupRaw = null;
        HttpService setupSvc = null;
        if (setup.isSelected()) {
            if (raws.size() < 2) {
                summary.setText("Setup request needs a second tab with the request to race.");
                return;
            }
            setupRaw = raws.remove(0);
            setupSvc = svcs.remove(0);
        }
        String sRaw = setupRaw;
        HttpService sSvc = setupSvc;
        boolean keepGoing = measure.isSelected();
        boolean doFollow = followUp.isSelected();
        go.setEnabled(false);
        table.clear();
        Workers.run(api, pool, () -> {
            try {
                int idx = 0, won = 0, ran = 0;
                String last = "";
                for (int round = 1; round <= maxRounds; round++) {
                    int rnd = round;
                    String prefix = maxRounds > 1 ? "round " + round + " · " : "";
                    if (sRaw != null) {
                        HttpRequest sx = HttpRequest.httpRequest(sSvc, RaceStats.expand(sRaw, round));
                        if (sx.hasHeader("Content-Length")) sx = sx.withBody(sx.body());
                        HttpRequestResponse srr = Net.sendOnce(api.http(), sx);
                        table.add(new Object[]{++idx, prefix + "setup request", Net.status(srr), Net.length(srr), -1L, "setup"}, null, "Setup", srr);
                    }
                    List<HttpRequest> batch = new ArrayList<>();
                    List<String> labels = new ArrayList<>();
                    for (int r = 0; r < raws.size(); r++) {
                        for (int i = 1; i <= copies; i++) {
                            HttpRequest x = HttpRequest.httpRequest(svcs.get(r), RaceStats.expand(raws.get(r), (round - 1) * (copies + 1) + i));
                            if (x.hasHeader("Content-Length")) x = x.withBody(x.body());
                            batch.add(x);
                            labels.add(prefix + "req " + (r + 1) + " #" + i);
                        }
                    }
                    Ui.later(() -> summary.setText("Racing " + batch.size() + " requests" + (maxRounds > 1 ? " (round " + rnd + " of " + maxRounds + ")" : "") + "…"));
                    List<HttpRequestResponse> out = m == 3 ? barrier(batch) : parallel(batch, m);
                    List<RaceStats.Result> results = new ArrayList<>();
                    for (int i = 0; i < out.size(); i++) {
                        HttpRequestResponse rr = out.get(i);
                        long ms = rr == null ? -1 : rr.timingData().map(t -> t.timeBetweenRequestSentAndEndOfResponse().toMillis()).orElse(-1L);
                        results.add(new RaceStats.Result(i + 1, Net.status(rr), Net.length(rr), ms, Net.body(rr)));
                    }
                    // Copies of the same request are compared with each other only: different endpoints answer differently.
                    List<String> majors = new ArrayList<>();
                    for (List<RaceStats.Result> g : RaceStats.perRequest(results, copies)) majors.add(RaceStats.majority(g));
                    for (int i = 0; i < results.size(); i++) {
                        RaceStats.Result r = results.get(i);
                        String sig = RaceStats.signature(r);
                        String major = majors.get(Math.min(i / copies, majors.size() - 1));
                        table.add(new Object[]{++idx, labels.get(i), r.status(), r.length(), r.millis(), sig},
                                sig.equals(major) ? null : ResultsTable.RED, "Request " + idx, out.get(i));
                    }
                    // Follow-up control: one more copy of the first request, sent after the race on its own (never retried).
                    String followNote = null;
                    if (doFollow) {
                        HttpRequest fx = HttpRequest.httpRequest(svcs.get(0), RaceStats.expand(raws.get(0), round * (copies + 1)));
                        if (fx.hasHeader("Content-Length")) fx = fx.withBody(fx.body());
                        HttpRequestResponse frr = Net.sendOnce(api.http(), fx);
                        long fms = frr == null ? -1 : frr.timingData().map(t -> t.timeBetweenRequestSentAndEndOfResponse().toMillis()).orElse(-1L);
                        RaceStats.Result fr = new RaceStats.Result(results.size() + 1, Net.status(frr), Net.length(frr), fms, Net.body(frr));
                        List<RaceStats.Result> firstOnly = results.subList(0, Math.min(copies, results.size()));
                        followNote = RaceStats.followUpVerdict(firstOnly, fr);
                        table.add(new Object[]{++idx, prefix + "follow-up (sent after the race)", fr.status(), fr.length(), fr.millis(), RaceStats.signature(fr)},
                                followNote != null && followNote.contains("race condition") ? ResultsTable.ORANGE : null, "Follow-up", frr);
                    }
                    boolean anomaly = RaceStats.anomalous(results, copies);
                    boolean raceByFollowUp = followNote != null && followNote.contains("race condition");
                    boolean hit = anomaly || raceByFollowUp;
                    String where = maxRounds > 1 ? (hit ? " (in round " + round + " of " + maxRounds + ")" : " (" + round + " round(s))") : "";
                    String verdict = anomaly ? "<font color='red'><b>Different responses — possible race window!" + where + "</b></font> "
                            : raceByFollowUp ? "<font color='red'><b>Race condition likely!" + where + "</b></font> " : "All responses identical" + where + ". ";
                    String text = verdict + Text.html(RaceStats.summary(results, copies)) + " &nbsp; | spread " + RaceStats.spread(results) + " ms"
                            + (followNote == null ? "" : "<br>" + Text.html(followNote));
                    Ui.later(() -> summary.setText("<html>" + text + "</html>"));
                    ran++;
                    if (hit) won++;
                    last = text;
                    if ((hit && !keepGoing) || Thread.currentThread().isInterrupted()) break;
                }
                if (keepGoing && ran > 1) {
                    String rate = RaceStats.reproducibility(won, ran);
                    table.add(new Object[]{++idx, "reproducibility over " + ran + " rounds", null, null, null, rate}, won > 0 ? ResultsTable.ORANGE : null,
                            new java.util.LinkedHashMap<>());
                    String fin = "<b>" + Text.html(rate) + "</b><br>" + last;
                    Ui.later(() -> summary.setText("<html>" + fin + "</html>"));
                }
            } finally {
                Ui.later(() -> go.setEnabled(true));
            }
        });
    }

    private List<HttpRequestResponse> parallel(List<HttpRequest> batch, int m) {
        HttpMode hm = m == 1 ? HttpMode.HTTP_2 : m == 2 ? HttpMode.HTTP_1 : HttpMode.AUTO;
        try {
            List<HttpRequestResponse> out = api.http().sendRequests(batch, hm);
            return out == null ? Collections.nCopies(batch.size(), null) : out;
        } catch (Exception e) {
            api.logging().logToError("RaceForge parallel send failed (" + e + "); falling back to thread barrier.");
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

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem("Send to RaceForge (" + sel.size() + ")");
            item.addActionListener(e -> sel.forEach(RaceForgeExtension.this::add));
            return List.of(item);
        }
    }
}
