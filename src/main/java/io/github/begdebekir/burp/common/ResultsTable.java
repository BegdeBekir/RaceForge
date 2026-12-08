package io.github.begdebekir.burp.common;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Sortable results table with Burp's native request/response viewers below it.
 * Each row may carry several request/response pairs (e.g. "Original",
 * "Low-priv", "Unauth"), shown as tabs in the viewer.
 */
public class ResultsTable extends JPanel {
    public static final Color RED = new Color(255, 120, 120, 110);
    public static final Color ORANGE = new Color(255, 180, 90, 110);
    public static final Color YELLOW = new Color(255, 230, 110, 110);
    public static final Color GREEN = new Color(120, 220, 140, 90);

    private final MontoyaApi api;
    private final Model model;
    private final JTable table;
    private final JTabbedPane viewer = new JTabbedPane();
    private final JLabel count = new JLabel("0 rows");
    private final Map<String, HttpRequestEditor> reqEditors = new LinkedHashMap<>();
    private final Map<String, HttpResponseEditor> respEditors = new LinkedHashMap<>();
    private final JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));

    public static final class Row {
        final Object[] values;
        final Color color;
        final LinkedHashMap<String, HttpRequestResponse> messages;

        Row(Object[] values, Color color, LinkedHashMap<String, HttpRequestResponse> messages) {
            this.values = values;
            this.color = color;
            this.messages = messages;
        }

        public Object value(int i) {
            return values[i];
        }

        public Map<String, HttpRequestResponse> messages() {
            return messages;
        }
    }

    private static final class Model extends AbstractTableModel {
        final String[] cols;
        final Class<?>[] types;
        final List<Row> rows = new ArrayList<>();

        Model(String[] cols, Class<?>[] types) {
            this.cols = cols;
            this.types = types;
        }

        public int getRowCount() { return rows.size(); }
        public int getColumnCount() { return cols.length; }
        public String getColumnName(int c) { return cols[c]; }
        public Class<?> getColumnClass(int c) { return types[c]; }
        public Object getValueAt(int r, int c) { return rows.get(r).values[c]; }
    }

    public ResultsTable(MontoyaApi api, String[] columns, Class<?>[] types) {
        super(new BorderLayout());
        this.api = api;
        this.model = new Model(columns, types);
        this.table = new JTable(model);
        table.setAutoCreateRowSorter(false);
        table.setRowSorter(new TableRowSorter<>(model));
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setFillsViewportHeight(true);
        DefaultTableCellRenderer renderer = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
                Component c = super.getTableCellRendererComponent(t, v, sel, focus, row, col);
                if (!sel) {
                    Row r = model.rows.get(t.convertRowIndexToModel(row));
                    c.setBackground(r.color != null ? blend(t.getBackground(), r.color) : t.getBackground());
                }
                if (v instanceof Number) setHorizontalAlignment(SwingConstants.RIGHT);
                else setHorizontalAlignment(SwingConstants.LEFT);
                return c;
            }
        };
        table.setDefaultRenderer(Object.class, renderer);
        table.setDefaultRenderer(String.class, renderer);
        table.setDefaultRenderer(Integer.class, renderer);
        table.setDefaultRenderer(Long.class, renderer);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showSelected();
        });
        table.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { popup(e); }
            @Override public void mouseReleased(MouseEvent e) { popup(e); }
        });

        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> clear());
        JButton export = new JButton("Export CSV");
        export.addActionListener(e -> exportCsv());
        toolbar.add(count);
        toolbar.add(clear);
        toolbar.add(export);

        JPanel top = new JPanel(new BorderLayout());
        top.add(toolbar, BorderLayout.NORTH);
        top.add(new JScrollPane(table), BorderLayout.CENTER);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, viewer);
        split.setResizeWeight(0.45);
        add(split, BorderLayout.CENTER);
    }

    /** Extra buttons next to Clear / Export. */
    public void addToolbarComponent(Component c) {
        toolbar.add(c);
    }

    public void setColumnWidths(int... widths) {
        SwingUtilities.invokeLater(() -> {
            for (int i = 0; i < widths.length && i < table.getColumnCount(); i++) {
                table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
            }
        });
    }

    /** Thread-safe: may be called from worker threads. */
    public void add(Object[] values, Color color, LinkedHashMap<String, HttpRequestResponse> messages) {
        Row row = new Row(values, color, messages == null ? new LinkedHashMap<>() : messages);
        SwingUtilities.invokeLater(() -> {
            model.rows.add(row);
            int i = model.rows.size() - 1;
            model.fireTableRowsInserted(i, i);
            count.setText(model.rows.size() + " rows");
        });
    }

    public void add(Object[] values, Color color, String label, HttpRequestResponse rr) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put(label, rr);
        add(values, color, m);
    }

    public void clear() {
        SwingUtilities.invokeLater(() -> {
            model.rows.clear();
            model.fireTableDataChanged();
            count.setText("0 rows");
            viewer.removeAll();
        });
    }

    public List<Row> rows() {
        return new ArrayList<>(model.rows);
    }

    public int rowCount() {
        return model.rows.size();
    }

    public boolean anyRow(Predicate<Row> p) {
        for (Row r : rows()) if (p.test(r)) return true;
        return false;
    }

    private void showSelected() {
        int v = table.getSelectedRow();
        int selectedTab = viewer.getSelectedIndex();
        viewer.removeAll();
        if (v < 0) return;
        Row row = model.rows.get(table.convertRowIndexToModel(v));
        for (Map.Entry<String, HttpRequestResponse> e : row.messages.entrySet()) {
            String label = e.getKey();
            HttpRequestEditor re = reqEditors.computeIfAbsent(label,
                    k -> api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY));
            HttpResponseEditor rs = respEditors.computeIfAbsent(label,
                    k -> api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY));
            HttpRequestResponse rr = e.getValue();
            if (rr.request() != null) re.setRequest(rr.request());
            if (rr.response() != null) rs.setResponse(rr.response());
            else rs.setResponse(burp.api.montoya.http.message.responses.HttpResponse.httpResponse(""));
            JSplitPane sp = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, re.uiComponent(), rs.uiComponent());
            sp.setResizeWeight(0.5);
            viewer.addTab(label, sp);
        }
        if (selectedTab >= 0 && selectedTab < viewer.getTabCount()) viewer.setSelectedIndex(selectedTab);
    }

    private List<Row> selectedRows() {
        List<Row> out = new ArrayList<>();
        for (int v : table.getSelectedRows()) out.add(model.rows.get(table.convertRowIndexToModel(v)));
        return out;
    }

    private HttpRequestResponse currentMessage(Row r) {
        int tab = viewer.getSelectedIndex();
        List<HttpRequestResponse> l = new ArrayList<>(r.messages.values());
        if (l.isEmpty()) return null;
        return tab >= 0 && tab < l.size() ? l.get(tab) : l.get(l.size() - 1);
    }

    private void popup(MouseEvent e) {
        if (!e.isPopupTrigger()) return;
        int v = table.rowAtPoint(e.getPoint());
        if (v >= 0 && !table.isRowSelected(v)) table.setRowSelectionInterval(v, v);
        JPopupMenu m = new JPopupMenu();
        JMenuItem rep = new JMenuItem("Send to Repeater");
        rep.addActionListener(a -> {
            for (Row r : selectedRows()) {
                HttpRequestResponse rr = currentMessage(r);
                if (rr != null) api.repeater().sendToRepeater(rr.request());
            }
        });
        JMenuItem org = new JMenuItem("Send to Organizer");
        org.addActionListener(a -> {
            for (Row r : selectedRows()) {
                HttpRequestResponse rr = currentMessage(r);
                if (rr != null) api.organizer().sendToOrganizer(rr);
            }
        });
        JMenuItem copy = new JMenuItem("Copy URL(s)");
        copy.addActionListener(a -> {
            StringBuilder sb = new StringBuilder();
            for (Row r : selectedRows()) {
                HttpRequestResponse rr = currentMessage(r);
                if (rr != null) sb.append(rr.request().url()).append('\n');
            }
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(sb.toString()), null);
        });
        JMenuItem copyRow = new JMenuItem("Copy row(s) as text");
        copyRow.addActionListener(a -> {
            StringBuilder sb = new StringBuilder();
            for (Row r : selectedRows()) {
                for (int i = 0; i < r.values.length; i++) sb.append(i > 0 ? "\t" : "").append(r.values[i]);
                sb.append('\n');
            }
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(sb.toString()), null);
        });
        JMenuItem del = new JMenuItem("Remove row(s)");
        del.addActionListener(a -> {
            model.rows.removeAll(selectedRows());
            model.fireTableDataChanged();
            count.setText(model.rows.size() + " rows");
        });
        m.add(rep);
        m.add(org);
        m.addSeparator();
        m.add(copy);
        m.add(copyRow);
        m.addSeparator();
        m.add(del);
        m.show(e.getComponent(), e.getX(), e.getY());
    }

    private void exportCsv() {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("results.csv"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < model.cols.length; i++) sb.append(i > 0 ? "," : "").append(csv(model.cols[i]));
        sb.append('\n');
        for (Row r : rows()) {
            for (int i = 0; i < r.values.length; i++) sb.append(i > 0 ? "," : "").append(csv(String.valueOf(r.values[i])));
            sb.append('\n');
        }
        try {
            Files.writeString(fc.getSelectedFile().toPath(), sb.toString(), StandardCharsets.UTF_8);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this, "Export failed: " + ex.getMessage());
        }
    }

    private static String csv(String s) {
        if (s == null) return "";
        return (s.contains(",") || s.contains("\"") || s.contains("\n")) ? "\"" + s.replace("\"", "\"\"") + "\"" : s;
    }

    private static Color blend(Color base, Color overlay) {
        float a = overlay.getAlpha() / 255f;
        return new Color(
                Math.round(overlay.getRed() * a + base.getRed() * (1 - a)),
                Math.round(overlay.getGreen() * a + base.getGreen() * (1 - a)),
                Math.round(overlay.getBlue() * a + base.getBlue() * (1 - a)));
    }
}
