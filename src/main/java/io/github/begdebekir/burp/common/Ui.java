package io.github.begdebekir.burp.common;

import burp.api.montoya.MontoyaApi;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.event.ActionListener;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

/** Swing helpers for consistent, Burp-themed extension tabs. */
public final class Ui {
    private Ui() {}

    /** Bold title + one-line description shown at the top of every tab. */
    public static JComponent header(String title, String description) {
        JPanel p = new JPanel(new BorderLayout(0, 2));
        p.setBorder(new EmptyBorder(8, 10, 6, 10));
        JLabel t = new JLabel(title);
        t.setFont(t.getFont().deriveFont(Font.BOLD, t.getFont().getSize2D() + 4f));
        JLabel d = new JLabel("<html>" + description + "</html>");
        p.add(t, BorderLayout.NORTH);
        p.add(d, BorderLayout.CENTER);
        return p;
    }

    public static JButton button(String text, ActionListener l) {
        JButton b = new JButton(text);
        b.addActionListener(l);
        return b;
    }

    public static JPanel row(Component... cs) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        for (Component c : cs) p.add(c);
        return p;
    }

    /** Label + component pair. */
    public static JPanel field(String label, Component c) {
        JPanel p = new JPanel(new BorderLayout(6, 0));
        p.add(new JLabel(label), BorderLayout.WEST);
        p.add(c, BorderLayout.CENTER);
        return p;
    }

    public static JTextArea area(int rows, String text, Font font) {
        JTextArea a = new JTextArea(text, rows, 40);
        if (font != null) a.setFont(font);
        return a;
    }

    public static JScrollPane scroll(Component c) {
        return new JScrollPane(c);
    }

    public static JPanel titled(String title, Component c) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(BorderFactory.createTitledBorder(title));
        p.add(c, BorderLayout.CENTER);
        return p;
    }

    /** Vertical stack of components that keep their preferred height. */
    public static JPanel stack(Component... cs) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        for (Component c : cs) {
            if (c instanceof JComponent jc) jc.setAlignmentX(Component.LEFT_ALIGNMENT);
            p.add(c);
        }
        return p;
    }

    /** Ask for a text file and return its non-empty lines (null if cancelled/failed). */
    public static List<String> loadWordlist(Component parent) {
        JFileChooser fc = new JFileChooser();
        if (fc.showOpenDialog(parent) != JFileChooser.APPROVE_OPTION) return null;
        try {
            return Text.lines(Files.readString(fc.getSelectedFile().toPath(), StandardCharsets.UTF_8));
        } catch (Exception e) {
            try {
                return Text.lines(Files.readString(fc.getSelectedFile().toPath(), StandardCharsets.ISO_8859_1));
            } catch (Exception e2) {
                JOptionPane.showMessageDialog(parent, "Could not read file: " + e2.getMessage());
                return null;
            }
        }
    }

    public static void themed(MontoyaApi api, Component c) {
        try {
            api.userInterface().applyThemeToComponent(c);
        } catch (Exception ignored) {
            // older Burp builds
        }
    }

    /**
     * Parent for dialogs: the window that holds {@code c}, or Burp's main frame (BApp Store "provides a parent for GUI
     * elements").
     */
    public static Component parent(MontoyaApi api, Component c) {
        java.awt.Window w = c == null ? null : SwingUtilities.getWindowAncestor(c);
        if (w != null && w.isShowing()) return w;
        try {
            return api.userInterface().swingUtils().suiteFrame();
        } catch (Throwable t) {
            return w;
        }
    }

    /** Burp's main frame, for dialogs that are not opened from one of the extension's own components. */
    public static Component frame(MontoyaApi api) {
        return parent(api, null);
    }

    /** A label that shows text from HTTP traffic literally: Swing would otherwise render a leading {@code <html>}. */
    public static JLabel plainLabel(String text) {
        JLabel l = new JLabel(text);
        l.putClientProperty("html.disable", Boolean.TRUE);
        return l;
    }

    public static void later(Runnable r) {
        SwingUtilities.invokeLater(r);
    }

    public static Font mono(MontoyaApi api) {
        try {
            return api.userInterface().currentEditorFont();
        } catch (Exception e) {
            return new Font(Font.MONOSPACED, Font.PLAIN, 12);
        }
    }

    /** Persisted settings helpers (Burp preferences, survive restarts). */
    public static String pref(MontoyaApi api, String key, String def) {
        String v = api.persistence().preferences().getString(key);
        return v == null ? def : v;
    }

    public static void savePref(MontoyaApi api, String key, String value) {
        api.persistence().preferences().setString(key, value == null ? "" : value);
    }

    public static boolean prefBool(MontoyaApi api, String key, boolean def) {
        Boolean v = api.persistence().preferences().getBoolean(key);
        return v == null ? def : v;
    }

    public static void savePrefBool(MontoyaApi api, String key, boolean value) {
        api.persistence().preferences().setBoolean(key, value);
    }
}
