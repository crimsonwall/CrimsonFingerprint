/*
 * CrimsonFingerprint - Browser Fingerprinting and Anti-Detect Integrity Testing for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonfingerprint.ui;

import com.crimsonwall.crimsonfingerprint.ExtensionCrimsonFingerprint;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.ScopeMode;
import com.crimsonwall.crimsonfingerprint.diagnostics.DiagnosticsLog;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.model.HostRecord;
import com.crimsonwall.crimsonfingerprint.report.ReportExporter;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.KeyAdapter;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.KeyEvent;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPopupMenu;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import org.json.JSONArray;
import org.json.JSONObject;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapHtmlLabel;
import org.parosproxy.paros.extension.AbstractPanel;
import org.zaproxy.zap.extension.help.ExtensionHelp;
import org.zaproxy.zap.view.ZapTable;

/** Work panel showing runtime page reports, detected technologies and fingerprinting techniques. */
public final class CrimsonFingerprintPanel extends AbstractPanel {

    private static final long serialVersionUID = 1L;

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private static final Color COLOR_HIGH = new Color(190, 30, 30);
    private static final Color COLOR_MEDIUM = new Color(180, 105, 0);
    private static final Color COLOR_LOW = new Color(40, 90, 190);
    private static final Color COLOR_INFO = new Color(110, 110, 110);

    private final transient ExtensionCrimsonFingerprint extension;
    private final transient Runnable storeListener = this::scheduleRefresh;

    private final JLabel statusLabel = new JLabel();
    private final JTextField pageFilterField = new JTextField(18);
    private final JTextField techFilterField = new JTextField(16);
    private final JTextField techniqueFilterField = new JTextField(16);

    private final PageTableModel pageModel = new PageTableModel();
    private final CheckTableModel checkModel = new CheckTableModel();
    private final TechnologyTableModel techModel = new TechnologyTableModel();
    private final TechniqueTableModel techniqueModel = new TechniqueTableModel();

    private final ZapTable pageTable = new ZapTable(pageModel);
    private final JTable checkTable = new JTable(checkModel);
    private final ZapTable techTable = new ZapTable(techModel);
    private final ZapTable techniqueTable = new ZapTable(techniqueModel);

    private final JTextArea summaryArea = new JTextArea();
    private final JTextArea envArea = new JTextArea();
    private final JTextArea rawArea = new JTextArea();
    private final JTextArea diffArea = new JTextArea();
    private final JTextArea checkDetailArea = new JTextArea();
    private final ChangesPanel changesPanel = new ChangesPanel();
    private final JTabbedPane detailTabs = new JTabbedPane();
    private final JTabbedPane mainTabs = new JTabbedPane();
    private final DiagnosticsTableModel diagnosticsModel = new DiagnosticsTableModel();
    private final JTable diagnosticsTable = new JTable(diagnosticsModel);
    private final JTextField diagFilterField = new JTextField(16);
    private final JLabel messageLabel = new JLabel();
    private final JPanel introBanner = new JPanel(new BorderLayout(8, 0));

    private JButton clearButton;
    private JButton baselineButton;
    private JButton clearBaselineButton;
    private JButton removePageButton;
    private JButton copyTabButton;
    private JButton exportButton;
    private JButton refreshButton;
    private JButton probeAllButton;
    private final JLabel techEmptyLabel = new JLabel();
    private final JLabel techniqueEmptyLabel = new JLabel();

    private FingerprintReport selectedReport;
    private boolean updatingSelection;
    private boolean introDismissed;
    private boolean autoSelectPending = true;
    private Timer refreshTimer;
    private Timer messageTimer;
    private String lastDetailKey = "";
    private static File lastExportDir;

    public CrimsonFingerprintPanel(ExtensionCrimsonFingerprint extension) {
        this.extension = extension;
        setName(Constant.messages.getString("crimsonfingerprint.panel.title"));
        setIcon(ExtensionCrimsonFingerprint.getIcon());
        setLayout(new BorderLayout());

        configureTables();
        add(buildHeader(), BorderLayout.NORTH);
        add(buildTabs(), BorderLayout.CENTER);
        add(buildStatusBar(), BorderLayout.SOUTH);
        installKeyBindings();

        if (extension != null && extension.getStore() != null) {
            extension.getStore().addListener(storeListener);
        }
        if (extension != null && extension.getDiagnostics() != null) {
            extension.getDiagnostics().addListener(storeListener);
        }
        refresh();
    }

    private void configureTables() {
        pageTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        pageTable.setAutoCreateRowSorter(true);
        int[] pageWidths = {320, 150, 180, 200, 230, 135};
        for (int i = 0; i < pageWidths.length; i++) {
            pageTable.getColumnModel().getColumn(i).setPreferredWidth(pageWidths[i]);
        }
        pageTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting() || updatingSelection) {
                return;
            }
            int viewRow = pageTable.getSelectedRow();
            if (viewRow < 0) {
                return;
            }
            int modelRow = pageTable.convertRowIndexToModel(viewRow);
            selectedReport = pageModel.getRow(modelRow);
            updateDetails();
        });

        checkTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        checkTable.setAutoCreateRowSorter(true);
        checkTable.getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()) {
                                updateCheckDetail();
                            }
                        });
        int[] checkWidths = {80, 240, 360, 220};
        for (int i = 0; i < checkWidths.length; i++) {
            checkTable.getColumnModel().getColumn(i).setPreferredWidth(checkWidths[i]);
        }
        checkTable.setDefaultRenderer(
                Object.class,
                new DefaultTableCellRenderer() {
                    private static final long serialVersionUID = 1L;

                    {
                        // Page data must not render as HTML.
                        putClientProperty("html.disable", Boolean.TRUE);
                    }

                    @Override
                    public Component getTableCellRendererComponent(
                            JTable table,
                            Object value,
                            boolean isSelected,
                            boolean hasFocus,
                            int row,
                            int column) {
                        super.getTableCellRendererComponent(
                                table, value, isSelected, hasFocus, row, column);
                        if (column == 0) {
                            setForeground(
                                    severityColor(String.valueOf(value), table.getBackground()));
                            setFont(getFont().deriveFont(Font.BOLD));
                        } else {
                            setForeground(
                                    isSelected
                                            ? table.getSelectionForeground()
                                            : table.getForeground());
                            setFont(table.getFont());
                        }
                        String s = value == null ? "" : String.valueOf(value);
                        setToolTipText(s.length() > 32 ? PlainText.tooltip(s) : null);
                        return this;
                    }
                });

        techTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        techTable.setAutoCreateRowSorter(true);
        int[] techWidths = {150, 190, 150, 180, 260, 220, 130};
        for (int i = 0; i < techWidths.length; i++) {
            techTable.getColumnModel().getColumn(i).setPreferredWidth(techWidths[i]);
        }

        techniqueTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        techniqueTable.setAutoCreateRowSorter(true);
        int[] techniqueWidths = {150, 160, 120, 70, 280, 220, 130};
        for (int i = 0; i < techniqueWidths.length; i++) {
            techniqueTable.getColumnModel().getColumn(i).setPreferredWidth(techniqueWidths[i]);
        }

        for (JTextArea area :
                new JTextArea[] {summaryArea, envArea, rawArea, diffArea, checkDetailArea}) {
            area.setEditable(false);
            area.setLineWrap(true);
            area.setWrapStyleWord(true);
            area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            area.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        }
        installTooltipRenderer(pageTable);
        installTooltipRenderer(techTable);
        installTooltipRenderer(techniqueTable);
        installTooltipRenderer(diagnosticsTable);
        installPagePopupMenu();
        installCheckPopupMenu();
        installRowCopyPopupMenu(
                techTable,
                new String[] {
                    "crimsonfingerprint.panel.col.host",
                    "crimsonfingerprint.panel.col.technology",
                    "crimsonfingerprint.panel.col.category",
                    "crimsonfingerprint.panel.col.techniques",
                    "crimsonfingerprint.panel.col.evidence",
                    "crimsonfingerprint.panel.col.sources",
                    "crimsonfingerprint.panel.col.lastSeen"
                });
        installRowCopyPopupMenu(
                techniqueTable,
                new String[] {
                    "crimsonfingerprint.panel.col.host",
                    "crimsonfingerprint.panel.col.technique",
                    "crimsonfingerprint.panel.col.sources",
                    "crimsonfingerprint.panel.col.count",
                    "crimsonfingerprint.panel.col.evidence",
                    "crimsonfingerprint.panel.col.sourceUrl",
                    "crimsonfingerprint.panel.col.lastSeen"
                });
    }

    private static void installTooltipRenderer(JTable table) {
        table.setDefaultRenderer(
                Object.class,
                new DefaultTableCellRenderer() {
                    private static final long serialVersionUID = 1L;

                    {
                        // Page data must not render as HTML.
                        putClientProperty("html.disable", Boolean.TRUE);
                    }

                    @Override
                    public Component getTableCellRendererComponent(
                            JTable t,
                            Object value,
                            boolean isSelected,
                            boolean hasFocus,
                            int row,
                            int column) {
                        super.getTableCellRendererComponent(
                                t, value, isSelected, hasFocus, row, column);
                        String s = value == null ? "" : String.valueOf(value);
                        setToolTipText(s.length() > 32 ? PlainText.tooltip(s) : null);
                        return this;
                    }
                });
    }

    private static Color severityColor(String severity) {
        return severityColor(severity, Color.WHITE);
    }

    private static Color severityColor(String severity, Color background) {
        int lum =
                (background.getRed() * 299 + background.getGreen() * 587 + background.getBlue() * 114)
                        / 1000;
        boolean dark = lum < 128;
        String sev = severity == null ? "" : severity.toUpperCase(Locale.ROOT);
        return switch (sev) {
            case "HIGH" -> dark ? new Color(255, 110, 110) : COLOR_HIGH;
            case "MEDIUM" -> dark ? new Color(255, 190, 80) : COLOR_MEDIUM;
            case "LOW" -> dark ? new Color(120, 175, 255) : COLOR_LOW;
            default -> dark ? new Color(180, 180, 180) : COLOR_INFO;
        };
    }

    private JPanel buildHeader() {
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));

        clearButton = new JButton(Constant.messages.getString("crimsonfingerprint.panel.clear"));
        clearButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.clear.tooltip"));
        clearButton.addActionListener(e -> clearAllWithConfirm());
        toolbar.add(clearButton);

        exportButton = new JButton(Constant.messages.getString("crimsonfingerprint.panel.export"));
        exportButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.export.tooltip"));
        JPopupMenu exportMenu = new JPopupMenu();
        JMenuItem exportJsonItem =
                new JMenuItem(Constant.messages.getString("crimsonfingerprint.panel.export.json"));
        exportJsonItem.addActionListener(e -> exportReport(false));
        exportMenu.add(exportJsonItem);
        JMenuItem exportMarkdownItem =
                new JMenuItem(Constant.messages.getString("crimsonfingerprint.panel.export.md"));
        exportMarkdownItem.addActionListener(e -> exportReport(true));
        exportMenu.add(exportMarkdownItem);
        JMenuItem exportCsvItem =
                new JMenuItem(Constant.messages.getString("crimsonfingerprint.panel.export.csv"));
        exportCsvItem.addActionListener(e -> exportCsv());
        exportMenu.add(exportCsvItem);
        exportButton.addActionListener(
                e -> exportMenu.show(exportButton, 0, exportButton.getHeight()));
        toolbar.add(exportButton);

        refreshButton =
                new JButton(Constant.messages.getString("crimsonfingerprint.panel.refresh"));
        refreshButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.refresh.tooltip"));
        refreshButton.addActionListener(e -> refresh());
        toolbar.add(refreshButton);

        JButton optionsButton =
                new JButton(Constant.messages.getString("crimsonfingerprint.panel.options"));
        optionsButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.options.tooltip"));
        optionsButton.addActionListener(
                e -> {
                    if (extension != null) {
                        extension.openOptionsPanel();
                    }
                });
        toolbar.add(optionsButton);

        JButton helpButton = new JButton(Constant.messages.getString("crimsonfingerprint.panel.help"));
        helpButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.help.tooltip"));
        helpButton.addActionListener(e -> showHelp());
        toolbar.add(helpButton);

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(toolbar, BorderLayout.CENTER);
        return wrapper;
    }

    private JPanel buildStatusBar() {
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        bar.setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, new Color(128, 128, 128, 90)));
        bar.add(statusLabel);
        messageLabel.setBorder(BorderFactory.createEmptyBorder(0, 12, 0, 0));
        bar.add(messageLabel);
        return bar;
    }

    private JPanel buildIntroBanner() {
        introBanner.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createMatteBorder(0, 0, 1, 0, new Color(128, 128, 128, 90)),
                        BorderFactory.createEmptyBorder(6, 8, 6, 8)));
        // This text is fixed. ZAP shows HTML only in this label type.
        JLabel label =
                new ZapHtmlLabel(
                        "<html>"
                                + Constant.messages.getString("crimsonfingerprint.panel.intro")
                                + "</html>");
        introBanner.add(label, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        probeAllButton =
                new JButton(Constant.messages.getString("crimsonfingerprint.panel.probeAll"));
        probeAllButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.probeAll.tooltip"));
        probeAllButton.addActionListener(
                e -> {
                    if (extension != null && extension.getConfig() != null) {
                        var cfg = extension.getConfig();
                        cfg.setProbeScopeMode(ScopeMode.ALL);
                        cfg.save();
                        if (extension.getOptionsParam() != null) {
                            extension.getOptionsParam().syncFromConfig();
                        }
                        extension.onConfigChanged();
                        showMessage(
                                Constant.messages.getString(
                                        "crimsonfingerprint.panel.message.scopeAll"));
                        refresh();
                    }
                });
        buttons.add(probeAllButton);
        JButton optionsButton =
                new JButton(Constant.messages.getString("crimsonfingerprint.panel.options"));
        optionsButton.addActionListener(
                e -> {
                    if (extension != null) {
                        extension.openOptionsPanel();
                    }
                });
        JButton dismissButton =
                new JButton(Constant.messages.getString("crimsonfingerprint.panel.intro.dismiss"));
        dismissButton.addActionListener(
                e -> {
                    introDismissed = true;
                    introBanner.setVisible(false);
                });
        buttons.add(optionsButton);
        buttons.add(dismissButton);
        introBanner.add(buttons, BorderLayout.EAST);
        return introBanner;
    }

    private JTabbedPane buildTabs() {
        mainTabs.addTab(Constant.messages.getString("crimsonfingerprint.panel.tab.pages"), buildPagesTab());
        mainTabs.setToolTipTextAt(
                0, Constant.messages.getString("crimsonfingerprint.panel.tab.pages.tooltip"));
        mainTabs.addTab(
                Constant.messages.getString("crimsonfingerprint.panel.tab.technologies"), buildTechTab());
        mainTabs.setToolTipTextAt(
                1, Constant.messages.getString("crimsonfingerprint.panel.tab.technologies.tooltip"));
        mainTabs.addTab(
                Constant.messages.getString("crimsonfingerprint.panel.tab.techniques"), buildTechniqueTab());
        mainTabs.setToolTipTextAt(
                2, Constant.messages.getString("crimsonfingerprint.panel.tab.techniques.tooltip"));
        mainTabs.addTab(
                Constant.messages.getString("crimsonfingerprint.panel.tab.diagnostics"),
                buildDiagnosticsTab());
        mainTabs.setToolTipTextAt(
                3, Constant.messages.getString("crimsonfingerprint.panel.tab.diagnostics.tooltip"));
        return mainTabs;
    }

    private JPanel buildPagesTab() {
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        split.setTopComponent(new JScrollPane(pageTable));
        split.setBottomComponent(buildDetailPanel());
        split.setResizeWeight(0.35);
        split.setDividerLocation(190);

        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        filterBar.add(new JLabel(Constant.messages.getString("crimsonfingerprint.panel.filter")));
        pageFilterField.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.filter.tooltip"));
        filterBar.add(pageFilterField);
        pageFilterField.addKeyListener(
                new KeyAdapter() {
                    @Override
                    public void keyReleased(KeyEvent e) {
                        pageModel.setFilter(pageFilterField.getText());
                    }
                });

        JPanel north = new JPanel(new BorderLayout());
        north.add(buildIntroBanner(), BorderLayout.NORTH);
        north.add(filterBar, BorderLayout.SOUTH);
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(north, BorderLayout.NORTH);
        panel.add(split, BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildDetailPanel() {
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        baselineButton = new JButton(Constant.messages.getString("crimsonfingerprint.panel.setBaseline"));
        baselineButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.setBaseline.tooltip"));
        baselineButton.addActionListener(
                e -> {
                    FingerprintReport r = selectedReport;
                    if (r != null && extension != null && extension.getStore() != null) {
                        extension
                                .getStore()
                                .updatePage(r.getPageUrl(), x -> x.setBaseline(x.snapshot()));
                        lastDetailKey = "";
                        showMessage(
                                Constant.messages.getString(
                                        "crimsonfingerprint.panel.message.baselineSaved",
                                        r.getPageUrl()));
                        refresh();
                    }
                });
        actions.add(baselineButton);

        clearBaselineButton =
                new JButton(Constant.messages.getString("crimsonfingerprint.panel.clearBaseline"));
        clearBaselineButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.clearBaseline.tooltip"));
        clearBaselineButton.addActionListener(
                e -> {
                    FingerprintReport r = selectedReport;
                    if (r != null && extension != null && extension.getStore() != null) {
                        extension
                                .getStore()
                                .updatePage(r.getPageUrl(), FingerprintReport::clearBaseline);
                        lastDetailKey = "";
                        showMessage(
                                Constant.messages.getString(
                                        "crimsonfingerprint.panel.message.baselineCleared"));
                        refresh();
                    }
                });
        actions.add(clearBaselineButton);

        removePageButton =
                new JButton(Constant.messages.getString("crimsonfingerprint.panel.removePage"));
        removePageButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.removePage.tooltip"));
        removePageButton.addActionListener(e -> removeSelectedPageWithConfirm());
        actions.add(removePageButton);

        copyTabButton = new JButton(Constant.messages.getString("crimsonfingerprint.panel.copyTab"));
        copyTabButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.copyTab.tooltip"));
        copyTabButton.addActionListener(e -> copyCurrentDetailTab());
        actions.add(copyTabButton);

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(actions, BorderLayout.NORTH);
        wrapper.add(buildDetailTabs(), BorderLayout.CENTER);
        return wrapper;
    }

    private JTabbedPane buildDetailTabs() {
        detailTabs.addTab(
                Constant.messages.getString("crimsonfingerprint.panel.detail.summary"),
                new JScrollPane(summaryArea));
        JSplitPane checksSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        checksSplit.setTopComponent(new JScrollPane(checkTable));
        checksSplit.setBottomComponent(new JScrollPane(checkDetailArea));
        checksSplit.setResizeWeight(0.55);
        checksSplit.setDividerLocation(150);
        detailTabs.addTab(
                Constant.messages.getString("crimsonfingerprint.panel.detail.checks"), checksSplit);
        detailTabs.addTab(
                Constant.messages.getString("crimsonfingerprint.panel.detail.changes"), changesPanel);
        detailTabs.addTab(
                Constant.messages.getString("crimsonfingerprint.panel.detail.diff"),
                new JScrollPane(diffArea));
        detailTabs.addTab(
                Constant.messages.getString("crimsonfingerprint.panel.detail.environment"),
                new JScrollPane(envArea));
        detailTabs.addTab(
                Constant.messages.getString("crimsonfingerprint.panel.detail.raw"),
                new JScrollPane(rawArea));
        return detailTabs;
    }

    private JPanel buildTechTab() {
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        toolbar.add(new JLabel(Constant.messages.getString("crimsonfingerprint.panel.filter")));
        techFilterField.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.filter.tooltip"));
        toolbar.add(techFilterField);
        techFilterField.addKeyListener(
                new KeyAdapter() {
                    @Override
                    public void keyReleased(KeyEvent e) {
                        techModel.setFilter(techFilterField.getText());
                    }
                });

        techEmptyLabel.setText(
                Constant.messages.getString("crimsonfingerprint.panel.empty.technologies"));
        techEmptyLabel.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(toolbar, BorderLayout.NORTH);
        panel.add(new JScrollPane(techTable), BorderLayout.CENTER);
        panel.add(techEmptyLabel, BorderLayout.SOUTH);
        return panel;
    }

    private JPanel buildTechniqueTab() {
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        toolbar.add(new JLabel(Constant.messages.getString("crimsonfingerprint.panel.filter")));
        techniqueFilterField.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.filter.tooltip"));
        toolbar.add(techniqueFilterField);
        techniqueFilterField.addKeyListener(
                new KeyAdapter() {
                    @Override
                    public void keyReleased(KeyEvent e) {
                        techniqueModel.setFilter(techniqueFilterField.getText());
                    }
                });

        techniqueEmptyLabel.setText(
                Constant.messages.getString("crimsonfingerprint.panel.empty.techniques"));
        techniqueEmptyLabel.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(toolbar, BorderLayout.NORTH);
        panel.add(new JScrollPane(techniqueTable), BorderLayout.CENTER);
        panel.add(techniqueEmptyLabel, BorderLayout.SOUTH);
        return panel;
    }

    private JPanel buildDiagnosticsTab() {
        diagnosticsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        diagnosticsTable.setAutoCreateRowSorter(true);
        int[] widths = {140, 170, 320, 360};
        for (int i = 0; i < widths.length; i++) {
            diagnosticsTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        toolbar.add(new JLabel(Constant.messages.getString("crimsonfingerprint.panel.filter")));
        diagFilterField.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.filter.tooltip"));
        diagFilterField.addKeyListener(
                new KeyAdapter() {
                    @Override
                    public void keyReleased(KeyEvent e) {
                        diagnosticsModel.setFilter(diagFilterField.getText());
                    }
                });
        toolbar.add(diagFilterField);
        JButton clearDiag =
                new JButton(Constant.messages.getString("crimsonfingerprint.panel.diagnostics.clear"));
        clearDiag.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.panel.diagnostics.clear.tooltip"));
        clearDiag.addActionListener(
                e -> {
                    if (extension != null && extension.getDiagnostics() != null) {
                        extension.getDiagnostics().clear();
                    }
                });
        toolbar.add(clearDiag);
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(toolbar, BorderLayout.NORTH);
        panel.add(new JScrollPane(diagnosticsTable), BorderLayout.CENTER);
        return panel;
    }

    private void installKeyBindings() {
        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_F, KeyEvent.CTRL_DOWN_MASK), "cf-focus-filter");
        getActionMap()
                .put(
                        "cf-focus-filter",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                activeFilterField().requestFocusInWindow();
                            }
                        });
        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "cf-clear-filter");
        getActionMap()
                .put(
                        "cf-clear-filter",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                JTextField f = activeFilterField();
                                if (f.getText() != null && !f.getText().isEmpty()) {
                                    f.setText("");
                                    applyActiveFilter();
                                }
                            }
                        });
        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_F5, 0), "cf-refresh");
        getActionMap()
                .put(
                        "cf-refresh",
                        new AbstractAction() {
                            private static final long serialVersionUID = 1L;

                            @Override
                            public void actionPerformed(ActionEvent e) {
                                refresh();
                            }
                        });
    }

    private JTextField activeFilterField() {
        return switch (mainTabs.getSelectedIndex()) {
            case 1 -> techFilterField;
            case 2 -> techniqueFilterField;
            case 3 -> diagFilterField;
            default -> pageFilterField;
        };
    }

    private void applyActiveFilter() {
        switch (mainTabs.getSelectedIndex()) {
            case 1 -> techModel.setFilter(techFilterField.getText());
            case 2 -> techniqueModel.setFilter(techniqueFilterField.getText());
            case 3 -> diagnosticsModel.setFilter(diagFilterField.getText());
            default -> pageModel.setFilter(pageFilterField.getText());
        }
    }

    private void showHelp() {
        try {
            ExtensionHelp.showHelp("crimsonfingerprint.introduction");
        } catch (RuntimeException e) {
            showMessage(Constant.messages.getString("crimsonfingerprint.panel.help.unavailable"));
        }
    }

    private void showMessage(String text) {
        messageLabel.setText(text == null ? "" : text);
        if (messageTimer == null) {
            messageTimer = new Timer(4000, e -> messageLabel.setText(""));
            messageTimer.setRepeats(false);
        }
        messageTimer.restart();
    }

    private void copyToClipboard(String text, String messageKey) {
        try {
            Toolkit.getDefaultToolkit()
                    .getSystemClipboard()
                    .setContents(new StringSelection(text == null ? "" : text), null);
            showMessage(Constant.messages.getString(messageKey));
        } catch (RuntimeException e) {
            showMessage(e.getMessage());
        }
    }

    private void clearAllWithConfirm() {
        if (extension == null || extension.getStore() == null) {
            return;
        }
        boolean hasData =
                extension.getStore().pageCount() > 0
                        || extension.getStore().hostCount() > 0
                        || (extension.getDiagnostics() != null
                                && !extension.getDiagnostics().snapshot().isEmpty());
        if (hasData
                && JOptionPane.showConfirmDialog(
                                this,
                                Constant.messages.getString("crimsonfingerprint.panel.clear.confirm"),
                                Constant.messages.getString("crimsonfingerprint.panel.title"),
                                JOptionPane.YES_NO_OPTION)
                        != JOptionPane.YES_OPTION) {
            return;
        }
        extension.getStore().clear();
        if (extension.getAlertHelper() != null) {
            extension.getAlertHelper().clearDedup();
        }
        if (extension.getTokenStore() != null) {
            extension.getTokenStore().clear();
        }
        selectedReport = null;
        lastDetailKey = "";
        autoSelectPending = true;
        checkTable.clearSelection();
        showMessage(Constant.messages.getString("crimsonfingerprint.panel.message.cleared"));
        refresh();
    }

    private void removeSelectedPageWithConfirm() {
        FingerprintReport r = selectedReport;
        if (r == null || extension == null || extension.getStore() == null) {
            return;
        }
        if (JOptionPane.showConfirmDialog(
                        this,
                        Constant.messages.getString(
                                "crimsonfingerprint.panel.removePage.confirm", r.getPageUrl()),
                        Constant.messages.getString("crimsonfingerprint.panel.title"),
                        JOptionPane.YES_NO_OPTION)
                != JOptionPane.YES_OPTION) {
            return;
        }
        extension.getStore().removePage(r.getPageUrl());
        selectedReport = null;
        lastDetailKey = "";
        showMessage(Constant.messages.getString("crimsonfingerprint.panel.message.pageRemoved"));
        refresh();
    }

    private void copyCurrentDetailTab() {
        if (selectedReport == null) {
            return;
        }
        int tab = detailTabs.getSelectedIndex();
        String text;
        switch (tab) {
            case 1 -> {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < checkModel.getRowCount(); i++) {
                    sb.append(checkModel.getValueAt(i, 0))
                            .append("	")
                            .append(checkModel.getValueAt(i, 1))
                            .append("	")
                            .append(checkModel.getValueAt(i, 2))
                            .append("	")
                            .append(checkModel.getValueAt(i, 3))
                            .append("\n");
                }
                text = sb.toString();
            }
            case 2 -> text = changesPanel.buildText();
            case 3 -> text = diffArea.getText();
            case 4 -> text = envArea.getText();
            case 5 -> text = rawArea.getText();
            default -> text = summaryArea.getText();
        }
        copyToClipboard(text, "crimsonfingerprint.panel.message.copied");
    }

    private void installPagePopupMenu() {
        JPopupMenu popup = new JPopupMenu();
        JMenuItem copyUrl = new JMenuItem(Constant.messages.getString("crimsonfingerprint.panel.menu.copyUrl"));
        copyUrl.addActionListener(
                e -> {
                    FingerprintReport r = selectedReport;
                    if (r != null) {
                        copyToClipboard(r.getPageUrl(), "crimsonfingerprint.panel.message.copied");
                    }
                });
        popup.add(copyUrl);
        JMenuItem copySummary =
                new JMenuItem(Constant.messages.getString("crimsonfingerprint.panel.menu.copySummary"));
        copySummary.addActionListener(
                e -> {
                    if (selectedReport != null) {
                        copyToClipboard(
                                summaryArea.getText(), "crimsonfingerprint.panel.message.copied");
                    }
                });
        popup.add(copySummary);
        popup.addSeparator();
        JMenuItem setBaseline =
                new JMenuItem(Constant.messages.getString("crimsonfingerprint.panel.setBaseline"));
        setBaseline.addActionListener(
                e -> {
                    if (baselineButton != null && baselineButton.isEnabled()) {
                        baselineButton.doClick();
                    }
                });
        popup.add(setBaseline);
        JMenuItem remove =
                new JMenuItem(Constant.messages.getString("crimsonfingerprint.panel.removePage"));
        remove.addActionListener(e -> removeSelectedPageWithConfirm());
        popup.add(remove);
        pageTable.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mousePressed(MouseEvent e) {
                        maybePopup(e);
                    }

                    @Override
                    public void mouseReleased(MouseEvent e) {
                        maybePopup(e);
                    }

                    private void maybePopup(MouseEvent e) {
                        if (!e.isPopupTrigger()) {
                            return;
                        }
                        int viewRow = pageTable.rowAtPoint(e.getPoint());
                        if (viewRow >= 0) {
                            pageTable.setRowSelectionInterval(viewRow, viewRow);
                        }
                        popup.show(pageTable, e.getX(), e.getY());
                    }
                });
    }

    private void installCheckPopupMenu() {
        JPopupMenu popup = new JPopupMenu();
        JMenuItem copyRow =
                new JMenuItem(Constant.messages.getString("crimsonfingerprint.panel.menu.copyCheck"));
        copyRow.addActionListener(
                e -> {
                    int viewRow = checkTable.getSelectedRow();
                    if (viewRow >= 0) {
                        int row = checkTable.convertRowIndexToModel(viewRow);
                        String text =
                                checkModel.getValueAt(row, 0)
                                        + "	"
                                        + checkModel.getValueAt(row, 1)
                                        + "	"
                                        + checkModel.getValueAt(row, 2)
                                        + "	"
                                        + checkModel.getValueAt(row, 3);
                        copyToClipboard(text, "crimsonfingerprint.panel.message.copied");
                    }
                });
        popup.add(copyRow);
        checkTable.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mousePressed(MouseEvent e) {
                        maybePopup(e);
                    }

                    @Override
                    public void mouseReleased(MouseEvent e) {
                        maybePopup(e);
                    }

                    private void maybePopup(MouseEvent e) {
                        if (!e.isPopupTrigger()) {
                            return;
                        }
                        int viewRow = checkTable.rowAtPoint(e.getPoint());
                        if (viewRow >= 0) {
                            checkTable.setRowSelectionInterval(viewRow, viewRow);
                        }
                        popup.show(checkTable, e.getX(), e.getY());
                    }
                });
    }

    private void installRowCopyPopupMenu(JTable table, String[] colKeys) {
        JPopupMenu popup = new JPopupMenu();
        JMenuItem copyRow =
                new JMenuItem(Constant.messages.getString("crimsonfingerprint.panel.menu.copyRow"));
        copyRow.addActionListener(
                e -> {
                    int viewRow = table.getSelectedRow();
                    if (viewRow >= 0) {
                        int row = table.convertRowIndexToModel(viewRow);
                        StringBuilder sb = new StringBuilder();
                        for (int c = 0; c < table.getModel().getColumnCount(); c++) {
                            if (c > 0) {
                                sb.append("	");
                            }
                            sb.append(table.getModel().getValueAt(row, c));
                        }
                        copyToClipboard(sb.toString(), "crimsonfingerprint.panel.message.copied");
                    }
                });
        popup.add(copyRow);
        table.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mousePressed(MouseEvent e) {
                        maybePopup(e);
                    }

                    @Override
                    public void mouseReleased(MouseEvent e) {
                        maybePopup(e);
                    }

                    private void maybePopup(MouseEvent e) {
                        if (!e.isPopupTrigger()) {
                            return;
                        }
                        int viewRow = table.rowAtPoint(e.getPoint());
                        if (viewRow >= 0) {
                            table.setRowSelectionInterval(viewRow, viewRow);
                        }
                        popup.show(table, e.getX(), e.getY());
                    }
                });
    }

    private void updateCheckDetail() {
        int viewRow = checkTable.getSelectedRow();
        if (viewRow < 0) {
            checkDetailArea.setText(
                    Constant.messages.getString("crimsonfingerprint.panel.detail.check.hint"));
            checkDetailArea.setCaretPosition(0);
            return;
        }
        int row = checkTable.convertRowIndexToModel(viewRow);
        CheckFinding finding = checkModel.getRow(row);
        if (finding == null) {
            checkDetailArea.setText(String.valueOf(checkModel.getValueAt(row, 2)));
            checkDetailArea.setCaretPosition(0);
            return;
        }
        String checkId = finding.getId();
        FingerprintCatalog catalog = extension == null ? null : extension.getCatalog();
        FingerprintCatalog.CheckDef def =
                catalog == null ? null : catalog.check(checkId).orElse(null);
        StringBuilder sb = new StringBuilder();
        sb.append(finding.getName())
                .append(" [")
                .append(checkId)
                .append("]  (")
                .append(finding.getSeverity().name())
                .append(")\n\n");
        if (def != null && def.getDescription() != null && !def.getDescription().isEmpty()) {
            sb.append(def.getDescription()).append("\n\n");
        }
        sb.append("Detail: ").append(finding.getDetail()).append("\n");
        if (finding.getEvidence() != null && !finding.getEvidence().isEmpty()) {
            sb.append("Evidence: ").append(finding.getEvidence()).append("\n");
        }
        if (def != null && def.getSolution() != null && !def.getSolution().isEmpty()) {
            sb.append("\nSolution: ").append(def.getSolution()).append("\n");
        }
        if (def != null && !def.getReferences().isEmpty()) {
            sb.append("\nReferences:\n");
            for (String ref : def.getReferences()) {
                sb.append("  ").append(ref).append("\n");
            }
        }
        checkDetailArea.setText(sb.toString());
        checkDetailArea.setCaretPosition(0);
    }

    /** Coalesces rapid store notifications into one EDT refresh. */
    private void scheduleRefresh() {
        if (refreshTimer == null) {
            refreshTimer =
                    new Timer(
                            200,
                            e -> {
                                refreshTimer.stop();
                                refresh();
                            });
            refreshTimer.setRepeats(false);
        }
        if (!SwingUtilities.isEventDispatchThread()) {
            SwingUtilities.invokeLater(
                    () -> {
                        refreshTimer.restart();
                    });
        } else {
            refreshTimer.restart();
        }
    }

    /** Refreshes all tables from the store on the EDT. */
    public void refresh() {
        Runnable doRefresh =
                () -> {
                    if (extension == null || extension.getStore() == null) {
                        return;
                    }
                    FingerprintCatalog catalog = extension.getCatalog();
                    List<FingerprintReport> pages = extension.getStore().allPages();
                    String prevUrl = selectedReport == null ? null : selectedReport.getPageUrl();
                    pageModel.setReports(pages, catalog);
                    techModel.setHosts(extension.getStore().allHosts(), catalog);
                    techniqueModel.setHosts(extension.getStore().allHosts());
                    diagnosticsModel.setEntries(
                            extension.getDiagnostics() == null
                                    ? List.of()
                                    : extension.getDiagnostics().snapshot());
                    if (prevUrl != null) {
                        selectedReport = extension.getStore().getPage(prevUrl);
                    }
                    if (autoSelectPending && selectedReport == null && pageTable.getRowCount() > 0) {
                        autoSelectPending = false;
                        updatingSelection = true;
                        try {
                            pageTable.getSelectionModel().setSelectionInterval(0, 0);
                            selectedReport = pageModel.getRow(0);
                        } finally {
                            updatingSelection = false;
                        }
                    }
                    restoringSelection(pages);
                    updateDetails();
                    updateActionState();
                    introBanner.setVisible(!introDismissed && pages.isEmpty());
                    if (probeAllButton != null) {
                        probeAllButton.setVisible(
                                extension.getConfig() != null
                                        && extension.getConfig().getProbeScopeMode()
                                                == ScopeMode.IN_SCOPE);
                    }
                    techEmptyLabel.setVisible(techModel.getRowCount() == 0);
                    techniqueEmptyLabel.setVisible(techniqueModel.getRowCount() == 0);
                    int pagesCount = pages.size();
                    int hostCount = extension.getStore().hostCount();
                    var cfg = extension.getConfig();
                    String probeState =
                            cfg != null && cfg.isProbeEnabled()
                                    ? Constant.messages.getString("crimsonfingerprint.panel.on")
                                    : Constant.messages.getString("crimsonfingerprint.panel.off");
                    long lastReport = extension.getLastReportAt();
                    String scopeLabel =
                            cfg == null
                                    ? ""
                                    : Constant.messages.getString(
                                            "crimsonfingerprint.enum.short.scope."
                                                    + cfg.getProbeScopeMode()
                                                            .name()
                                                            .toLowerCase(Locale.ROOT));
                    String cspLabel =
                            cfg == null
                                    ? ""
                                    : Constant.messages.getString(
                                            "crimsonfingerprint.enum.short.csp."
                                                    + cfg.getCspMode()
                                                            .name()
                                                            .toLowerCase(Locale.ROOT));
                    statusLabel.setText(
                            Constant.messages.getString(
                                    "crimsonfingerprint.panel.status",
                                    String.valueOf(pagesCount),
                                    String.valueOf(hostCount),
                                    probeState)
                                    + (cfg == null || !cfg.isProbeEnabled()
                                            ? ""
                                            : " (" + scopeLabel + ", " + cspLabel + ")")
                                    + (lastReport > 0
                                            ? "   "
                                                    + Constant.messages.getString(
                                                            "crimsonfingerprint.panel.lastReport",
                                                            fmt(lastReport))
                                            : ""));
                };
        if (SwingUtilities.isEventDispatchThread()) {
            doRefresh.run();
        } else {
            SwingUtilities.invokeLater(doRefresh);
        }
    }

    private void restoringSelection(List<FingerprintReport> pages) {
        if (selectedReport == null) {
            return;
        }
        updatingSelection = true;
        try {
            for (int viewRow = 0; viewRow < pageTable.getRowCount(); viewRow++) {
                int modelRow = pageTable.convertRowIndexToModel(viewRow);
                FingerprintReport r = pageModel.getRow(modelRow);
                if (r != null && r.getPageUrl().equals(selectedReport.getPageUrl())) {
                    pageTable.getSelectionModel().setSelectionInterval(viewRow, viewRow);
                    return;
                }
            }
        } finally {
            updatingSelection = false;
        }
    }

    private void updateDetails() {
        FingerprintReport report = selectedReport;
        if (report == null) {
            if (!lastDetailKey.equals("empty")) {
                lastDetailKey = "empty";
                boolean hasPages =
                        extension != null
                                && extension.getStore() != null
                                && extension.getStore().pageCount() > 0;
                summaryArea.setText(
                        Constant.messages.getString(
                                hasPages
                                        ? "crimsonfingerprint.panel.detail.select"
                                        : "crimsonfingerprint.panel.detail.empty"));
                checkModel.setChecks(List.of());
                changesPanel.clear();
                envArea.setText("");
                rawArea.setText("");
                diffArea.setText("");
                checkDetailArea.setText(
                        Constant.messages.getString("crimsonfingerprint.panel.detail.check.hint"));
                updateDetailTabTitles(null);
            }
            updateActionState();
            return;
        }
        String key =
                report.getPageUrl()
                        + "|"
                        + report.getLastSeen()
                        + "|"
                        + report.getReportCount()
                        + "|"
                        + report.getChecks().size()
                        + "|"
                        + report.hasBaseline()
                        + "|"
                        + report.getHistory().size();
        if (key.equals(lastDetailKey)) {
            return;
        }
        lastDetailKey = key;
        FingerprintCatalog catalog = extension == null ? null : extension.getCatalog();
        if (report.hasBaseline()) {
            JSONObject d = report.diff();
            if (d.optBoolean("hasChanges", false) && report.getReportCount() > 1) {
                showMessage(
                        Constant.messages.getString(
                                "crimsonfingerprint.panel.message.diffChanged",
                                report.getPageUrl()));
            }
        }
        summaryArea.setText(buildSummary(report, catalog));
        checkModel.setChecks(report.getChecksSorted());
        checkTable.clearSelection();
        updateCheckDetail();
        changesPanel.setArtifacts(report.getArtifacts());
        envArea.setText(pretty(report.getEnvironment()));
        envArea.setCaretPosition(0);
        rawArea.setText(pretty(report.toJson()));
        rawArea.setCaretPosition(0);
        diffArea.setText(buildDiff(report));
        diffArea.setCaretPosition(0);
        summaryArea.setCaretPosition(0);
        updateDetailTabTitles(report);
        updateActionState();
    }

    private void updateDetailTabTitles(FingerprintReport report) {
        if (detailTabs.getTabCount() < 6) {
            return;
        }
        String checksTitle = Constant.messages.getString("crimsonfingerprint.panel.detail.checks");
        String changesTitle = Constant.messages.getString("crimsonfingerprint.panel.detail.changes");
        String diffTitle = Constant.messages.getString("crimsonfingerprint.panel.detail.diff");
        if (report == null) {
            detailTabs.setTitleAt(0, Constant.messages.getString("crimsonfingerprint.panel.detail.summary"));
            detailTabs.setTitleAt(1, checksTitle);
            detailTabs.setTitleAt(2, changesTitle);
            detailTabs.setTitleAt(3, diffTitle);
            return;
        }
        detailTabs.setTitleAt(1, checksTitle + " (" + report.getChecks().size() + ")");
        int changeCount =
                report.countArtifactList("cookiesSet")
                        + report.countArtifactList("storageSet")
                        + report.countArtifactList("dom")
                        + report.countArtifactList("requests");
        detailTabs.setTitleAt(
                2, changeCount > 0 ? changesTitle + " (" + changeCount + ")" : changesTitle);
        if (report.hasBaseline()) {
            JSONObject diff = report.diff();
            detailTabs.setTitleAt(3, diff.optBoolean("hasChanges", false) ? diffTitle + " *" : diffTitle);
        } else {
            detailTabs.setTitleAt(3, diffTitle);
        }
    }

    private void updateActionState() {
        boolean hasSelection = selectedReport != null;
        if (baselineButton != null) {
            baselineButton.setEnabled(hasSelection);
            if (hasSelection && selectedReport.hasBaseline()) {
                baselineButton.setText(
                        Constant.messages.getString("crimsonfingerprint.panel.updateBaseline"));
            } else {
                baselineButton.setText(
                        Constant.messages.getString("crimsonfingerprint.panel.setBaseline"));
            }
        }
        if (clearBaselineButton != null) {
            clearBaselineButton.setEnabled(hasSelection && selectedReport.hasBaseline());
        }
        if (removePageButton != null) {
            removePageButton.setEnabled(hasSelection);
        }
        if (copyTabButton != null) {
            copyTabButton.setEnabled(hasSelection);
        }
        if (extension != null && extension.getStore() != null) {
            boolean hasData =
                    extension.getStore().pageCount() > 0 || extension.getStore().hostCount() > 0;
            if (exportButton != null) {
                exportButton.setEnabled(hasData);
            }
            if (clearButton != null) {
                clearButton.setEnabled(hasData);
            }
        }
    }

    private static String buildDiff(FingerprintReport report) {
        if (!report.hasBaseline()) {
            return Constant.messages.getString("crimsonfingerprint.panel.detail.diff.none");
        }
        JSONObject diff = report.diff();
        StringBuilder sb = new StringBuilder();
        sb.append("Baseline timestamp: ").append(fmt(diff.optLong("baselineTimestamp", 0))).append("\n");
        sb.append("Current timestamp: ").append(fmt(diff.optLong("currentTimestamp", 0))).append("\n");
        sb.append("Changes detected: ").append(diff.optBoolean("hasChanges", false)).append("\n\n");
        appendDiffSection(sb, "Checks added", diff.optJSONArray("addedChecks"));
        appendDiffSection(sb, "Checks removed", diff.optJSONArray("removedChecks"));
        JSONArray changed = diff.optJSONArray("changedChecks");
        sb.append("Checks changed: ").append(changed == null ? 0 : changed.length()).append("\n");
        if (changed != null) {
            for (int i = 0; i < changed.length(); i++) {
                JSONObject c = changed.optJSONObject(i);
                if (c != null) {
                    sb.append("  - ").append(c.optString("id", "")).append("\n");
                }
            }
        }
        appendDiffSection(sb, "Techniques added", diff.optJSONArray("addedTechniques"));
        appendDiffSection(sb, "Techniques removed", diff.optJSONArray("removedTechniques"));
        appendDiffSection(sb, "Requests added", diff.optJSONArray("addedRequests"));
        appendDiffSection(sb, "Requests removed", diff.optJSONArray("removedRequests"));
        appendDiffSection(sb, "Cookies added", diff.optJSONArray("addedCookies"));
        appendDiffSection(sb, "Cookies removed", diff.optJSONArray("removedCookies"));
        appendDiffSection(sb, "Storage keys added", diff.optJSONArray("addedStorage"));
        appendDiffSection(sb, "Storage keys removed", diff.optJSONArray("removedStorage"));
        JSONObject env = diff.optJSONObject("environmentChanges");
        sb.append("Environment changes: ").append(env == null ? 0 : env.length()).append("\n");
        if (env != null) {
            for (String k : env.keySet()) {
                JSONObject ch = env.optJSONObject(k);
                if (ch != null) {
                    sb.append("  - ")
                            .append(k)
                            .append(": ")
                            .append(ch.opt("baseline"))
                            .append(" -> ")
                            .append(ch.opt("current"))
                            .append("\n");
                }
            }
        }
        return sb.toString();
    }

    private static void appendDiffSection(StringBuilder sb, String label, JSONArray arr) {
        sb.append(label).append(": ").append(arr == null ? 0 : arr.length()).append("\n");
        if (arr != null) {
            for (int i = 0; i < arr.length() && i < 40; i++) {
                Object v = arr.opt(i);
                if (v instanceof JSONObject) {
                    sb.append("  - ").append(((JSONObject) v).optString("id", v.toString())).append("\n");
                } else {
                    sb.append("  - ").append(v).append("\n");
                }
            }
        }
    }

    private static String buildSummary(FingerprintReport report, FingerprintCatalog catalog) {
        StringBuilder sb = new StringBuilder();
        sb.append(report.getPageUrl()).append("\n");
        sb.append("Host: ").append(report.getHost()).append("\n");
        sb.append("First seen: ").append(fmt(report.getFirstSeen())).append("\n");
        sb.append("Last seen: ").append(fmt(report.getLastSeen())).append("\n");
        sb.append("Reports merged: ").append(report.getReportCount()).append("\n");
        sb.append("History snapshots: ").append(report.getHistory().size()).append("\n");
        sb.append("Baseline set: ").append(report.hasBaseline() ? "yes" : "no").append("\n");
        JSONObject env = report.getEnvironment();
        sb.append("User-Agent: ").append(env.optString("userAgent", "")).append("\n");
        sb.append("Platform: ")
                .append(env.optString("platform", ""))
                .append(" (claimed: ")
                .append(env.optString("claimedPlatform", ""))
                .append(")\n");
        sb.append("\nFingerprinting APIs executed at runtime:\n");
        JSONArray techniques = report.getTechniques();
        if (techniques.length() == 0) {
            sb.append("  none observed\n");
        }
        for (int i = 0; i < techniques.length(); i++) {
            JSONObject t = techniques.optJSONObject(i);
            if (t == null) {
                continue;
            }
            String id = t.optString("id", "");
            String name = catalog == null ? id : catalog.technique(id).map(x -> x.getName()).orElse(id);
            sb.append("  - ")
                    .append(name)
                    .append(" [")
                    .append(id)
                    .append("] calls=")
                    .append(t.optInt("count", 1))
                    .append("\n");
            JSONArray apis = t.optJSONArray("apis");
            if (apis != null) {
                for (int j = 0; j < apis.length() && j < 12; j++) {
                    JSONObject api = apis.optJSONObject(j);
                    if (api != null) {
                        sb.append("      ")
                                .append(api.optString("api", ""))
                                .append(" x")
                                .append(api.optInt("count", 0));
                        JSONArray sources = api.optJSONArray("sources");
                        if (sources != null && sources.length() > 0) {
                            sb.append("  @ ").append(sources.optString(0, ""));
                        }
                        sb.append("\n");
                    }
                }
            }
        }
        sb.append("\nIntegrity / consistency findings: ")
                .append(report.getChecks().size())
                .append(" (worst: ")
                .append(report.getWorstSeverity().name())
                .append(")\n");
        for (CheckFinding c : report.getChecksSorted()) {
            sb.append("  [")
                    .append(c.getSeverity().name())
                    .append("] ")
                    .append(c.getName())
                    .append(" - ")
                    .append(c.getDetail())
                    .append("\n");
        }
        JSONObject artifacts = report.getArtifacts();
        sb.append("\nObserved changes: cookies set=")
                .append(count(artifacts.optJSONArray("cookiesSet")))
                .append(", storage keys=")
                .append(count(artifacts.optJSONArray("storageSet")))
                .append(", DOM nodes added=")
                .append(count(artifacts.optJSONArray("dom")))
                .append(", requests=")
                .append(count(artifacts.optJSONArray("requests")))
                .append("\n");
        return sb.toString();
    }

    private static int count(JSONArray arr) {
        return arr == null ? 0 : arr.length();
    }

    private static String pretty(JSONObject o) {
        try {
            return o == null ? "" : o.toString(2);
        } catch (RuntimeException e) {
            return o == null ? "" : o.toString();
        }
    }

    private static String fmt(long ts) {
        return ts <= 0 ? "-" : TIME_FMT.format(Instant.ofEpochMilli(ts));
    }

    private void exportReport(boolean markdown) {
        if (extension == null) {
            return;
        }
        JFileChooser chooser = new JFileChooser();
        if (lastExportDir != null && lastExportDir.isDirectory()) {
            chooser.setCurrentDirectory(lastExportDir);
        }
        chooser.setDialogTitle(
                Constant.messages.getString(
                        markdown
                                ? "crimsonfingerprint.panel.export.md"
                                : "crimsonfingerprint.panel.export.json"));
        chooser.setSelectedFile(
                new File(
                        markdown
                                ? "crimsonfingerprint-report.md"
                                : "crimsonfingerprint-report.json"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File target = chooser.getSelectedFile();
        String ext = markdown ? ".md" : ".json";
        if (!target.getName().toLowerCase(Locale.ROOT).endsWith(ext)) {
            target = new File(target.getParentFile(), target.getName() + ext);
        }
        lastExportDir = target.getParentFile();
        if (target.exists()) {
            int confirm =
                    JOptionPane.showConfirmDialog(
                            this,
                            Constant.messages.getString(
                                    "crimsonfingerprint.panel.export.overwrite",
                                    target.getAbsolutePath()),
                            Constant.messages.getString("crimsonfingerprint.panel.title"),
                            JOptionPane.YES_NO_OPTION);
            if (confirm != JOptionPane.YES_OPTION) {
                return;
            }
        }
        try {
            String content =
                    markdown
                            ? ReportExporter.toMarkdown(extension.getStore(), extension.getCatalog())
                            : ReportExporter.toJson(
                                    extension.getStore(), extension.getCatalog(), extension.getConfig());
            Files.writeString(target.toPath(), content, StandardCharsets.UTF_8);
            showMessage(
                    Constant.messages.getString(
                            "crimsonfingerprint.panel.export.done", target.getAbsolutePath()));
        } catch (Exception e) {
            JOptionPane.showMessageDialog(
                    this,
                    e.getMessage(),
                    Constant.messages.getString("crimsonfingerprint.panel.title"),
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    private void exportCsv() {
        if (extension == null) {
            return;
        }
        JFileChooser chooser = new JFileChooser();
        if (lastExportDir != null && lastExportDir.isDirectory()) {
            chooser.setCurrentDirectory(lastExportDir);
        }
        chooser.setDialogTitle(Constant.messages.getString("crimsonfingerprint.panel.export.csv"));
        chooser.setSelectedFile(new File("crimsonfingerprint-technologies.csv"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File target = chooser.getSelectedFile();
        if (!target.getName().toLowerCase(Locale.ROOT).endsWith(".csv")) {
            target = new File(target.getParentFile(), target.getName() + ".csv");
        }
        lastExportDir = target.getParentFile();
        if (target.exists()
                && JOptionPane.showConfirmDialog(
                                this,
                                Constant.messages.getString(
                                        "crimsonfingerprint.panel.export.overwrite",
                                        target.getAbsolutePath()),
                                Constant.messages.getString("crimsonfingerprint.panel.title"),
                                JOptionPane.YES_NO_OPTION)
                        != JOptionPane.YES_OPTION) {
            return;
        }
        try {
            Files.writeString(
                    target.toPath(),
                    ReportExporter.toCsvTechnologies(extension.getStore()),
                    StandardCharsets.UTF_8);
            showMessage(
                    Constant.messages.getString(
                            "crimsonfingerprint.panel.export.done", target.getAbsolutePath()));
        } catch (Exception e) {
            JOptionPane.showMessageDialog(
                    this,
                    e.getMessage(),
                    Constant.messages.getString("crimsonfingerprint.panel.title"),
                    JOptionPane.ERROR_MESSAGE);
        }
    }

    /** Clears UI state after a session change (data is restored by the extension). */
    public void sessionReset() {
        selectedReport = null;
        lastDetailKey = "";
        autoSelectPending = true;
        pageFilterField.setText("");
        pageModel.setFilter("");
        techFilterField.setText("");
        techModel.setFilter("");
        techniqueFilterField.setText("");
        techniqueModel.setFilter("");
        diagFilterField.setText("");
        diagnosticsModel.setFilter("");
        refresh();
    }

    /** Called when configuration changed (e.g. probe toggled). */
    public void configChanged() {
        refresh();
    }

    @Override
    public void setTabFocus() {
        super.setTabFocus();
        refresh();
    }

    // --- table models ---------------------------------------------------------

    private static final class PageTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COL_KEYS = {
            "crimsonfingerprint.panel.col.page",
            "crimsonfingerprint.panel.col.host",
            "crimsonfingerprint.panel.col.techniques",
            "crimsonfingerprint.panel.col.checks",
            "crimsonfingerprint.panel.col.changes",
            "crimsonfingerprint.panel.col.lastSeen"
        };
        private List<FingerprintReport> all = new ArrayList<>();
        private List<FingerprintReport> rows = new ArrayList<>();
        private String filter = "";
        private FingerprintCatalog catalog;

        void setReports(List<FingerprintReport> reports, FingerprintCatalog catalog) {
            this.all = reports == null ? new ArrayList<>() : new ArrayList<>(reports);
            this.catalog = catalog;
            applyFilter();
        }

        void setFilter(String text) {
            this.filter = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
            applyFilter();
        }

        private void applyFilter() {
            List<FingerprintReport> filtered = new ArrayList<>();
            for (FingerprintReport r : all) {
                if (filter.isEmpty()
                        || r.getPageUrl().toLowerCase(Locale.ROOT).contains(filter)
                        || r.getHost().toLowerCase(Locale.ROOT).contains(filter)) {
                    filtered.add(r);
                }
            }
            rows = filtered;
            fireTableDataChanged();
        }

        FingerprintReport getRow(int row) {
            return row >= 0 && row < rows.size() ? rows.get(row) : null;
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COL_KEYS.length;
        }

        @Override
        public String getColumnName(int column) {
            return Constant.messages.getString(COL_KEYS[column]);
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            FingerprintReport r = rows.get(rowIndex);
            if (r == null) {
                return "";
            }
            switch (columnIndex) {
                case 0:
                    return r.getPageUrl();
                case 1:
                    return r.getHost();
                case 2:
                    return techniqueNames(r, catalog);
                case 3:
                    if (r.getChecks().isEmpty()) {
                        return "none";
                    }
                    return r.getWorstSeverity().name() + " (" + r.getChecks().size() + ")";
                case 4:
                    return "cookies "
                            + r.countArtifactList("cookiesSet")
                            + ", storage "
                            + r.countArtifactList("storageSet")
                            + ", DOM "
                            + r.countArtifactList("dom")
                            + ", req "
                            + r.countArtifactList("requests");
                case 5:
                    return fmt(r.getLastSeen());
                default:
                    return "";
            }
        }

        private static String techniqueNames(FingerprintReport r, FingerprintCatalog catalog) {
            List<String> ids = r.techniqueIds();
            if (ids.isEmpty()) {
                return "none";
            }
            List<String> names = new ArrayList<>();
            for (String id : ids) {
                String name = catalog == null ? id : catalog.technique(id).map(x -> x.getName()).orElse(id);
                names.add(name);
            }
            return String.join(", ", names);
        }
    }

    private static final class CheckTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COL_KEYS = {
            "crimsonfingerprint.panel.col.severity",
            "crimsonfingerprint.panel.col.check",
            "crimsonfingerprint.panel.col.detail",
            "crimsonfingerprint.panel.col.evidence"
        };
        private List<CheckFinding> rows = new ArrayList<>();

        void setChecks(List<CheckFinding> checks) {
            this.rows = checks == null ? new ArrayList<>() : checks;
            fireTableDataChanged();
        }

        CheckFinding getRow(int row) {
            return row >= 0 && row < rows.size() ? rows.get(row) : null;
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COL_KEYS.length;
        }

        @Override
        public String getColumnName(int column) {
            return Constant.messages.getString(COL_KEYS[column]);
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            CheckFinding c = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> c.getSeverity().name();
                case 1 -> c.getName();
                case 2 -> c.getDetail();
                case 3 -> c.getEvidence();
                default -> "";
            };
        }
    }

    private static final class TechnologyTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COL_KEYS = {
            "crimsonfingerprint.panel.col.host",
            "crimsonfingerprint.panel.col.technology",
            "crimsonfingerprint.panel.col.category",
            "crimsonfingerprint.panel.col.techniques",
            "crimsonfingerprint.panel.col.evidence",
            "crimsonfingerprint.panel.col.sources",
            "crimsonfingerprint.panel.col.lastSeen"
        };

        private record Row(HostRecord host, HostRecord.VendorRecord vendor) {}

        private List<Row> all = new ArrayList<>();
        private List<Row> rows = new ArrayList<>();
        private String filter = "";
        private FingerprintCatalog catalog;

        void setHosts(List<HostRecord> hosts, FingerprintCatalog catalog) {
            this.catalog = catalog;
            all = new ArrayList<>();
            if (hosts != null) {
                for (HostRecord h : hosts) {
                    for (HostRecord.VendorRecord v : h.getVendors().values()) {
                        all.add(new Row(h, v));
                    }
                }
            }
            applyFilter();
        }

        void setFilter(String text) {
            this.filter = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
            applyFilter();
        }

        private void applyFilter() {
            List<Row> filtered = new ArrayList<>();
            for (Row r : all) {
                String hay =
                        (r.host.getHost()
                                        + " "
                                        + r.vendor.name
                                        + " "
                                        + r.vendor.category
                                        + " "
                                        + String.join(" ", r.vendor.techniques)
                                        + " "
                                        + String.join(" ", r.vendor.evidence))
                                .toLowerCase(Locale.ROOT);
                if (filter.isEmpty() || hay.contains(filter)) {
                    filtered.add(r);
                }
            }
            rows = filtered;
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COL_KEYS.length;
        }

        @Override
        public String getColumnName(int column) {
            return Constant.messages.getString(COL_KEYS[column]);
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            Row r = rows.get(rowIndex);
            switch (columnIndex) {
                case 0:
                    return r.host.getHost();
                case 1:
                    return r.vendor.name;
                case 2:
                    return r.vendor.category;
                case 3:
                    List<String> names = new ArrayList<>();
                    for (String id : r.vendor.techniques) {
                        names.add(catalog == null ? id : catalog.technique(id).map(x -> x.getName()).orElse(id));
                    }
                    return String.join(", ", names);
                case 4:
                    return String.join(" | ", r.vendor.evidence);
                case 5:
                    return String.join(", ", r.vendor.sourceUrls);
                case 6:
                    return fmt(r.vendor.lastSeen);
                default:
                    return "";
            }
        }
    }

    private static final class TechniqueTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COL_KEYS = {
            "crimsonfingerprint.panel.col.host",
            "crimsonfingerprint.panel.col.technique",
            "crimsonfingerprint.panel.col.sources",
            "crimsonfingerprint.panel.col.count",
            "crimsonfingerprint.panel.col.evidence",
            "crimsonfingerprint.panel.col.sourceUrl",
            "crimsonfingerprint.panel.col.lastSeen"
        };

        private record Row(HostRecord host, HostRecord.TechniqueRecord technique) {}

        private List<Row> all = new ArrayList<>();
        private List<Row> rows = new ArrayList<>();
        private String filter = "";

        void setHosts(List<HostRecord> hosts) {
            all = new ArrayList<>();
            if (hosts != null) {
                for (HostRecord h : hosts) {
                    for (HostRecord.TechniqueRecord t : h.getTechniques().values()) {
                        all.add(new Row(h, t));
                    }
                }
            }
            applyFilter();
        }

        void setFilter(String text) {
            this.filter = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
            applyFilter();
        }

        private void applyFilter() {
            List<Row> filtered = new ArrayList<>();
            for (Row r : all) {
                String hay =
                        (r.host.getHost()
                                        + " "
                                        + r.technique.name
                                        + " "
                                        + r.technique.techniqueId
                                        + " "
                                        + r.technique.evidence
                                        + " "
                                        + r.technique.sourceUrl)
                                .toLowerCase(Locale.ROOT);
                if (filter.isEmpty() || hay.contains(filter)) {
                    filtered.add(r);
                }
            }
            rows = filtered;
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COL_KEYS.length;
        }

        @Override
        public String getColumnName(int column) {
            return Constant.messages.getString(COL_KEYS[column]);
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            Row r = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> r.host.getHost();
                case 1 -> r.technique.name;
                case 2 -> String.join(", ", r.technique.sources);
                case 3 -> r.technique.count;
                case 4 -> r.technique.evidence;
                case 5 -> r.technique.sourceUrl;
                case 6 -> fmt(r.technique.lastSeen);
                default -> "";
            };
        }
    }

    private static final class DiagnosticsTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COL_KEYS = {
            "crimsonfingerprint.panel.col.time",
            "crimsonfingerprint.panel.col.event",
            "crimsonfingerprint.panel.col.url",
            "crimsonfingerprint.panel.col.detail"
        };
        private List<DiagnosticsLog.Entry> all = new ArrayList<>();
        private List<DiagnosticsLog.Entry> rows = new ArrayList<>();
        private String filter = "";

        void setEntries(List<DiagnosticsLog.Entry> entries) {
            this.all = entries == null ? new ArrayList<>() : new ArrayList<>(entries);
            applyFilter();
        }

        void setFilter(String text) {
            this.filter = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
            applyFilter();
        }

        private void applyFilter() {
            List<DiagnosticsLog.Entry> filtered = new ArrayList<>();
            for (DiagnosticsLog.Entry e : all) {
                String hay =
                        (e.event + " " + localizedEvent(e.event) + " " + e.url + " " + e.detail)
                                .toLowerCase(Locale.ROOT);
                if (filter.isEmpty() || hay.contains(filter)) {
                    filtered.add(e);
                }
            }
            rows = filtered;
            fireTableDataChanged();
        }

        private static String localizedEvent(String event) {
            String key = "crimsonfingerprint.event." + event;
            try {
                if (Constant.messages.containsKey(key)) {
                    return Constant.messages.getString(key);
                }
            } catch (RuntimeException e) {
                // fall through
            }
            return event == null ? "" : event;
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COL_KEYS.length;
        }

        @Override
        public String getColumnName(int column) {
            return Constant.messages.getString(COL_KEYS[column]);
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            DiagnosticsLog.Entry e = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> fmt(e.timestamp);
                case 1 -> localizedEvent(e.event);
                case 2 -> e.url;
                case 3 -> e.detail;
                default -> "";
            };
        }
    }

}
