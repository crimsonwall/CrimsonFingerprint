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
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.CspMode;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.ScopeMode;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.util.Locale;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.AbstractParamPanel;

/** Options panel under Tools → Options → CrimsonFingerprint. */
public final class OptionsFingerprintPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final transient ExtensionCrimsonFingerprint extension;

    private JCheckBox passiveEnabled;
    private JCheckBox passiveScanScripts;
    private JCheckBox passiveScopeOnly;
    private JTextField catalogPathField;

    private JCheckBox probeEnabled;
    private JComboBox<ScopeMode> scopeCombo;
    private JComboBox<CspMode> cspCombo;
    private JSpinner settleSpinner;
    private JSpinner followUpSpinner;
    private JCheckBox captureNetwork;
    private JCheckBox captureArtifacts;
    private JCheckBox runChecks;
    private JTextArea excludeArea;
    private JCheckBox redactQueryValues;
    private JLabel catalogWarningsLabel;

    private JCheckBox raiseAlerts;
    private JComboBox<Severity> severityCombo;
    private JSpinner maxPagesSpinner;

    public OptionsFingerprintPanel(ExtensionCrimsonFingerprint extension) {
        this.extension = extension;
        setName(Constant.messages.getString("crimsonfingerprint.options.title"));
        setLayout(new BorderLayout());

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab(
                Constant.messages.getString("crimsonfingerprint.options.tab.passive"),
                buildTab("crimsonfingerprint.options.intro.passive", buildPassiveSection()));
        tabs.addTab(
                Constant.messages.getString("crimsonfingerprint.options.tab.probe"),
                buildTab("crimsonfingerprint.options.intro.probe", buildProbeSection()));
        tabs.addTab(
                Constant.messages.getString("crimsonfingerprint.options.tab.alerts"),
                buildTab("crimsonfingerprint.options.intro.alerts", buildAlertsSection()));
        add(tabs, BorderLayout.CENTER);

        JPanel south = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        JButton resetButton =
                new JButton(Constant.messages.getString("crimsonfingerprint.options.reset"));
        resetButton.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.options.reset.tooltip"));
        resetButton.addActionListener(e -> resetToDefaults());
        south.add(resetButton);
        add(south, BorderLayout.SOUTH);
    }

    private JPanel buildTab(String introKey, JPanel content) {
        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        JLabel intro = new JLabel("<html>" + Constant.messages.getString(introKey) + "</html>");
        intro.setBorder(BorderFactory.createEmptyBorder(0, 2, 6, 2));
        wrapper.add(intro, BorderLayout.NORTH);
        wrapper.add(content, BorderLayout.CENTER);
        JScrollPane scroll = new JScrollPane(wrapper);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        JPanel out = new JPanel(new BorderLayout());
        out.add(scroll, BorderLayout.CENTER);
        return out;
    }

    private JPanel section(String titleKey) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createTitledBorder(Constant.messages.getString(titleKey)));
        return panel;
    }

    private GridBagConstraints row(int y) {
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(2, 6, 2, 6);
        c.anchor = GridBagConstraints.WEST;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.gridy = y;
        return c;
    }

    private JCheckBox checkBox(String key) {
        JCheckBox box = new JCheckBox(Constant.messages.getString(key));
        box.setToolTipText(Constant.messages.getString(key + ".tooltip"));
        return box;
    }

    private JPanel buildPassiveSection() {
        JPanel panel = section("crimsonfingerprint.options.group.passive");
        passiveEnabled = checkBox("crimsonfingerprint.options.passive.enable");
        passiveScanScripts = checkBox("crimsonfingerprint.options.passive.scripts");
        passiveScopeOnly = checkBox("crimsonfingerprint.options.passive.scopeonly");
        catalogPathField = new JTextField(28);
        catalogPathField.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.options.catalog.path.tooltip"));
        JButton browse = new JButton(Constant.messages.getString("crimsonfingerprint.options.browse"));
        browse.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.options.browse.tooltip"));
        browse.addActionListener(e -> chooseCatalogFile());

        GridBagConstraints c = row(0);
        c.gridx = 0;
        c.gridwidth = 3;
        panel.add(passiveEnabled, c);
        c = row(1);
        c.gridx = 0;
        c.gridwidth = 3;
        panel.add(passiveScanScripts, c);
        c = row(2);
        c.gridx = 0;
        c.gridwidth = 3;
        panel.add(passiveScopeOnly, c);
        c = row(3);
        c.gridx = 0;
        c.gridwidth = 3;
        panel.add(
                new JLabel(Constant.messages.getString("crimsonfingerprint.options.catalog.path")), c);
        c = row(4);
        c.gridx = 0;
        c.gridwidth = 2;
        c.weightx = 1.0;
        panel.add(catalogPathField, c);
        c = row(4);
        c.gridx = 2;
        c.gridwidth = 1;
        c.weightx = 0;
        panel.add(browse, c);
        JButton reloadCatalog =
                new JButton(Constant.messages.getString("crimsonfingerprint.options.catalog.reload"));
        reloadCatalog.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.options.catalog.reload.tooltip"));
        reloadCatalog.addActionListener(
                e -> {
                    if (extension != null) {
                        extension.reloadCatalog(catalogPathField.getText().trim());
                    }
                    updateCatalogWarningsLabel();
                });
        c = row(5);
        c.gridx = 0;
        c.gridwidth = 1;
        panel.add(reloadCatalog, c);
        catalogWarningsLabel = new JLabel();
        catalogWarningsLabel.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.options.catalog.status.tooltip"));
        c = row(5);
        c.gridx = 1;
        c.gridwidth = 2;
        c.weightx = 1.0;
        panel.add(catalogWarningsLabel, c);
        return panel;
    }

    private JPanel buildProbeSection() {
        JPanel panel = section("crimsonfingerprint.options.group.probe");
        probeEnabled = checkBox("crimsonfingerprint.options.probe.enable");
        scopeCombo = localizedCombo(ScopeMode.values(), "crimsonfingerprint.enum.scope");
        scopeCombo.setToolTipText(Constant.messages.getString("crimsonfingerprint.options.probe.scope.tooltip"));
        cspCombo = localizedCombo(CspMode.values(), "crimsonfingerprint.enum.csp");
        cspCombo.setToolTipText(Constant.messages.getString("crimsonfingerprint.options.probe.csp.tooltip"));
        settleSpinner =
                new JSpinner(new SpinnerNumberModel(FingerprintConfig.DEFAULT_SETTLE_MS, 0, FingerprintConfig.MAX_SETTLE_MS, 250));
        followUpSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                FingerprintConfig.DEFAULT_FOLLOWUP_MS, 0, 60000, 500));
        settleSpinner.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.options.probe.settle.tooltip"));
        followUpSpinner.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.options.probe.followup.tooltip"));
        captureNetwork = checkBox("crimsonfingerprint.options.probe.network");
        captureArtifacts = checkBox("crimsonfingerprint.options.probe.artifacts");
        runChecks = checkBox("crimsonfingerprint.options.probe.checks");
        redactQueryValues = checkBox("crimsonfingerprint.options.probe.redact");
        excludeArea = new JTextArea(3, 28);
        excludeArea.setToolTipText(Constant.messages.getString("crimsonfingerprint.options.probe.exclude.tooltip"));
        excludeArea.setLineWrap(true);

        int y = 0;
        GridBagConstraints c = row(y++);
        c.gridx = 0;
        c.gridwidth = 3;
        panel.add(probeEnabled, c);
        c = row(y++);
        c.gridx = 0;
        panel.add(new JLabel(Constant.messages.getString("crimsonfingerprint.options.probe.scope")), c);
        c.gridx = 1;
        c.gridwidth = 2;
        panel.add(scopeCombo, c);
        c = row(y++);
        c.gridx = 0;
        panel.add(new JLabel(Constant.messages.getString("crimsonfingerprint.options.probe.csp")), c);
        c.gridx = 1;
        c.gridwidth = 2;
        panel.add(cspCombo, c);
        c = row(y++);
        c.gridx = 0;
        panel.add(new JLabel(Constant.messages.getString("crimsonfingerprint.options.probe.settle")), c);
        c.gridx = 1;
        panel.add(settleSpinner, c);
        c.gridx = 2;
        panel.add(new JLabel(Constant.messages.getString("crimsonfingerprint.options.ms")), c);
        c = row(y++);
        c.gridx = 0;
        panel.add(new JLabel(Constant.messages.getString("crimsonfingerprint.options.probe.followup")), c);
        c.gridx = 1;
        panel.add(followUpSpinner, c);
        c.gridx = 2;
        panel.add(new JLabel(Constant.messages.getString("crimsonfingerprint.options.ms")), c);
        for (JCheckBox box : new JCheckBox[] {captureNetwork, captureArtifacts, runChecks, redactQueryValues}) {
            c = row(y++);
            c.gridx = 0;
            c.gridwidth = 3;
            panel.add(box, c);
        }
        c = row(y++);
        c.gridx = 0;
        c.gridwidth = 3;
        panel.add(new JLabel(Constant.messages.getString("crimsonfingerprint.options.probe.exclude")), c);
        c = row(y++);
        c.gridx = 0;
        c.gridwidth = 3;
        c.fill = GridBagConstraints.BOTH;
        panel.add(new JScrollPane(excludeArea), c);
        JLabel excludeHint =
                new JLabel(
                        "<html>"
                                + Constant.messages.getString(
                                        "crimsonfingerprint.options.probe.exclude.hint")
                                + "</html>");
        c = row(y++);
        c.gridx = 0;
        c.gridwidth = 3;
        panel.add(excludeHint, c);
        return panel;
    }

    private JPanel buildAlertsSection() {
        JPanel panel = section("crimsonfingerprint.options.group.alerts");
        raiseAlerts = checkBox("crimsonfingerprint.options.alerts.enable");
        severityCombo = localizedCombo(Severity.values(), "crimsonfingerprint.enum.severity");
        severityCombo.setToolTipText(Constant.messages.getString("crimsonfingerprint.options.alerts.severity.tooltip"));
        maxPagesSpinner =
                new JSpinner(
                        new SpinnerNumberModel(
                                FingerprintConfig.DEFAULT_MAX_PAGES,
                                10,
                                FingerprintConfig.MAX_PAGES_LIMIT,
                                50));
        maxPagesSpinner.setToolTipText(
                Constant.messages.getString("crimsonfingerprint.options.maxpages.tooltip"));

        int y = 0;
        GridBagConstraints c = row(y++);
        c.gridx = 0;
        c.gridwidth = 3;
        panel.add(raiseAlerts, c);
        c = row(y++);
        c.gridx = 0;
        panel.add(new JLabel(Constant.messages.getString("crimsonfingerprint.options.alerts.severity")), c);
        c.gridx = 1;
        c.gridwidth = 2;
        panel.add(severityCombo, c);
        c = row(y++);
        c.gridx = 0;
        panel.add(new JLabel(Constant.messages.getString("crimsonfingerprint.options.maxpages")), c);
        c.gridx = 1;
        c.gridwidth = 2;
        panel.add(maxPagesSpinner, c);
        JLabel privacy =
                new JLabel(
                        "<html>"
                                + Constant.messages.getString("crimsonfingerprint.options.privacy.note")
                                + "</html>");
        c = row(y++);
        c.gridx = 0;
        c.gridwidth = 3;
        c.fill = GridBagConstraints.HORIZONTAL;
        panel.add(privacy, c);
        return panel;
    }

    /** Validates report delay/follow-up delay; 0 disables the follow-up report. */
    static void validateDelays(int settle, int followUp) {
        if (followUp != 0 && followUp <= settle) {
            throw new IllegalArgumentException(
                    Constant.messages.getString("crimsonfingerprint.options.invalid.followup"));
        }
    }

    private void chooseCatalogFile() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(Constant.messages.getString("crimsonfingerprint.options.catalog.choose"));
        if (catalogPathField.getText() != null && !catalogPathField.getText().isBlank()) {
            chooser.setSelectedFile(new File(catalogPathField.getText().trim()));
        }
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            catalogPathField.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    private <E extends Enum<E>> JComboBox<E> localizedCombo(E[] values, String keyPrefix) {
        JComboBox<E> combo = new JComboBox<>(values);
        combo.setRenderer(
                new DefaultListCellRenderer() {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public Component getListCellRendererComponent(
                            JList<?> list,
                            Object value,
                            int index,
                            boolean isSelected,
                            boolean cellHasFocus) {
                        super.getListCellRendererComponent(
                                list, value, index, isSelected, cellHasFocus);
                        if (value instanceof Enum<?> e) {
                            setText(
                                    Constant.messages.getString(
                                            keyPrefix + "." + e.name().toLowerCase(Locale.ROOT)));
                        }
                        return this;
                    }
                });
        return combo;
    }

    private void updateCatalogWarningsLabel() {
        if (catalogWarningsLabel == null || extension == null) {
            return;
        }
        var catalog = extension.getCatalog();
        if (catalog == null) {
            catalogWarningsLabel.setText("");
            return;
        }
        if (catalog.getWarnings().isEmpty()) {
            catalogWarningsLabel.setText(
                    Constant.messages.getString(
                            "crimsonfingerprint.options.catalog.status.ok",
                            String.valueOf(catalog.getTechniques().size()),
                            String.valueOf(catalog.getVendors().size()),
                            String.valueOf(catalog.getChecks().size())));
        } else {
            String first = catalog.getWarnings().get(0);
            String text =
                    Constant.messages.getString(
                            "crimsonfingerprint.options.catalog.status.warnings",
                            String.valueOf(catalog.getWarnings().size()),
                            first);
            catalogWarningsLabel.setText(text);
            catalogWarningsLabel.setToolTipText(String.join("; ", catalog.getWarnings()));
        }
    }

    @Override
    public String getHelpIndex() {
        return "crimsonfingerprint.options";
    }

    @Override
    public void initParam(Object obj) {
        FingerprintConfig config = extension.getConfig();
        passiveEnabled.setSelected(config.isPassiveEnabled());
        passiveScanScripts.setSelected(config.isPassiveScanScripts());
        passiveScopeOnly.setSelected(config.isPassiveScopeOnly());
        catalogPathField.setText(config.getCatalogOverridePath());
        probeEnabled.setSelected(config.isProbeEnabled());
        scopeCombo.setSelectedItem(config.getProbeScopeMode());
        cspCombo.setSelectedItem(config.getCspMode());
        settleSpinner.setValue(config.getProbeSettleMs());
        followUpSpinner.setValue(config.getProbeFollowUpMs());
        captureNetwork.setSelected(config.isCaptureNetwork());
        captureArtifacts.setSelected(config.isCaptureArtifacts());
        runChecks.setSelected(config.isRunChecks());
        redactQueryValues.setSelected(config.isRedactQueryValues());
        excludeArea.setText(config.getProbeExcludePatterns());
        updateCatalogWarningsLabel();
        raiseAlerts.setSelected(config.isRaiseAlerts());
        severityCombo.setSelectedItem(config.getMinAlertSeverity());
        maxPagesSpinner.setValue(config.getMaxPages());
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        String excludes;
        try {
            excludes = FingerprintConfig.validateExcludePatterns(excludeArea.getText());
        } catch (IllegalArgumentException e) {
            JOptionPane.showMessageDialog(
                    this,
                    e.getMessage(),
                    Constant.messages.getString("crimsonfingerprint.options.title"),
                    JOptionPane.ERROR_MESSAGE);
            throw e;
        }
        int settle = ((Number) settleSpinner.getValue()).intValue();
        int followUp = ((Number) followUpSpinner.getValue()).intValue();
        try {
            validateDelays(settle, followUp);
        } catch (IllegalArgumentException e) {
            JOptionPane.showMessageDialog(
                    this,
                    e.getMessage(),
                    Constant.messages.getString("crimsonfingerprint.options.title"),
                    JOptionPane.ERROR_MESSAGE);
            throw e;
        }
        FingerprintConfig config = extension.getConfig();
        config.setPassiveEnabled(passiveEnabled.isSelected());
        config.setPassiveScanScripts(passiveScanScripts.isSelected());
        config.setPassiveScopeOnly(passiveScopeOnly.isSelected());
        config.setCatalogOverridePath(catalogPathField.getText().trim());
        config.setProbeEnabled(probeEnabled.isSelected());
        config.setProbeScopeMode((ScopeMode) scopeCombo.getSelectedItem());
        config.setCspMode((CspMode) cspCombo.getSelectedItem());
        config.setProbeSettleMs(settle);
        config.setProbeFollowUpMs(followUp);
        config.setCaptureNetwork(captureNetwork.isSelected());
        config.setCaptureArtifacts(captureArtifacts.isSelected());
        config.setRunChecks(runChecks.isSelected());
        config.setRedactQueryValues(redactQueryValues.isSelected());
        config.setProbeExcludePatterns(excludes);
        config.setRaiseAlerts(raiseAlerts.isSelected());
        config.setMinAlertSeverity((Severity) severityCombo.getSelectedItem());
        config.setMaxPages(((Number) maxPagesSpinner.getValue()).intValue());
        config.save();
        if (extension.getOptionsParam() != null) {
            extension.getOptionsParam().syncFromConfig();
        }
        extension.reloadCatalog();
        extension.onConfigChanged();
        excludeArea.setText(excludes);
        updateCatalogWarningsLabel();
    }

    private void resetToDefaults() {
        passiveEnabled.setSelected(true);
        passiveScanScripts.setSelected(true);
        passiveScopeOnly.setSelected(false);
        catalogPathField.setText("");
        probeEnabled.setSelected(true);
        scopeCombo.setSelectedItem(ScopeMode.IN_SCOPE);
        cspCombo.setSelectedItem(CspMode.RELAX);
        settleSpinner.setValue(FingerprintConfig.DEFAULT_SETTLE_MS);
        followUpSpinner.setValue(FingerprintConfig.DEFAULT_FOLLOWUP_MS);
        captureNetwork.setSelected(true);
        captureArtifacts.setSelected(true);
        runChecks.setSelected(true);
        redactQueryValues.setSelected(true);
        excludeArea.setText("");
        raiseAlerts.setSelected(true);
        severityCombo.setSelectedItem(Severity.LOW);
        maxPagesSpinner.setValue(FingerprintConfig.DEFAULT_MAX_PAGES);
        try {
            saveParam(null);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(
                    this,
                    e.getMessage(),
                    Constant.messages.getString("crimsonfingerprint.options.title"),
                    JOptionPane.WARNING_MESSAGE);
        }
    }
}
