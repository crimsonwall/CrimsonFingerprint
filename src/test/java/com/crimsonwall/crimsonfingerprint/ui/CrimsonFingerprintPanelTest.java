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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonfingerprint.ExtensionCrimsonFingerprint;
import com.crimsonwall.crimsonfingerprint.alert.FingerprintAlertHelper;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog.Severity;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.diagnostics.DiagnosticsLog;
import com.crimsonwall.crimsonfingerprint.model.CheckFinding;
import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore;
import com.crimsonwall.crimsonfingerprint.store.FingerprintStore;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.ResourceBundle;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.TableCellRenderer;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.Model;
import org.zaproxy.zap.utils.I18N;

/** Headless UI coverage: table rendering, localisation, baseline diff and options save. */
class CrimsonFingerprintPanelTest {

    private static final String BUNDLE_NAME =
            "com.crimsonwall.crimsonfingerprint.resources.Messages";

    @BeforeAll
    static void registerMessages() {
        Model.getSingleton();
        if (Constant.messages == null) {
            Constant.messages = new I18N(Locale.ENGLISH);
        }
        ResourceBundle bundle =
                ResourceBundle.getBundle(
                        BUNDLE_NAME,
                        Locale.ENGLISH,
                        CrimsonFingerprintPanelTest.class.getClassLoader());
        if (!Constant.messages.containsKey("crimsonfingerprint.desc")) {
            Constant.messages.addMessageBundle("crimsonfingerprint", bundle);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> T field(Object target, String name) {
        try {
            Field f = target.getClass().getDeclaredField(name);
            f.setAccessible(true);
            return (T) f.get(target);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static void setField(Object target, String name, Object value) {
        try {
            Field f = target.getClass().getDeclaredField(name);
            f.setAccessible(true);
            f.set(target, value);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static ExtensionCrimsonFingerprint wiredExtension(Path dir, FingerprintStore store) {
        ExtensionCrimsonFingerprint ext = new ExtensionCrimsonFingerprint();
        setField(ext, "config", new FingerprintConfig(dir.toFile()));
        setField(ext, "catalog", FingerprintCatalog.loadDefault());
        setField(ext, "store", store);
        setField(ext, "alertHelper", new FingerprintAlertHelper());
        setField(ext, "tokenStore", new ProbeTokenStore());
        setField(ext, "diagnostics", new DiagnosticsLog());
        return ext;
    }

    private static FingerprintStore sampleStore() {
        FingerprintStore store = new FingerprintStore();
        JSONObject probe = new JSONObject();
        probe.put("phase", "load");
        probe.put("environment", new JSONObject().put("userAgent", "UA").put("platform", "Linux x86_64"));
        JSONArray techniques = new JSONArray();
        techniques.put(new JSONObject().put("id", "canvas").put("count", 2));
        probe.put("techniques", techniques);
        JSONObject artifacts = new JSONObject();
        artifacts.put("requests", new JSONArray(List.of(new JSONObject().put("url", "https://example.com/fp").put("method", "POST"))));
        probe.put("artifacts", artifacts);
        FingerprintReport r = new FingerprintReport("https://example.com/", "example.com", 1000L);
        r.update(
                probe,
                List.of(
                        new CheckFinding("canvas_noise", "Canvas pixel noise", "TAMPERING", Severity.MEDIUM, "pixel mismatch", "solid fill", "probe")),
                5,
                2000L);
        store.putPage(r);
        return store;
    }

    @Test
    void rendersTablesWithoutRendererCrashAndShowsLocalisedHeaders(@TempDir Path dir) throws Exception {
        FingerprintStore store = sampleStore();
        ExtensionCrimsonFingerprint ext = wiredExtension(dir, store);
        ext.getDiagnostics().record("report", "https://example.com/", "phase=load");

        CrimsonFingerprintPanel panel = new CrimsonFingerprintPanel(ext);
        SwingUtilities.invokeAndWait(panel::refresh);
        JTable pageTable = field(panel, "pageTable");
        JTable checkTable = field(panel, "checkTable");
        JTable diagTable = field(panel, "diagnosticsTable");
        assertEquals(1, pageTable.getRowCount());
        assertEquals(1, diagTable.getRowCount());
        assertEquals(
                Constant.messages.getString("crimsonfingerprint.panel.col.page"),
                pageTable.getColumnName(0));

        pageTable.getSelectionModel().setSelectionInterval(0, 0);
        assertEquals(1, checkTable.getRowCount());
        // This previously threw ClassCastException with the lambda renderer.
        TableCellRenderer renderer = checkTable.getCellRenderer(0, 0);
        assertNotNull(
                renderer.getTableCellRendererComponent(
                        checkTable, "MEDIUM", false, false, 0, 0));
        assertEquals("MEDIUM", checkTable.getValueAt(0, 0));

        // Baseline + diff tab content updates.
        store.updatePage("https://example.com/", r -> r.setBaseline(r.snapshot()));
        SwingUtilities.invokeAndWait(panel::refresh);
        javax.swing.JTextArea diffArea = field(panel, "diffArea");
        assertTrue(diffArea.getText().contains("Baseline timestamp"));

        // Check detail pane shows catalog description and remediation for the selected check.
        checkTable.getSelectionModel().setSelectionInterval(0, 0);
        javax.swing.JTextArea checkDetail = field(panel, "checkDetailArea");
        assertTrue(checkDetail.getText().contains("Canvas pixel noise"), checkDetail.getText());
        assertTrue(checkDetail.getText().contains("Solution:"), checkDetail.getText());

        // Structured changes panel populates tables and text export.
        ChangesPanel changes = field(panel, "changesPanel");
        assertTrue(changes.buildText().contains("https://example.com/fp"));
        javax.swing.JTabbedPane detailTabs = field(panel, "detailTabs");
        assertTrue(detailTabs.getTitleAt(1).contains("(1)"));
        assertEquals(
                Constant.messages.getString("crimsonfingerprint.panel.updateBaseline"),
                ((javax.swing.JButton) field(panel, "baselineButton")).getText());
        // Intro banner hidden once a page exists; action buttons enabled for selection.
        javax.swing.JPanel banner = field(panel, "introBanner");
        assertTrue(!banner.isVisible());
        assertTrue(((javax.swing.JButton) field(panel, "removePageButton")).isEnabled());
        assertTrue(((javax.swing.JButton) field(panel, "copyTabButton")).isEnabled());
        assertTrue(((javax.swing.JButton) field(panel, "clearBaselineButton")).isEnabled());
    }

    @Test
    void emptyPanelShowsIntroAndDisablesSelectionActions(@TempDir Path dir) throws Exception {
        ExtensionCrimsonFingerprint ext = wiredExtension(dir, new FingerprintStore());
        CrimsonFingerprintPanel panel = new CrimsonFingerprintPanel(ext);
        SwingUtilities.invokeAndWait(panel::refresh);
        javax.swing.JPanel banner = field(panel, "introBanner");
        assertTrue(banner.isVisible());
        // ZAP shows HTML in a plain JLabel as text.
        assertEquals(List.of(), LayoutCheck.literalHtml(panel));
        assertTrue(!((javax.swing.JButton) field(panel, "baselineButton")).isEnabled());
        assertTrue(!((javax.swing.JButton) field(panel, "removePageButton")).isEnabled());
        assertTrue(!((javax.swing.JButton) field(panel, "copyTabButton")).isEnabled());
        assertTrue(!((javax.swing.JButton) field(panel, "exportButton")).isEnabled());
        assertEquals(
                Constant.messages.getString("crimsonfingerprint.panel.detail.empty"),
                ((javax.swing.JTextArea) field(panel, "summaryArea")).getText());
        // Quick start offers a one-click "Probe all HTML responses" shortcut while scope is IN_SCOPE.
        javax.swing.JButton probeAll = field(panel, "probeAllButton");
        assertTrue(probeAll.isVisible());
        assertTrue(probeAll.isEnabled());
        assertTrue(field(panel, "techEmptyLabel").toString().length() > 0);
        SwingUtilities.invokeAndWait(probeAll::doClick);
        assertEquals(
                com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.ScopeMode.ALL,
                ext.getConfig().getProbeScopeMode());
        // The shortcut hides once scope is ALL.
        SwingUtilities.invokeAndWait(panel::refresh);
        assertTrue(!probeAll.isVisible());
    }

    @Test
    void diagnosticsAreLocalizedAndFilterable(@TempDir Path dir) throws Exception {
        ExtensionCrimsonFingerprint ext = wiredExtension(dir, new FingerprintStore());
        ext.getDiagnostics().record("injected", "https://example.com/a", "tok");
        ext.getDiagnostics().record("skipped-charset", "https://example.com/b", "bad");
        CrimsonFingerprintPanel panel = new CrimsonFingerprintPanel(ext);
        SwingUtilities.invokeAndWait(panel::refresh);
        JTable diag = field(panel, "diagnosticsTable");
        assertEquals(2, diag.getRowCount());
        assertEquals(
                Constant.messages.getString("crimsonfingerprint.event.skipped-charset"),
                diag.getValueAt(0, 1));
        javax.swing.JTextField filter = field(panel, "diagFilterField");
        filter.setText("skipped");
        SwingUtilities.invokeAndWait(() -> panel.refresh());
        // Simulate key released filter via model reflection-free public path: call filter model through field.
        Object model = field(panel, "diagnosticsModel");
        try {
            model.getClass().getDeclaredMethod("setFilter", String.class).invoke(model, "skipped");
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
        assertEquals(1, diag.getRowCount());
        assertEquals(
                Constant.messages.getString("crimsonfingerprint.event.skipped-charset"),
                diag.getValueAt(0, 1));
    }

    @Test
    void optionsPanelRoundTripAndCatalogWarnings(@TempDir Path dir) {
        ExtensionCrimsonFingerprint ext = wiredExtension(dir, new FingerprintStore());
        OptionsFingerprintPanel options = new OptionsFingerprintPanel(ext);
        options.initParam(null);
        try {
            options.saveParam(null);
        } catch (Exception e) {
            throw new AssertionError(e);
        }
        assertTrue(ext.getConfig().isProbeEnabled());
        assertEquals(
                com.crimsonwall.crimsonfingerprint.config.FingerprintConfig.ScopeMode.IN_SCOPE,
                ext.getConfig().getProbeScopeMode());
        assertTrue(ext.getConfig().isRedactQueryValues());
        javax.swing.JTextArea status = field(options, "catalogWarningsLabel");
        assertNotNull(status.getText());
        assertTrue(status.getText().contains("Catalog OK"));
        assertTrue(field(options, "scopeCombo") instanceof javax.swing.JComboBox);
    }

    @Test
    void followUpDelayValidation() {
        OptionsFingerprintPanel.validateDelays(2000, 0);
        OptionsFingerprintPanel.validateDelays(2000, 8000);
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> OptionsFingerprintPanel.validateDelays(2000, 1000));
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> OptionsFingerprintPanel.validateDelays(2000, 2000));
    }
}
