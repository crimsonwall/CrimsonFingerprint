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
package com.crimsonwall.crimsonfingerprint;

import com.crimsonwall.crimsonfingerprint.alert.FingerprintAlertHelper;
import com.crimsonwall.crimsonfingerprint.api.CrimsonFingerprintAPI;
import com.crimsonwall.crimsonfingerprint.catalog.FingerprintCatalog;
import com.crimsonwall.crimsonfingerprint.config.FingerprintConfig;
import com.crimsonwall.crimsonfingerprint.config.FingerprintOptionsParam;
import com.crimsonwall.crimsonfingerprint.diagnostics.DiagnosticsLog;
import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import com.crimsonwall.crimsonfingerprint.probe.ProbeProxyListener;
import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore;
import com.crimsonwall.crimsonfingerprint.probe.ProbeTokenStore.PendingProbe;
import com.crimsonwall.crimsonfingerprint.probe.ReportOverrideListener;
import com.crimsonwall.crimsonfingerprint.probe.ReportProcessor;
import com.crimsonwall.crimsonfingerprint.state.SessionStateStore;
import com.crimsonwall.crimsonfingerprint.store.FingerprintStore;
import com.crimsonwall.crimsonfingerprint.ui.CrimsonFingerprintPanel;
import com.crimsonwall.crimsonfingerprint.ui.OptionsFingerprintPanel;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.awt.event.ItemEvent;
import java.util.Timer;
import java.util.TimerTask;
import javax.swing.ImageIcon;
import javax.swing.JCheckBoxMenuItem;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JToggleButton;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONObject;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.control.Control.Mode;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.view.AbstractParamPanel;
import org.zaproxy.zap.utils.DisplayUtils;
import org.zaproxy.zap.view.ZapMenuItem;

/**
 * Main extension entry point for CrimsonFingerprint.
 *
 * <p>Owns configuration, the detection catalog, the runtime probe token store, the proxy listeners
 * (probe injection and reserved report endpoint), the findings store, alerts, API, options panel
 * and work panel.
 */
public final class ExtensionCrimsonFingerprint extends ExtensionAdaptor {

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonFingerprint.class);

    public static final String NAME = "ExtensionCrimsonFingerprint";

    protected static final String PREFIX = "crimsonfingerprint";

    private static ImageIcon cachedIcon;

    private volatile FingerprintConfig config;
    private volatile FingerprintCatalog catalog;
    private volatile FingerprintStore store;
    private volatile FingerprintAlertHelper alertHelper;
    private volatile ProbeTokenStore tokenStore;
    private volatile DiagnosticsLog diagnostics;
    private volatile long lastReportAt;
    private volatile FingerprintOptionsParam optionsParam;
    private volatile CrimsonFingerprintPanel panel;
    private volatile OptionsFingerprintPanel optionsPanel;
    private volatile JCheckBoxMenuItem toggleItem;
    private volatile JToggleButton toolbarButton;
    private volatile long currentSessionId = -1L;

    /** The session file of the state in memory. Empty text for a session with no file. */
    private volatile String currentSessionFile = "";

    /** Shows if a session change was a save or an open. */
    private final SessionData sessionData = new SessionData();

    private final Runnable saveListener = this::saveSessionStateSoon;
    private final Object stateLock = new Object();
    // Keeps the session id and the store content in step during a save.
    private final Object sessionLock = new Object();
    private final Timer stateSaveTimer = new Timer("CrimsonFingerprint-StateSaver", true);
    private volatile TimerTask pendingSaveTask;
    private volatile boolean loadingState;

    public ExtensionCrimsonFingerprint() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        config = new FingerprintConfig();
        store = new FingerprintStore();
        store.setMaxPages(config.getMaxPages());
        alertHelper = new FingerprintAlertHelper();
        tokenStore = new ProbeTokenStore();
        diagnostics = new DiagnosticsLog();
        reloadCatalog();

        optionsParam = new FingerprintOptionsParam(config);
        extensionHook.addOptionsParamSet(optionsParam);

        extensionHook.addProxyListener(new ProbeProxyListener(this));
        extensionHook.addOverrideMessageProxyListener(new ReportOverrideListener(this));
        CrimsonFingerprintAPI api = new CrimsonFingerprintAPI(this);
        api.addApiOptions(optionsParam);
        extensionHook.addApiImplementor(api);

        if (hasView()) {
            addViewComponents(extensionHook);
        }

        store.addListener(saveListener);

        extensionHook.addSessionListener(
                new SessionChangedListener() {
                    @Override
                    public void sessionChanged(Session session) {
                        long id = session == null ? -1L : session.getSessionId();
                        String file = SessionData.fileOf(session);
                        // "Persist session" and "Save as" report a change although the data is
                        // the same. A "Save as" copy and its original have the same ID.
                        if (sessionData.isSame(session) && id == currentSessionId && id >= 0) {
                            currentSessionFile = file;
                            saveCurrentSessionState();
                            return;
                        }
                        cancelPendingSave();
                        // A running save must not see an empty store with the old session id.
                        synchronized (sessionLock) {
                            loadingState = true;
                            try {
                                tokenStore.clear();
                                store.clear();
                                alertHelper.clearDedup();
                            } finally {
                                loadingState = false;
                            }
                            currentSessionId = id;
                            currentSessionFile = file;
                        }
                        CrimsonFingerprintPanel p = panel;
                        if (p != null) {
                            p.sessionReset();
                        }
                        loadSessionState(id);
                    }

                    @Override
                    public void sessionAboutToChange(Session session) {
                        // ZAP passes null here, so use the stored session id.
                        cancelPendingSave();
                        saveCurrentSessionState();
                        sessionData.remember(Model.getSingleton().getSession());
                    }

                    @Override
                    public void sessionScopeChanged(Session session) {
                        // no-op
                    }

                    @Override
                    public void sessionModeChanged(Mode mode) {
                        // no-op
                    }
                });

        Session current = null;
        try {
            current = Model.getSingleton().getSession();
        } catch (RuntimeException e) {
            LOGGER.debug("No active session at hook time", e);
        }
        if (current != null) {
            currentSessionId = current.getSessionId();
            currentSessionFile = SessionData.fileOf(current);
            sessionData.remember(current);
            loadSessionState(currentSessionId);
        }
        LOGGER.info("Crimson Fingerprint extension hooked successfully");
    }

    // Builds all user interface parts. A test calls this method without a window.
    void addViewComponents(ExtensionHook extensionHook) {
        extensionHook.getHookView().addWorkPanel((AbstractPanel) getPanel());
        extensionHook.getHookView().addOptionPanel((AbstractParamPanel) getOptionsPanel());
        addToolsMenu(extensionHook);
        addMainToolbar(extensionHook);
    }

    private void addMainToolbar(ExtensionHook extensionHook) {
        JToggleButton button = new JToggleButton(getIcon());
        button.setFocusable(false);
        boolean initialEnabled = config != null && config.isProbeEnabled();
        String initialTipKey =
                initialEnabled
                        ? PREFIX + ".toolbar.toggle.on.tooltip"
                        : PREFIX + ".toolbar.toggle.off.tooltip";
        button.setToolTipText(Constant.messages.getString(initialTipKey));
        button.getAccessibleContext().setAccessibleName(Constant.messages.getString(PREFIX + ".panel.title"));
        button.getAccessibleContext()
                .setAccessibleDescription(Constant.messages.getString(initialTipKey));
        button.setSelected(initialEnabled);
        button.addItemListener(
                e -> {
                    if (e.getStateChange() != ItemEvent.SELECTED
                            && e.getStateChange() != ItemEvent.DESELECTED) {
                        return;
                    }
                    FingerprintConfig c = config;
                    if (c != null) {
                        c.setProbeEnabled(e.getStateChange() == ItemEvent.SELECTED);
                        c.save();
                        if (optionsParam != null) {
                            optionsParam.syncFromConfig();
                        }
                        onConfigChanged();
                    }
                });
        JPopupMenu popup = new JPopupMenu();
        JMenuItem panelItem =
                new JMenuItem(Constant.messages.getString(PREFIX + ".menu.panel"));
        panelItem.addActionListener(
                e -> {
                    CrimsonFingerprintPanel p = panel;
                    if (p != null) {
                        p.setTabFocus();
                    }
                });
        popup.add(panelItem);
        JMenuItem optionsItem =
                new JMenuItem(Constant.messages.getString(PREFIX + ".menu.options"));
        optionsItem.addActionListener(e -> openOptionsPanel());
        popup.add(optionsItem);
        button.setComponentPopupMenu(popup);
        this.toolbarButton = button;
        extensionHook.getHookView().addMainToolBarComponent(button);
    }

    private void addToolsMenu(ExtensionHook extensionHook) {
        JCheckBoxMenuItem item =
                new JCheckBoxMenuItem(Constant.messages.getString(PREFIX + ".menu.toggleProbe"));
        item.setSelected(config.isProbeEnabled());
        item.setToolTipText(Constant.messages.getString(PREFIX + ".menu.toggleProbe.tooltip"));
        item.addActionListener(
                e -> {
                    FingerprintConfig c = config;
                    if (c != null) {
                        c.setProbeEnabled(item.isSelected());
                        c.save();
                        if (optionsParam != null) {
                            optionsParam.syncFromConfig();
                        }
                        onConfigChanged();
                    }
                });
        toggleItem = item;
        JMenu probeMenu = new JMenu(Constant.messages.getString(PREFIX + ".menu.probe"));
        probeMenu.add(item);
        extensionHook.getHookMenu().addToolsSubMenu(probeMenu);

        // ZapMenuItem takes a message key. It reads the text itself.
        ZapMenuItem optionsItem = new ZapMenuItem(PREFIX + ".menu.options");
        optionsItem.setToolTipText(Constant.messages.getString(PREFIX + ".menu.options.tooltip"));
        optionsItem.addActionListener(e -> openOptionsPanel());
        extensionHook.getHookMenu().addToolsMenuItem(optionsItem);

        ZapMenuItem panelItem = new ZapMenuItem(PREFIX + ".menu.panel");
        panelItem.setToolTipText(Constant.messages.getString(PREFIX + ".menu.panel.tooltip"));
        panelItem.addActionListener(
                e -> {
                    CrimsonFingerprintPanel p = panel;
                    if (p != null) {
                        p.setTabFocus();
                    }
                });
        extensionHook.getHookMenu().addToolsMenuItem(panelItem);
    }

    /** Opens ZAP's Options dialog with the CrimsonFingerprint panel selected. */
    public void openOptionsPanel() {
        if (!hasView()) {
            return;
        }
        Runnable open =
                () -> {
                    try {
                        Control.getSingleton()
                                .getMenuToolsControl()
                                .options(getOptionsPanel().getName());
                    } catch (RuntimeException e) {
                        LOGGER.warn("Could not open Crimson Fingerprint options: {}", e.getMessage());
                    }
                };
        if (SwingUtilities.isEventDispatchThread()) {
            open.run();
        } else {
            SwingUtilities.invokeLater(open);
        }
    }

    /** Called by the options panel / API after settings were saved. */
    public void onConfigChanged() {
        FingerprintConfig c = config;
        if (c != null) {
            store.setMaxPages(c.getMaxPages());
            JCheckBoxMenuItem item = toggleItem;
            JToggleButton button = toolbarButton;
            if ((item != null && item.isSelected() != c.isProbeEnabled())
                    || (button != null && button.isSelected() != c.isProbeEnabled())) {
                SwingUtilities.invokeLater(
                        () -> {
                            if (item != null) {
                                item.setSelected(c.isProbeEnabled());
                            }
                            if (button != null) {
                                button.setSelected(c.isProbeEnabled());
                            }
                            syncToolbarTooltip(c.isProbeEnabled());
                        });
            } else if (button != null) {
                syncToolbarTooltip(c.isProbeEnabled());
            }
        }
        CrimsonFingerprintPanel p = panel;
        if (p != null) {
            p.configChanged();
        }
    }

    private void syncToolbarTooltip(boolean enabled) {
        JToggleButton button = toolbarButton;
        if (button == null) {
            return;
        }
        String key =
                enabled
                        ? PREFIX + ".toolbar.toggle.on.tooltip"
                        : PREFIX + ".toolbar.toggle.off.tooltip";
        button.setToolTipText(Constant.messages.getString(key));
        button.getAccessibleContext().setAccessibleDescription(Constant.messages.getString(key));
    }

    /** Reloads the bundled + optional override detection catalog from the saved config. */
    public void reloadCatalog() {
        FingerprintConfig c = config;
        reloadCatalog(c == null ? "" : c.getCatalogOverridePath());
    }

    /** Reloads the catalog using a specific override path (eg. unsaved field in Options). */
    public void reloadCatalog(String overridePath) {
        Path override = null;
        if (overridePath != null && !overridePath.isBlank()) {
            try {
                override = Paths.get(overridePath.trim());
            } catch (RuntimeException e) {
                LOGGER.warn("Invalid catalog override path: {}", overridePath);
            }
        }
        FingerprintCatalog loaded = FingerprintCatalog.loadWithOverrides(override);
        for (String warning : loaded.getWarnings()) {
            LOGGER.warn("Crimson Fingerprint catalog: {}", warning);
            if (diagnostics != null) {
                diagnostics.record("catalog-warning", "", warning);
            }
        }
        catalog = loaded;
        if (diagnostics != null) {
            diagnostics.record(
                    "catalog-loaded",
                    "",
                    "techniques="
                            + loaded.getTechniques().size()
                            + ", vendors="
                            + loaded.getVendors().size()
                            + ", checks="
                            + loaded.getChecks().size()
                            + (loaded.getWarnings().isEmpty()
                                    ? ""
                                    : ", warnings=" + loaded.getWarnings().size()));
        }
    }

    /** Handles a parsed probe report from the reserved proxy endpoint. */
    public void processProbeReport(PendingProbe pending, JSONObject report) {
        try {
            FingerprintReport page = ReportProcessor.process(this, pending, report);
            if (page != null) {
                lastReportAt = System.currentTimeMillis();
                if (diagnostics != null) {
                    diagnostics.record(
                            "report",
                            page.getPageUrl(),
                            "phase="
                                    + page.getProbePhase()
                                    + ", checks="
                                    + page.getChecks().size()
                                    + ", techniques="
                                    + page.getTechniqueIdsCount()
                                    + ", reports="
                                    + page.getReportCount());
                }
            } else if (diagnostics != null && pending != null) {
                diagnostics.record("report-rejected", pending.pageUrl, "invalid or mismatched report");
            }
        } catch (RuntimeException e) {
            LOGGER.warn("Failed to process Crimson Fingerprint probe report: {}", e.getMessage());
            if (diagnostics != null && pending != null) {
                diagnostics.record("report-error", pending.pageUrl, e.getMessage());
            }
        }
    }

    // --- per-session persistence ---------------------------------------------

    private Path stateFile(long sessionId, String sessionFile) {
        String home;
        try {
            home = Constant.getZapHome();
        } catch (RuntimeException e) {
            home = ".";
        }
        return Paths.get(home, "crimsonfingerprint", SessionData.stateName(sessionId, sessionFile));
    }

    private void loadSessionState(long sessionId) {
        if (sessionId < 0 || store == null) {
            return;
        }
        loadingState = true;
        try {
            Path file = stateFile(sessionId, currentSessionFile);
            if (!Files.exists(file)) {
                file = stateFile(sessionId, "");
            }
            SessionStateStore.load(file, store);
        } finally {
            loadingState = false;
        }
        CrimsonFingerprintPanel p = panel;
        if (p != null) {
            p.refresh();
        }
    }

    private void saveSessionStateSoon() {
        if (loadingState || currentSessionId < 0) {
            return;
        }
        synchronized (stateLock) {
            // Do not restart a waiting timer. Steady traffic would delay the save for ever.
            if (pendingSaveTask != null) {
                return;
            }
            pendingSaveTask =
                    new TimerTask() {
                        @Override
                        public void run() {
                            synchronized (stateLock) {
                                pendingSaveTask = null;
                            }
                            saveCurrentSessionState();
                        }
                    };
            try {
                stateSaveTimer.schedule(pendingSaveTask, 1500L);
            } catch (IllegalStateException e) {
                // Timer cancelled during unload
            }
        }
    }

    private void cancelPendingSave() {
        synchronized (stateLock) {
            if (pendingSaveTask != null) {
                pendingSaveTask.cancel();
                pendingSaveTask = null;
            }
        }
    }

    private void saveCurrentSessionState() {
        synchronized (sessionLock) {
            long sessionId = currentSessionId;
            if (sessionId < 0 || store == null) {
                return;
            }
            try {
                Path file = stateFile(sessionId, currentSessionFile);
                SessionStateStore.save(file, store);
                // A session file that was moved, or a snapshot, has no file of its own. It uses
                // the file of the ID.
                Path shared = stateFile(sessionId, "");
                if (!file.equals(shared)) {
                    SessionStateStore.save(shared, store);
                }
            } catch (Exception e) {
                LOGGER.debug("Could not save Crimson Fingerprint session state: {}", e.getMessage());
            }
        }
    }

    @Override
    public void postInit() {
        super.postInit();
        // Re-apply the catalog override path after ZAP has loaded options from -config/config.xml.
        reloadCatalog();
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        try {
            saveCurrentSessionState();
        } catch (RuntimeException e) {
            // ignore
        }
        stateSaveTimer.cancel();
        if (store != null) {
            store.removeListener(saveListener);
        }
        toolbarButton = null;
        super.unload();
    }

    // --- accessors -----------------------------------------------------------

    public FingerprintConfig getConfig() {
        return config;
    }

    public FingerprintCatalog getCatalog() {
        return catalog;
    }

    public FingerprintStore getStore() {
        return store;
    }

    public FingerprintAlertHelper getAlertHelper() {
        return alertHelper;
    }

    public ProbeTokenStore getTokenStore() {
        return tokenStore;
    }

    public DiagnosticsLog getDiagnostics() {
        return diagnostics;
    }

    public long getLastReportAt() {
        return lastReportAt;
    }

    public FingerprintOptionsParam getOptionsParam() {
        return optionsParam;
    }

    public CrimsonFingerprintPanel getPanel() {
        CrimsonFingerprintPanel p = panel;
        if (p == null) {
            synchronized (this) {
                p = panel;
                if (p == null) {
                    p = new CrimsonFingerprintPanel(this);
                    panel = p;
                }
            }
        }
        return p;
    }

    public OptionsFingerprintPanel getOptionsPanel() {
        OptionsFingerprintPanel p = optionsPanel;
        if (p == null) {
            synchronized (this) {
                p = optionsPanel;
                if (p == null) {
                    p = new OptionsFingerprintPanel(this);
                    optionsPanel = p;
                }
            }
        }
        return p;
    }

    /** Returns the add-on icon, loading it from the bundled resource on first use. */
    public static ImageIcon getIcon() {
        ImageIcon icon = cachedIcon;
        if (icon == null) {
            URL url =
                    ExtensionCrimsonFingerprint.class.getResource(
                            "/com/crimsonwall/crimsonfingerprint/crimsonfingerprint-icon.png");
            if (url != null) {
                icon = DisplayUtils.getScaledIcon(new ImageIcon(url));
            }
            if (icon == null) {
                icon = new ImageIcon();
            }
            cachedIcon = icon;
        }
        return icon;
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString(PREFIX + ".desc");
    }
}
