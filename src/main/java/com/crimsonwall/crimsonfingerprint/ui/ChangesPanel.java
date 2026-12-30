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

import java.awt.BorderLayout;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import org.json.JSONArray;
import org.json.JSONObject;
import org.parosproxy.paros.Constant;

/**
 * Structured "Changes" view for one page report: cookies/storage, DOM additions and outbound
 * requests are shown as sortable tables rather than a single text wall, and can be copied as text.
 */
public final class ChangesPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private final StorageTableModel storageModel = new StorageTableModel();
    private final DomTableModel domModel = new DomTableModel();
    private final RequestsTableModel requestsModel = new RequestsTableModel();
    private final JTable storageTable = new JTable(storageModel);
    private final JTable domTable = new JTable(domModel);
    private final JTable requestsTable = new JTable(requestsModel);
    private final JTabbedPane tabs = new JTabbedPane();

    public ChangesPanel() {
        super(new BorderLayout());
        configure(storageTable, new int[] {110, 240, 90, 80, 260});
        configure(domTable, new int[] {110, 80, 520});
        configure(requestsTable, new int[] {80, 360, 90, 90, 70, 260});
        tabs.addTab(title("crimsonfingerprint.changes.tab.storage", 0), new JScrollPane(storageTable));
        tabs.addTab(title("crimsonfingerprint.changes.tab.dom", 0), new JScrollPane(domTable));
        tabs.addTab(
                title("crimsonfingerprint.changes.tab.requests", 0),
                new JScrollPane(requestsTable));
        add(tabs, BorderLayout.CENTER);
    }

    private static void configure(JTable table, int[] widths) {
        table.setAutoCreateRowSorter(true);
        table.setFillsViewportHeight(true);
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        table.setDefaultRenderer(
                Object.class,
                new DefaultTableCellRenderer() {
                    private static final long serialVersionUID = 1L;

                    {
                        // Page data must not render as HTML.
                        putClientProperty("html.disable", Boolean.TRUE);
                    }

                    @Override
                    public java.awt.Component getTableCellRendererComponent(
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

    private static String title(String key, int count) {
        String base = Constant.messages.getString(key);
        return count > 0 ? base + " (" + count + ")" : base;
    }

    public void setArtifacts(JSONObject artifacts) {
        JSONObject a = artifacts == null ? new JSONObject() : artifacts;
        storageModel.set(a);
        domModel.set(a.optJSONArray("dom"));
        requestsModel.set(a.optJSONArray("requests"));
        tabs.setTitleAt(
                0,
                title("crimsonfingerprint.changes.tab.storage", storageModel.getRowCount())
                        + " \u2014 cookies "
                        + (a.optJSONArray("cookiesSet") == null
                                ? 0
                                : a.optJSONArray("cookiesSet").length()));
        tabs.setTitleAt(1, title("crimsonfingerprint.changes.tab.dom", domModel.getRowCount()));
        tabs.setTitleAt(
                2,
                title("crimsonfingerprint.changes.tab.requests", requestsModel.getRowCount()));
        revalidate();
        repaint();
    }

    public void clear() {
        setArtifacts(null);
    }

    /** Plain-text representation used by the Copy tab action. */
    public String buildText() {
        StringBuilder sb = new StringBuilder();
        sb.append(Constant.messages.getString("crimsonfingerprint.changes.tab.storage"))
                .append(":\n");
        for (int i = 0; i < storageModel.getRowCount(); i++) {
            sb.append("  ")
                    .append(storageModel.getValueAt(i, 0))
                    .append("  ")
                    .append(storageModel.getValueAt(i, 1))
                    .append(" (length ")
                    .append(storageModel.getValueAt(i, 2))
                    .append(")")
                    .append("  ")
                    .append(storageModel.getValueAt(i, 3))
                    .append(storageModel.getValueAt(i, 4) == null
                                    || String.valueOf(storageModel.getValueAt(i, 4)).isEmpty()
                            ? ""
                            : "  " + storageModel.getValueAt(i, 4))
                    .append("\n");
        }
        sb.append("\n")
                .append(Constant.messages.getString("crimsonfingerprint.changes.tab.dom"))
                .append(":\n");
        for (int i = 0; i < domModel.getRowCount(); i++) {
            sb.append("  <").append(domModel.getValueAt(i, 0)).append(">")
                    .append(Boolean.TRUE.equals(domModel.getValueAt(i, 1)) ? " [hidden]" : "")
                    .append("  ").append(domModel.getValueAt(i, 2)).append("\n");
        }
        sb.append("\n")
                .append(Constant.messages.getString("crimsonfingerprint.changes.tab.requests"))
                .append(":\n");
        for (int i = 0; i < requestsModel.getRowCount(); i++) {
            sb.append("  ")
                    .append(requestsModel.getValueAt(i, 0))
                    .append(" ")
                    .append(requestsModel.getValueAt(i, 1))
                    .append(" [")
                    .append(requestsModel.getValueAt(i, 2))
                    .append(", bytes=")
                    .append(requestsModel.getValueAt(i, 3))
                    .append(", count=")
                    .append(requestsModel.getValueAt(i, 4))
                    .append(requestsModel.getValueAt(i, 5) == null
                                    || String.valueOf(requestsModel.getValueAt(i, 5)).isEmpty()
                            ? ""
                            : ", " + requestsModel.getValueAt(i, 5))
                    .append("]\n");
        }
        return sb.toString();
    }

    // --- models ---------------------------------------------------------------

    private static final class StorageTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COL_KEYS = {
            "crimsonfingerprint.changes.col.area",
            "crimsonfingerprint.changes.col.key",
            "crimsonfingerprint.changes.col.length",
            "crimsonfingerprint.changes.col.status",
            "crimsonfingerprint.changes.col.note"
        };
        private final List<Object[]> rows = new ArrayList<>();

        void set(JSONObject a) {
            rows.clear();
            JSONArray cookiesSet = a.optJSONArray("cookiesSet");
            if (cookiesSet != null) {
                for (int i = 0; i < cookiesSet.length(); i++) {
                    rows.add(
                            new Object[] {
                                "cookie set", cookiesSet.optString(i, ""), "-", "set by script", ""
                            });
                }
            }
            JSONArray cookies = a.optJSONArray("cookies");
            if (cookies != null) {
                for (int i = 0; i < cookies.length(); i++) {
                    JSONObject c = cookies.optJSONObject(i);
                    if (c != null) {
                        rows.add(
                                new Object[] {
                                    "cookie",
                                    c.optString("name", ""),
                                    c.optInt("length", 0),
                                    "current",
                                    ""
                                });
                    }
                }
            }
            JSONObject storage = a.optJSONObject("storage");
            if (storage != null) {
                addStorage(storage.optJSONArray("local"), "localStorage");
                addStorage(storage.optJSONArray("session"), "sessionStorage");
            }
            fireTableDataChanged();
        }

        private void addStorage(JSONArray arr, String area) {
            if (arr == null) {
                return;
            }
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o != null) {
                    rows.add(
                            new Object[] {
                                area,
                                o.optString("name", ""),
                                o.optInt("length", 0),
                                o.optBoolean("added", false) ? "added" : "current",
                                ""
                            });
                }
            }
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
            return rows.get(rowIndex)[columnIndex];
        }
    }

    private static final class DomTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COL_KEYS = {
            "crimsonfingerprint.changes.col.tag",
            "crimsonfingerprint.changes.col.hidden",
            "crimsonfingerprint.changes.col.info"
        };
        private final List<Object[]> rows = new ArrayList<>();

        void set(JSONArray dom) {
            rows.clear();
            if (dom != null) {
                for (int i = 0; i < dom.length(); i++) {
                    JSONObject d = dom.optJSONObject(i);
                    if (d != null) {
                        rows.add(
                                new Object[] {
                                    d.optString("tag", ""),
                                    d.optBoolean("hidden", false),
                                    d.optString("info", "")
                                });
                    }
                }
            }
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
            return rows.get(rowIndex)[columnIndex];
        }
    }

    private static final class RequestsTableModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COL_KEYS = {
            "crimsonfingerprint.changes.col.method",
            "crimsonfingerprint.changes.col.url",
            "crimsonfingerprint.changes.col.transport",
            "crimsonfingerprint.changes.col.bytes",
            "crimsonfingerprint.changes.col.count",
            "crimsonfingerprint.changes.col.fields"
        };
        private final List<Object[]> rows = new ArrayList<>();

        void set(JSONArray requests) {
            rows.clear();
            if (requests != null) {
                for (int i = 0; i < requests.length(); i++) {
                    JSONObject r = requests.optJSONObject(i);
                    if (r == null) {
                        continue;
                    }
                    StringBuilder fields = new StringBuilder();
                    appendList(fields, r.optJSONArray("params"));
                    appendList(fields, r.optJSONArray("terms"));
                    rows.add(
                            new Object[] {
                                r.optString("method", ""),
                                r.optString("url", ""),
                                r.optString("transport", ""),
                                r.optLong("bytes", 0),
                                r.optInt("count", 1),
                                fields.toString()
                            });
                }
            }
            fireTableDataChanged();
        }

        private static void appendList(StringBuilder sb, JSONArray arr) {
            if (arr == null) {
                return;
            }
            for (int i = 0; i < arr.length(); i++) {
                if (sb.length() > 0) {
                    sb.append(", ");
                }
                sb.append(arr.optString(i, ""));
            }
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
            return rows.get(rowIndex)[columnIndex];
        }
    }
}
