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
package com.crimsonwall.crimsonfingerprint.diagnostics;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Bounded in-memory diagnostics log for probe injection, report and catalog events. */
public final class DiagnosticsLog {

    public static final int MAX_ENTRIES = 500;

    /** One diagnostic event. */
    public static final class Entry {
        public final long timestamp;
        public final String event;
        public final String url;
        public final String detail;

        Entry(long timestamp, String event, String url, String detail) {
            this.timestamp = timestamp;
            this.event = event;
            this.url = url == null ? "" : url;
            this.detail = detail == null ? "" : detail;
        }
    }

    private final Deque<Entry> entries = new ArrayDeque<>();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    public void addListener(Runnable listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public void removeListener(Runnable listener) {
        listeners.remove(listener);
    }

    public void record(String event, String url, String detail) {
        synchronized (this) {
            entries.addFirst(new Entry(System.currentTimeMillis(), event, url, detail));
            while (entries.size() > MAX_ENTRIES) {
                entries.removeLast();
            }
        }
        for (Runnable l : listeners) {
            try {
                l.run();
            } catch (RuntimeException e) {
                // ignore listener failures
            }
        }
    }

    public synchronized List<Entry> snapshot() {
        return new ArrayList<>(entries);
    }

    public void clear() {
        synchronized (this) {
            entries.clear();
        }
        for (Runnable l : listeners) {
            try {
                l.run();
            } catch (RuntimeException e) {
                // ignore
            }
        }
    }
}
