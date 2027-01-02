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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonfingerprint.model.FingerprintReport;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.util.Locale;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.model.SiteMap;
import org.zaproxy.zap.utils.I18N;

/**
 * A "Save as" copy has the session ID of the original. The state that the user adds in the copy
 * must not show in the original.
 */
class CopiedSessionTest {

    private final Session session = mock(Session.class);
    private final ExtensionCrimsonFingerprint extension = new ExtensionCrimsonFingerprint();
    private SessionChangedListener listener;

    /** The values that the test replaces. The other tests of the run must get them again. */
    private Object modelBefore;

    private I18N messagesBefore;
    private String homeBefore;

    private static Field modelField() throws ReflectiveOperationException {
        // Model.setSingletonForTesting does not accept null, so set the field.
        Field field = Model.class.getDeclaredField("model");
        field.setAccessible(true);
        return field;
    }

    @BeforeEach
    void keepTheValues() throws ReflectiveOperationException {
        modelBefore = modelField().get(null);
        messagesBefore = Constant.messages;
        homeBefore = Constant.getZapHome();
    }

    @AfterEach
    void putTheValuesBack() throws ReflectiveOperationException {
        modelField().set(null, modelBefore);
        Constant.messages = messagesBefore;
        if (homeBefore != null) {
            Constant.setZapHome(homeBefore);
        }
    }

    private void start(Path home) throws Exception {
        Constant.setZapHome(home.toString());
        Constant.messages = new I18N(Locale.ENGLISH);
        Model model = mock(Model.class);
        when(model.getSession()).thenReturn(session);
        Model.setSingletonForTesting(model);
        when(session.getSessionId()).thenReturn(5L);
        file(home, "crimson-original");
        tree();
        ExtensionHook hook = mock(ExtensionHook.class);
        extension.hook(hook);
        ArgumentCaptor<SessionChangedListener> captor =
                ArgumentCaptor.forClass(SessionChangedListener.class);
        verify(hook).addSessionListener(captor.capture());
        listener = captor.getValue();
    }

    private void file(Path home, String name) {
        when(session.getFileName()).thenReturn(home.resolve(name + ".session").toString());
    }

    private void tree() {
        SiteMap tree = mock(SiteMap.class);
        when(session.getSiteTree()).thenReturn(tree);
    }

    /** "Save as": the same data with another file name. */
    private void saveAs(Path home, String name) {
        listener.sessionAboutToChange(null);
        file(home, name);
        listener.sessionChanged(session);
    }

    /** Open: another file, and ZAP builds a new Sites tree. */
    private void open(Path home, String name) {
        listener.sessionAboutToChange(null);
        file(home, name);
        tree();
        listener.sessionChanged(session);
    }

    @Test
    void theOriginalAndItsCopyKeepTheirOwnState(@TempDir Path home) throws Exception {
        start(home);
        add("CW-original");
        saveAs(home, "crimson-copy");
        assertTrue(has("CW-original"), "Save as lost the state");
        add("CW-copy");

        open(home, "crimson-original");
        assertTrue(has("CW-original"));
        assertFalse(has("CW-copy"), "The original shows the state of the copy");

        open(home, "crimson-copy");
        assertTrue(has("CW-original") && has("CW-copy"), "The copy lost its state");

        // A snapshot or a moved file has no state of its own. It gets the state of the ID.
        open(home, "crimson-moved");
        assertTrue(has("CW-original"), "A moved session file lost its state");
        extension.unload();
    }

    private void add(String name) {
        extension
                .getStore()
                .putPage(
                        new FingerprintReport(
                                "https://crimsonwall.com/" + name, "crimsonwall.com", 1));
    }

    private boolean has(String name) {
        return extension.getStore().getPage("https://crimsonwall.com/" + name) != null;
    }
}
