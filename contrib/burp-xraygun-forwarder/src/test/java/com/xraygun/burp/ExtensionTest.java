package com.xraygun.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.BurpSuite;
import burp.api.montoya.core.Registration;
import burp.api.montoya.core.Version;
import burp.api.montoya.extension.Extension;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Persistence;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.ui.UserInterface;
import com.xraygun.burp.core.ForwarderSettings;
import com.xraygun.burp.core.Transport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.JComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 확장 초기화: 이름·처리기·설정 탭·언로드 처리기 등록, 설정 출처, 적용 값 저장(토큰 제외), 언로드 요약. */
class ExtensionTest {
    final List<String> output = Collections.synchronizedList(new ArrayList<>());
    final List<String> errors = Collections.synchronizedList(new ArrayList<>());
    final Map<String, String> prefs = new HashMap<>();
    final List<Object> registered = new ArrayList<>();
    final Map<String, Object> tabs = new HashMap<>();
    final List<ExtensionUnloadingHandler> unloaders = new ArrayList<>();
    final String[] name = new String[1];
    @TempDir
    Path tmp;

    @BeforeEach
    void isolateConfigFile() {
        System.setProperty(SettingsStore.PROPERTY, tmp.resolve("absent.properties").toString());
    }

    @AfterEach
    void clearConfigFile() {
        System.clearProperty(SettingsStore.PROPERTY);
    }

    MontoyaApi api(boolean failTab) {
        Registration registration = Fakes.proxy(Registration.class, Fakes.map("isRegistered", true, "deregister", null));
        Function<Object[], Object> register = a -> {
            registered.add(a[0]);
            return registration;
        };
        Proxy proxy = Fakes.proxy(Proxy.class, Fakes.map("registerRequestHandler", register, "registerResponseHandler", register));
        Logging logging = Fakes.proxy(Logging.class, Fakes.map("logToOutput", (Function<Object[], Object>) a -> {
            output.add(String.valueOf(a[0]));
            return null;
        }, "logToError", (Function<Object[], Object>) a -> {
            errors.add(String.valueOf(a[0]));
            return null;
        }));
        Preferences preferences = Fakes.proxy(Preferences.class, Fakes.map("getString", (Function<Object[], Object>) a -> prefs.get((String) a[0]),
                "setString", (Function<Object[], Object>) a -> {
                    prefs.put((String) a[0], (String) a[1]);
                    return null;
                }));
        Persistence persistence = Fakes.proxy(Persistence.class, Fakes.map("preferences", preferences));
        Extension extension = Fakes.proxy(Extension.class, Fakes.map("setName", (Function<Object[], Object>) a -> {
            name[0] = (String) a[0];
            return null;
        }, "registerUnloadingHandler", (Function<Object[], Object>) a -> {
            unloaders.add((ExtensionUnloadingHandler) a[0]);
            return registration;
        }));
        UserInterface ui = Fakes.proxy(UserInterface.class, Fakes.map("applyThemeToComponent", null, "registerSuiteTab",
                (Function<Object[], Object>) a -> {
                    if (failTab) {
                        throw new java.awt.HeadlessException("no display");
                    }
                    tabs.put((String) a[0], a[1]);
                    return registration;
                }));
        Version version = Fakes.proxy(Version.class, Fakes.map("toString", "Burp Suite Community Edition 2025.12"));
        BurpSuite burp = Fakes.proxy(BurpSuite.class, Fakes.map("version", version));
        return Fakes.proxy(MontoyaApi.class, Fakes.map("extension", extension, "logging", logging, "persistence", persistence, "proxy", proxy,
                "userInterface", ui, "burpSuite", burp));
    }

    static Transport okTransport() {
        return (url, payload, headers, timeout) -> new Transport.Reply(200, "{\"accepted\":1,\"rejected\":[]}".getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void initializeRegistersHandlersTabAndUnloader() {
        XraygunForwarderExtension ext = new XraygunForwarderExtension();
        ext.initialize(api(false), okTransport());
        assertEquals("xraygun forwarder", name[0]);
        assertEquals(2, registered.size());
        assertSame(registered.get(0), registered.get(1));
        assertTrue(registered.get(0) instanceof ProxyCapture);
        assertTrue(tabs.get("xraygun") instanceof JComponent);
        assertEquals(1, unloaders.size());
        assertTrue(output.stream().anyMatch(l -> l.startsWith("xraygun 전송 시작 → http://127.0.0.1:8765/api/flows")), output.toString());
        assertTrue(output.stream().anyMatch(l -> l.contains("설정 출처: 기본값") && l.contains("대상: Proxy 트래픽")), output.toString());
        assertEquals(ForwarderSettings.defaults(), ext.currentSettings());
        unloaders.get(0).extensionUnloaded();
        assertTrue(output.stream().anyMatch(l -> l.startsWith("xraygun 전송 종료: 전송 0건, 실패 0건, 폐기 0건, 서버 거부 0건")), output.toString());
        assertFalse(ext.forwarder().status().running());
    }

    @Test
    void headlessBurpStillForwardsAndPointsToTheConfigFile() {
        XraygunForwarderExtension ext = new XraygunForwarderExtension();
        ext.initialize(api(true), okTransport());
        assertTrue(tabs.isEmpty());
        assertTrue(errors.stream().anyMatch(l -> l.startsWith("설정 화면 등록 실패 (HeadlessException) → 설정 파일 ")), errors.toString());
        assertEquals(2, registered.size());
        unloaders.get(0).extensionUnloaded();
    }

    @Test
    void settingsFileOverridesPreferencesAndBadValuesFallBack() throws Exception {
        Path file = tmp.resolve("burp-forwarder.properties");
        Files.writeString(file, "xraygun_url=http://127.0.0.1:8926/api/flows\nxraygun_batch_size=7\nunknown_key=1\n", StandardCharsets.UTF_8);
        System.setProperty(SettingsStore.PROPERTY, file.toString());
        prefs.put("xraygun_batch_size", "3");
        prefs.put("xraygun_mask_mode", "partial");
        XraygunForwarderExtension ext = new XraygunForwarderExtension();
        ext.initialize(api(false), okTransport());
        ForwarderSettings s = ext.currentSettings();
        assertEquals("http://127.0.0.1:8926/api/flows", s.url);
        assertEquals(7, s.batchSize);
        assertEquals("partial", s.maskMode);
        assertTrue(errors.stream().anyMatch(l -> l.contains("설정 파일의 알 수 없는 키 무시: unknown_key")), errors.toString());
        assertTrue(output.stream().anyMatch(l -> l.contains("설정 출처: 설정 파일 " + file)), output.toString());
        unloaders.get(0).extensionUnloaded();
    }

    @Test
    void applyingFromTheTabUpdatesTheForwarderAndSavesPreferencesWithoutToken() {
        XraygunForwarderExtension ext = new XraygunForwarderExtension();
        ext.initialize(api(false), okTransport());
        SettingsPanel panel = ext.panel();
        assertNotNull(panel);
        ForwarderSettings next = new ForwarderSettings("http://127.0.0.1:8927/api/flows", "tab-token", "cap-burp", 1024, true, "partial", 50, 100,
                2000, true, true);
        panel.fill(next);
        assertEquals("적용 완료 → 다음 응답부터 새 설정 (대기 중 이벤트는 받은 시점 설정 유지)", panel.applyForm());
        assertEquals(next, ext.currentSettings());
        assertEquals(next, ext.forwarder().settings());
        assertEquals("http://127.0.0.1:8927/api/flows", prefs.get("xraygun_url"));
        assertEquals("cap-burp", prefs.get("xraygun_session"));
        assertEquals("true", prefs.get("xraygun_scope_only"));
        assertFalse(prefs.containsKey("xraygun_token"));
        unloaders.get(0).extensionUnloaded();
    }
}
