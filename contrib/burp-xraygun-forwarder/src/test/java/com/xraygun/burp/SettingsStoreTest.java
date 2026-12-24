package com.xraygun.burp;

import com.xraygun.burp.core.ForwarderSettings;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 설정 저장소: 경로 결정 순서, 기본값 → Burp 환경 설정 → 설정 파일, 오류 시 대체, 토큰 비저장. */
class SettingsStoreTest {
    @TempDir
    Path tmp;

    static SettingsStore.Prefs prefs(Map<String, String> m) {
        return new SettingsStore.Prefs() {
            @Override
            public String get(String key) {
                return m.get(key);
            }

            @Override
            public void set(String key, String value) {
                m.put(key, value);
            }
        };
    }

    @Test
    void defaultPathPrefersPropertyThenEnvThenHome() {
        Map<String, String> props = new HashMap<>(Map.of("user.home", tmp.toString()));
        Map<String, String> env = new HashMap<>();
        assertEquals(tmp.resolve(".xraygun").resolve("burp-forwarder.properties"), SettingsStore.defaultPath(props::get, env::get));
        env.put(SettingsStore.ENV, tmp.resolve("env.properties").toString());
        assertEquals(tmp.resolve("env.properties"), SettingsStore.defaultPath(props::get, env::get));
        props.put(SettingsStore.PROPERTY, tmp.resolve("prop.properties").toString());
        assertEquals(tmp.resolve("prop.properties"), SettingsStore.defaultPath(props::get, env::get));
    }

    @Test
    void loadMergesPreferencesAndFile() throws Exception {
        Map<String, String> m = new HashMap<>(Map.of("xraygun_batch_size", "9", "xraygun_token", "should-not-be-read"));
        SettingsStore.Loaded none = new SettingsStore(prefs(new HashMap<>()), tmp.resolve("missing")).load();
        assertEquals(ForwarderSettings.defaults(), none.settings());
        assertEquals("기본값", none.source());
        assertNull(none.error());
        SettingsStore.Loaded fromPrefs = new SettingsStore(prefs(m), tmp.resolve("missing")).load();
        assertEquals(9, fromPrefs.settings().batchSize);
        assertEquals("", fromPrefs.settings().token);
        assertEquals("Burp 환경 설정", fromPrefs.source());
        Path file = tmp.resolve("f.properties");
        Files.writeString(file, "# 주석\nxraygun_token=file-token\nxraygun_session=캡처-1\n", StandardCharsets.UTF_8);
        SettingsStore.Loaded fromFile = new SettingsStore(prefs(m), file).load();
        assertEquals("file-token", fromFile.settings().token);
        assertEquals("캡처-1", fromFile.settings().session);
        assertEquals(9, fromFile.settings().batchSize);
        assertTrue(fromFile.source().startsWith("설정 파일 "));
    }

    @Test
    void invalidValuesFallBackWithAMessage() throws Exception {
        Path file = tmp.resolve("bad.properties");
        Files.writeString(file, "xraygun_batch_size=0\n", StandardCharsets.UTF_8);
        SettingsStore.Loaded loaded = new SettingsStore(prefs(new HashMap<>(Map.of("xraygun_mask_mode", "partial"))), file).load();
        assertEquals("partial", loaded.settings().maskMode);
        assertEquals(20, loaded.settings().batchSize);
        assertTrue(loaded.error().contains("설정 값 오류 → 설정 파일 제외 후 다시 해석: xraygun_batch_size 은 1 이상 500 이하 정수 (현재 값: 0)"),
                loaded.error());
        SettingsStore.Loaded both = new SettingsStore(prefs(new HashMap<>(Map.of("xraygun_queue", "5"))), file).load();
        assertEquals(ForwarderSettings.defaults(), both.settings());
        assertTrue(both.error().contains("Burp 환경 설정 값 오류 → 기본값 사용"), both.error());
    }

    @Test
    void saveNeverStoresTheToken() {
        Map<String, String> m = new HashMap<>();
        new SettingsStore(prefs(m), tmp.resolve("x")).save(new ForwarderSettings(ForwarderSettings.DEFAULT_URL, "secret-token", "auto", 1, true,
                "full", 1, 10, 100, false, true));
        assertFalse(m.containsKey("xraygun_token"));
        assertFalse(m.containsValue("secret-token"));
        assertEquals("1", m.get("xraygun_body_limit"));
    }
}
