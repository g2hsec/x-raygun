package com.xraygun.burp.core;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 설정 검증: 애드온 settings_from_options 와 같은 이름·범위·문구 (tests/test_proxy_addon.py test_settings_validation_messages 대응). */
class SettingsTest {
    private static String error(Map<String, String> values) {
        return assertThrows(ForwarderSettings.SettingsException.class, () -> ForwarderSettings.fromMap(values)).getMessage();
    }

    @Test
    void defaultsMatchTheAddonOptions() throws Exception {
        ForwarderSettings d = ForwarderSettings.fromMap(Map.of());
        assertEquals(ForwarderSettings.defaults(), d);
        assertEquals("http://127.0.0.1:8765/api/flows", d.url);
        assertEquals(262144, d.bodyLimit);
        assertEquals(20, d.batchSize);
        assertEquals(200, d.batchMs);
        assertEquals(10000, d.queue);
        assertEquals("off", d.maskMode);
        assertEquals("off", ForwarderSettings.fromMap(Map.of("xraygun_mask_mode", " ")).maskMode);
        assertEquals("full", ForwarderSettings.fromMap(Map.of("xraygun_mask_mode", "FULL")).maskMode);
        assertEquals("auto", d.session);
        assertTrue(d.maskHeaders && d.enabled && !d.scopeOnly);
    }

    @Test
    void validationMessagesAreTheAddonMessages() {
        assertEquals("xraygun_url 은 http:// 또는 https:// 주소 (현재 값: 'ftp://x')", error(Map.of("xraygun_url", "ftp://x")));
        assertEquals("xraygun_url 은 http:// 또는 https:// 주소 (현재 값: 'http://')", error(Map.of("xraygun_url", "http://")));
        assertEquals("xraygun_url 은 http:// 또는 https:// 주소 (현재 값: 'http://[::1/api')", error(Map.of("xraygun_url", "http://[::1/api")));
        assertEquals("xraygun_mask_mode 는 off, partial 또는 full (현재 값: 'half')", error(Map.of("xraygun_mask_mode", "half")));
        assertEquals("xraygun_batch_size 은 1 이상 500 이하 정수 (현재 값: 501)", error(Map.of("xraygun_batch_size", "501")));
        assertEquals("xraygun_body_limit 은 0 이상 4194304 이하 정수 (현재 값: 'abc')", error(Map.of("xraygun_body_limit", "abc")));
        assertEquals("xraygun_batch_ms 은 10 이상 60000 이하 정수 (현재 값: 9)", error(Map.of("xraygun_batch_ms", "9")));
        assertEquals("xraygun_queue 은 100 이상 1000000 이하 정수 (현재 값: 99)", error(Map.of("xraygun_queue", "99")));
        assertEquals("xraygun_enabled 은 true 또는 false (현재 값: 'maybe')", error(Map.of("xraygun_enabled", "maybe")));
    }

    @Test
    void tokensWithLineBreaksControlOrNonLatin1CharactersAreRejectedWithoutEchoingThem() {
        String msg = error(Map.of("xraygun_token", "tok-from-file-0123\n"));
        assertEquals("xraygun_token 은 줄바꿈·제어 문자 없는 Latin-1 문자열 (현재 값: 19자, 19번째 문자 U+000A)", msg);
        assertFalse(msg.contains("tok-from-file"));
        assertTrue(error(Map.of("xraygun_token", "토큰토큰토큰토큰")).contains("1번째 문자 U+D1A0"));
        assertTrue(error(Map.of("xraygun_token", "a\u0000b")).contains("2번째 문자 U+0000"));
    }

    @Test
    void valuesAreParsedAndTokenStaysOutOfThePersistedMap() throws Exception {
        Map<String, String> v = new HashMap<>();
        v.put("xraygun_url", " https://[::1]:9443/api/flows ");
        v.put("xraygun_token", "tok");
        v.put("xraygun_mask_mode", "PARTIAL");
        v.put("xraygun_session", "  ");
        v.put("xraygun_scope_only", "yes");
        v.put("xraygun_enabled", "0");
        ForwarderSettings s = ForwarderSettings.fromMap(v);
        assertEquals("https://[::1]:9443/api/flows", s.url);
        assertEquals("partial", s.maskMode);
        assertEquals("auto", s.session);
        assertTrue(s.scopeOnly);
        assertFalse(s.enabled);
        assertFalse(s.toMap(false).containsKey("xraygun_token"));
        assertEquals("tok", s.toMap(true).get("xraygun_token"));
        assertFalse(s.toString().contains("tok\""));
        assertTrue(s.toString().contains("token=설정"));
        assertEquals("tok", s.resolvedToken(name -> "env"));
        ForwarderSettings noToken = ForwarderSettings.fromMap(Map.of());
        assertEquals("env-token", noToken.resolvedToken(name -> ForwarderSettings.TOKEN_ENV.equals(name) ? "env-token" : null));
        assertEquals("", noToken.resolvedToken(name -> null));
    }

    @Test
    void loopbackDetectionFollowsTheAddon() {
        for (String host : new String[] {"localhost", "LOCALHOST", "ip6-localhost", "127.0.0.1", "127.8.9.10", "::1", "[::1]"}) {
            assertTrue(ForwarderSettings.isLoopbackHost(host), host);
        }
        for (String host : new String[] {"", "192.168.0.10", "api.example.test", "10.0.2.2", "::2"}) {
            assertFalse(ForwarderSettings.isLoopbackHost(host), host);
        }
        assertEquals("::1", ForwarderSettings.hostname("[::1]:8765"));
        assertEquals("example.test", ForwarderSettings.hostname("user:pw@Example.TEST:80"));
    }
}
