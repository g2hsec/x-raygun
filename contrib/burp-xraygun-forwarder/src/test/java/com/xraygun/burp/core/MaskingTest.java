package com.xraygun.burp.core;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.xraygun.burp.core.TestJwt.CLAIMS;
import static com.xraygun.burp.core.TestJwt.HEAD;
import static com.xraygun.burp.core.TestJwt.SIG;
import static com.xraygun.burp.core.TestJwt.TOKEN;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** tests/test_proxy_addon.py 의 마스킹·JWT·본문 시험과 같은 입력·같은 기대값 (규칙 동일성 확인). */
class MaskingTest {
    private static List<String[]> pairs(String... kv) {
        List<String[]> out = new ArrayList<>();
        for (int i = 0; i < kv.length; i += 2) {
            out.add(new String[] {kv[i], kv[i + 1]});
        }
        return out;
    }

    private static Map<String, String> asMap(List<List<String>> masked) {
        Map<String, String> m = new LinkedHashMap<>();
        for (List<String> pair : masked) {
            m.put(pair.get(0), pair.get(1));
        }
        return m;
    }

    @Test
    void headerMaskingRules() {
        assertEquals("Bearer <masked:19>", Masking.maskHeaderValue("Authorization", "Bearer opaque-secret-value", "full"));
        assertEquals("Basic <masked:12>", Masking.maskHeaderValue("Authorization", "Basic dXNlcjpwYXNz", "partial"));
        assertEquals("Bearer <masked:" + TOKEN.length() + ">", Masking.maskHeaderValue("Authorization", "Bearer " + TOKEN, "full"));
        assertEquals("Bearer " + HEAD + "." + CLAIMS + ".<masked:" + SIG.length() + ">",
                Masking.maskHeaderValue("Authorization", "Bearer " + TOKEN, "partial"));
        assertEquals("Bearer <masked:12>", Masking.maskHeaderValue("Authorization", "Bearer <masked:12>", "full"));
        assertEquals("<masked:8>", Masking.maskHeaderValue("authorization", "rawtoken", "full"));
        assertEquals("sid=<masked:6>; jwt=" + HEAD + "." + CLAIMS + ".<masked:" + SIG.length() + ">",
                Masking.maskHeaderValue("Cookie", "sid=abc123; jwt=" + TOKEN, "partial"));
        assertEquals("sid=<masked:16>; Path=/; HttpOnly; Secure; SameSite=Lax",
                Masking.maskHeaderValue("Set-Cookie", "sid=0123456789abcdef; Path=/; HttpOnly; Secure; SameSite=Lax", "full"));
        assertEquals("<masked:11>", Masking.maskHeaderValue("X-Api-Key", "AKIA-SECRET", "full"));
        Object[][] names = {{"X-User-Password", true}, {"x-session-key", true}, {"Pin-Code", true}, {"x-map-pin", false},
            {"content-type", false}, {"x-fcm-token", false}, {"X-Refresh-Token", true}, {"x-api-secret", true}};
        for (Object[] row : names) {
            assertEquals(row[1], Masking.headerNeedsMask((String) row[0]), (String) row[0]);
        }
        List<String[]> headers = pairs("Authorization", "Bearer abc", "Accept", "*/*", "x-dup", "1", "x-dup", "2");
        List<List<String>> masked = Masking.maskHeaderPairs(headers, "full", true);
        assertEquals(List.of(List.of("Authorization", "Bearer <masked:3>"), List.of("Accept", "*/*"), List.of("x-dup", "1"), List.of("x-dup", "2")),
                masked);
        assertEquals(List.of(List.of("Authorization", "Bearer abc"), List.of("Accept", "*/*"), List.of("x-dup", "1"), List.of("x-dup", "2")),
                Masking.maskHeaderPairs(headers, "full", false));
    }

    @Test
    void urlQueryAndPathMaskingCollectsTokenParams() {
        List<String> params = new ArrayList<>();
        String path = Masking.maskPath("/v1/items/" + TOKEN + "/a1B2c3D4e5F6g7H8i9J0k?lang=ko&access_token=abc%2Bdef&jwt=" + TOKEN + "&q=hello+world",
                "partial", params);
        assertEquals("/v1/items/" + HEAD + "." + CLAIMS + ".<masked:" + SIG.length() + ">/<masked:21>?lang=ko&access_token=<masked:7>"
                + "&jwt=" + HEAD + "." + CLAIMS + ".<masked:" + SIG.length() + ">&q=hello+world", path);
        assertEquals(List.of("access_token", "jwt"), params);
        List<String> params2 = new ArrayList<>();
        assertEquals("https://<masked:7>@api.example.test:8443/x?code=<masked:5>&next=%2Fhome#frag",
                Masking.maskUrl("https://user:pw@api.example.test:8443/x?code=12345&next=%2Fhome#frag", "full", params2));
        assertEquals(List.of("userinfo", "code"), params2);
        assertEquals("flag&k=v", Masking.maskQuery("flag&k=v", "full", new ArrayList<>()));
        assertEquals("<masked:23>", Masking.maskUrl("https://[::1/x?token=ab", "full", new ArrayList<>()));
    }

    @Test
    void offModeReturnsTheOriginalTextAndCollectsTheTokenParamsOfFullMode() {
        String path = "/v1/items/" + TOKEN + "/a1B2c3D4e5F6g7H8i9J0k?lang=ko&access_token=abc%2Bdef&jwt=" + TOKEN + "#sid=1";
        List<String> params = new ArrayList<>();
        assertEquals(path, Masking.maskPath(path, "off", params));
        assertEquals(List.of("access_token", "jwt", "sid"), params);
        List<String> urlParams = new ArrayList<>();
        for (String url : new String[] {"https://user:pw@api.example.test:8443/x?code=12345&next=%2Fhome#frag", "https://[::1/x?token=ab", "HTTP://H.test/?"}) {
            assertEquals(url, Masking.maskUrl(url, "off", urlParams));
        }
        assertEquals(List.of("userinfo", "code"), urlParams);
        List<String[]> headers = pairs("Authorization", "Bearer " + TOKEN, "Cookie", "a=1;b=2", "Referer", "https://a.example.test/?token=t-1", "X-JWT", TOKEN);
        assertEquals(Masking.maskHeaderPairs(headers, "full", false), Masking.maskHeaderPairs(headers, "off", true));
        for (String text : new String[] {"{\"password\": \"hunter2\", \"pin\": 1234}", "user=alice&password=hunter2", "token " + TOKEN, ""}) {
            assertEquals(text, Masking.maskText(text, "off", "application/json"));
        }
    }

    @Test
    void textMaskingJsonFormMultipartXmlAndJwt() {
        // Python json.dumps 기본 구분자 (", ", ": ") 의 본문
        String body = "{\"user\": \"alice\", \"password\": \"hunter2\", \"pin\": 1234, \"otp\": null, \"id_token\": \"" + TOKEN
                + "\", \"note\": \"eyJnot.a-jwt\"}";
        String full = Masking.maskText(body, "full", "application/json");
        assertTrue(full.contains("\"password\": \"<masked:7>\"") && full.contains("\"pin\": \"<masked:4>\"") && full.contains("\"otp\": null"), full);
        assertTrue(full.contains("\"id_token\": \"<masked:" + TOKEN.length() + ">\"") && full.contains("\"user\": \"alice\"")
                && full.contains("eyJnot.a-jwt"), full);
        String partial = Masking.maskText(body, "partial", "application/json");
        assertTrue(partial.contains("\"id_token\": \"" + HEAD + "." + CLAIMS + ".<masked:" + SIG.length() + ">\"") && !partial.contains(SIG));
        assertEquals("user=alice&password=<masked:7>&secret=", Masking.maskText("user=alice&password=hunter2&secret=", "full",
                "application/x-www-form-urlencoded"));
        String multipart = "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n--b\r\n"
                + "Content-Disposition: form-data; name=\"email\"\r\n\r\nalice@demo.test\r\n--b--\r\n";
        String maskedMp = Masking.maskText(multipart, "full", "multipart/form-data; boundary=b");
        assertTrue(!maskedMp.contains("hunter2") && maskedMp.contains("<masked:7>") && maskedMp.contains("alice@demo.test"));
        String xml = "<?xml version=\"1.0\"?><login><user>alice</user><password type=\"plain\">hunter2</password></login>";
        assertEquals("<?xml version=\"1.0\"?><login><user>alice</user><password type=\"plain\"><masked:7></password></login>",
                Masking.maskText(xml, "full", "application/xml"));
        assertEquals("token <masked:" + TOKEN.length() + "> end", Masking.maskText("token " + TOKEN + " end", "full", ""));
        String unsigned = TestJwt.jwt(TestJwt.claims("sub", "x"), "none", "");
        assertEquals("t=" + unsigned, Masking.maskText("t=" + unsigned, "partial", ""));
        assertEquals("", Masking.maskText("", "full", ""));
    }

    @Test
    void jsonScannerHandlesLongEscapedStringsWithoutRecursion() {
        String longValue = "\\\"".repeat(400_000);
        String text = "{\"note\": \"" + longValue + "\", \"password\": \"p4ss\"}";
        String masked = Masking.maskText(text, "full", "application/json");
        assertTrue(masked.endsWith("\"password\": \"<masked:4>\"}"));
        assertTrue(masked.contains(longValue));
        String longKey = "{\"" + "k".repeat(65) + "\": \"v\", \"token\": 7}";
        assertEquals("{\"" + "k".repeat(65) + "\": \"v\", \"token\": \"<masked:1>\"}", Masking.maskText(longKey, "full", ""));
    }

    @Test
    void formScannerMatchesRegexRetryOnLongKeys() {
        String key = "x".repeat(70) + "password";
        String text = key + "=s3cr3t&ok=1";
        String masked = Masking.maskText(text, "full", "application/x-www-form-urlencoded");
        assertEquals(key + "=<masked:6>&ok=1", masked);
    }

    @Test
    void jwtDerivationBeforeMasking() {
        List<Map<String, Object>> out = new ArrayList<>();
        String none = TestJwt.jwt(TestJwt.claims("sub", "y"), "none", "");
        Masking.deriveJwt("Bearer " + TOKEN + " and " + none + " and eyJbroken.zzzz", "authorization", out);
        assertEquals(2, out.size());
        Map<String, Object> first = out.get(0);
        Map<String, Object> expected = new LinkedHashMap<>();
        expected.put("where", "authorization");
        expected.put("alg", "HS256");
        expected.put("typ", "JWT");
        expected.put("kid", "k1");
        expected.put("exp", 1700007200.0);
        expected.put("iat", 1700000000.0);
        expected.put("nbf", null);
        expected.put("aud", "app,web");
        expected.put("age_hours", 2.0);
        expected.put("signed", true);
        assertEquals(expected, first);
        Map<String, Object> second = out.get(1);
        assertEquals("none", second.get("alg"));
        assertEquals(false, second.get("signed"));
        assertNull(second.get("exp"));
        List<Map<String, Object>> many = new ArrayList<>();
        Masking.deriveJwt(String.join(" ", java.util.Collections.nCopies(15, TOKEN)), "x", many);
        assertEquals(10, many.size());
    }

    @Test
    void nonCredentialHeadersMaskJwtsAndUrlTokens() {
        List<String[]> headers = pairs("X-JWT", TOKEN, "X-Firebase-AppCheck", TOKEN, "Authorization-Token", "t " + TOKEN,
                "Referer", "https://app.example.test/home?token=tok-0123456789&lang=ko",
                "Location", "com.example.app://cb?code=code-0123456789&state=xyz",
                "Content-Location", "/cb#access_token=frag-0123456789&x=1",
                "Link", "<https://api.example.test/n?sid=sid-0123456789>; rel=next", "Accept", "application/json");
        List<String> params = new ArrayList<>();
        Map<String, String> full = asMap(Masking.maskHeaderPairs(headers, "full", true, params));
        assertEquals("<masked:" + TOKEN.length() + ">", full.get("X-JWT"));
        assertEquals(full.get("X-JWT"), full.get("X-Firebase-AppCheck"));
        assertEquals("t <masked:" + TOKEN.length() + ">", full.get("Authorization-Token"));
        assertEquals("https://app.example.test/home?token=<masked:14>&lang=ko", full.get("Referer"));
        assertEquals("com.example.app://cb?code=<masked:15>&state=xyz", full.get("Location"));
        assertEquals("/cb#access_token=<masked:15>&x=1", full.get("Content-Location"));
        assertEquals("<https://api.example.test/n?sid=<masked:14>>; rel=next", full.get("Link"));
        assertEquals("application/json", full.get("Accept"));
        assertEquals(List.of("token", "code", "access_token", "sid"), params);
        Map<String, String> partial = asMap(Masking.maskHeaderPairs(headers, "partial", true));
        assertEquals(HEAD + "." + CLAIMS + ".<masked:" + SIG.length() + ">", partial.get("X-JWT"));
    }

    @Test
    void binaryDetectionAndTextDecoding() {
        assertTrue(Bodies.isBinary("abc".getBytes(), "image/png") && Bodies.isBinary("abc".getBytes(), "application/grpc")
                && Bodies.isBinary(new byte[] {'a', 0, 'b'}, "text/plain"));
        assertFalse(Bodies.isBinary("é".getBytes(StandardCharsets.UTF_16), "text/plain; charset=utf-16"));
        assertFalse(Bodies.isBinary(new byte[] {(byte) 0xFF, (byte) 0xFE, 'a', 0}, ""));
        assertFalse(Bodies.isBinary(new byte[] {1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3},
                "application/json"));
        byte[] all = new byte[256];
        for (int i = 0; i < 256; i++) {
            all[i] = (byte) i;
        }
        assertTrue(Bodies.isBinary(all, ""));
        assertFalse(Bodies.isBinary("한글 본문 텍스트".getBytes(StandardCharsets.UTF_8), ""));
        assertFalse(Bodies.mostlyBinary(new byte[0]));
        assertTrue(Bodies.mostlyBinary(new byte[] {1, 2, 3, 4}));
        byte[] latin = "café".getBytes(StandardCharsets.ISO_8859_1);
        assertEquals("café", Bodies.decodeText(latin, latin.length, "text/plain; charset=ISO-8859-1"));
        byte[] bom = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF, 'h', 'e', 'l', 'l', 'o'};
        assertEquals("hello", Bodies.decodeText(bom, bom.length, ""));
        byte[] u16 = "hi".getBytes(StandardCharsets.UTF_16);
        assertEquals("hi", Bodies.decodeText(u16, u16.length, ""));
        byte[] bad = {(byte) 0xFF, ' ', 'o', 'k'};
        assertEquals("� ok", Bodies.decodeText(bad, bad.length, "text/plain; charset=bogus"));
        assertEquals("가", Py.cutUtf8("가나다", 4));
        assertEquals("abc", Py.cutUtf8("abc", 10));
        assertEquals("a?b", Py.safe("a\uDCFFb"));
    }

    @Test
    void bodyDescriptorTruncatesAfterMaskingAndHashesFullBody() {
        byte[] content = ("{\"token\":\"opaque-token-value-0123456789\",\"k\":\"v\"}" + "x".repeat(100)).getBytes(StandardCharsets.UTF_8);
        List<Map<String, Object>> jwtOut = new ArrayList<>();
        Map<String, Object> desc = Bodies.descriptor(new BodySnapshot(content, true, "application/json", (long) content.length, false, null), 48,
                "full", "response_body", jwtOut);
        assertEquals(true, desc.get("present"));
        assertEquals((long) content.length, desc.get("size"));
        assertEquals(true, desc.get("truncated"));
        assertEquals(BodyCapture.sha256(content), desc.get("sha256"));
        String text = (String) desc.get("text");
        assertTrue(text.startsWith("{\"token\":\"<masked:29>\"") && text.getBytes(StandardCharsets.UTF_8).length <= 48);
        assertEquals("utf-8", desc.get("encoding"));
        byte[] bin = new byte[200];
        for (int i = 0; i < 200; i++) {
            bin[i] = (byte) i;
        }
        Map<String, Object> binary = Bodies.descriptor(new BodySnapshot(bin, true, "application/octet-stream", 200L, false, null), 16, "full", "x",
                new ArrayList<>());
        assertEquals("base64", binary.get("encoding"));
        assertEquals(16, Base64.getDecoder().decode((String) binary.get("text")).length);
        assertEquals(true, binary.get("truncated"));
        Map<String, Object> none = Bodies.descriptor(null, 10, "full", "x", new ArrayList<>());
        assertEquals(Map.of("present", false, "streamed", false, "size", 0L), none);
        Map<String, Object> empty = Bodies.descriptor(new BodySnapshot(new byte[0], true, "", 0L, false, null), 10, "full", "x", new ArrayList<>());
        assertEquals(Map.of("present", false, "streamed", false, "size", 0L), empty);
        Map<String, Object> sliced = Bodies.descriptor(new BodySnapshot("abc".getBytes(), false, "text/plain", 9_000_000L, false, "ff".repeat(32)),
                2, "full", "x", new ArrayList<>());
        assertEquals(9_000_000L, sliced.get("size"));
        assertEquals("ff".repeat(32), sliced.get("sha256"));
        assertEquals(false, sliced.get("decoded"));
        assertEquals("ab", sliced.get("text"));
        List<Map<String, Object>> withJwt = new ArrayList<>();
        byte[] jwtBody = ("{\"id_token\":\"" + TOKEN + "\"}").getBytes(StandardCharsets.UTF_8);
        Bodies.descriptor(new BodySnapshot(jwtBody, true, "application/json", (long) jwtBody.length, false, null), 4096, "partial",
                "response_body", withJwt);
        assertEquals("response_body", withJwt.get(0).get("where"));
    }
}
