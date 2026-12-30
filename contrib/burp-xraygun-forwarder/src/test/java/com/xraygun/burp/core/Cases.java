package com.xraygun.burp.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/** 골든 입력(src/test/resources/golden/cases.json) 해석: 사례 → CapturedExchange (Montoya 어댑터와 같은 BodyCapture 경로). */
public final class Cases {
    private Cases() {
    }

    /** 골든 디렉터리 (Gradle 이 시스템 속성으로 전달, 없으면 작업 디렉터리 기준). */
    public static Path goldenDir() {
        String dir = System.getProperty("xraygun.goldenDir");
        return dir == null || dir.isEmpty() ? Path.of("src", "test", "resources", "golden") : Path.of(dir);
    }

    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> load() {
        try (InputStream in = Cases.class.getResourceAsStream("/golden/cases.json")) {
            String text = in != null ? new String(in.readAllBytes(), StandardCharsets.UTF_8)
                    : Files.readString(goldenDir().resolve("cases.json"), StandardCharsets.UTF_8);
            Map<String, Object> doc = (Map<String, Object>) Json.parse(text);
            return (List<Map<String, Object>>) doc.get("cases");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @SuppressWarnings("unchecked")
    static List<String[]> headers(Object raw) {
        List<String[]> out = new ArrayList<>();
        for (Object pair : (List<Object>) raw) {
            List<Object> p = (List<Object>) pair;
            out.add(new String[] {(String) p.get(0), (String) p.get(1)});
        }
        return out;
    }

    /** 본문 사양 {"text"} | {"b64"} | {"repeat": {"text", "count"}} | null → 바이트 (null 은 빈 본문). */
    @SuppressWarnings("unchecked")
    public static byte[] bodyBytes(Object spec) {
        if (spec == null) {
            return new byte[0];
        }
        Map<String, Object> m = (Map<String, Object>) spec;
        if (m.get("text") != null) {
            return ((String) m.get("text")).getBytes(StandardCharsets.UTF_8);
        }
        if (m.get("b64") != null) {
            return Base64.getDecoder().decode((String) m.get("b64"));
        }
        Map<String, Object> repeat = (Map<String, Object>) m.get("repeat");
        return ((String) repeat.get("text")).repeat(((Number) repeat.get("count")).intValue()).getBytes(StandardCharsets.UTF_8);
    }

    private static Long ms(Map<String, Object> times, String key) {
        Object v = times.get(key);
        return v == null ? null : ((Number) v).longValue();
    }

    @SuppressWarnings("unchecked")
    public static CapturedExchange exchange(Map<String, Object> c) {
        return exchange(c, (String) ((Map<String, Object>) c.get("settings")).get("mask_mode"));
    }

    /** 같은 캡처를 다른 마스킹 수준으로 해석 (off 원문 전송 시험). */
    @SuppressWarnings("unchecked")
    public static CapturedExchange exchange(Map<String, Object> c, String maskMode) {
        Map<String, Object> s = (Map<String, Object>) c.get("settings");
        Map<String, Object> cap = (Map<String, Object>) c.get("capture");
        int limit = ((Number) s.get("body_limit")).intValue();
        CapturedExchange.CaptureConfig cfg = new CapturedExchange.CaptureConfig(maskMode, limit,
                (Boolean) s.get("mask_headers"), (String) s.get("session"));
        Map<String, Object> req = (Map<String, Object>) cap.get("request");
        Map<String, Object> resp = (Map<String, Object>) cap.get("response");
        List<String[]> reqHeaders = headers(req.get("headers"));
        List<String[]> respHeaders = headers(resp.get("headers"));
        CapturedExchange.Request request = new CapturedExchange.Request((String) req.get("method"), (String) req.get("path"),
                (String) req.get("http_version"), reqHeaders, BodyCapture.capture(ByteSource.of(bodyBytes(req.get("body"))), reqHeaders, limit));
        CapturedExchange.Response response = new CapturedExchange.Response(((Number) resp.get("status")).intValue(), (String) resp.get("reason"),
                (String) resp.get("http_version"), respHeaders, BodyCapture.capture(ByteSource.of(bodyBytes(resp.get("body"))), respHeaders, limit));
        Map<String, Object> times = (Map<String, Object>) cap.get("times_ms");
        return new CapturedExchange((String) cap.get("flow_id"), ((Number) cap.get("message_id")).intValue(), (String) cap.get("burp_version"),
                (String) cap.get("listener"), (String) cap.get("client_ip"), (Boolean) cap.get("secure"), (String) cap.get("host"),
                ((Number) cap.get("port")).intValue(), (String) cap.get("server_ip"),
                new CapturedExchange.Times(ms(times, "request_received"), ms(times, "request_sent"), ms(times, "response_received"),
                        ms(times, "response_sent")), (String) cap.get("notes"), request, response, cfg);
    }
}
