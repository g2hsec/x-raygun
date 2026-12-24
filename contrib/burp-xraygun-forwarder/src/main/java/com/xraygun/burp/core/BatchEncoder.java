package com.xraygun.burp.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;

/** encode_batch: {"schema", "events"} 배치 본문과 머리 (8 KiB 초과 gzip, Content-Length 항상, Bearer 토큰 선택). */
public final class BatchEncoder {
    private BatchEncoder() {
    }

    public static final int GZIP_OVER = 8 * 1024;
    public static final String USER_AGENT_PREFIX = "xraygun-burp-forwarder";

    /** 부호화 결과: wire = 전송 바이트(gzip 가능), rawLength = 압축 전 JSON 바이트 수 (서버 해제 상한 비교용). */
    public record Encoded(byte[] wire, int rawLength, Map<String, String> headers) {
    }

    public static Encoded encode(List<Map<String, Object>> events, String token, String version) {
        Map<String, Object> batch = new LinkedHashMap<>();
        batch.put("schema", EnvelopeBuilder.SCHEMA);
        batch.put("events", events);
        byte[] payload = Json.compact(batch).getBytes(StandardCharsets.UTF_8);
        int rawLength = payload.length;
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/json; charset=utf-8");
        headers.put("User-Agent", USER_AGENT_PREFIX + "/" + version);
        if (payload.length > GZIP_OVER) {
            payload = gzip(payload);
            headers.put("Content-Encoding", "gzip");
        }
        headers.put("Content-Length", Integer.toString(payload.length));
        if (token != null && !token.isEmpty()) {
            headers.put("Authorization", "Bearer " + token);
        }
        return new Encoded(payload, rawLength, headers);
    }

    static byte[] gzip(byte[] data) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(64, data.length / 4));
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(data);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return out.toByteArray();
    }
}
