package com.xraygun.burp.core;

import java.io.IOException;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * JDK HttpClient 전송: HTTP/1.1 고정(h2c 업그레이드 머리 없음), 프록시 미사용(기기 실험실의 시스템 프록시 설정이 수집 요청을 가로채지
 * 않게, Burp 자체 경유도 하지 않음), 리다이렉트 미추종. Content-Length 는 바이트 본문 길이로 HttpClient 가 항상 붙인다 (서버는 청크
 * 전송을 411 로 거부).
 */
public final class HttpTransport implements Transport {
    private static final Set<String> RESTRICTED = Set.of("content-length", "host", "connection", "expect", "upgrade");
    private final HttpClient client;

    public HttpTransport() {
        this.client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .proxy(HttpClient.Builder.NO_PROXY)
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    /** 시험·진단용: 시스템 프록시 선택기를 쓰는 전송 (기본 경로 아님). */
    HttpTransport(ProxySelector selector) {
        this.client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).proxy(selector)
                .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(5)).build();
    }

    @Override
    public Reply post(String url, byte[] payload, Map<String, String> headers, Duration timeout) throws IOException {
        HttpRequest.Builder builder;
        try {
            builder = HttpRequest.newBuilder(URI.create(url)).timeout(timeout).POST(HttpRequest.BodyPublishers.ofByteArray(payload));
        } catch (IllegalArgumentException e) {
            throw new IOException("잘못된 수집 주소: " + e.getMessage(), e);
        }
        for (Map.Entry<String, String> h : headers.entrySet()) {
            if (!RESTRICTED.contains(h.getKey().toLowerCase(Locale.ROOT))) {
                builder.header(h.getKey(), h.getValue());
            }
        }
        try {
            HttpResponse<byte[]> response = client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray());
            return new Reply(response.statusCode(), response.body() == null ? new byte[0] : response.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("전송 중단", e);
        }
    }
}
