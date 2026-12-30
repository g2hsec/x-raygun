package com.xraygun.burp;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import com.xraygun.burp.core.CapturedExchange;
import com.xraygun.burp.core.EnvelopeBuilder;
import com.xraygun.burp.core.ForwarderSettings;
import com.xraygun.burp.core.Json;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Proxy 처리기: 단일 인자 continueWith 로 메시지 그대로 통과(주석 변경 없음, 관찰 전용), messageId 별 기록 결합, 범위·사용 여부 필터, 예외 흡수, 큰 본문 처리. */
class ProxyCaptureTest {
    final AtomicLong clock = new AtomicLong(1_763_450_000_000L);
    final List<CapturedExchange> queued = new ArrayList<>();
    ForwarderSettings settings;

    @BeforeEach
    void setUp() {
        Fakes.installFactory();
        settings = ForwarderSettings.defaults();
        queued.clear();
    }

    ProxyCapture capture() {
        return new ProxyCapture(() -> settings, queued::add, "Burp Suite Professional 2025.12", clock::get, () -> "flow-fixed");
    }

    static HttpRequest loginRequest(boolean inScope) {
        return Fakes.request("POST", "/v1/login?access_token=abc", "HTTP/1.1",
                Fakes.headers("Host", "api.example.test", "Content-Type", "application/x-www-form-urlencoded"),
                "user=a&password=hunter2".getBytes(StandardCharsets.UTF_8), Fakes.service("api.example.test", 443, true, "203.0.113.10"), inScope);
    }

    static ForwarderSettings with(boolean scopeOnly, boolean enabled, int bodyLimit) {
        ForwarderSettings d = ForwarderSettings.defaults();
        return new ForwarderSettings(d.url, "", "auto", bodyLimit, true, "full", 20, 200, 10000, scopeOnly, enabled);
    }

    @Test
    void handlersPassMessagesThroughWithTheSingleArgumentContinueWith() throws Exception {
        ProxyCapture capture = capture();
        HttpRequest inner = loginRequest(true);
        Annotations notes = Fakes.annotations("메모");
        InterceptedRequest req = Fakes.intercepted(7, "127.0.0.1:8080", InetAddress.getByName("::1"), inner, notes);
        assertSame(req, capture.handleRequestReceived(req).request());
        assertSame(req, capture.handleRequestToBeSent(req).request());
        InterceptedResponse resp = Fakes.response(7, "127.0.0.1:8080", 200, "OK", "HTTP/1.1", Fakes.headers("Content-Type", "text/plain"),
                "ok".getBytes(), inner, notes);
        assertSame(resp, capture.handleResponseReceived(resp).response());
        assertSame(resp, capture.handleResponseToBeSent(resp).response());
        assertEquals(1, capture.captured());
        // 처리기별 Montoya 팩터리 호출 1회, 모두 단일 인자 (Montoya 규약: 주석 변경 없음, 주석 객체를 되돌려 쓰지 않음)
        List<String> methods = Fakes.ACTIONS.stream().map(Fakes.Action::factoryMethod).toList();
        assertEquals(List.of("requestInitialInterceptResultFollowUserRules", "requestFinalInterceptResultContinueWith",
                "responseInitialInterceptResultFollowUserRules", "responseFinalInterceptResultContinueWith"), methods);
        assertTrue(Fakes.ACTIONS.stream().allMatch(a -> a.arity() == 1 && a.annotations() == null), Fakes.ACTIONS.toString());
    }

    @Test
    @SuppressWarnings("unchecked")
    void requestRecordIsJoinedByMessageIdIntoTheQueuedEvent() throws Exception {
        settings = with(false, true, 262144);
        ProxyCapture capture = capture();
        HttpRequest inner = loginRequest(true);
        InterceptedRequest req = Fakes.intercepted(11, "192.168.0.10:8080", InetAddress.getByName("0:0:0:0:0:0:0:1"), inner,
                Fakes.annotations(""));
        capture.handleRequestReceived(req);
        clock.addAndGet(50);
        capture.handleRequestToBeSent(req);
        clock.addAndGet(150);
        InterceptedResponse resp = Fakes.response(11, "192.168.0.10:8080", 200, "OK", "HTTP/1.1",
                Fakes.headers("Content-Type", "application/json", "Set-Cookie", "sid=abcdef; Secure"), "{\"token\":\"t-1\"}".getBytes(), inner,
                Fakes.annotations("시험 메모"));
        capture.handleResponseReceived(resp);
        clock.addAndGet(20);
        capture.handleResponseToBeSent(resp);
        assertEquals(1, capture.captured());
        assertEquals(0, capture.pendingSize());
        assertEquals(1, queued.size());
        CapturedExchange x = queued.get(0);
        assertEquals("flow-fixed", x.flowId());
        assertEquals(11, x.messageId());
        Map<String, Object> evt = (Map<String, Object>) Json.parse(Json.compact(EnvelopeBuilder.build(x)));
        Map<String, Object> client = (Map<String, Object>) evt.get("client");
        assertEquals(java.util.Arrays.asList("::1", null), client.get("peername"));
        assertEquals(List.of("192.168.0.10", 8080L), client.get("sockname"));
        Map<String, Object> request = (Map<String, Object>) evt.get("request");
        assertEquals(1763450000.0, request.get("timestamp_start"));
        assertEquals(1763450000.05, request.get("timestamp_end"));
        assertEquals("/v1/login?access_token=<masked:3>", request.get("path"));
        Map<String, Object> response = (Map<String, Object>) evt.get("response");
        assertEquals(1763450000.2, response.get("timestamp_start"));
        assertEquals(1763450000.22, response.get("timestamp_end"));
        assertEquals("시험 메모", evt.get("comment"));
        assertEquals(Map.of("tool", "burp", "version", "Burp Suite Professional 2025.12"), evt.get("source"));
        String compact = Json.compact(evt);
        assertTrue(compact.contains("password=<masked:7>") && !compact.contains("hunter2") && !compact.contains("abcdef"), compact);
    }

    @Test
    @SuppressWarnings("unchecked")
    void defaultSettingsQueueRawValuesWithTheDerivedBlock() {
        capture().handleResponseToBeSent(Fakes.response(12, "127.0.0.1:8080", 200, "OK", "HTTP/1.1",
                Fakes.headers("Content-Type", "application/json", "Set-Cookie", "sid=abcdef; Secure"), "{\"token\":\"t-1\"}".getBytes(), loginRequest(true),
                Fakes.annotations("")));
        Map<String, Object> evt = (Map<String, Object>) Json.parse(Json.compact(EnvelopeBuilder.build(queued.get(0))));
        Map<String, Object> request = (Map<String, Object>) evt.get("request");
        Map<String, Object> response = (Map<String, Object>) evt.get("response");
        assertEquals("/v1/login?access_token=abc", request.get("path"));
        assertEquals("user=a&password=hunter2", ((Map<String, Object>) request.get("body")).get("text"));
        assertTrue(((List<Object>) response.get("headers")).contains(List.of("Set-Cookie", "sid=abcdef; Secure")), response.toString());
        assertEquals("{\"token\":\"t-1\"}", ((Map<String, Object>) response.get("body")).get("text"));
        assertEquals(Map.of("mask_mode", "off", "jwt", List.of(), "token_params", List.of("access_token")), evt.get("derived"));
    }

    @Test
    void scopeAndEnabledFiltersAndMissingRecords() {
        ProxyCapture capture = capture();
        settings = with(true, true, 262144);
        capture.handleResponseToBeSent(Fakes.response(1, "*:8080", 204, "No Content", "HTTP/1.1", Fakes.headers(), new byte[0],
                loginRequest(false), Fakes.annotations(null)));
        assertEquals(0, capture.captured());
        InterceptedResponse resp = Fakes.response(2, "*:8080", 204, "No Content", "HTTP/1.1", Fakes.headers(), new byte[0], loginRequest(true),
                Fakes.annotations(null));
        capture.handleResponseToBeSent(resp);
        assertEquals(1, capture.captured());
        CapturedExchange x = queued.get(0);
        assertNull(x.clientIp());
        assertEquals("*:8080", x.listener());
        assertNull(x.times().requestReceivedMs());
        assertEquals(1_763_450_000_000L, x.times().responseSentMs());
        assertEquals("", x.notes());
        settings = with(false, false, 262144);
        capture.handleResponseToBeSent(resp);
        assertEquals(1, capture.captured());
        settings = ForwarderSettings.defaults();
        capture.deactivate();
        capture.handleResponseToBeSent(resp);
        assertEquals(1, capture.captured());
    }

    @Test
    void failuresInsideHandlersNeverReachBurp() {
        ProxyCapture capture = capture();
        HttpRequest broken = Fakes.proxy(HttpRequest.class, Fakes.map("isInScope", true));
        InterceptedResponse resp = Fakes.response(3, "127.0.0.1:8080", 200, "OK", "HTTP/1.1", Fakes.headers(), new byte[0], broken,
                Fakes.annotations(""));
        assertSame(resp, capture.handleResponseToBeSent(resp).response());
        assertEquals(1, capture.skipped());
        // 모든 접근자(messageId·annotations 포함)가 실패하는 메시지: 네 처리기 모두 받은 메시지를 그대로 반환 (반환 경로는 접근자 미호출)
        InterceptedRequest brokenRequest = Fakes.proxy(InterceptedRequest.class, Fakes.map());
        InterceptedResponse brokenResponse = Fakes.proxy(InterceptedResponse.class, Fakes.map());
        assertSame(brokenRequest, capture.handleRequestReceived(brokenRequest).request());
        assertSame(brokenRequest, capture.handleRequestToBeSent(brokenRequest).request());
        assertSame(brokenResponse, capture.handleResponseReceived(brokenResponse).response());
        assertSame(brokenResponse, capture.handleResponseToBeSent(brokenResponse).response());
        assertEquals(5, capture.skipped());
        assertTrue(queued.isEmpty());
        assertTrue(Fakes.ACTIONS.stream().allMatch(a -> a.arity() == 1), Fakes.ACTIONS.toString());
    }

    @Test
    void largeBodiesAreReadInPiecesAndBoundedBeforeQueueing() {
        byte[] big = new byte[3 * 1024 * 1024 + 7];
        java.util.Arrays.fill(big, (byte) 'q');
        HttpRequest inner = Fakes.request("GET", "/big", "HTTP/1.1", Fakes.headers("Host", "api.example.test"), new byte[0],
                Fakes.service("api.example.test", 443, true, null), true);
        CapturedExchange x = capture().capture(Fakes.response(4, "127.0.0.1:8080", 200, "OK", "HTTP/1.1",
                Fakes.headers("Content-Type", "text/plain"), big, inner, Fakes.annotations("")), inner, null, settings);
        assertEquals((long) big.length, x.response().body().size());
        assertEquals(big.length, x.response().body().content().length);
        assertNull(x.serverIp());
        byte[] huge = new byte[5 * 1024 * 1024];
        java.util.Arrays.fill(huge, (byte) 'h');
        CapturedExchange y = capture().capture(Fakes.response(5, "127.0.0.1:8080", 200, "OK", "HTTP/1.1",
                Fakes.headers("Content-Type", "text/plain"), huge, inner, Fakes.annotations("")), inner, null, with(false, true, 1000));
        assertEquals(1000 + 4096, y.response().body().content().length);
        assertEquals((long) huge.length, y.response().body().size());
        assertTrue(y.response().body().sha256() != null);
    }
}
