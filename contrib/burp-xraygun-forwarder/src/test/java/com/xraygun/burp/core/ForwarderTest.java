package com.xraygun.burp.core;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.ConnectException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.zip.GZIPInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 전송기: proxy_addon.py 의 배치·Content-Length·gzip·토큰·413/429·재시도·보존·폐기 시험과 같은 시나리오 (가짜 전송). */
class ForwarderTest {
    /** 요청을 기록하고 응답 상태를 차례로 돌려주는 가짜 전송 (null = 연결 실패). */
    static final class FakeTransport implements Transport {
        final List<Map<String, String>> headers = Collections.synchronizedList(new ArrayList<>());
        final List<Map<String, Object>> bodies = Collections.synchronizedList(new ArrayList<>());
        final List<Integer> wire = Collections.synchronizedList(new ArrayList<>());
        final List<Integer> statuses = Collections.synchronizedList(new ArrayList<>());
        volatile boolean down;
        volatile Integer rejectOver;
        final AtomicInteger attempts = new AtomicInteger();

        @Override
        @SuppressWarnings("unchecked")
        public Reply post(String url, byte[] payload, Map<String, String> h, Duration timeout) throws IOException {
            attempts.incrementAndGet();
            if (down) {
                throw new ConnectException("Connection refused");
            }
            byte[] data = "gzip".equals(h.get("Content-Encoding")) ? new GZIPInputStream(new ByteArrayInputStream(payload)).readAllBytes() : payload;
            Map<String, Object> doc = (Map<String, Object>) Json.parse(new String(data, StandardCharsets.UTF_8));
            int status;
            synchronized (statuses) {
                status = statuses.isEmpty() ? 200 : statuses.remove(0);
            }
            int count = ((List<Object>) doc.get("events")).size();
            if (status == 200 && rejectOver != null && count > rejectOver) {
                status = 413;
            }
            headers.add(h);
            wire.add(payload.length);
            if (status == 200) {
                bodies.add(doc);
                return new Reply(200, ("{\"ok\":true,\"accepted\":" + count + ",\"rejected\":[]}").getBytes(StandardCharsets.UTF_8));
            }
            return new Reply(status, ("{\"detail\":\"status " + status + "\"}").getBytes(StandardCharsets.UTF_8));
        }

        @SuppressWarnings("unchecked")
        List<String> flowIds() {
            List<String> ids = new ArrayList<>();
            synchronized (bodies) {
                for (Map<String, Object> doc : bodies) {
                    for (Object e : (List<Object>) doc.get("events")) {
                        ids.add((String) ((Map<String, Object>) e).get("flow_id"));
                    }
                }
            }
            return ids;
        }
    }

    static final class Logs implements Forwarder.Log {
        final List<String> lines = Collections.synchronizedList(new ArrayList<>());

        @Override
        public void info(String message) {
            lines.add("INFO " + message);
        }

        @Override
        public void warn(String message) {
            lines.add("WARN " + message);
        }

        boolean any(String part) {
            synchronized (lines) {
                return lines.stream().anyMatch(l -> l.contains(part));
            }
        }
    }

    static ForwarderSettings settings(int batchSize, int batchMs, int queue, String token) {
        return new ForwarderSettings(ForwarderSettings.DEFAULT_URL, token, "auto", 262144, true, "full", batchSize, batchMs, queue, false, true);
    }

    static Forwarder forwarder(ForwarderSettings s, Transport t, Logs logs, double... backoff) {
        return new Forwarder(s, t, logs, "test", System::nanoTime, seconds -> { }, name -> null, backoff.length == 0 ? new double[] {0.05} : backoff);
    }

    static CapturedExchange exchange(int n, byte[] responseBody) {
        List<String[]> reqHeaders = List.<String[]>of(new String[] {"Host", "api.example.test"});
        List<String[]> respHeaders = List.<String[]>of(new String[] {"Content-Type", "text/plain"});
        return new CapturedExchange("flow-" + n, n, "Burp test", "127.0.0.1:8080", "127.0.0.1", true, "api.example.test", 443, null,
                new CapturedExchange.Times(1000L + n, 1001L + n, 1002L + n, 1003L + n), "",
                new CapturedExchange.Request("GET", "/item/" + n, "HTTP/1.1", reqHeaders, BodyCapture.capture(ByteSource.of(new byte[0]), reqHeaders, 262144)),
                new CapturedExchange.Response(200, "OK", "HTTP/1.1", respHeaders, BodyCapture.capture(ByteSource.of(responseBody), respHeaders, 262144)),
                new CapturedExchange.CaptureConfig("full", 262144, true, "auto"));
    }

    static CapturedExchange exchange(int n) {
        return exchange(n, ("body " + n).getBytes(StandardCharsets.UTF_8));
    }

    static void await(BooleanSupplier condition, String what) throws InterruptedException {
        long deadline = System.nanoTime() + 10_000_000_000L;
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("시간 초과: " + what);
            }
            Thread.sleep(5);
        }
    }

    @Test
    void invalidEnvironmentTokenFailsTheBatchWithoutKillingTheWorker() throws Exception {
        FakeTransport t = new FakeTransport();
        Logs logs = new Logs();
        AtomicReference<String> envToken = new AtomicReference<>("tok-0123456789abcdef\n");
        Forwarder f = new Forwarder(settings(1, 10, 1000, ""), t, logs, "test", System::nanoTime, seconds -> { },
                name -> ForwarderSettings.TOKEN_ENV.equals(name) ? envToken.get() : null, new double[] {0.05});
        f.start();
        assertTrue(f.enqueue(exchange(1)));
        await(() -> f.status().failed() == 1, "토큰 형식 오류 실패 집계");
        assertEquals(0, t.attempts.get());
        assertTrue(f.status().running());
        assertEquals(0, f.status().held());
        assertTrue(logs.any("환경 변수 XRAYGUN_INGEST_TOKEN 은 줄바꿈·제어 문자 없는 Latin-1 문자열 (현재 값: 21자, 21번째 문자 U+000A) → 토큰 값 확인"));
        assertFalse(logs.any("tok-0123456789abcdef"));
        envToken.set("tok-0123456789abcdef");
        assertTrue(f.enqueue(exchange(2)));
        await(() -> f.status().sent() == 1, "토큰 수정 후 전송");
        assertEquals("Bearer tok-0123456789abcdef", t.headers.get(0).get("Authorization"));
        assertEquals(List.of("flow-2"), t.flowIds());
        assertEquals(0, f.stop(5));
    }

    @Test
    void unexpectedTransportExceptionsAreCountedAndTheWorkerKeepsRunning() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        FakeTransport ok = new FakeTransport();
        Transport flaky = (url, payload, headers, timeout) -> {
            if (calls.incrementAndGet() == 1) {
                throw new IllegalArgumentException("invalid header value: \"Bearer x\"");
            }
            return ok.post(url, payload, headers, timeout);
        };
        Logs logs = new Logs();
        Forwarder f = forwarder(settings(1, 10, 1000, "tok"), flaky, logs);
        f.start();
        assertTrue(f.enqueue(exchange(1)));
        await(() -> f.status().failed() == 1, "요청 작성 오류 실패 집계");
        assertTrue(f.status().running());
        assertEquals(0, f.status().held());
        assertTrue(logs.any("전송 요청 작성 실패(IllegalArgumentException: invalid header value"));
        assertTrue(f.enqueue(exchange(2)));
        await(() -> f.status().sent() == 1, "다음 배치 전송");
        assertEquals(List.of("flow-2"), ok.flowIds());
        assertEquals(2, calls.get());
        assertEquals(0, f.stop(5));
    }

    @Test
    void batchesCarryContentLengthSchemaUserAgentAndToken() throws Exception {
        FakeTransport t = new FakeTransport();
        Logs logs = new Logs();
        Forwarder f = forwarder(settings(5, 50, 1000, "s3cret-token"), t, logs);
        f.start();
        for (int i = 0; i < 12; i++) {
            assertTrue(f.enqueue(exchange(i)));
        }
        await(() -> f.status().sent() == 12, "12건 전송");
        assertEquals(0, f.stop(5));
        Map<String, String> h = t.headers.get(0);
        assertEquals("Bearer s3cret-token", h.get("Authorization"));
        assertEquals("application/json; charset=utf-8", h.get("Content-Type"));
        assertEquals("xraygun-burp-forwarder/test", h.get("User-Agent"));
        assertEquals(String.valueOf(t.wire.get(0)), h.get("Content-Length"));
        assertEquals("xraygun.flow/1", t.bodies.get(0).get("schema"));
        assertTrue(t.bodies.size() >= 3);
        List<String> ids = t.flowIds();
        for (int i = 0; i < 12; i++) {
            assertEquals("flow-" + i, ids.get(i));
        }
        assertTrue(logs.any("xraygun 전송 시작 → http://127.0.0.1:8765/api/flows"));
        assertTrue(f.summary(0).startsWith("xraygun 전송 종료: 전송 12건, 실패 0건, 폐기 0건, 서버 거부 0건"));
    }

    @Test
    void envTokenFallbackAndGzipOverEightKib() throws Exception {
        FakeTransport t = new FakeTransport();
        Forwarder f = new Forwarder(settings(1, 20, 1000, ""), t, new Logs(), "test", System::nanoTime, seconds -> { },
                name -> ForwarderSettings.TOKEN_ENV.equals(name) ? "from-env" : null, new double[] {0.05});
        f.start();
        f.enqueue(exchange(1, "x".repeat(20000).getBytes(StandardCharsets.UTF_8)));
        await(() -> f.status().sent() == 1, "전송");
        f.stop(5);
        assertEquals("Bearer from-env", t.headers.get(0).get("Authorization"));
        assertEquals("gzip", t.headers.get(0).get("Content-Encoding"));
        assertTrue(t.wire.get(0) < 20000);
    }

    @Test
    void halvesOn413AndRetries429() throws Exception {
        FakeTransport t = new FakeTransport();
        t.rejectOver = 3;
        Logs logs = new Logs();
        Forwarder f = forwarder(settings(8, 1000, 1000, ""), t, logs);
        f.start();
        for (int i = 0; i < 8; i++) {
            f.enqueue(exchange(i));
        }
        await(() -> f.status().sent() == 8, "분할 전송");
        assertTrue(logs.any("수집 상한 응답(413) → 배치 분할 (8건 → 4+4건)"));
        t.rejectOver = null;
        t.statuses.add(429);
        f.enqueue(exchange(100));
        await(() -> f.status().sent() == 9, "429 재시도");
        f.stop(5);
        assertEquals(0, f.status().failed());
    }

    @Test
    void singleOversizedEventIsResentWithoutBodies() throws Exception {
        FakeTransport t = new FakeTransport();
        t.statuses.add(413);
        Forwarder f = forwarder(settings(1, 20, 1000, ""), t, new Logs());
        f.start();
        f.enqueue(exchange(1));
        await(() -> f.status().sent() == 1, "본문 생략 재전송");
        f.stop(5);
        @SuppressWarnings("unchecked")
        Map<String, Object> evt = (Map<String, Object>) ((List<Object>) t.bodies.get(0).get("events")).get(0);
        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) ((Map<String, Object>) evt.get("response")).get("body");
        assertEquals("", body.get("text"));
        assertEquals(true, body.get("truncated"));
        assertEquals(6L, body.get("size"));
    }

    @Test
    void clientErrorsAreCountedWithoutRetrying() throws Exception {
        FakeTransport t = new FakeTransport();
        t.statuses.add(401);
        Logs logs = new Logs();
        Forwarder f = forwarder(settings(2, 20, 1000, ""), t, logs);
        f.start();
        f.enqueue(exchange(1));
        f.enqueue(exchange(2));
        await(() -> f.status().failed() == 2, "실패 계수");
        f.stop(5);
        assertEquals(1, t.attempts.get());
        assertTrue(logs.any("xraygun 전송 실패 누적 2건: 수집 토큰 불일치(401) → 확장 설정의 수집 토큰 또는 환경 변수 XRAYGUN_INGEST_TOKEN 확인"),
                logs.lines.toString());
        assertEquals("HTTP 401 status 401", f.status().lastError());
    }

    @Test
    void connectionFailureHoldsEventsAndDeliversThemInOrderAfterRecovery() throws Exception {
        FakeTransport t = new FakeTransport();
        t.down = true;
        Logs logs = new Logs();
        Forwarder f = forwarder(settings(2, 20, 1000, ""), t, logs, 0.05);
        f.start();
        for (int i = 0; i < 5; i++) {
            f.enqueue(exchange(i));
        }
        await(() -> f.status().held() == 5, "보존 5건");
        await(() -> logs.any("수집 서버 연결 실패(ConnectException: Connection refused) → 대기열 보존"), "연결 실패 경고");
        assertEquals(0, f.status().failed());
        assertEquals(0, f.status().dropped());
        t.down = false;
        f.enqueue(exchange(5));
        await(() -> f.status().sent() == 6, "재연결 후 전송");
        f.stop(5);
        assertEquals(List.of("flow-0", "flow-1", "flow-2", "flow-3", "flow-4", "flow-5"), t.flowIds());
        assertTrue(logs.any("수집 서버 재연결 → 보존 이벤트 전송 재개"));
    }

    @Test
    void retentionIsBoundedByTheQueueSetting() throws Exception {
        FakeTransport t = new FakeTransport();
        t.down = true;
        Logs logs = new Logs();
        Forwarder f = forwarder(settings(50, 20, 100, ""), t, logs, 30.0);
        f.start();
        for (int i = 0; i < 100; i++) {
            f.enqueue(exchange(i));
        }
        await(() -> f.status().held() == 100, "보존 100건");
        for (int i = 100; i < 130; i++) {
            f.enqueue(exchange(i));
        }
        await(() -> f.status().dropped() == 30, "상한 초과분 폐기");
        assertEquals(100, f.status().held());
        // 계수 증가 직후 같은 작업 스레드가 경고를 남기므로 기록을 기다린다
        await(() -> logs.any("수집 서버 미연결 중 보존 대기열 상한 초과 → 이벤트 폐기"), "폐기 경고");
        // 종료 단계의 마지막 재전송(실패 즉시)까지 끝난 뒤의 미전송 건수 (작업 스레드가 끝나기 전 반환하면 재전송 중인 묶음이 빠질 수 있음)
        int pending = f.stop(5);
        assertFalse(f.status().running());
        assertEquals(100, pending);
        assertTrue(f.summary(pending).contains("미전송 100건"));
    }

    @Test
    void queueFullDropsWithoutBlocking() {
        FakeTransport t = new FakeTransport();
        Logs logs = new Logs();
        Forwarder f = forwarder(settings(1, 20, 100, ""), t, logs);
        for (int i = 0; i < 100; i++) {
            assertTrue(f.enqueue(exchange(i)));
        }
        assertFalse(f.enqueue(exchange(100)));
        assertEquals(1, f.status().dropped());
        assertTrue(logs.any("xraygun 전송 대기열 포화 → 이벤트 폐기"));
        assertEquals(100, f.stop(0.1));
    }

    @Test
    void remoteCollectorWarnsOnceAndMilestonesAreSparse() {
        Logs logs = new Logs();
        ForwarderSettings remote = new ForwarderSettings("http://192.0.2.5:8765/api/flows", "", "auto", 262144, true, "full", 20, 200, 10000,
                false, true);
        Forwarder f = forwarder(remote, new FakeTransport(), logs);
        f.applySettings(remote);
        assertEquals(1, logs.lines.stream().filter(l -> l.contains("수집 주소가 루프백 외 호스트(192.0.2.5)")).count());
        assertTrue(Forwarder.milestone(1) && Forwarder.milestone(10) && Forwarder.milestone(1000));
        assertFalse(Forwarder.milestone(2) || Forwarder.milestone(20) || Forwarder.milestone(110) || Forwarder.milestone(0));
        assertEquals("1", Forwarder.g(1.0));
        assertEquals("0.25", Forwarder.g(0.25));
        assertNull(f.status().lastError());
    }

    @Test
    void detailReadsJsonDetailOrPlainText() {
        assertEquals("x", Forwarder.detail("{\"detail\": \"x\"}".getBytes()));
        assertEquals("", Forwarder.detail("[1]".getBytes()));
        assertEquals("plain text", Forwarder.detail(" plain text ".getBytes()));
    }
}
