package com.xraygun.burp;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import com.xraygun.burp.core.BodyCapture;
import com.xraygun.burp.core.CapturedExchange;
import com.xraygun.burp.core.ForwarderSettings;
import com.xraygun.burp.core.Ips;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Burp Proxy 처리기: 요청 단계에서 기기 IP·리스너·시각을 messageId 별로 기록하고, 응답이 기기로 돌아가기 직전(handleResponseToBeSent:
 * 가로채기·Match and replace 처리 뒤 실제 반환 응답) 요청·응답 한 쌍을 캡처해 전송기 대기열에 넣는다.
 *
 * <p>관찰 전용: 모든 처리기는 받은 메시지를 단일 인자 continueWith 로 그대로 돌려주며 (Montoya 규약: 주석 변경 없음) Burp 의 가로채기
 * 규칙을 따른다. 반환 경로는 메시지 접근자를 호출하지 않으므로 캡처 오류와 무관하게 항상 같은 결과 (캡처 오류는 흡수해 폐기 건수로만 남김,
 * 프록시 처리에 영향 없음). Proxy 도구 트래픽만 대상 (Repeater·Intruder 등 시험자가 만든 요청은 앱 증적이 아니므로 제외).
 */
final class ProxyCapture implements ProxyRequestHandler, ProxyResponseHandler {
    static final int PENDING_MAX = 10000;

    /** 요청 단계 기록. */
    static final class RequestInfo {
        final long receivedMs;
        volatile Long sentMs;
        volatile Long responseReceivedMs;
        final String listener;
        final String clientIp;

        RequestInfo(long receivedMs, String listener, String clientIp) {
            this.receivedMs = receivedMs;
            this.listener = listener;
            this.clientIp = clientIp;
        }
    }

    private final Supplier<ForwarderSettings> settings;
    private final Predicate<CapturedExchange> sink;
    private final String burpVersion;
    private final LongSupplier clock;
    private final Supplier<String> flowIds;
    private final Map<Integer, RequestInfo> pending = new LinkedHashMap<>(256, 0.75f, false) {
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<Integer, RequestInfo> eldest) {
            return size() > PENDING_MAX;
        }
    };
    private final AtomicLong captured = new AtomicLong();
    private final AtomicLong skipped = new AtomicLong();
    private volatile boolean active = true;

    /** sink: 전송기 대기열 투입 (Forwarder::enqueue, 수락 여부 반환). */
    ProxyCapture(Supplier<ForwarderSettings> settings, Predicate<CapturedExchange> sink, String burpVersion) {
        this(settings, sink, burpVersion, System::currentTimeMillis, () -> UUID.randomUUID().toString());
    }

    ProxyCapture(Supplier<ForwarderSettings> settings, Predicate<CapturedExchange> sink, String burpVersion, LongSupplier clock,
                 Supplier<String> flowIds) {
        this.settings = settings;
        this.sink = sink;
        this.burpVersion = burpVersion;
        this.clock = clock;
        this.flowIds = flowIds;
    }

    /** 언로드 시 캡처 중지 (처리기 등록 해제 전후의 응답이 멈춘 전송기로 가지 않게). */
    void deactivate() {
        active = false;
    }

    long captured() {
        return captured.get();
    }

    long skipped() {
        return skipped.get();
    }

    int pendingSize() {
        synchronized (pending) {
            return pending.size();
        }
    }

    // ------------------------------------------------------------------ 요청 단계

    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest request) {
        try {
            RequestInfo info = new RequestInfo(clock.getAsLong(), request.listenerInterface(), Ips.format(request.sourceIpAddress()));
            synchronized (pending) {
                pending.put(request.messageId(), info);
            }
        } catch (RuntimeException e) {
            skipped.incrementAndGet();
        }
        return ProxyRequestReceivedAction.continueWith(request);
    }

    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest request) {
        try {
            RequestInfo info;
            synchronized (pending) {
                info = pending.get(request.messageId());
            }
            if (info != null) {
                info.sentMs = clock.getAsLong();
            }
        } catch (RuntimeException e) {
            skipped.incrementAndGet();
        }
        return ProxyRequestToBeSentAction.continueWith(request);
    }

    // ------------------------------------------------------------------ 응답 단계

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
        try {
            RequestInfo info;
            synchronized (pending) {
                info = pending.get(response.messageId());
            }
            if (info != null) {
                info.responseReceivedMs = clock.getAsLong();
            }
        } catch (RuntimeException e) {
            skipped.incrementAndGet();
        }
        return ProxyResponseReceivedAction.continueWith(response);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
        RequestInfo info = null;
        try {
            synchronized (pending) {
                info = pending.remove(response.messageId());
            }
            ForwarderSettings s = settings.get();
            if (active && s.enabled) {
                HttpRequest request = response.initiatingRequest();
                if (!s.scopeOnly || request.isInScope()) {
                    if (sink.test(capture(response, request, info, s))) {
                        captured.incrementAndGet();
                    }
                }
            }
        } catch (RuntimeException | StackOverflowError e) {
            skipped.incrementAndGet();
        }
        return ProxyResponseToBeSentAction.continueWith(response);
    }

    /** Montoya 응답 → 캡처 (본문 해제·자르기 포함, 이 스레드에서 끝냄). */
    CapturedExchange capture(InterceptedResponse response, HttpRequest request, RequestInfo info, ForwarderSettings s) {
        long now = clock.getAsLong();
        HttpService service = request.httpService();
        List<String[]> requestHeaders = headers(request.headers());
        List<String[]> responseHeaders = headers(response.headers());
        CapturedExchange.Request req = new CapturedExchange.Request(request.method(), request.path(), request.httpVersion(), requestHeaders,
                BodyCapture.capture(MontoyaByteSource.of(request.body()), requestHeaders, s.bodyLimit));
        CapturedExchange.Response resp = new CapturedExchange.Response(response.statusCode(), response.reasonPhrase(), response.httpVersion(),
                responseHeaders, BodyCapture.capture(MontoyaByteSource.of(response.body()), responseHeaders, s.bodyLimit));
        CapturedExchange.Times times = info == null
                ? new CapturedExchange.Times(null, null, null, now)
                : new CapturedExchange.Times(info.receivedMs, info.sentMs, info.responseReceivedMs, now);
        String listener = info != null && info.listener != null ? info.listener : response.listenerInterface();
        String serverIp = service.ipAddress();
        return new CapturedExchange(flowIds.get(), response.messageId(), burpVersion, listener, info == null ? null : info.clientIp,
                service.secure(), service.host(), service.port(), serverIp == null || serverIp.isEmpty() ? null : serverIp, times,
                notes(response.annotations()), req, resp, s.captureConfig());
    }

    private static String notes(Annotations annotations) {
        if (annotations == null) {
            return "";
        }
        String text = annotations.notes();
        return text == null ? "" : text;
    }

    static List<String[]> headers(List<HttpHeader> headers) {
        List<String[]> out = new ArrayList<>(headers == null ? 0 : headers.size());
        if (headers != null) {
            for (HttpHeader h : headers) {
                out.add(new String[] {h.name(), h.value()});
            }
        }
        return out;
    }
}
