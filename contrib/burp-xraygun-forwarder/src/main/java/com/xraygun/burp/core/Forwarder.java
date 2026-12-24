package com.xraygun.burp.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import java.util.function.UnaryOperator;

/**
 * 전송기 (proxy_addon.py XraygunForwarder 의 대기열·작업 스레드·배치·재시도 이식).
 *
 * <p>Burp 처리기 스레드는 캡처만 대기열에 넣고 정규화·마스킹·배치·전송은 전용 스레드가 맡는다 (프록시 데이터 경로는 전송을 기다리지
 * 않음). 배치는 xraygun_batch_size 건 또는 xraygun_batch_ms 경과 시 전송, 7 MiB(전송 바이트)·30 MiB(압축 전) 초과 배치는 미리 분할,
 * 413·429 는 절반 분할, 408·425·429·5xx 는 배치당 3회까지 지수 대기 재시도, 단일 이벤트 상한 초과는 본문 텍스트 생략 후 전송.
 * 수집 서버 연결 실패는 이벤트를 폐기하지 않고 보존 대기열(xraygun_queue 건·128 MiB, 대기열과 합산)에 두었다가 1→2→5→10→30초 간격
 * (새 배치 도착 시 직전 시도 후 2초만 지나도) 재시도, 재연결 시 순서대로 전송.
 *
 * <p>계수: sent(서버 수락 배치의 이벤트), failed(서버 거부로 보내지 못한 이벤트), dropped(대기열 포화·용량 초과·정규화 오류),
 * rejected(서버 응답 rejected 항목), posts(성공 POST), held(보존 중).
 */
public final class Forwarder {
    public static final int SERVER_MAX_EVENTS = 500;
    public static final int POST_SOFT_LIMIT = 7 * 1024 * 1024;
    public static final int RAW_SOFT_LIMIT = 30 * 1024 * 1024;
    public static final int ATTEMPTS = 3;
    static final double[] BACKOFF_S = {0.25, 0.5, 1.0};
    public static final double[] RETRY_BACKOFF_S = {1.0, 2.0, 5.0, 10.0, 30.0};
    static final double RETRY_MIN_GAP_S = 2.0;
    static final double POST_TIMEOUT_S = 5.0;
    public static final double DRAIN_S = 5.0;
    public static final long QUEUE_BYTES_CAP = 128L * 1024 * 1024;
    static final Set<Integer> TRANSIENT = Set.of(408, 425, 429, 500, 502, 503, 504);
    /** send() 의 요청 작성 오류 표시 (HTTP 상태가 아님, 재시도·보존 없이 실패로 집계). */
    static final int REQUEST_ERROR = -1;
    private static final Object STOP = new Object();

    /** 로그 출력 (Burp 출력·오류 탭 또는 시험 수집기). */
    public interface Log {
        void info(String message);

        void warn(String message);
    }

    /** 대기 함수 (시험에서 바꿔 끼움). */
    public interface Sleeper {
        void sleep(double seconds) throws InterruptedException;
    }

    /** 상태 사본 (설정 화면 표시용). */
    public record Status(long sent, long failed, long dropped, long rejected, long posts, int held, int queued, String lastError,
                         boolean running) {
    }

    private volatile ForwarderSettings settings;
    private final Transport transport;
    private final LongSupplier nanoTime;
    private final Sleeper sleeper;
    private final Log log;
    private final UnaryOperator<String> env;
    private final double[] retryBackoff;
    private final String version;

    private final AtomicLong sent = new AtomicLong();
    private final AtomicLong failed = new AtomicLong();
    private final AtomicLong dropped = new AtomicLong();
    private final AtomicLong rejected = new AtomicLong();
    private final AtomicLong posts = new AtomicLong();
    private volatile String lastError;

    private final Object lock = new Object();
    private final ArrayDeque<Object> queue = new ArrayDeque<>();
    private long queuedBytes;
    private long heldBytes;
    private List<Map<String, Object>> backlog = new ArrayList<>();
    private Thread thread;
    private volatile Long drainDeadline;

    // 작업 스레드 상태 (batchLimit·retryAt 은 설정 적용 스레드도 갱신). 시각은 생성 시점 기준 경과 ns (nanoTime 원점은 임의 값)
    private final long base;
    private volatile int batchLimit;
    private int okStreak;
    private volatile boolean outage;
    private volatile long retryAt;
    private int backoffIndex;
    private long outageDropped;
    private long holdLogAt = 10;
    private long lastAttempt = Long.MIN_VALUE / 2;
    private boolean warnedRemote;

    public Forwarder(ForwarderSettings settings, Transport transport, Log log, String version) {
        this(settings, transport, log, version, System::nanoTime, seconds -> Thread.sleep((long) (seconds * 1000)), System::getenv,
                RETRY_BACKOFF_S);
    }

    public Forwarder(ForwarderSettings settings, Transport transport, Log log, String version, LongSupplier nanoTime, Sleeper sleeper,
                     UnaryOperator<String> env, double[] retryBackoff) {
        this.settings = settings;
        this.transport = transport;
        this.log = log;
        this.version = version;
        this.nanoTime = nanoTime;
        this.sleeper = sleeper;
        this.env = env;
        this.retryBackoff = retryBackoff == null || retryBackoff.length == 0 ? RETRY_BACKOFF_S : retryBackoff.clone();
        this.batchLimit = settings.batchSize;
        this.base = nanoTime.getAsLong();
        warnIfRemote(settings);
    }

    public ForwarderSettings settings() {
        return settings;
    }

    /** 생성 시점 기준 경과 ns (0 이상). */
    private long mono() {
        return nanoTime.getAsLong() - base;
    }

    private static long toNanos(double seconds) {
        return (long) (seconds * 1e9);
    }

    /** 1, 10, 100, 1000 … 번째에만 기록 (반복 로그 억제). */
    static boolean milestone(long n) {
        if (n <= 0) {
            return false;
        }
        if (n == 1) {
            return true;
        }
        String s = Long.toString(n);
        return n % 10 == 0 && s.replaceAll("0+$", "").equals("1");
    }

    /** {:g} 표기 (1.0 → 1, 0.25 → 0.25). */
    static String g(double value) {
        if (value == Math.rint(value) && Math.abs(value) < 1e15) {
            return Long.toString((long) value);
        }
        return Py.floatRepr(value);
    }

    // ------------------------------------------------------------------ 설정·수명 주기

    /** 설정 교체 (전송 경로·배치 상한 갱신, 보존 이벤트는 다음 배치에서 바로 재시도). 루프백 외 수집 주소는 1회 경고. */
    public void applySettings(ForwarderSettings next) {
        this.settings = next;
        synchronized (lock) {
            batchLimit = next.batchSize;
            retryAt = 0;
        }
        warnIfRemote(next);
    }

    private void warnIfRemote(ForwarderSettings s) {
        String host = s.collectorHost();
        if (!ForwarderSettings.isLoopbackHost(host) && !warnedRemote) {
            warnedRemote = true;
            log.warn("수집 주소가 루프백 외 호스트(" + host + ") → 수집 토큰 필수(traffic.allow_remote_ingest), 운영자 호스트의 ssh -L 터널 권장 "
                    + "(xraygun 서버 포트의 adb reverse 금지)");
        }
    }

    /** 작업 스레드 시작 (여러 번 불러도 한 번만). */
    public void start() {
        synchronized (lock) {
            if (thread == null || !thread.isAlive()) {
                drainDeadline = null;
                thread = new Thread(this::worker, "xraygun-forwarder");
                thread.setDaemon(true);
                thread.start();
            }
        }
        ForwarderSettings s = settings;
        log.info("xraygun 전송 시작 → " + s.url + " (세션 " + s.session + ", 배치 " + s.batchSize + "건·" + s.batchMs + "ms, 마스킹 "
                + s.maskMode + ", 토큰 " + (s.resolvedToken(env).isEmpty() ? "미설정" : "설정") + ")");
    }

    /** 남은 이벤트를 전송하고 작업 스레드를 멈춘다 (최대 timeout 초). 반환: 보내지 못하고 남은 항목 수. */
    public int stop(double timeoutSeconds) {
        Thread t;
        synchronized (lock) {
            t = thread;
            drainDeadline = mono() + toNanos(Math.max(0.0, timeoutSeconds));
            if (t == null || !t.isAlive()) {
                return pendingCount();
            }
            queue.addLast(STOP);
            lock.notifyAll();
        }
        try {
            t.join(Math.max(100, (long) (timeoutSeconds * 1000)));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        synchronized (lock) {
            thread = null;
            return pendingCount();
        }
    }

    private int pendingCount() {
        int n = 0;
        for (Object item : queue) {
            if (item != STOP) {
                n++;
            }
        }
        return n + backlog.size();
    }

    /** 종료 요약 문구 (애드온 done() 과 같은 형식, 미전송 시 Burp 내보내기 경로 안내). */
    public String summary(int pending) {
        return "xraygun 전송 종료: 전송 " + sent.get() + "건, 실패 " + failed.get() + "건, 폐기 " + dropped.get() + "건, 서버 거부 "
                + rejected.get() + "건" + (pending > 0 ? ", 미전송 " + pending + "건 (수집 서버 미연결 또는 종료 대기 " + g(DRAIN_S)
                + "초 초과 → Proxy history 의 Save items 로 내보내 xraygun flows import 로 가져오기)" : "");
    }

    public Status status() {
        synchronized (lock) {
            Thread t = thread;
            return new Status(sent.get(), failed.get(), dropped.get(), rejected.get(), posts.get(), backlog.size(),
                    (int) queue.stream().filter(i -> i != STOP).count(), lastError, t != null && t.isAlive());
        }
    }

    // ------------------------------------------------------------------ 대기열

    private void countDrop(String reason) {
        long n = dropped.incrementAndGet();
        if (milestone(n)) {
            log.warn(reason + " (누적 폐기 " + n + "건)");
        }
    }

    /** 캡처를 대기열에 넣는다 (처리기 스레드, 대기 없음). 반환: 수락 여부. */
    public boolean enqueue(CapturedExchange exchange) {
        long nbytes = exchange.heldBytes();
        String reason = null;
        synchronized (lock) {
            if (queuedBytes + heldBytes + nbytes > QUEUE_BYTES_CAP) {
                reason = "xraygun 전송 대기열 용량 상한(128MiB) 초과 → 이벤트 폐기 (수집 서버 응답 지연 확인)";
            } else if (queue.size() >= settings.queue) {
                reason = "xraygun 전송 대기열 포화 → 이벤트 폐기 (xraygun_queue·xraygun_batch_ms 조정 또는 수집 서버 확인)";
            } else {
                queuedBytes += nbytes;
                queue.addLast(exchange);
                lock.notifyAll();
            }
        }
        if (reason != null) {
            countDrop(reason);
            return false;
        }
        return true;
    }

    /** timeoutNanos < 0 이면 무기한 대기, 0 이면 대기 없음. 비어 있으면 null. */
    private Object poll(long timeoutNanos) throws InterruptedException {
        synchronized (lock) {
            if (timeoutNanos < 0) {
                while (queue.isEmpty()) {
                    lock.wait();
                }
            } else {
                long deadline = System.nanoTime() + timeoutNanos;
                while (queue.isEmpty()) {
                    long left = deadline - System.nanoTime();
                    if (left <= 0) {
                        return null;
                    }
                    TimeUnit.NANOSECONDS.timedWait(lock, left);
                }
            }
            Object item = queue.pollFirst();
            if (item instanceof CapturedExchange x) {
                queuedBytes -= x.heldBytes();
            }
            return item;
        }
    }

    // ------------------------------------------------------------------ 작업 스레드

    private void worker() {
        List<Map<String, Object>> batch = new ArrayList<>();
        long deadline = 0;
        boolean stopping = false;
        try {
            while (true) {
                Object item;
                if (stopping) {
                    item = poll(0);
                } else if (!batch.isEmpty()) {
                    item = poll(Math.max(0, deadline - mono()));
                } else if (hasBacklog()) {
                    item = poll(Math.max(toNanos(0.05), retryAt - mono()));
                } else {
                    item = poll(-1);
                }
                if (item == null) {
                    flush(batch);
                    if (stopping) {
                        retryBacklog(true, false);
                        return;
                    }
                    if (hasBacklog()) {
                        retryBacklog(false, false);
                    }
                    continue;
                }
                if (item == STOP) {
                    stopping = true;
                    continue;
                }
                if (batch.isEmpty()) {
                    deadline = mono() + toNanos(settings.batchMs / 1000.0);
                }
                add((CapturedExchange) item, batch);
                if (batch.size() >= batchLimit) {
                    flush(batch);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private boolean hasBacklog() {
        synchronized (lock) {
            return !backlog.isEmpty();
        }
    }

    private void add(CapturedExchange item, List<Map<String, Object>> batch) {
        try {
            batch.add(EnvelopeBuilder.build(item));
        } catch (RuntimeException | StackOverflowError e) {
            countDrop("플로우 정규화 오류 → 이벤트 폐기: " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    private void flush(List<Map<String, Object>> batch) {
        if (batch.isEmpty()) {
            return;
        }
        List<Map<String, Object>> events = new ArrayList<>(batch);
        batch.clear();
        try {
            postEvents(events, false);
        } catch (RuntimeException | StackOverflowError e) {
            failInternal(events.size(), e);
        }
    }

    /** 전송 경로의 예기치 않은 예외: 작업 스레드를 살려 두고 해당 배치를 실패로 집계 (원인 문구는 상태 lastError·로그). */
    private void failInternal(int count, Throwable e) {
        lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
        long total = failed.addAndGet(count);
        if (milestone(total) || total == count) {
            log.warn("xraygun 전송 실패 누적 " + total + "건: 전송 처리 오류(" + lastError + ") → 수집 주소·토큰 형식 확인");
        }
    }

    private Double timeLeft() {
        Long d = drainDeadline;
        if (d == null) {
            return null;
        }
        return (d - mono()) / 1e9;
    }

    /** _post_events: 사전 분할 → 전송 → 결과 처리 (연결 실패 보존, 413·429 분할, 실패 계수). */
    void postEvents(List<Map<String, Object>> events, boolean retrying) {
        if (events.isEmpty()) {
            return;
        }
        if (!retrying && hasBacklog()) {
            long nowNs = mono();
            if (outage && nowNs < retryAt && nowNs - lastAttempt < toNanos(RETRY_MIN_GAP_S)) {
                hold(events, true);
                return;
            }
            if (!retryBacklog(false, true)) {
                hold(events, true);
                return;
            }
        }
        ForwarderSettings current = settings;
        String token = current.resolvedToken(env);
        String tokenProblem = ForwarderSettings.tokenProblem(current.token.isEmpty() ? "환경 변수 " + ForwarderSettings.TOKEN_ENV : "xraygun_token",
                token);
        if (tokenProblem != null) {
            // 머리 값으로 보낼 수 없는 토큰 (환경 변수 끝의 줄바꿈 등): 재시도해도 같은 결과 → 보존하지 않고 실패로 집계
            lastError = tokenProblem;
            long total = failed.addAndGet(events.size());
            if (milestone(total) || total == events.size()) {
                log.warn("xraygun 전송 실패 누적 " + total + "건: " + tokenProblem + " → 토큰 값 확인");
            }
            return;
        }
        BatchEncoder.Encoded encoded = BatchEncoder.encode(events, token, version);
        if (encoded.wire().length > POST_SOFT_LIMIT || encoded.rawLength() > RAW_SOFT_LIMIT) {
            if (events.size() > 1) {
                int half = events.size() / 2;
                postEvents(new ArrayList<>(events.subList(0, half)), retrying);
                postEvents(new ArrayList<>(events.subList(half, events.size())), retrying);
                return;
            }
            log.warn("단일 이벤트 전송 상한 초과 → 본문 텍스트 생략 후 전송 (flow " + events.get(0).get("flow_id") + ")");
            events = List.of(stripBodies(events.get(0)));
            encoded = BatchEncoder.encode(events, token, version);
        }
        Transport.Reply reply = send(encoded);
        if (reply != null && reply.status() >= 200 && reply.status() < 300) {
            onSuccess(events, reply.body());
            return;
        }
        if (reply == null) {
            hold(events, false);
            return;
        }
        int status = reply.status();
        if ((status == 413 || status == 429) && events.size() > 1) {
            int half = events.size() / 2;
            batchLimit = Math.max(1, Math.min(batchLimit, half));
            okStreak = 0;
            log.warn("수집 상한 응답(" + status + ") → 배치 분할 (" + events.size() + "건 → " + half + "+" + (events.size() - half) + "건)");
            postEvents(new ArrayList<>(events.subList(0, half)), retrying);
            postEvents(new ArrayList<>(events.subList(half, events.size())), retrying);
            return;
        }
        if (status == 413) {
            events = List.of(stripBodies(events.get(0)));
            reply = send(BatchEncoder.encode(events, token, version));
            if (reply != null && reply.status() >= 200 && reply.status() < 300) {
                onSuccess(events, reply.body());
                return;
            }
            if (reply == null) {
                hold(events, false);
                return;
            }
        }
        onFailure(events.size(), reply.status(), reply.body());
    }

    /** _hold: 연결 실패 → 보존 대기열 (상한 초과분만 폐기). quiet=false 는 실패 1회로 보고 재시도 간격 증가. */
    private void hold(List<Map<String, Object>> events, boolean quiet) {
        if (events.isEmpty()) {
            return;
        }
        int droppedNow = 0;
        int held;
        long outageDroppedNow;
        ForwarderSettings s = settings;
        synchronized (lock) {
            for (Map<String, Object> evt : events) {
                long nbytes = eventBytes(evt);
                if (backlog.size() >= s.queue || queuedBytes + heldBytes + nbytes > QUEUE_BYTES_CAP) {
                    droppedNow++;
                    continue;
                }
                backlog.add(evt);
                heldBytes += nbytes;
            }
            held = backlog.size();
            outageDropped += droppedNow;
            outageDroppedNow = outageDropped;
        }
        if (droppedNow > 0) {
            dropped.addAndGet(droppedNow);
            if (outageDroppedNow == droppedNow || milestone(outageDroppedNow)) {
                log.warn("수집 서버 미연결 중 보존 대기열 상한 초과 → 이벤트 폐기 (이번 중단 폐기 " + outageDroppedNow + "건, xraygun_queue 조정 또는 "
                        + "Proxy history 의 Save items 내보내기)");
            }
        }
        if (outage && held >= holdLogAt) {
            holdLogAt *= 10;
            log.warn("수집 서버 미연결 지속 → 대기열 보존 " + held + "건 (상한 " + s.queue + "건)");
        }
        if (quiet) {
            return;
        }
        double wait = retryBackoff[Math.min(backoffIndex, retryBackoff.length - 1)];
        backoffIndex++;
        retryAt = mono() + toNanos(wait);
        if (!outage) {
            outage = true;
            okStreak = 0;
            holdLogAt = 10;
            double max = 0;
            for (double b : retryBackoff) {
                max = Math.max(max, b);
            }
            log.warn("수집 서버 연결 실패(" + lastError + ") → 대기열 보존 " + held + "건, 재연결 시 전송 (재시도 간격 " + g(wait) + "초부터 최대 "
                    + g(max) + "초) · xraygun serve 실행·수집 주소 확인, 장시간 중단 대비 Proxy history 의 Save items 내보내기 권장");
        }
    }

    /** _retry_backlog: 보존 이벤트 재전송 (오래된 것부터) → 보존 대기열이 비면 true. */
    private boolean retryBacklog(boolean finalPass, boolean force) {
        List<Map<String, Object>> pending;
        synchronized (lock) {
            if (backlog.isEmpty()) {
                return true;
            }
            if (!(finalPass || force) && mono() < retryAt) {
                return false;
            }
            pending = backlog;
            backlog = new ArrayList<>();
            heldBytes = 0;
        }
        int size = Math.max(1, batchLimit);
        for (int start = 0; start < pending.size(); start += size) {
            int end = Math.min(pending.size(), start + size);
            List<Map<String, Object>> chunk = new ArrayList<>(pending.subList(start, end));
            try {
                postEvents(chunk, true);
            } catch (RuntimeException | StackOverflowError e) {
                failInternal(chunk.size(), e);
            }
            List<Map<String, Object>> rest = new ArrayList<>(pending.subList(end, pending.size()));
            if (hasBacklog()) {
                hold(rest, true);
                return false;
            }
            Double left = timeLeft();
            if (finalPass && left != null && left <= 0 && !rest.isEmpty()) {
                hold(rest, true);
                return false;
            }
        }
        return true;
    }

    /** 한 배치 POST (최대 3회, 연결 실패 보존 중에는 1회). 연결 실패면 null. */
    private Transport.Reply send(BatchEncoder.Encoded encoded) {
        Transport.Reply last = null;
        int attempts = outage ? 1 : ATTEMPTS;
        for (int attempt = 0; attempt < attempts; attempt++) {
            Double left = timeLeft();
            if (left != null && left <= 0 && attempt > 0) {
                break;
            }
            double timeout = left == null ? POST_TIMEOUT_S : Math.max(0.5, Math.min(POST_TIMEOUT_S, left));
            lastAttempt = mono();
            try {
                Transport.Reply reply = transport.post(settings.url, encoded.wire(), encoded.headers(), Duration.ofMillis((long) (timeout * 1000)));
                if (reply.status() >= 200 && reply.status() < 300) {
                    return reply;
                }
                last = reply;
                lastError = ("HTTP " + reply.status() + " " + detail(reply.body())).strip();
                if (!TRANSIENT.contains(reply.status())) {
                    return reply;
                }
            } catch (IOException e) {
                last = null;
                lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
            } catch (RuntimeException e) {
                // 요청 작성 단계 오류 (머리 값 검사 IllegalArgumentException 등): 연결 실패가 아니므로 보존·재시도하지 않고 실패로 집계
                lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
                return new Transport.Reply(REQUEST_ERROR, new byte[0]);
            }
            if (attempt + 1 < attempts) {
                double wait = BACKOFF_S[Math.min(attempt, BACKOFF_S.length - 1)];
                Double l = timeLeft();
                if (l != null) {
                    wait = Math.min(wait, Math.max(0.0, l));
                }
                if (wait > 0) {
                    try {
                        sleeper.sleep(wait);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }
        return last;
    }

    /** 응답 본문의 detail (JSON 객체의 detail, 아니면 본문 앞 200자). */
    static String detail(byte[] body) {
        String text = new String(body == null ? new byte[0] : body, StandardCharsets.UTF_8);
        Object value;
        try {
            value = Json.parse(text);
        } catch (IllegalArgumentException e) {
            return Py.head(Py.strip(text), 200);
        }
        if (value instanceof Map<?, ?> map && map.get("detail") != null) {
            return Py.head(Py.str(map.get("detail")), 200);
        }
        return "";
    }

    private void onSuccess(List<Map<String, Object>> events, byte[] body) {
        int rejectedNow = 0;
        Object first = null;
        try {
            Object reply = body == null || body.length == 0 ? null : Json.parse(new String(body, StandardCharsets.UTF_8));
            if (reply instanceof Map<?, ?> map && map.get("rejected") instanceof List<?> list) {
                rejectedNow = list.size();
                first = list.isEmpty() ? null : list.get(0);
            }
        } catch (IllegalArgumentException e) {
            // 응답 본문 해석 불가: 수락으로 집계
        }
        sent.addAndGet(events.size());
        long total = rejected.addAndGet(rejectedNow);
        posts.incrementAndGet();
        if (outage) {
            outage = false;
            backoffIndex = 0;
            synchronized (lock) {
                outageDropped = 0;
            }
            log.info("수집 서버 재연결 → 보존 이벤트 전송 재개 (남은 보존 " + status().held() + "건)");
        }
        if (rejectedNow > 0 && milestone(total)) {
            log.warn("서버 거부 이벤트 누적 " + total + "건 (예: " + Py.head(Py.str(first), 120) + ")");
        }
        okStreak++;
        if (batchLimit < settings.batchSize && okStreak >= 20) {
            batchLimit = Math.min(settings.batchSize, batchLimit * 2);
            okStreak = 0;
        }
    }

    private void onFailure(int count, int status, byte[] body) {
        long total = failed.addAndGet(count);
        okStreak = 0;
        outage = false;
        String d = detail(body);
        String reason;
        if (status == 401) {
            reason = "수집 토큰 불일치(401) → 확장 설정의 수집 토큰 또는 환경 변수 " + ForwarderSettings.TOKEN_ENV + " 확인";
        } else if (status == 403) {
            reason = "수집 거부(403): " + (d.isEmpty() ? "루프백 외 피어" : d) + " → 운영자 호스트의 ssh -L 터널 또는 traffic.allow_remote_ingest 확인 "
                    + "(서버 포트 adb reverse 금지)";
        } else if (status == 404) {
            reason = "수집 경로 없음(404) → 트래픽 분석 비활성(traffic.enabled) 또는 수집 주소 경로 확인";
        } else if (status == REQUEST_ERROR) {
            reason = "전송 요청 작성 실패(" + lastError + ") → 수집 주소·토큰 형식 확인";
        } else {
            reason = "HTTP " + status + (d.isEmpty() ? "" : ": " + d);
        }
        if (milestone(total) || total == count) {
            log.warn("xraygun 전송 실패 누적 " + total + "건: " + reason);
        }
    }

    /** _event_bytes: 보존 대기열 용량 계산용 이벤트 크기 근사 (본문 텍스트 길이 + 512). */
    static long eventBytes(Map<String, Object> evt) {
        long total = 512;
        for (String side : new String[] {"request", "response"}) {
            if (evt.get(side) instanceof Map<?, ?> part && part.get("body") instanceof Map<?, ?> body) {
                Object text = body.get("text");
                total += text == null ? 0 : text.toString().length();
            }
        }
        return total;
    }

    /** _strip_bodies: 단일 이벤트가 전송 상한을 넘으면 본문 텍스트를 비우고 truncated 표시 (크기·해시 유지). */
    @SuppressWarnings("unchecked")
    static Map<String, Object> stripBodies(Map<String, Object> evt) {
        Map<String, Object> copy = (Map<String, Object>) Json.parse(Json.compact(evt));
        for (String side : new String[] {"request", "response"}) {
            if (copy.get(side) instanceof Map<?, ?> part && part.get("body") instanceof Map<?, ?> body) {
                Object text = body.get("text");
                if (text instanceof String t && !t.isEmpty()) {
                    ((Map<String, Object>) body).put("text", "");
                    ((Map<String, Object>) body).put("truncated", true);
                }
            }
        }
        return copy;
    }
}
