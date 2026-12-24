package com.xraygun.burp.core;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.UnaryOperator;

/**
 * 전송 설정 (mitmproxy 애드온 옵션과 같은 이름·기본값·범위·오류 문구). 값은 불변이며 적용은 새 객체로 교체.
 *
 * <p>키: xraygun_url, xraygun_token, xraygun_session, xraygun_body_limit, xraygun_mask_headers, xraygun_mask_mode, xraygun_batch_size,
 * xraygun_batch_ms, xraygun_queue 와 Burp 전용 xraygun_scope_only(Burp 대상 범위 안 요청만), xraygun_enabled(전송 사용).
 */
public final class ForwarderSettings {
    public static final String DEFAULT_URL = "http://127.0.0.1:8765/api/flows";
    public static final String TOKEN_ENV = "XRAYGUN_INGEST_TOKEN";
    public static final List<String> KEYS = List.of("xraygun_url", "xraygun_token", "xraygun_session", "xraygun_body_limit",
            "xraygun_mask_headers", "xraygun_mask_mode", "xraygun_batch_size", "xraygun_batch_ms", "xraygun_queue", "xraygun_scope_only",
            "xraygun_enabled");
    // proxy_addon.py LIMITS 와 같은 범위
    static final Map<String, long[]> LIMITS = new LinkedHashMap<>();

    static {
        LIMITS.put("xraygun_body_limit", new long[] {0, 4L * 1024 * 1024});
        LIMITS.put("xraygun_batch_size", new long[] {1, Forwarder.SERVER_MAX_EVENTS});
        LIMITS.put("xraygun_batch_ms", new long[] {10, 60000});
        LIMITS.put("xraygun_queue", new long[] {100, 1_000_000});
    }

    public final String url;
    public final String token;
    public final String session;
    public final int bodyLimit;
    public final boolean maskHeaders;
    public final String maskMode;
    public final int batchSize;
    public final int batchMs;
    public final int queue;
    public final boolean scopeOnly;
    public final boolean enabled;

    public ForwarderSettings(String url, String token, String session, int bodyLimit, boolean maskHeaders, String maskMode, int batchSize,
                             int batchMs, int queue, boolean scopeOnly, boolean enabled) {
        this.url = url;
        this.token = token == null ? "" : token;
        this.session = session;
        this.bodyLimit = bodyLimit;
        this.maskHeaders = maskHeaders;
        this.maskMode = maskMode;
        this.batchSize = batchSize;
        this.batchMs = batchMs;
        this.queue = queue;
        this.scopeOnly = scopeOnly;
        this.enabled = enabled;
    }

    public static ForwarderSettings defaults() {
        return new ForwarderSettings(DEFAULT_URL, "", "auto", 262144, true, Masking.FULL, 20, 200, 10000, false, true);
    }

    /** 설정 값 사전(키 → 문자열) 검증 → 설정. 없는 키는 기본값. 오류는 SettingsException (애드온과 같은 한국어 문구). */
    public static ForwarderSettings fromMap(Map<String, String> values) throws SettingsException {
        ForwarderSettings d = defaults();
        String url = Py.strip(value(values, "xraygun_url", d.url));
        if (!validCollectorUrl(url)) {
            throw new SettingsException("xraygun_url 은 http:// 또는 https:// 주소 (현재 값: " + Py.strRepr(url) + ")");
        }
        String mode = Py.lower(Py.strip(value(values, "xraygun_mask_mode", d.maskMode)));
        if (mode.isEmpty()) {
            mode = Masking.FULL;
        }
        if (!mode.equals(Masking.FULL) && !mode.equals(Masking.PARTIAL)) {
            throw new SettingsException("xraygun_mask_mode 는 full 또는 partial (현재 값: " + Py.strRepr(mode) + ")");
        }
        int bodyLimit = integer(values, "xraygun_body_limit", d.bodyLimit);
        int batchSize = integer(values, "xraygun_batch_size", d.batchSize);
        int batchMs = integer(values, "xraygun_batch_ms", d.batchMs);
        int queue = integer(values, "xraygun_queue", d.queue);
        String session = Py.strip(value(values, "xraygun_session", d.session));
        String token = value(values, "xraygun_token", "");
        String problem = tokenProblem("xraygun_token", token);
        if (problem != null) {
            throw new SettingsException(problem);
        }
        return new ForwarderSettings(url, token, session.isEmpty() ? "auto" : session, bodyLimit,
                bool(values, "xraygun_mask_headers", d.maskHeaders), mode, batchSize, batchMs, queue,
                bool(values, "xraygun_scope_only", d.scopeOnly), bool(values, "xraygun_enabled", d.enabled));
    }

    private static String value(Map<String, String> values, String key, String fallback) {
        String v = values.get(key);
        return v == null ? fallback : v;
    }

    private static int integer(Map<String, String> values, String key, int fallback) throws SettingsException {
        long[] range = LIMITS.get(key);
        String raw = values.get(key);
        if (raw == null) {
            return fallback;
        }
        String text = Py.strip(raw);
        long parsed;
        try {
            parsed = Long.parseLong(text);
        } catch (NumberFormatException e) {
            throw new SettingsException(key + " 은 " + range[0] + " 이상 " + range[1] + " 이하 정수 (현재 값: " + Py.strRepr(raw) + ")");
        }
        if (parsed < range[0] || parsed > range[1]) {
            throw new SettingsException(key + " 은 " + range[0] + " 이상 " + range[1] + " 이하 정수 (현재 값: " + parsed + ")");
        }
        return (int) parsed;
    }

    private static boolean bool(Map<String, String> values, String key, boolean fallback) throws SettingsException {
        String raw = values.get(key);
        if (raw == null) {
            return fallback;
        }
        String text = Py.lower(Py.strip(raw));
        switch (text) {
            case "true", "1", "yes", "on":
                return true;
            case "false", "0", "no", "off":
                return false;
            default:
                throw new SettingsException(key + " 은 true 또는 false (현재 값: " + Py.strRepr(raw) + ")");
        }
    }

    /** urlsplit(url).scheme 이 http/https 이고 hostname 이 있는지 (형식 오류는 거부). */
    static boolean validCollectorUrl(String url) {
        try {
            Py.SplitResult parts = Py.urlsplit(url);
            return (parts.scheme().equals("http") || parts.scheme().equals("https")) && hostname(parts.netloc()) != null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** SplitResult.hostname: userinfo·포트·괄호를 뺀 소문자 호스트, 없으면 null. */
    public static String hostname(String netloc) {
        String hostinfo = Py.rpartition(netloc, "@")[2];
        String host;
        if (hostinfo.startsWith("[")) {
            host = Py.partition(hostinfo.substring(1), "]")[0];
        } else {
            host = Py.partition(hostinfo, ":")[0];
        }
        if (host.isEmpty()) {
            return null;
        }
        return host.toLowerCase(Locale.ROOT);
    }

    /** 수집 주소의 호스트 (경고 문구용). */
    public String collectorHost() {
        try {
            return hostname(Py.urlsplit(url).netloc());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** _is_loopback_host: localhost 계열 이름 또는 루프백 IP 리터럴. */
    public static boolean isLoopbackHost(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String low = host.toLowerCase(Locale.ROOT);
        if (low.equals("localhost") || low.equals("localhost.localdomain") || low.equals("ip6-localhost")) {
            return true;
        }
        String literal = low.startsWith("[") && low.endsWith("]") ? low.substring(1, low.length() - 1) : low;
        if (!Py.isIPv4(literal) && !Py.isIPv6(literal)) {
            return false;
        }
        try {
            return InetAddress.getByName(literal.contains("%") ? Py.partition(literal, "%")[0] : literal).isLoopbackAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }

    /**
     * 수집 토큰을 HTTP 머리 값(Authorization: Bearer …)으로 보낼 수 있는지: 줄바꿈·탭 등 제어 문자(U+0000-U+001F, U+007F)와 Latin-1 밖 문자
     * (U+0100 이상) 불허 (JDK HttpClient 는 이런 값에 IllegalArgumentException, mitmproxy 애드온의 http.client 는 ValueError). 문제가 없으면 null,
     * 있으면 한국어 문구 (토큰 값 대신 길이·위치·문자 번호만).
     */
    public static String tokenProblem(String name, String token) {
        if (token == null) {
            return null;
        }
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (c < 0x20 || c == 0x7F || c > 0xFF) {
                return name + " 은 줄바꿈·제어 문자 없는 Latin-1 문자열 (현재 값: " + token.length() + "자, " + (i + 1) + "번째 문자 U+"
                        + String.format("%04X", (int) c) + ")";
            }
        }
        return null;
    }

    /** 토큰: 설정 값, 비어 있으면 환경 변수 XRAYGUN_INGEST_TOKEN (명령줄·설정 파일에 비밀값을 남기지 않는 경로). */
    public String resolvedToken(UnaryOperator<String> env) {
        if (!token.isEmpty()) {
            return token;
        }
        String fromEnv = env.apply(TOKEN_ENV);
        return fromEnv == null ? "" : fromEnv;
    }

    /** 설정 값 사전 (includeToken=false 면 토큰 제외: Burp 환경 설정에는 토큰을 저장하지 않음). */
    public Map<String, String> toMap(boolean includeToken) {
        Map<String, String> out = new LinkedHashMap<>();
        out.put("xraygun_url", url);
        if (includeToken) {
            out.put("xraygun_token", token);
        }
        out.put("xraygun_session", session);
        out.put("xraygun_body_limit", Integer.toString(bodyLimit));
        out.put("xraygun_mask_headers", Boolean.toString(maskHeaders));
        out.put("xraygun_mask_mode", maskMode);
        out.put("xraygun_batch_size", Integer.toString(batchSize));
        out.put("xraygun_batch_ms", Integer.toString(batchMs));
        out.put("xraygun_queue", Integer.toString(queue));
        out.put("xraygun_scope_only", Boolean.toString(scopeOnly));
        out.put("xraygun_enabled", Boolean.toString(enabled));
        return out;
    }

    /** 캡처 시점 설정 사본. */
    public CapturedExchange.CaptureConfig captureConfig() {
        return new CapturedExchange.CaptureConfig(maskMode, bodyLimit, maskHeaders, session);
    }

    @Override
    public String toString() {
        Map<String, String> shown = toMap(false);
        return "ForwarderSettings(" + shown + ", token=" + (token.isEmpty() ? "미설정" : "설정") + ")";
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ForwarderSettings o && toMap(true).equals(o.toMap(true));
    }

    @Override
    public int hashCode() {
        return toMap(true).hashCode();
    }

    /** 설정 값 오류 (한국어 문구). */
    public static final class SettingsException extends Exception {
        private static final long serialVersionUID = 1L;

        public SettingsException(String message) {
            super(message);
        }
    }
}
