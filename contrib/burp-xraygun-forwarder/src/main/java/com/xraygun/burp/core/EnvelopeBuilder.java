package com.xraygun.burp.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 캡처 → xraygun.flow/1 'response' 이벤트 (proxy_addon.py build_event 와 같은 키 순서·마스킹·파생 정보). 마스킹 수준 off 는 헤더·URL·쿼리·본문을
 * 원문 그대로 담고 derived 블록만 full 과 같게 채움.
 *
 * <p>Burp 가 노출하지 않는 값(TLS 버전·암호군·SNI·ALPN·인증서, 기기 포트)은 null. 시각은 확장이 기록한 Proxy 처리 시점(epoch 초):
 * 요청 수신 = timestamp_created·request.timestamp_start, 서버 전송 = request.timestamp_end, 응답 수신 = response.timestamp_start,
 * 기기 반환 = response.timestamp_end.
 */
public final class EnvelopeBuilder {
    private EnvelopeBuilder() {
    }

    public static final String SCHEMA = "xraygun.flow/1";
    public static final String TOOL = "burp";
    private static final Pattern AUTHORITY_RX = Pattern.compile("^(?<host>[^:]+|\\[.+\\])(?::(?<port>\\p{Nd}+))?$");

    /** 이벤트 사전 작성 (마스킹 수준 적용, 원본 캡처는 바꾸지 않음). */
    public static Map<String, Object> build(CapturedExchange x) {
        CapturedExchange.CaptureConfig cfg = x.cfg();
        String mode = cfg.maskMode();
        int limit = cfg.bodyLimit();
        List<Map<String, Object>> jwt = new ArrayList<>();
        List<String> tokenParams = new ArrayList<>();

        CapturedExchange.Request req = x.request();
        String scheme = x.secure() ? "https" : "http";
        String rawPath = originForm(req.path());
        String hostHeader = Headers.get(req.headers(), "host");
        String url = url(scheme, x.host(), x.port(), rawPath);
        String prettyHost = x.host();
        String prettyUrl = url;
        if (hostHeader != null && !hostHeader.isEmpty()) {
            Authority authority = parseAuthority(hostHeader);
            prettyHost = authority.host();
            int prettyPort = authority.port() != null && authority.port() != 0 ? authority.port() : defaultPort(scheme);
            prettyUrl = unparse(scheme, authority.host(), prettyPort, "*".equals(rawPath) ? "" : rawPath);
        }

        for (String[] header : req.headers()) {
            if (header[1].contains("eyJ")) {
                String low = Py.lower(header[0]);
                Masking.deriveJwt(header[1], low.equals("authorization") || low.equals("cookie") ? low : "header:" + low, jwt);
            }
        }
        String path = Masking.maskPath(rawPath.isEmpty() ? "/" : rawPath, mode, tokenParams);
        String maskedUrl = Masking.maskUrl(url, mode, tokenParams);
        String maskedPrettyUrl = Masking.maskUrl(prettyUrl, mode, tokenParams);
        String queryRaw = Py.partition(rawPath, "?")[2];
        List<String> publicKeys = new ArrayList<>();
        for (String[] kv : Py.parseQsl(queryRaw)) {
            if (kv[1].contains("eyJ")) {
                Masking.deriveJwt(kv[1], "query", jwt);
            }
            if (Masking.TOKEN_PARAM_RX.matcher(kv[0]).find() && Masking.PUBLIC_KEY_RX.matcher(Py.strip(kv[1])).find()
                    && !publicKeys.contains(kv[0])) {
                publicKeys.add(kv[0]);
            }
        }
        String maskedQuery = Py.partition(path, "?")[2];
        List<List<String>> query = new ArrayList<>();
        for (String[] kv : Py.parseQsl(maskedQuery)) {
            query.add(List.of(kv[0], kv[1]));
        }

        Map<String, Object> request = new LinkedHashMap<>();
        request.put("method", req.method());
        request.put("scheme", scheme);
        request.put("host", x.host());
        request.put("pretty_host", prettyHost);
        request.put("host_header", hostHeader);
        request.put("port", (long) x.port());
        request.put("path", path);
        request.put("url", maskedUrl);
        request.put("pretty_url", maskedPrettyUrl);
        request.put("http_version", req.httpVersion());
        request.put("headers", Masking.maskHeaderPairs(req.headers(), mode, cfg.maskHeaders()));
        request.put("query", query);
        request.put("timestamp_start", seconds(x.times().requestReceivedMs()));
        request.put("timestamp_end", seconds(x.times().requestSentMs()));
        request.put("body", Bodies.descriptor(req.body(), limit, mode, "request_body", jwt));

        Map<String, Object> response = null;
        CapturedExchange.Response resp = x.response();
        if (resp != null) {
            for (String[] header : resp.headers()) {
                if (header[1].contains("eyJ")) {
                    String low = Py.lower(header[0]);
                    Masking.deriveJwt(header[1], low.equals("set-cookie") ? low : "header:" + low, jwt);
                }
            }
            response = new LinkedHashMap<>();
            response.put("status_code", (long) resp.statusCode());
            response.put("reason", Py.safe(resp.reason() == null ? "" : resp.reason()));
            response.put("http_version", resp.httpVersion());
            response.put("headers", Masking.maskHeaderPairs(resp.headers(), mode, cfg.maskHeaders()));
            response.put("timestamp_start", seconds(x.times().responseReceivedMs()));
            response.put("timestamp_end", seconds(x.times().responseSentMs()));
            response.put("body", Bodies.descriptor(resp.body(), limit, mode, "response_body", jwt));
        }

        Map<String, Object> source = new LinkedHashMap<>();
        source.put("tool", TOOL);
        source.put("version", x.burpVersion());
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("burp_message_id", String.valueOf(x.messageId()));
        if (x.listener() != null && !x.listener().isEmpty()) {
            metadata.put("burp_listener", Py.head(Py.safe(x.listener()), 200));
        }

        Map<String, Object> evt = new LinkedHashMap<>();
        evt.put("schema", SCHEMA);
        evt.put("event", "response");
        evt.put("session", cfg.session());
        evt.put("source", source);
        evt.put("flow_id", x.flowId());
        evt.put("flow_type", "http");
        evt.put("live", true);
        evt.put("is_replay", null);
        evt.put("marked", "");
        evt.put("comment", Py.head(Py.safe(x.notes() == null ? "" : x.notes()), 200));
        evt.put("metadata", metadata);
        evt.put("timestamp_created", seconds(firstNonNull(x.times().requestReceivedMs(), x.times().responseSentMs())));
        evt.put("client", client(x));
        evt.put("server", server(x));
        evt.put("request", request);
        evt.put("response", response);
        evt.put("error", null);
        evt.put("websocket", null);
        Map<String, Object> derived = new LinkedHashMap<>();
        derived.put("mask_mode", mode);
        derived.put("jwt", jwt);
        derived.put("token_params", tokenParams);
        if (!publicKeys.isEmpty()) {
            derived.put("public_key_params", publicKeys);
        }
        evt.put("derived", derived);
        return evt;
    }

    private static Long firstNonNull(Long a, Long b) {
        return a != null ? a : b;
    }

    static Double seconds(Long ms) {
        return ms == null ? null : ms / 1000.0;
    }

    /**
     * _conn(client) 와 같은 키 순서: Burp 는 기기 IP(포트 미상)와 리스너만 노출. 끝의 port(기기 소스 포트, 소켓 소유자 귀속 조인 키)는 Montoya 미노출
     * → null. proxy_mode·mode 는 mitmproxy 프록시 모드 전용이라 넣지 않음 (애드온의 프록시 모드 없는 Client 와 같은 키 집합).
     */
    static Map<String, Object> client(CapturedExchange x) {
        Map<String, Object> c = connBase();
        if (x.clientIp() != null && !x.clientIp().isEmpty()) {
            List<Object> peer = new ArrayList<>();
            peer.add(x.clientIp());
            peer.add(null);
            c.put("peername", peer);
        }
        Listener listener = parseListener(x.listener());
        if (listener != null) {
            List<Object> sock = new ArrayList<>();
            sock.add(listener.host());
            sock.add(listener.port() == null ? null : (Object) (long) listener.port());
            c.put("sockname", sock);
        }
        c.put("tls", x.secure());
        c.put("tls_established", x.secure());
        c.put("port", null);
        return c;
    }

    /** _conn(server): 대상 IP·주소(호스트, 포트). */
    static Map<String, Object> server(CapturedExchange x) {
        Map<String, Object> s = connBase();
        if (x.serverIp() != null && !x.serverIp().isEmpty()) {
            s.put("peername", List.of(x.serverIp(), (long) x.port()));
        }
        s.put("tls", x.secure());
        s.put("tls_established", x.secure());
        s.put("address", List.of(x.host(), (long) x.port()));
        return s;
    }

    private static Map<String, Object> connBase() {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("id", null);
        c.put("peername", null);
        c.put("sockname", null);
        c.put("transport", "tcp");
        c.put("tls", false);
        c.put("tls_established", false);
        c.put("tls_version", null);
        c.put("cipher", null);
        c.put("sni", null);
        c.put("alpn", null);
        c.put("timestamp_start", null);
        c.put("timestamp_tls_setup", null);
        c.put("timestamp_end", null);
        c.put("error", null);
        return c;
    }

    /** Burp 리스너 표기 "주소:포트" ([IPv6]:포트 포함) → (주소, 포트). 해석 불가는 null. */
    record Listener(String host, Integer port) {
    }

    static Listener parseListener(String listener) {
        if (listener == null || listener.isBlank()) {
            return null;
        }
        String text = listener.strip();
        String[] p = Py.rpartition(text, ":");
        if (p[1].isEmpty() || p[0].isEmpty()) {
            return null;
        }
        String host = p[0];
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        try {
            int port = Integer.parseInt(p[2]);
            return port >= 0 && port <= 65535 ? new Listener(host, port) : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** 절대 형식 요청 대상(http://host/path) → 원점 형식 (/path?query), 빈 경로는 "/". */
    static String originForm(String path) {
        String p = path == null ? "" : path;
        String low = Py.lower(p);
        if (low.startsWith("http://") || low.startsWith("https://")) {
            try {
                Py.SplitResult parts = Py.urlsplit(p);
                return (parts.path().isEmpty() ? "/" : parts.path()) + (parts.query().isEmpty() ? "" : "?" + parts.query());
            } catch (IllegalArgumentException e) {
                return p;
            }
        }
        return p.isEmpty() ? "/" : p;
    }

    static int defaultPort(String scheme) {
        return "https".equals(scheme) ? 443 : "http".equals(scheme) ? 80 : 443;
    }

    /**
     * mitmproxy url.unparse (IPv6 주소만 괄호로 감쌈). 형식이 어긋난 Host 값("호스트:99999", "계정@호스트:포트" 등)은 원문 그대로 (감싸면 서버가
     * 해석하지 못하는 URL).
     */
    static String unparse(String scheme, String host, int port, String path) {
        String h = Py.isIPv6(host) ? "[" + host + "]" : host;
        String authority = defaultPort(scheme) == port && ("http".equals(scheme) || "https".equals(scheme)) ? h : h + ":" + port;
        return scheme + "://" + authority + path;
    }

    static String url(String scheme, String host, int port, String path) {
        return unparse(scheme, host, port, "*".equals(path) ? "" : path);
    }

    /** mitmproxy url.parse_authority(authority, check=False). */
    record Authority(String host, Integer port) {
    }

    static Authority parseAuthority(String authority) {
        Matcher m = AUTHORITY_RX.matcher(authority);
        if (!m.matches()) {
            return new Authority(authority, null);
        }
        String host = m.group("host");
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (!validHost(host)) {
            return new Authority(authority, null);
        }
        if (m.group("port") != null) {
            try {
                int port = Integer.parseInt(m.group("port"));
                if (port < 0 || port > 65535) {
                    return new Authority(authority, null);
                }
                return new Authority(host, port);
            } catch (NumberFormatException e) {
                return new Authority(authority, null);
            }
        }
        return new Authority(host, null);
    }

    private static final Pattern LABEL_RX = Pattern.compile("(?!-)[A-Za-z0-9_-]{1,63}(?<!-)");

    /** mitmproxy is_valid_host 요약: IP 주소, 또는 IDNA 변환 가능한 레이블(1..63자, 밑줄 허용, 끝 점 허용). */
    static boolean validHost(String host) {
        if (host.isEmpty()) {
            return false;
        }
        if (Py.isIPv4(host) || Py.isIPv6(host)) {
            return true;
        }
        String ascii;
        try {
            ascii = java.net.IDN.toASCII(host, java.net.IDN.ALLOW_UNASSIGNED);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (ascii.length() > 255) {
            return false;
        }
        String trimmed = ascii.endsWith(".") ? ascii.substring(0, ascii.length() - 1) : ascii;
        if (trimmed.isEmpty()) {
            return false;
        }
        for (String label : Py.split(trimmed, ".")) {
            if (!LABEL_RX.matcher(label).matches()) {
                return false;
            }
        }
        return true;
    }
}
