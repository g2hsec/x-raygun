package com.xraygun.burp.core;

import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 전송 전 마스킹 (derive-then-mask): xraygun/proxy_addon.py 의 _mask_* · _derive_jwt 와 같은 규칙과 결과.
 *
 * <ul>
 *   <li>헤더: Authorization 류는 스킴 유지 후 비밀값 &lt;masked:N&gt;, Cookie 는 값만, Set-Cookie 는 속성 유지 후 값만, 이름이 자격증명을
 *       뜻하는 헤더는 값 전체, 그 밖의 헤더는 값 안의 JWT 와 URL(토큰 쿼리 키·프래그먼트 토큰·userinfo)</li>
 *   <li>URL: 토큰 쿼리 키 값, 20자 이상 base64url 경로 구간, userinfo</li>
 *   <li>본문: 자격증명 키의 JSON·폼·multipart·XML 값, JWT (full 은 전체, partial 은 서명만)</li>
 * </ul>
 * N 은 원문 길이(코드 포인트 수, Python len). 개인정보 패턴·입력 마커는 서버가 수집 단계에서 다시 판정 (저장 수준은 서버의 traffic.mask_mode).
 *
 * <p>수준 off(기본값): maskHeaderPairs · maskPath · maskUrl · maskText 가 원문을 그대로 반환 (URL 의 토큰 쿼리 키는 full 과 같게 수집).
 */
public final class Masking {
    private Masking() {
    }

    public static final String OFF = "off";
    public static final String PARTIAL = "partial";
    public static final String FULL = "full";
    public static final List<String> MODES = List.of(OFF, PARTIAL, FULL);

    private static final int CI = Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE;
    private static final String WS = Py.WS_CLASS;

    static final Pattern TOKEN_PARAM_RX = Pattern.compile("^(token|access_token|id_token|refresh_token|session|sid|jsessionid|api_key|"
            + "apikey|key|password|pwd|pass|otp|code|auth|secret)$", CI);
    static final Pattern SENSITIVE_KEY_RX = Pattern.compile("(password|passwd|pwd|pin|otp|secret|token|authorization|card|cvv|ssn|rrn|"
            + "jumin|주민|계좌|비밀번호)", CI);
    static final Pattern JWT_RX = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{4,}(?:\\.[A-Za-z0-9_-]*)?");
    static final Pattern PLACEHOLDER_RX = Pattern.compile("<masked:\\p{Nd}+>");
    static final Pattern PARTIAL_JWT_RX = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{4,}\\.<masked:\\p{Nd}+>");
    static final Pattern LONG_SEGMENT_RX = Pattern.compile("^[A-Za-z0-9_-]{20,}$");
    static final Pattern PUBLIC_KEY_RX = Pattern.compile("^(AIza[0-9A-Za-z_-]{35}|pk\\.[A-Za-z0-9._-]{20,}|pk_(?:live|test)_[A-Za-z0-9]{10,})$");
    static final Pattern URL_IN_TEXT_RX = Pattern.compile("(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^" + WS + "<>\"'`]+", CI);
    static final Pattern XML_ELEMENT_RX = Pattern.compile("<(?<key>[A-Za-z_][\\p{L}\\p{N}_.:-]{0,63})(?<attrs>[" + WS + "][^<>]*)?>"
            + "(?<val>[^<>]{1,4096})</\\k<key>>");
    static final Pattern KOREAN_SECRET_NAME_RX = Pattern.compile("주민|계좌|비밀번호|패스워드|카드번호|인증토큰");
    private static final Pattern CAMEL_1 = Pattern.compile("([a-z0-9])([A-Z])");
    private static final Pattern CAMEL_2 = Pattern.compile("([A-Z]+)([A-Z][a-z])");
    private static final Pattern NAME_SPLIT = Pattern.compile("[^A-Za-z0-9가-힣]+|(?<=[A-Za-z])(?=\\p{Nd})|(?<=\\p{Nd})(?=[A-Za-z])");

    static final Set<String> MASKED_HEADERS = Set.of("authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key",
            "x-auth-token", "x-access-token", "x-amz-security-token", "x-csrf-token", "x-xsrf-token", "x-session-id", "x-session-token",
            "x-refresh-token");
    static final Set<String> AUTH_SCHEMES = Set.of("bearer", "basic", "digest", "token", "apikey", "negotiate", "ntlm", "hoba", "oauth",
            "mutual");
    static final Set<String> URL_HEADERS = Set.of("referer", "location", "content-location", "link", "refresh", "origin");
    static final Set<String> NAME_STRONG = Set.of("password", "passwd", "passphrase", "pwd", "pw", "pass", "passcode", "pincode", "otp",
            "secret", "credential", "credentials", "cvv", "cvc", "ssn", "rrn", "jumin", "iban", "apikey", "privatekey", "secretkey",
            "authtoken", "accesstoken", "refreshtoken", "idtoken", "sessionid", "sessionkey", "sessiontoken", "cardno", "cardnumber",
            "accountno", "accountnumber", "userpw");
    static final Map<String, Set<String>> NAME_PAIRS = new LinkedHashMap<>();
    static final Set<String> PIN_UI = Set.of("map", "marker", "location", "icon", "color", "tab", "tabs", "widget", "board", "note",
            "notes", "pinned");

    static {
        NAME_PAIRS.put("token", Set.of("auth", "access", "refresh", "session", "bearer", "jwt", "oauth", "id", "login", "api", "secret"));
        NAME_PAIRS.put("key", Set.of("api", "private", "secret", "aes", "enc", "encryption", "master", "hmac", "sign", "signing", "rsa"));
        NAME_PAIRS.put("session", Set.of("id", "key", "token"));
    }

    public static final int JWT_LIMIT = 10;

    // ------------------------------------------------------------------ 기본 도우미

    /** _masked(length) */
    public static String masked(int length) {
        return "<masked:" + Math.max(0, length) + ">";
    }

    /** _is_placeholder(value) */
    public static boolean isPlaceholder(String value) {
        return PLACEHOLDER_RX.matcher(Py.strip(value)).matches();
    }

    /** _name_tokens(name) */
    static Set<String> nameTokens(String name) {
        String s = CAMEL_1.matcher(name).replaceAll("$1_$2");
        s = CAMEL_2.matcher(s).replaceAll("$1_$2");
        Set<String> out = new HashSet<>();
        for (String t : NAME_SPLIT.split(Py.lower(s))) {
            if (!t.isEmpty()) {
                out.add(t);
            }
        }
        return out;
    }

    private static boolean intersects(Set<String> a, Set<String> b) {
        for (String x : a) {
            if (b.contains(x)) {
                return true;
            }
        }
        return false;
    }

    /** _strong_name(name): 헤더 이름이 자격증명을 뜻하는지. */
    static boolean strongName(String name) {
        Set<String> tokens = nameTokens(name);
        if (tokens.isEmpty()) {
            return false;
        }
        if (intersects(tokens, NAME_STRONG) || KOREAN_SECRET_NAME_RX.matcher(name).find()) {
            return true;
        }
        if (tokens.contains("pin") && !intersects(tokens, PIN_UI)) {
            return true;
        }
        for (Map.Entry<String, Set<String>> e : NAME_PAIRS.entrySet()) {
            if (tokens.contains(e.getKey()) && intersects(tokens, e.getValue())) {
                return true;
            }
        }
        return false;
    }

    /** _header_needs_mask(name) */
    public static boolean headerNeedsMask(String name) {
        String low = Py.lower(Py.strip(name));
        return MASKED_HEADERS.contains(low) || strongName(low);
    }

    /** _sensitive_key(key) */
    static boolean sensitiveKey(String key) {
        return SENSITIVE_KEY_RX.matcher(key).find() || TOKEN_PARAM_RX.matcher(key).find();
    }

    // ------------------------------------------------------------------ JWT

    /** _b64url_json(segment): base64url → JSON 객체 (아니면 null). */
    static Map<String, Object> b64urlJson(String segment) {
        int pad = (4 - segment.length() % 4) % 4;
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(segment + "=".repeat(pad));
        } catch (IllegalArgumentException e) {
            return null;
        }
        String text = PyCodecs.utf8Strict(raw, 0, raw.length);       // raw.decode("utf-8") (엄격, Python 규칙)
        if (text == null) {
            return null;
        }
        Object value;
        try {
            value = Json.parse(text);
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (value instanceof Map<?, ?> map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> out = (Map<String, Object>) map;
            return out;
        }
        return null;
    }

    /** _jwt_parts(token): (헤더, 클레임, 구간) 또는 null. */
    record JwtParts(Map<String, Object> header, Map<String, Object> claims, List<String> segments) {
    }

    static JwtParts jwtParts(String token) {
        List<String> segments = Py.split(token, ".");
        if (segments.size() < 2) {
            return null;
        }
        Map<String, Object> header = b64urlJson(segments.get(0));
        Map<String, Object> claims = b64urlJson(segments.get(1));
        if (header == null || claims == null) {
            return null;
        }
        return new JwtParts(header, claims, segments);
    }

    private static Double number(Object value) {
        if (value instanceof Boolean) {
            return null;
        }
        if (value instanceof Number n) {
            return n.doubleValue();
        }
        return null;
    }

    private static boolean truthy(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof Boolean b) {
            return b;
        }
        if (value instanceof String s) {
            return !s.isEmpty();
        }
        if (value instanceof Double d) {
            return d != 0.0;
        }
        if (value instanceof Number n) {
            return n.longValue() != 0 || (n instanceof java.math.BigInteger bi && bi.signum() != 0);
        }
        if (value instanceof List<?> l) {
            return !l.isEmpty();
        }
        if (value instanceof Map<?, ?> m) {
            return !m.isEmpty();
        }
        return true;
    }

    /** _derive_jwt(text, where, out, limit=10): 서명값 없이 파생 정보만 기록. */
    public static void deriveJwt(String text, String where, List<Map<String, Object>> out) {
        if (text == null || text.isEmpty() || !text.contains("eyJ")) {
            return;
        }
        Matcher m = JWT_RX.matcher(text);
        while (m.find()) {
            if (out.size() >= JWT_LIMIT) {
                return;
            }
            JwtParts parts = jwtParts(m.group());
            if (parts == null) {
                continue;
            }
            Map<String, Object> header = parts.header();
            Map<String, Object> claims = parts.claims();
            Double exp = number(claims.get("exp"));
            Double iat = number(claims.get("iat"));
            Double nbf = number(claims.get("nbf"));
            Object aud = claims.get("aud");
            if (aud instanceof List<?> list) {
                List<String> items = new ArrayList<>();
                for (Object a : list) {
                    items.add(Py.str(a));
                }
                aud = String.join(",", items);
            }
            Object alg = header.get("alg");
            String algText = Py.str(truthy(alg) ? alg : "");
            Map<String, Object> rec = new LinkedHashMap<>();
            rec.put("where", where);
            rec.put("alg", algText.isEmpty() ? null : algText);
            rec.put("typ", header.get("typ"));
            rec.put("kid", header.get("kid"));
            rec.put("exp", exp);
            rec.put("iat", iat);
            rec.put("nbf", nbf);
            rec.put("aud", aud != null ? Py.head(Py.str(aud), 120) : null);
            rec.put("age_hours", exp != null && iat != null ? Py.round2((exp - iat) / 3600.0) : null);
            List<String> segments = parts.segments();
            rec.put("signed", segments.size() > 2 && !segments.get(2).isEmpty());
            out.add(rec);
        }
    }

    /** _mask_jwt(token, mode) */
    static String maskJwt(String token, String mode) {
        if (isPlaceholder(token)) {
            return token;
        }
        JwtParts parts = jwtParts(token);
        if (parts == null || !PARTIAL.equals(mode)) {
            return masked(Py.len(token));
        }
        List<String> segments = parts.segments();
        if (segments.size() > 2 && !segments.get(2).isEmpty()) {
            return segments.get(0) + "." + segments.get(1) + "." + masked(Py.len(segments.get(2)));
        }
        return token;
    }

    /** _mask_secret_value(value, mode) */
    static String maskSecretValue(String value, String mode) {
        String stripped = Py.strip(value);
        if (stripped.isEmpty() || isPlaceholder(stripped) || PARTIAL_JWT_RX.matcher(stripped).matches()) {
            return value;
        }
        if (JWT_RX.matcher(stripped).matches()) {
            return maskJwt(stripped, mode);
        }
        return masked(Py.len(value));
    }

    /** _mask_jwts_in_text(text, mode) */
    static String maskJwtsInText(String text, String mode) {
        if (!text.contains("eyJ")) {
            return text;
        }
        Matcher m = JWT_RX.matcher(text);
        StringBuilder out = new StringBuilder(text.length());
        int last = 0;
        while (m.find()) {
            String token = m.group();
            String repl;
            if (text.startsWith("<masked:", m.end())) {
                repl = token;
            } else if (jwtParts(token) == null) {
                repl = token;
            } else {
                repl = maskJwt(token, mode);
            }
            out.append(text, last, m.start()).append(repl);
            last = m.end();
        }
        return out.append(text, last, text.length()).toString();
    }

    // ------------------------------------------------------------------ 헤더·URL

    /** _mask_header_value(name, value, mode) */
    static String maskHeaderValue(String name, String value, String mode) {
        String low = Py.lower(Py.strip(name));
        if (low.equals("authorization") || low.equals("proxy-authorization")) {
            String[] p = Py.partition(value, " ");
            if (!p[1].isEmpty() && AUTH_SCHEMES.contains(Py.lower(p[0]))) {
                String rest = Py.strip(p[2]);
                if (rest.isEmpty() || isPlaceholder(rest)) {
                    return value;
                }
                return p[0] + " " + (!Py.lower(p[0]).equals("basic") ? maskSecretValue(rest, mode) : masked(Py.len(rest)));
            }
            return maskSecretValue(value, mode);
        }
        if (low.equals("set-cookie")) {
            String[] p = Py.partition(value, ";");
            String[] kv = Py.partition(p[0], "=");
            if (!kv[1].isEmpty()) {
                return Py.strip(kv[0]) + "=" + maskSecretValue(Py.strip(kv[2]), mode) + (!p[1].isEmpty() ? ";" + p[2] : "");
            }
            return maskSecretValue(value, mode);
        }
        if (low.equals("cookie")) {
            List<String> parts = new ArrayList<>();
            for (String piece : Py.split(value, ";")) {
                piece = Py.strip(piece);
                if (piece.isEmpty()) {
                    continue;
                }
                String[] kv = Py.partition(piece, "=");
                parts.add(!kv[1].isEmpty() ? Py.strip(kv[0]) + "=" + maskSecretValue(Py.strip(kv[2]), mode) : maskSecretValue(piece, mode));
            }
            return String.join("; ", parts);
        }
        return maskSecretValue(value, mode);
    }

    /** _mask_header_urls(name, value, mode, token_params) */
    static String maskHeaderUrls(String name, String value, String mode, List<String> tokenParams) {
        if (value.contains("://")) {
            Matcher m = URL_IN_TEXT_RX.matcher(value);
            StringBuilder out = new StringBuilder(value.length());
            int last = 0;
            while (m.find()) {
                out.append(value, last, m.start()).append(maskUrl(m.group(), mode, tokenParams));
                last = m.end();
            }
            return out.append(value, last, value.length()).toString();
        }
        String stripped = Py.strip(value);
        if (URL_HEADERS.contains(Py.lower(Py.strip(name))) && !stripped.isEmpty()
                && (stripped.startsWith("/") || stripped.startsWith("?") || stripped.contains("?") || stripped.contains("#"))) {
            return maskPath(stripped, mode, tokenParams);
        }
        return value;
    }

    /** _mask_header_pairs(headers, mode, enabled): 순서·중복 유지, off 이거나 enabled=false 면 원문 사본. */
    public static List<List<String>> maskHeaderPairs(List<String[]> headers, String mode, boolean enabled) {
        return maskHeaderPairs(headers, mode, enabled, new ArrayList<>());
    }

    /** _mask_header_pairs(headers, mode, enabled, token_params): 헤더 URL 의 토큰 쿼리 키를 params 에 모은다. */
    public static List<List<String>> maskHeaderPairs(List<String[]> headers, String mode, boolean enabled, List<String> params) {
        List<List<String>> out = new ArrayList<>(headers.size());
        for (String[] pair : headers) {
            String name = pair[0];
            String value = pair[1];
            if (enabled && !OFF.equals(mode)) {
                if (headerNeedsMask(name)) {
                    value = maskHeaderValue(name, value, mode);
                } else {
                    value = maskHeaderUrls(name, maskJwtsInText(value, mode), mode, params);
                }
            }
            out.add(List.of(name, value));
        }
        return out;
    }

    private static void addParam(List<String> tokenParams, String key) {
        if (!tokenParams.contains(key)) {
            tokenParams.add(key);
        }
    }

    /** _mask_query(query, mode, token_params) */
    static String maskQuery(String query, String mode, List<String> tokenParams) {
        if (query.isEmpty()) {
            return query;
        }
        List<String> pieces = new ArrayList<>();
        for (String pair : Py.split(query, "&")) {
            String[] p = Py.partition(pair, "=");
            if (p[1].isEmpty()) {
                pieces.add(pair);
                continue;
            }
            String key = Py.unquotePlus(p[0]);
            String value = Py.unquotePlus(p[2]);
            if (TOKEN_PARAM_RX.matcher(key).find() || (JWT_RX.matcher(value).matches() && jwtParts(value) != null)) {
                addParam(tokenParams, key);
                pieces.add(p[0] + "=" + maskSecretValue(value, mode));
            } else {
                pieces.add(pair);
            }
        }
        return String.join("&", pieces);
    }

    /** _mask_path_segments(path, mode) */
    static String maskPathSegments(String path, String mode) {
        List<String> out = new ArrayList<>();
        for (String seg : Py.split(path, "/")) {
            String decoded = Py.unquote(seg);
            if (JWT_RX.matcher(decoded).matches() && jwtParts(decoded) != null) {
                out.add(maskJwt(decoded, mode));
            } else if (LONG_SEGMENT_RX.matcher(seg).find() && !isPlaceholder(seg)) {
                out.add(masked(Py.len(seg)));
            } else {
                out.add(seg);
            }
        }
        return String.join("/", out);
    }

    /** _mask_fragment(fragment, mode, token_params) */
    static String maskFragment(String fragment, String mode, List<String> tokenParams) {
        return fragment.contains("=") ? maskQuery(fragment, mode, tokenParams) : fragment;
    }

    /** _mask_path(path, mode, token_params): 쿼리·프래그먼트 포함 경로. */
    public static String maskPath(String path, String mode, List<String> tokenParams) {
        String text = path == null ? "" : path;
        String[] h = Py.partition(text, "#");
        String[] q = Py.partition(h[0], "?");
        String masked = maskPathSegments(q[0], mode) + (!q[1].isEmpty() ? q[1] + maskQuery(q[2], mode, tokenParams) : "");
        masked += !h[1].isEmpty() ? h[1] + maskFragment(h[2], mode, tokenParams) : "";
        return OFF.equals(mode) ? text : masked;
    }

    /** _mask_url(url, mode, token_params): urlsplit 실패(ValueError)는 전체 &lt;masked:N&gt; (off 는 원문). */
    public static String maskUrl(String url, String mode, List<String> tokenParams) {
        String text = url == null ? "" : url;
        Py.SplitResult parts;
        try {
            parts = Py.urlsplit(text);
        } catch (IllegalArgumentException e) {
            return OFF.equals(mode) ? text : masked(Py.len(text));
        }
        String netloc = parts.netloc();
        if (netloc.contains("@")) {
            String[] r = Py.rpartition(netloc, "@");
            String userinfo = r[0];
            if (!userinfo.isEmpty() && !isPlaceholder(userinfo)) {
                netloc = masked(Py.len(userinfo)) + "@" + r[2];
                addParam(tokenParams, "userinfo");
            }
        }
        String path = maskPathSegments(parts.path(), mode);
        String query = maskQuery(parts.query(), mode, tokenParams);
        String fragment = maskFragment(parts.fragment(), mode, tokenParams);
        return OFF.equals(mode) ? text : Py.urlunsplit(parts.scheme(), netloc, path, query, fragment);
    }

    // ------------------------------------------------------------------ 본문 텍스트

    static boolean looksLikeForm(String text, String contentType) {
        if (Py.lower(contentType).contains("x-www-form-urlencoded")) {
            return true;
        }
        String sample = Py.strip(Py.head(text, 512));
        return sample.contains("=") && !sample.contains("{") && !sample.contains("<") && !sample.contains(" ") && !sample.contains("\n");
    }

    /** _mask_text(text, mode, content_type): JWT → JSON → 폼 → multipart → XML 순서 (off 는 원문). */
    public static String maskText(String text, String mode, String contentType) {
        if (text == null || text.isEmpty() || OFF.equals(mode)) {
            return text;
        }
        String ct = contentType == null ? "" : contentType;
        text = maskJwtsInText(text, mode);
        String lowCt = Py.lower(ct);
        if (text.contains("{") || text.contains("[")) {
            text = maskJsonScalars(text, mode);
        }
        if (looksLikeForm(text, ct)) {
            text = maskFormPairs(text, mode);
        }
        if (lowCt.contains("multipart/") || Py.head(text, 4096).contains("Content-Disposition:")) {
            text = maskMultipart(text, mode);
        }
        if (lowCt.contains("xml") || Py.head(Py.lstrip(text), 1).equals("<")) {
            text = maskXml(text, mode);
        }
        return text;
    }

    // JSON 스칼라 "키": 값 — 정규식 "(?P<key>(?:[^"\\]|\\.){1,64})"(?P<sep>\s*:\s*)(?P<val>"(?:[^"\\]|\\.)*"|-?\d[\d.eE+-]*|true|false|null)
    // 과 같은 일치 규칙을 손으로 구현 (Java 정규식의 반복 그룹 재귀가 긴 문자열에서 스택을 넘지 않게).
    static String maskJsonScalars(String text, String mode) {
        int n = text.length();
        StringBuilder out = null;
        int last = 0;
        int p = 0;
        while (p < n) {
            if (text.charAt(p) != '"') {
                p++;
                continue;
            }
            int[] m = matchJsonScalar(text, p);
            if (m == null) {
                p++;
                continue;
            }
            String key = text.substring(m[0], m[1]);
            String sep = text.substring(m[1] + 1, m[2]);
            String val = text.substring(m[2], m[3]);
            String repl = null;
            if (sensitiveKey(key) && !val.equals("null") && !val.equals("true") && !val.equals("false")) {
                String inner = val.startsWith("\"") ? val.substring(1, val.length() - 1) : val;
                if (!isPlaceholder(inner)) {
                    repl = "\"" + key + "\"" + sep + "\"" + maskSecretValue(inner, mode) + "\"";
                }
            }
            if (repl != null) {
                if (out == null) {
                    out = new StringBuilder(n + 32);
                }
                out.append(text, last, p).append(repl);
                last = m[3];
            }
            p = m[3];
        }
        if (out == null) {
            return text;
        }
        return out.append(text, last, n).toString();
    }

    /** text[p] == '"' 에서 시작하는 일치 → {키 시작, 키 끝(닫는 따옴표 위치), 값 시작, 값 끝} 또는 null. */
    private static int[] matchJsonScalar(String text, int p) {
        int n = text.length();
        int i = p + 1;
        int units = 0;
        while (units < 64 && i < n) {
            char c = text.charAt(i);
            if (c == '"') {
                break;
            }
            if (c == '\\') {
                if (i + 1 < n && text.charAt(i + 1) != '\n') {
                    i += 1 + Character.charCount(text.codePointAt(i + 1));
                    units++;
                    continue;
                }
                break;
            }
            i += Character.charCount(text.codePointAt(i));
            units++;
        }
        if (units < 1 || i >= n || text.charAt(i) != '"') {
            return null;
        }
        int keyEnd = i;
        int j = i + 1;
        while (j < n && Py.isSpace(text.codePointAt(j))) {
            j += Character.charCount(text.codePointAt(j));
        }
        if (j >= n || text.charAt(j) != ':') {
            return null;
        }
        j++;
        while (j < n && Py.isSpace(text.codePointAt(j))) {
            j += Character.charCount(text.codePointAt(j));
        }
        if (j >= n) {
            return null;
        }
        int valStart = j;
        char c = text.charAt(j);
        if (c == '"') {
            int k = j + 1;
            while (k < n) {
                char d = text.charAt(k);
                if (d == '"') {
                    return new int[] {p + 1, keyEnd, valStart, k + 1};
                }
                if (d == '\\') {
                    if (k + 1 < n && text.charAt(k + 1) != '\n') {
                        k += 1 + Character.charCount(text.codePointAt(k + 1));
                        continue;
                    }
                    return null;
                }
                k += Character.charCount(text.codePointAt(k));
            }
            return null;
        }
        int k = j;
        if (c == '-') {
            k++;
        }
        if (k < n && Py.isDecimal(text.codePointAt(k))) {
            k += Character.charCount(text.codePointAt(k));
            while (k < n) {
                int cp = text.codePointAt(k);
                if (Py.isDecimal(cp) || cp == '.' || cp == 'e' || cp == 'E' || cp == '+' || cp == '-') {
                    k += Character.charCount(cp);
                } else {
                    break;
                }
            }
            return new int[] {p + 1, keyEnd, valStart, k};
        }
        for (String word : new String[] {"true", "false", "null"}) {
            if (text.startsWith(word, j)) {
                return new int[] {p + 1, keyEnd, valStart, j + word.length()};
            }
        }
        return null;
    }

    private static boolean formKeyChar(int cp) {
        return cp != '&' && cp != '=' && !Py.isSpace(cp);
    }

    // 폼 쌍 (?P<key>[^&=\s]{1,64})=(?P<val>[^&\s]*) — 64자를 넘는 키 줄은 '=' 바로 앞 64자부터 일치 (정규식 재시도와 같은 결과).
    static String maskFormPairs(String text, String mode) {
        int n = text.length();
        StringBuilder out = null;
        int last = 0;
        int p = 0;
        while (p < n) {
            int cp = text.codePointAt(p);
            if (!formKeyChar(cp)) {
                p += Character.charCount(cp);
                continue;
            }
            int runEnd = p;
            int run = 0;
            while (runEnd < n) {
                int c = text.codePointAt(runEnd);
                if (!formKeyChar(c)) {
                    break;
                }
                runEnd += Character.charCount(c);
                run++;
            }
            if (runEnd >= n || text.charAt(runEnd) != '=') {
                p = runEnd;
                continue;
            }
            if (run > 64) {
                p = text.offsetByCodePoints(p, run - 64);
            }
            int valStart = runEnd + 1;
            int valEnd = valStart;
            while (valEnd < n) {
                int c = text.codePointAt(valEnd);
                if (c == '&' || Py.isSpace(c)) {
                    break;
                }
                valEnd += Character.charCount(c);
            }
            String rawKey = text.substring(p, runEnd);
            String val = text.substring(valStart, valEnd);
            if (sensitiveKey(Py.unquotePlus(rawKey)) && !val.isEmpty() && !isPlaceholder(val)) {
                if (out == null) {
                    out = new StringBuilder(n + 32);
                }
                out.append(text, last, p).append(rawKey).append('=').append(maskSecretValue(Py.unquotePlus(val), mode));
                last = valEnd;
            }
            p = valEnd;
        }
        if (out == null) {
            return text;
        }
        return out.append(text, last, n).toString();
    }

    private static final String CD = "Content-Disposition:";
    private static final String NAME_EQ = "name=\"";

    // multipart 부분 머리 (?P<head>Content-Disposition:[^\r\n]*\bname="(?P<key>[^"]{1,64})"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)
    // (?P<val>[^\r\n]*) (대소문자 무시) — 첫 줄의 name=" 후보를 오른쪽부터 시도하는 정규식 역추적과 같은 순서로 손으로 일치.
    static String maskMultipart(String text, String mode) {
        int n = text.length();
        StringBuilder out = null;
        int last = 0;
        int from = 0;
        while (from < n) {
            int s = indexOfIgnoreCase(text, CD, from);
            if (s < 0) {
                break;
            }
            int[] m = matchMultipart(text, s);
            if (m == null) {
                from = s + 1;
                continue;
            }
            String key = text.substring(m[0], m[1]);
            String val = text.substring(m[2], m[3]);
            if (sensitiveKey(key) && !val.isEmpty() && !isPlaceholder(val)) {
                if (out == null) {
                    out = new StringBuilder(n + 32);
                }
                out.append(text, last, m[2]).append(maskSecretValue(val, mode));
                last = m[3];
            }
            from = Math.max(m[3], s + 1);
        }
        if (out == null) {
            return text;
        }
        return out.append(text, last, n).toString();
    }

    private static int indexOfIgnoreCase(String text, String needle, int from) {
        int max = text.length() - needle.length();
        for (int i = Math.max(0, from); i <= max; i++) {
            if (text.regionMatches(true, i, needle, 0, needle.length())) {
                return i;
            }
        }
        return -1;
    }

    private static boolean newline(char c) {
        return c == '\r' || c == '\n';
    }

    /** "Content-Disposition:" 위치 s 의 일치 → {키 시작, 키 끝, 값 시작, 값 끝} 또는 null. */
    private static int[] matchMultipart(String text, int s) {
        int n = text.length();
        int lineStart = s + CD.length();
        int lineEnd = lineStart;
        while (lineEnd < n && !newline(text.charAt(lineEnd))) {
            lineEnd++;
        }
        for (int q = lineEnd - NAME_EQ.length(); q >= lineStart; q--) {
            if (!text.regionMatches(true, q, NAME_EQ, 0, NAME_EQ.length())) {
                continue;
            }
            if (Py.isWordChar(text.codePointBefore(q))) {
                continue;
            }
            int keyStart = q + NAME_EQ.length();
            int k = keyStart;
            int count = 0;
            while (k < n && count < 64 && text.charAt(k) != '"') {
                k += Character.charCount(text.codePointAt(k));
                count++;
            }
            if (count < 1 || k >= n || text.charAt(k) != '"') {
                continue;
            }
            int keyEnd = k;
            int pos = keyEnd + 1;
            while (pos < n && !newline(text.charAt(pos))) {
                pos++;
            }
            pos = lineBreak(text, pos);
            if (pos < 0) {
                continue;
            }
            while (true) {
                int e = pos;
                while (e < n && !newline(text.charAt(e))) {
                    e++;
                }
                if (e == pos) {
                    break;
                }
                int next = lineBreak(text, e);
                if (next < 0) {
                    break;
                }
                pos = next;
            }
            int bodyStart = lineBreak(text, pos);
            if (bodyStart < 0) {
                continue;
            }
            int valEnd = bodyStart;
            while (valEnd < n && !newline(text.charAt(valEnd))) {
                valEnd++;
            }
            return new int[] {keyStart, keyEnd, bodyStart, valEnd};
        }
        return null;
    }

    /** \r?\n 이 pos 에서 일치하면 그 뒤 위치, 아니면 -1. */
    private static int lineBreak(String text, int pos) {
        int n = text.length();
        if (pos < n && text.charAt(pos) == '\n') {
            return pos + 1;
        }
        if (pos + 1 < n && text.charAt(pos) == '\r' && text.charAt(pos + 1) == '\n') {
            return pos + 2;
        }
        return -1;
    }

    static String maskXml(String text, String mode) {
        Matcher m = XML_ELEMENT_RX.matcher(text);
        StringBuilder out = null;
        int last = 0;
        while (m.find()) {
            String key = m.group("key");
            String val = m.group("val");
            String localName = Py.rpartition(key, ":")[2];
            if (sensitiveKey(localName) && !Py.strip(val).isEmpty() && !isPlaceholder(val)) {
                if (out == null) {
                    out = new StringBuilder(text.length() + 32);
                }
                String attrs = m.group("attrs") == null ? "" : m.group("attrs");
                out.append(text, last, m.start()).append('<').append(key).append(attrs).append('>')
                        .append(maskSecretValue(val, mode)).append("</").append(key).append('>');
                last = m.end();
            }
        }
        if (out == null) {
            return text;
        }
        return out.append(text, last, text.length()).toString();
    }
}
