package com.xraygun.burp.core;

import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Python 3.13 표준 동작의 Java 이식: xraygun/proxy_addon.py 의 마스킹·본문 처리와 같은 결과를 내기 위한 최소 집합.
 *
 * <p>대상: str.isspace/strip/lower/partition/split, 코드 포인트 기준 len·슬라이스, urllib.parse 의 unquote·unquote_plus·parse_qsl·
 * urlsplit·urlunsplit(IPv6 괄호 검사, NFKC netloc 검사 포함), ipaddress 의 IPv4·IPv6 문자열 판정, float repr, str() 표기.
 *
 * <p>urllib.parse 와 ipaddress 부분은 Python 표준 라이브러리를 Java 로 옮기고 줄인 것이다. Copyright (c) 2001-2024 Python Software
 * Foundation; All Rights Reserved. 고지: META-INF/LICENSE-python.txt
 */
public final class Py {
    private Py() {
    }

    // ------------------------------------------------------------------ 문자열

    /** str.isspace() 와 같은 공백 판정 (Python \s 의 str 패턴 정의와 같음). */
    public static boolean isSpace(int cp) {
        switch (cp) {
            case 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x85, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000:
                return true;
            default:
                return cp >= 0x2000 && cp <= 0x200A;
        }
    }

    /** Python 정규식 \s 와 같은 문자 집합 (Java 문자 클래스 안에 넣는 형태). */
    public static final String WS_CLASS = "\\t\\n\\x0B\\f\\r\\x1C-\\x1F \\x85\\xA0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000";

    /** Python str 패턴의 \w (str.isalnum() 또는 밑줄). */
    public static boolean isWordChar(int cp) {
        if (cp == '_') {
            return true;
        }
        int type = Character.getType(cp);
        return Character.isLetter(cp) || type == Character.DECIMAL_DIGIT_NUMBER || type == Character.LETTER_NUMBER
                || type == Character.OTHER_NUMBER;
    }

    /** Python str 패턴의 \d (유니코드 Nd). */
    public static boolean isDecimal(int cp) {
        return Character.getType(cp) == Character.DECIMAL_DIGIT_NUMBER;
    }

    /** str.strip() */
    public static String strip(String s) {
        int start = 0;
        int end = s.length();
        while (start < end) {
            int cp = s.codePointAt(start);
            if (!isSpace(cp)) {
                break;
            }
            start += Character.charCount(cp);
        }
        while (end > start) {
            int cp = s.codePointBefore(end);
            if (!isSpace(cp)) {
                break;
            }
            end -= Character.charCount(cp);
        }
        return s.substring(start, end);
    }

    /** str.lstrip() */
    public static String lstrip(String s) {
        int start = 0;
        while (start < s.length()) {
            int cp = s.codePointAt(start);
            if (!isSpace(cp)) {
                break;
            }
            start += Character.charCount(cp);
        }
        return s.substring(start);
    }

    /** str.lower() */
    public static String lower(String s) {
        return s.toLowerCase(Locale.ROOT);
    }

    /** len(str): 코드 포인트 수. */
    public static int len(String s) {
        return s.codePointCount(0, s.length());
    }

    /** s[:n] (코드 포인트 기준, n 이 길이보다 크면 전체). */
    public static String head(String s, int n) {
        if (n <= 0) {
            return "";
        }
        if (n >= s.length()) {
            return s;
        }
        int count = s.codePointCount(0, s.length());
        if (n >= count) {
            return s;
        }
        return s.substring(0, s.offsetByCodePoints(0, n));
    }

    /** 코드 포인트 위치 cp 의 UTF-16 색인 (범위를 넘으면 문자열 끝). */
    public static int offset(String s, int cp) {
        if (cp <= 0) {
            return 0;
        }
        int count = s.codePointCount(0, s.length());
        return cp >= count ? s.length() : s.offsetByCodePoints(0, cp);
    }

    /** str.partition(sep) → {앞, 구분자 또는 "", 뒤}. */
    public static String[] partition(String s, String sep) {
        int i = s.indexOf(sep);
        if (i < 0) {
            return new String[] {s, "", ""};
        }
        return new String[] {s.substring(0, i), sep, s.substring(i + sep.length())};
    }

    /** str.rpartition(sep) → {앞, 구분자 또는 "", 뒤}. */
    public static String[] rpartition(String s, String sep) {
        int i = s.lastIndexOf(sep);
        if (i < 0) {
            return new String[] {"", "", s};
        }
        return new String[] {s.substring(0, i), sep, s.substring(i + sep.length())};
    }

    /** str.split(sep) (빈 조각 유지, 정규식 아님). */
    public static List<String> split(String s, String sep) {
        List<String> out = new ArrayList<>();
        int start = 0;
        while (true) {
            int i = s.indexOf(sep, start);
            if (i < 0) {
                out.add(s.substring(start));
                return out;
            }
            out.add(s.substring(start, i));
            start = i + sep.length();
        }
    }

    /** _safe(): 고립 서로게이트를 '?' 로 (text.encode("utf-8", "replace").decode("utf-8") 와 같음). */
    public static String safe(String text) {
        if (text == null) {
            return null;
        }
        StringBuilder out = null;
        int n = text.length();
        for (int i = 0; i < n; i++) {
            char c = text.charAt(i);
            boolean lone;
            if (Character.isHighSurrogate(c)) {
                lone = i + 1 >= n || !Character.isLowSurrogate(text.charAt(i + 1));
                if (!lone) {
                    if (out != null) {
                        out.append(c).append(text.charAt(i + 1));
                    }
                    i++;
                    continue;
                }
            } else {
                lone = Character.isLowSurrogate(c);
            }
            if (lone && out == null) {
                out = new StringBuilder(n);
                out.append(text, 0, i);
            }
            if (out != null) {
                out.append(lone ? '?' : c);
            }
        }
        return out == null ? text : out.toString();
    }

    /** _cut_utf8(text, limit): UTF-8 바이트 상한으로 자르고 잘린 마지막 문자는 버림 (decode errors="ignore"). */
    public static String cutUtf8(String text, int limit) {
        byte[] raw = text.getBytes(StandardCharsets.UTF_8);
        if (raw.length <= limit) {
            return text;
        }
        int end = Math.max(0, limit);
        int i = end - 1;
        while (i >= 0 && (raw[i] & 0xC0) == 0x80) {
            i--;
        }
        if (i >= 0) {
            int lead = raw[i] & 0xFF;
            int need = lead < 0x80 ? 1 : lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 1;
            if (i + need > end) {
                end = i;
            }
        }
        return new String(raw, 0, end, StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ urllib.parse

    private static boolean isHex(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    /** urllib.parse.unquote (UTF-8, errors="replace"): ASCII 구간만 %XX 해석, 비ASCII 문자는 그대로, 잘못된 %는 원문 유지. */
    public static String unquote(String s) {
        if (s.indexOf('%') < 0) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        int n = s.length();
        while (i < n) {
            int j = i;
            while (j < n && s.charAt(j) > 0x7F) {
                j++;
            }
            out.append(s, i, j);
            if (j >= n) {
                break;
            }
            int k = j;
            while (k < n && s.charAt(k) <= 0x7F) {
                k++;
            }
            out.append(unquoteAsciiRun(s.substring(j, k)));
            i = k;
        }
        return out.toString();
    }

    private static String unquoteAsciiRun(String ascii) {
        if (ascii.indexOf('%') < 0) {
            return ascii;
        }
        List<String> bits = split(ascii, "%");
        ByteArrayOutputStream res = new ByteArrayOutputStream(ascii.length());
        res.writeBytes(bits.get(0).getBytes(StandardCharsets.ISO_8859_1));
        for (int b = 1; b < bits.size(); b++) {
            String item = bits.get(b);
            if (item.length() >= 2 && isHex(item.charAt(0)) && isHex(item.charAt(1))) {
                res.write(Integer.parseInt(item.substring(0, 2), 16));
                res.writeBytes(item.substring(2).getBytes(StandardCharsets.ISO_8859_1));
            } else {
                res.write('%');
                res.writeBytes(item.getBytes(StandardCharsets.ISO_8859_1));
            }
        }
        byte[] raw = res.toByteArray();
        return PyCodecs.utf8(raw, 0, raw.length);                 // bytes.decode("utf-8", "replace") (Python 최대 부분열 규칙)
    }

    /** urllib.parse.unquote_plus */
    public static String unquotePlus(String s) {
        return unquote(s.replace('+', ' '));
    }

    /** urllib.parse.parse_qsl(qs, keep_blank_values=True) → [[이름, 값], ...] */
    public static List<String[]> parseQsl(String qs) {
        List<String[]> r = new ArrayList<>();
        if (qs == null || qs.isEmpty()) {
            return r;
        }
        for (String nameValue : split(qs, "&")) {
            if (nameValue.isEmpty()) {
                continue;
            }
            String[] p = partition(nameValue, "=");
            r.add(new String[] {unquotePlus(p[0]), unquotePlus(p[2])});
        }
        return r;
    }

    /** urllib.parse.SplitResult */
    public record SplitResult(String scheme, String netloc, String path, String query, String fragment) {
    }

    private static final String SCHEME_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.";
    private static final Set<String> USES_NETLOC = Set.of("", "ftp", "http", "gopher", "nntp", "telnet", "imap", "wais", "file", "mms",
            "https", "shttp", "snews", "prospero", "rtsp", "rtsps", "rtspu", "rsync", "svn", "svn+ssh", "sftp", "nfs", "git", "git+ssh", "ws",
            "wss", "itms-services");
    // _check_bracketed_host 의 정규식 (Python 의 '.' 은 LF 만 제외, Java 의 '.' 은 CR·NEL·LS·PS 도 제외하므로 LF 제외 문자 집합으로)
    private static final Pattern IPV_FUTURE = Pattern.compile("[vV][a-fA-F0-9]+\\.[^\\n]+");

    /** urllib.parse.urlsplit: 형식 오류(IPv6 괄호, NFKC netloc)는 IllegalArgumentException (Python ValueError). */
    public static SplitResult urlsplit(String url) {
        int st = 0;
        while (st < url.length() && url.charAt(st) <= 0x20) {
            st++;
        }
        url = url.substring(st).replace("\t", "").replace("\r", "").replace("\n", "");
        String scheme = "";
        String netloc = "";
        String query = "";
        String fragment = "";
        int i = url.indexOf(':');
        if (i > 0) {
            char first = url.charAt(0);
            if ((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')) {
                boolean ok = true;
                for (int k = 0; k < i; k++) {
                    if (SCHEME_CHARS.indexOf(url.charAt(k)) < 0) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    scheme = url.substring(0, i).toLowerCase(Locale.ROOT);
                    url = url.substring(i + 1);
                }
            }
        }
        if (url.startsWith("//")) {
            int delim = url.length();
            for (char c : new char[] {'/', '?', '#'}) {
                int w = url.indexOf(c, 2);
                if (w >= 0) {
                    delim = Math.min(delim, w);
                }
            }
            netloc = url.substring(2, delim);
            url = url.substring(delim);
            boolean open = netloc.indexOf('[') >= 0;
            boolean close = netloc.indexOf(']') >= 0;
            if (open != close) {
                throw new IllegalArgumentException("Invalid IPv6 URL");
            }
            if (open) {
                checkBracketedNetloc(netloc);
            }
        }
        int h = url.indexOf('#');
        if (h >= 0) {
            fragment = url.substring(h + 1);
            url = url.substring(0, h);
        }
        int q = url.indexOf('?');
        if (q >= 0) {
            query = url.substring(q + 1);
            url = url.substring(0, q);
        }
        checkNetloc(netloc);
        return new SplitResult(scheme, netloc, url, query, fragment);
    }

    private static void checkBracketedNetloc(String netloc) {
        String hostnameAndPort = rpartition(netloc, "@")[2];
        String[] p = partition(hostnameAndPort, "[");
        String hostname;
        if (!p[1].isEmpty()) {
            if (!p[0].isEmpty()) {
                throw new IllegalArgumentException("Invalid IPv6 URL");
            }
            String[] q = partition(p[2], "]");
            hostname = q[0];
            if (!q[2].isEmpty() && !q[2].startsWith(":")) {
                throw new IllegalArgumentException("Invalid IPv6 URL");
            }
        } else {
            hostname = partition(hostnameAndPort, ":")[0];
        }
        if (hostname.startsWith("v") || hostname.startsWith("V")) {
            if (!IPV_FUTURE.matcher(hostname).matches()) {
                throw new IllegalArgumentException("IPvFuture address is invalid");
            }
        } else if (isIPv4(hostname)) {
            throw new IllegalArgumentException("An IPv4 address cannot be in brackets");
        } else if (!isIPv6(hostname)) {
            throw new IllegalArgumentException("does not appear to be an IPv4 or IPv6 address");
        }
    }

    private static void checkNetloc(String netloc) {
        if (netloc.isEmpty() || netloc.chars().allMatch(c -> c < 0x80)) {
            return;
        }
        String n = netloc.replace("@", "").replace(":", "").replace("#", "").replace("?", "");
        String netloc2 = Normalizer.normalize(n, Normalizer.Form.NFKC);
        if (n.equals(netloc2)) {
            return;
        }
        for (char c : "/?#@:".toCharArray()) {
            if (netloc2.indexOf(c) >= 0) {
                throw new IllegalArgumentException("netloc '" + netloc + "' contains invalid characters under NFKC normalization");
            }
        }
    }

    /** urllib.parse.urlunsplit */
    public static String urlunsplit(String scheme, String netloc, String url, String query, String fragment) {
        if (!netloc.isEmpty()) {
            if (!url.isEmpty() && !url.startsWith("/")) {
                url = "/" + url;
            }
            url = "//" + netloc + url;
        } else if (url.startsWith("//")) {
            url = "//" + url;
        } else if (!scheme.isEmpty() && USES_NETLOC.contains(scheme) && (url.isEmpty() || url.startsWith("/"))) {
            url = "//" + url;
        }
        if (!scheme.isEmpty()) {
            url = scheme + ":" + url;
        }
        if (!query.isEmpty()) {
            url = url + "?" + query;
        }
        if (!fragment.isEmpty()) {
            url = url + "#" + fragment;
        }
        return url;
    }

    // ------------------------------------------------------------------ ipaddress

    /** ipaddress.IPv4Address 문자열 판정 (10진 4옥텟, 앞자리 0 불허, 255 이하). */
    public static boolean isIPv4(String s) {
        if (s == null || s.isEmpty()) {
            return false;
        }
        List<String> octets = split(s, ".");
        if (octets.size() != 4) {
            return false;
        }
        for (String o : octets) {
            if (o.isEmpty() || o.length() > 3) {
                return false;
            }
            for (int k = 0; k < o.length(); k++) {
                char c = o.charAt(k);
                if (c < '0' || c > '9') {
                    return false;
                }
            }
            if (o.length() > 1 && o.charAt(0) == '0') {
                return false;
            }
            if (Integer.parseInt(o) > 255) {
                return false;
            }
        }
        return true;
    }

    /** ipaddress.IPv6Address 문자열 판정 (범위 id '%…', 끝의 IPv4 표기, '::' 1회 포함). */
    public static boolean isIPv6(String s) {
        if (s == null || s.isEmpty()) {
            return false;
        }
        String[] scoped = partition(s, "%");
        String addr = scoped[0];
        if (!scoped[1].isEmpty() && (scoped[2].isEmpty() || scoped[2].indexOf('%') >= 0)) {
            return false;
        }
        if (addr.isEmpty()) {
            return false;
        }
        List<String> parts = split(addr, ":");
        if (parts.size() < 3) {
            return false;
        }
        String last = parts.get(parts.size() - 1);
        if (last.indexOf('.') >= 0) {
            if (!isIPv4(last)) {
                return false;
            }
            parts.remove(parts.size() - 1);
            parts.add("0");
            parts.add("0");
        }
        if (parts.size() > 9) {
            return false;
        }
        Integer skip = null;
        for (int i = 1; i < parts.size() - 1; i++) {
            if (parts.get(i).isEmpty()) {
                if (skip != null) {
                    return false;
                }
                skip = i;
            }
        }
        int hi;
        int lo;
        if (skip != null) {
            hi = skip;
            lo = parts.size() - skip - 1;
            if (parts.get(0).isEmpty()) {
                hi -= 1;
                if (hi != 0) {
                    return false;
                }
            }
            if (parts.get(parts.size() - 1).isEmpty()) {
                lo -= 1;
                if (lo != 0) {
                    return false;
                }
            }
            if (8 - (hi + lo) < 1) {
                return false;
            }
        } else {
            if (parts.size() != 8 || parts.get(0).isEmpty() || parts.get(parts.size() - 1).isEmpty()) {
                return false;
            }
            hi = parts.size();
            lo = 0;
        }
        List<String> hextets = new ArrayList<>(parts.subList(0, hi));
        hextets.addAll(parts.subList(parts.size() - lo, parts.size()));
        for (String h : hextets) {
            if (h.isEmpty() || h.length() > 4) {
                return false;
            }
            for (int k = 0; k < h.length(); k++) {
                if (!isHex(h.charAt(k))) {
                    return false;
                }
            }
        }
        return true;
    }

    // ------------------------------------------------------------------ 숫자·표기

    /** repr(float) (짧은 표기, 지수 표기 경계 1e-4·1e16). */
    public static String floatRepr(double d) {
        if (Double.isNaN(d)) {
            return "nan";
        }
        if (Double.isInfinite(d)) {
            return d > 0 ? "inf" : "-inf";
        }
        if (d == 0.0) {
            return (1.0 / d < 0) ? "-0.0" : "0.0";
        }
        BigDecimal bd = new BigDecimal(Double.toString(Math.abs(d))).stripTrailingZeros();
        String digits = bd.unscaledValue().toString();
        int decExp = digits.length() - bd.scale();
        if (digits.length() == 2) {
            // Double.toString 은 유효 숫자를 최소 2개 쓴다 (예: 4.9E-324). Python 은 1자리로 충분하면 1자리 중 참값에 가장 가까운 값 (5e-324)
            BigDecimal exact = new BigDecimal(Math.abs(d));
            int base = Integer.parseInt(digits) / 10;
            String best = null;
            BigDecimal bestDistance = null;
            for (int c = base; c <= base + 1; c++) {
                BigDecimal candidate = BigDecimal.valueOf(c).scaleByPowerOfTen(decExp - 1);
                if (c == 0 || Double.parseDouble(candidate.toString()) != Math.abs(d)) {
                    continue;
                }
                BigDecimal distance = candidate.subtract(exact).abs();
                if (bestDistance == null || distance.compareTo(bestDistance) < 0) {
                    best = candidate.stripTrailingZeros().unscaledValue().toString();
                    bestDistance = distance;
                    decExp = candidate.stripTrailingZeros().unscaledValue().toString().length() - candidate.stripTrailingZeros().scale();
                }
            }
            if (best != null) {
                digits = best;
            }
        }
        int exp10 = decExp - 1;
        String out;
        if (exp10 < -4 || exp10 >= 16) {
            String mant = digits.length() == 1 ? digits : digits.charAt(0) + "." + digits.substring(1);
            int abs = Math.abs(exp10);
            out = mant + "e" + (exp10 < 0 ? "-" : "+") + (abs < 10 ? "0" : "") + abs;
        } else if (decExp <= 0) {
            out = "0." + "0".repeat(-decExp) + digits;
        } else if (decExp >= digits.length()) {
            out = digits + "0".repeat(decExp - digits.length()) + ".0";
        } else {
            out = digits.substring(0, decExp) + "." + digits.substring(decExp);
        }
        return (d < 0 ? "-" : "") + out;
    }

    /** round(x, 2): 정확한 이진값 기준 반올림(짝수 쪽) = Python float round. */
    public static double round2(double x) {
        if (Double.isNaN(x) || Double.isInfinite(x)) {
            return x;
        }
        return new BigDecimal(x).setScale(2, java.math.RoundingMode.HALF_EVEN).doubleValue();
    }

    /** str(value): JSON 값(파서 결과)의 Python 표기. */
    public static String str(Object value) {
        if (value instanceof String s) {
            return s;
        }
        return repr(value);
    }

    /** repr(value): JSON 값의 Python 표기 (None·True·False·정수·실수·문자열·목록·사전). */
    public static String repr(Object value) {
        if (value == null) {
            return "None";
        }
        if (value instanceof Boolean b) {
            return b ? "True" : "False";
        }
        if (value instanceof Long || value instanceof Integer || value instanceof BigInteger) {
            return value.toString();
        }
        if (value instanceof Double d) {
            return floatRepr(d);
        }
        if (value instanceof String s) {
            return strRepr(s);
        }
        if (value instanceof List<?> list) {
            StringBuilder sb = new StringBuilder("[");
            Iterator<?> it = list.iterator();
            while (it.hasNext()) {
                sb.append(repr(it.next()));
                if (it.hasNext()) {
                    sb.append(", ");
                }
            }
            return sb.append(']').toString();
        }
        if (value instanceof Map<?, ?> map) {
            StringBuilder sb = new StringBuilder("{");
            Iterator<? extends Map.Entry<?, ?>> it = map.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<?, ?> e = it.next();
                sb.append(repr(e.getKey())).append(": ").append(repr(e.getValue()));
                if (it.hasNext()) {
                    sb.append(", ");
                }
            }
            return sb.append('}').toString();
        }
        return value.toString();
    }

    private static boolean printable(int cp) {
        if (cp == ' ') {
            return true;
        }
        switch (Character.getType(cp)) {
            case Character.CONTROL, Character.FORMAT, Character.SURROGATE, Character.PRIVATE_USE, Character.UNASSIGNED,
                    Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR, Character.SPACE_SEPARATOR:
                return false;
            default:
                return true;
        }
    }

    /** repr(str): 작은따옴표 기본, 작은따옴표만 있으면 큰따옴표, 비출력 문자는 x·u·U 16진 이스케이프. */
    public static String strRepr(String s) {
        char quote = (s.indexOf('\'') >= 0 && s.indexOf('"') < 0) ? '"' : '\'';
        StringBuilder sb = new StringBuilder(s.length() + 2).append(quote);
        s.codePoints().forEach(cp -> {
            if (cp == quote || cp == '\\') {
                sb.append('\\').appendCodePoint(cp);
            } else if (cp == '\t') {
                sb.append("\\t");
            } else if (cp == '\n') {
                sb.append("\\n");
            } else if (cp == '\r') {
                sb.append("\\r");
            } else if (cp < 0x20 || cp == 0x7F) {
                sb.append(String.format("\\x%02x", cp));
            } else if (cp < 0x7F || printable(cp)) {
                sb.appendCodePoint(cp);
            } else if (cp <= 0xFF) {
                sb.append(String.format("\\x%02x", cp));
            } else if (cp <= 0xFFFF) {
                sb.append(String.format("\\u%04x", cp));
            } else {
                sb.append(String.format("\\U%08x", cp));
            }
        });
        return sb.append(quote).toString();
    }
}
