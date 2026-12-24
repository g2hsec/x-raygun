package com.xraygun.burp.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Python codecs 와 같은 charset 해석 (xraygun/proxy_addon.py {@code _decode_text} 이식).
 *
 * <p>자료: {@code pycodecs.json} (contrib/tools/gen_pycodecs.py 가 Python 코덱에서 생성, Caido 플러그인 src/pycodecs.js 와 같은 내용).
 * 순서: Content-Type charset → {@code codecs.lookup} 과 같은 이름 해석(CPython 이름 정규화, 별칭, 모듈 이름) → Python 코덱과 같은 해석
 * 규칙(오류 바이트 대체 개수 포함). 이식한 코덱: UTF-8·UTF-8-SIG·UTF-16·UTF-32 계열, Python 의 1바이트 표 코덱 전부, euc_kr(KS X 1001:1998
 * 부속서 3 조합 순서열 포함)·cp949(통합형 한글). 해석 예외 코덱(base64·idna 등)은 애드온처럼 UTF-8. 이식하지 않은 코덱(일본어·중국어 다중
 * 바이트, ISO-2022, HZ, UTF-7, johab 등)은 본문이 그 코덱에서도 원문 그대로 해석되는 ASCII 일 때만 원문, 아니면 {@code null}
 * (본문 서술자가 본문 창 전체를 자리표시자로 마스킹: 애드온이 가릴 값이 원문으로 나가지 않게).
 */
public final class PyCodecs {
    private PyCodecs() {
    }

    static final char NO_CHAR = '\uFFFF';
    static final char REPLACEMENT = '\uFFFD';
    private static final int HANGUL_FIRST = 0xAC00;
    private static final int HANGUL_COUNT = 11172;
    /** _CHARSET_RX: Python re.I 의 [A-Za-z] 는 U+0130·U+0131·U+017F·U+212A 도 맞춘다 (Java UNICODE_CASE 와 같음). */
    static final Pattern CHARSET_RX = Pattern.compile("charset[" + Py.WS_CLASS + "]*=[" + Py.WS_CLASS + "]*[\"']?([A-Za-z0-9._:-]+)",
            Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);

    /** 코덱 행: CodecInfo.name, 종류(utf-8 … cp949, table, fallback, unported), 표 번호, 원문 그대로 해석되지 않는 ASCII 바이트(16진, 없으면 null). */
    record Codec(String name, String kind, int table, String special) {
    }

    /** 생성 자료의 Python 버전 (major.minor). */
    public static final String PYTHON_VERSION;
    private static final Map<String, String> ALIASES;
    private static final Map<String, Codec> CODECS;
    private static final char[][] TABLES;
    private static final char[] KSX;
    private static final char[] UHC;
    private static final int[] CHO;
    private static final int[] JUNG;
    private static final int[] JONG;

    static {
        Map<String, Object> doc = load();
        PYTHON_VERSION = String.valueOf(doc.get("python"));
        Map<String, String> aliases = new HashMap<>();
        for (Map.Entry<String, Object> e : asMap(doc.get("aliases")).entrySet()) {
            aliases.put(e.getKey(), String.valueOf(e.getValue()));
        }
        ALIASES = Collections.unmodifiableMap(aliases);
        Map<String, Codec> codecs = new HashMap<>();
        for (Map.Entry<String, Object> e : asMap(doc.get("codecs")).entrySet()) {
            List<Object> row = asList(e.getValue());
            String kind = (String) row.get(1);
            int table = "table".equals(kind) ? ((Number) row.get(2)).intValue() : -1;
            String special = "unported".equals(kind) ? (String) row.get(2) : null;
            codecs.put(e.getKey(), new Codec((String) row.get(0), kind, table, special));
        }
        CODECS = Collections.unmodifiableMap(codecs);
        List<Object> tables = asList(doc.get("tables"));
        TABLES = new char[tables.size()][];
        for (int i = 0; i < tables.size(); i++) {
            Map<String, Object> t = asMap(tables.get(i));
            char[] units = units((String) t.get("units"));
            if (Boolean.TRUE.equals(t.get("ascii"))) {
                char[] full = new char[256];
                for (int b = 0; b < 128; b++) {
                    full[b] = (char) b;
                }
                System.arraycopy(units, 0, full, 128, 128);
                units = full;
            }
            if (units.length != 256) {
                throw new IllegalStateException("pycodecs.json: 1바이트 표 길이 오류 " + i);
            }
            TABLES[i] = units;
        }
        KSX = units((String) doc.get("ksx1001"));
        if (KSX.length != 94 * 94) {
            throw new IllegalStateException("pycodecs.json: KS X 1001 표 길이 오류");
        }
        boolean[] inKsx = new boolean[HANGUL_COUNT];
        for (char u : KSX) {
            if (u >= HANGUL_FIRST && u < HANGUL_FIRST + HANGUL_COUNT) {
                inKsx[u - HANGUL_FIRST] = true;
            }
        }
        StringBuilder uhc = new StringBuilder(HANGUL_COUNT);
        for (int k = 0; k < HANGUL_COUNT; k++) {
            if (!inKsx[k]) {
                uhc.append((char) (HANGUL_FIRST + k));
            }
        }
        UHC = uhc.toString().toCharArray();
        Map<String, Object> makeup = asMap(doc.get("makeup"));
        CHO = ints(makeup.get("cho"));
        JUNG = ints(makeup.get("jung"));
        JONG = ints(makeup.get("jong"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> asList(Object value) {
        return (List<Object>) value;
    }

    private static int[] ints(Object value) {
        List<Object> list = asList(value);
        int[] out = new int[list.size()];
        for (int i = 0; i < out.length; i++) {
            out[i] = ((Number) list.get(i)).intValue();
        }
        return out;
    }

    private static char[] units(String b64) {
        byte[] raw = Base64.getDecoder().decode(b64);
        char[] out = new char[raw.length / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (char) (((raw[2 * i] & 0xFF) << 8) | (raw[2 * i + 1] & 0xFF));
        }
        return out;
    }

    private static Map<String, Object> load() {
        try (InputStream in = PyCodecs.class.getResourceAsStream("pycodecs.json")) {
            if (in == null) {
                throw new IllegalStateException("pycodecs.json 자원 없음 (jar 구성 확인)");
            }
            return asMap(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    // ------------------------------------------------------------------ 이름 해석 (codecs.lookup)

    /** CPython _Py_normalize_encoding: ASCII 영숫자·'.' 만 소문자로 남기고, 그 밖의 연속 구간(비ASCII 문자 포함)은 '_' 하나, 앞뒤 구간 제거. */
    public static String normalize(String label) {
        StringBuilder out = new StringBuilder(label.length());
        boolean punct = false;
        for (int i = 0; i < label.length(); i++) {
            char c = label.charAt(i);
            boolean keep = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '.';
            if (keep) {
                if (punct && out.length() > 0) {
                    out.append('_');
                }
                punct = false;
                out.append(c >= 'A' && c <= 'Z' ? (char) (c + 32) : c);
            } else {
                punct = true;
            }
        }
        return out.toString();
    }

    /** charset 이름 → 코덱 모듈 이름 (encodings.search_function 순서: 별칭, '.'→'_' 별칭, 정규화 이름 자체, '.' 포함 이름 제외), 없으면 null. */
    public static String lookup(String label) {
        String norm = normalize(label == null ? "" : label);
        if (norm.isEmpty()) {
            return null;
        }
        String alias = ALIASES.get(norm);
        if (alias == null) {
            alias = ALIASES.get(norm.replace('.', '_'));
        }
        List<String> candidates = new ArrayList<>(2);
        if (alias != null) {
            candidates.add(alias);
        }
        candidates.add(norm);
        for (String mod : candidates) {
            if (!mod.isEmpty() && mod.indexOf('.') < 0 && CODECS.containsKey(mod)) {
                return mod;
            }
        }
        return null;
    }

    /** 코덱 모듈 → CodecInfo.name (없으면 null). */
    public static String codecName(String key) {
        Codec c = key == null ? null : CODECS.get(key);
        return c == null ? null : c.name();
    }

    /** 코덱 모듈 → 종류 (없으면 null). */
    public static String codecKind(String key) {
        Codec c = key == null ? null : CODECS.get(key);
        return c == null ? null : c.kind();
    }

    // ------------------------------------------------------------------ 해석

    /** bytes.decode("utf-8", "replace"): 잘못된 바이트 열마다 최대 부분열 하나에 U+FFFD (Python·WHATWG 규칙, JDK 해석기와 다름). */
    public static String utf8(byte[] b, int off, int len) {
        return utf8(b, off, len, false);
    }

    /** bytes.decode("utf-8") 엄격 해석: 오류가 있으면 null. */
    public static String utf8Strict(byte[] b, int off, int len) {
        return utf8(b, off, len, true);
    }

    private static String utf8(byte[] b, int off, int len, boolean strict) {
        StringBuilder sb = new StringBuilder(len);
        int i = off;
        int end = off + len;
        while (i < end) {
            int c = b[i] & 0xFF;
            if (c < 0x80) {
                sb.append((char) c);
                i++;
                continue;
            }
            int need;
            int lo = 0x80;
            int hi = 0xBF;
            int cp;
            if (c >= 0xC2 && c <= 0xDF) {
                need = 1;
                cp = c & 0x1F;
            } else if (c >= 0xE0 && c <= 0xEF) {
                need = 2;
                cp = c & 0x0F;
                if (c == 0xE0) {
                    lo = 0xA0;
                }
                if (c == 0xED) {
                    hi = 0x9F;
                }
            } else if (c >= 0xF0 && c <= 0xF4) {
                need = 3;
                cp = c & 0x07;
                if (c == 0xF0) {
                    lo = 0x90;
                }
                if (c == 0xF4) {
                    hi = 0x8F;
                }
            } else {
                if (strict) {
                    return null;
                }
                sb.append(REPLACEMENT);
                i++;
                continue;
            }
            int j = i + 1;
            boolean ok = true;
            for (int k = 0; k < need; k++) {
                if (j >= end) {
                    ok = false;
                    break;
                }
                int d = b[j] & 0xFF;
                if (d < lo || d > hi) {
                    ok = false;
                    break;
                }
                cp = (cp << 6) | (d & 0x3F);
                lo = 0x80;
                hi = 0xBF;
                j++;
            }
            if (ok) {
                sb.appendCodePoint(cp);
            } else {
                if (strict) {
                    return null;
                }
                sb.append(REPLACEMENT);
            }
            i = j;
        }
        return sb.toString();
    }

    private static boolean startsWith(byte[] b, int off, int len, int... prefix) {
        if (len < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if ((b[off + i] & 0xFF) != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    /** UTF-16 (Python codec 오류 처리). little 이 null 이면 BOM 판정 (없으면 리틀 엔디언). */
    static String utf16(byte[] b, int off, int len, Boolean little) {
        int q = off;
        int e = off + len;
        boolean le = true;
        if (little == null) {
            if (startsWith(b, off, len, 0xFF, 0xFE)) {
                q += 2;
            } else if (startsWith(b, off, len, 0xFE, 0xFF)) {
                q += 2;
                le = false;
            }
        } else {
            le = little;
        }
        StringBuilder sb = new StringBuilder(len / 2 + 1);
        while (e - q >= 2) {
            int ch = unit16(b, q, le);
            q += 2;
            if (ch < 0xD800 || ch > 0xDFFF) {
                sb.append((char) ch);
                continue;
            }
            if (ch >= 0xDC00) {
                sb.append(REPLACEMENT);                 // 고립 하위 서로게이트 (2바이트)
                continue;
            }
            if (e - q < 2) {
                sb.append(REPLACEMENT);                 // 끝의 상위 서로게이트 + 남은 바이트 → 대체 문자 1개
                return sb.toString();
            }
            int ch2 = unit16(b, q, le);
            if (ch2 < 0xDC00 || ch2 > 0xDFFF) {
                sb.append(REPLACEMENT);                 // 짝 없는 상위 서로게이트 (다음 단위는 다시 해석)
                continue;
            }
            q += 2;
            sb.append((char) ch).append((char) ch2);
        }
        if (q < e) {
            sb.append(REPLACEMENT);                     // 홀수 끝 바이트
        }
        return sb.toString();
    }

    private static int unit16(byte[] b, int k, boolean le) {
        return le ? (b[k] & 0xFF) | ((b[k + 1] & 0xFF) << 8) : ((b[k] & 0xFF) << 8) | (b[k + 1] & 0xFF);
    }

    /** UTF-32 (Python codec): 서로게이트 범위·0x10FFFF 초과 → U+FFFD(4바이트), 끝의 1-3바이트 → U+FFFD 1자. little 이 null 이면 BOM 판정. */
    static String utf32(byte[] b, int off, int len, Boolean little) {
        int q = off;
        int e = off + len;
        boolean le = true;
        if (little == null) {
            if (startsWith(b, off, len, 0xFF, 0xFE, 0, 0)) {
                q += 4;
            } else if (startsWith(b, off, len, 0, 0, 0xFE, 0xFF)) {
                q += 4;
                le = false;
            }
        } else {
            le = little;
        }
        StringBuilder sb = new StringBuilder(len / 2 + 1);
        while (e - q >= 4) {
            long cp = le
                    ? (b[q] & 0xFFL) | ((b[q + 1] & 0xFFL) << 8) | ((b[q + 2] & 0xFFL) << 16) | ((b[q + 3] & 0xFFL) << 24)
                    : ((b[q] & 0xFFL) << 24) | ((b[q + 1] & 0xFFL) << 16) | ((b[q + 2] & 0xFFL) << 8) | (b[q + 3] & 0xFFL);
            q += 4;
            if ((cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) {
                sb.append(REPLACEMENT);
            } else {
                sb.appendCodePoint((int) cp);
            }
        }
        if (q < e) {
            sb.append(REPLACEMENT);
        }
        return sb.toString();
    }

    private static String table(byte[] b, int off, int len, char[] table) {
        char[] out = new char[len];
        for (int i = 0; i < len; i++) {
            out[i] = table[b[off + i] & 0xFF];
        }
        return new String(out);
    }

    /** 통합형 한글(cp949 확장) 칸 → 음절: 선행 0x81-0xC6, 후행 0x41-0x5A·0x61-0x7A·0x81-0xFE(선행 0xA1 이상은 0x81-0xA0), 칸 순서대로 배치. */
    private static char uhc(int lead, int trail) {
        if (lead < 0x81 || lead > 0xC6) {
            return NO_CHAR;
        }
        int ti;
        if (trail >= 0x41 && trail <= 0x5A) {
            ti = trail - 0x41;
        } else if (trail >= 0x61 && trail <= 0x7A) {
            ti = 26 + trail - 0x61;
        } else if (trail >= 0x81 && trail <= (lead < 0xA1 ? 0xFE : 0xA0)) {
            ti = 52 + trail - 0x81;
        } else {
            return NO_CHAR;
        }
        int k = lead < 0xA1 ? (lead - 0x81) * 178 + ti : 32 * 178 + (lead - 0xA1) * 84 + ti;
        return k < UHC.length ? UHC[k] : NO_CHAR;
    }

    private static int jamo(int[] table, int b) {
        return b >= 0xA1 && b <= 0xFE ? table[b - 0xA1] : -1;
    }

    /** euc_kr·cp949 (CPython _codecs_kr 규칙): 잘못된 2바이트 쌍은 앞 바이트 하나만 U+FFFD, 불완전한 끝은 남은 바이트 전체에 U+FFFD 1자. */
    static String korean(byte[] b, int off, int len, boolean euc) {
        StringBuilder sb = new StringBuilder(len);
        int i = off;
        int end = off + len;
        while (i < end) {
            int c = b[i] & 0xFF;
            if (c < 0x80) {
                sb.append((char) c);
                i++;
                continue;
            }
            if (end - i < 2) {
                sb.append(REPLACEMENT);
                break;
            }
            int t = b[i + 1] & 0xFF;
            if (euc && c == 0xA4 && t == 0xD4) {
                if (end - i < 8) {
                    sb.append(REPLACEMENT);
                    break;
                }
                int cho = (b[i + 2] & 0xFF) == 0xA4 ? jamo(CHO, b[i + 3] & 0xFF) : -1;
                int jung = (b[i + 4] & 0xFF) == 0xA4 ? jamo(JUNG, b[i + 5] & 0xFF) : -1;
                int jong = (b[i + 6] & 0xFF) == 0xA4 ? jamo(JONG, b[i + 7] & 0xFF) : -1;
                if (cho < 0 || jung < 0 || jong < 0) {
                    sb.append(REPLACEMENT);
                    i++;
                    continue;
                }
                sb.append((char) (HANGUL_FIRST + cho * 588 + jung * 28 + jong));
                i += 8;
                continue;
            }
            char u = NO_CHAR;
            if (c >= 0xA1 && c <= 0xFE && t >= 0xA1 && t <= 0xFE) {
                u = KSX[(c - 0xA1) * 94 + t - 0xA1];
            } else if (!euc) {
                u = uhc(c, t);
            }
            if (u == NO_CHAR) {
                sb.append(REPLACEMENT);
                i++;
            } else {
                sb.append(u);
                i += 2;
            }
        }
        return sb.toString();
    }

    /** 코덱 모듈 이름으로 해석 (bytes.decode(name, "replace") 와 같은 결과). 해석 예외(fallback)·미이식(unported)·알 수 없는 코덱은 null. */
    public static String decodeCodec(String key, byte[] b, int off, int len) {
        Codec codec = key == null ? null : CODECS.get(key);
        if (codec == null) {
            return null;
        }
        return switch (codec.kind()) {
            case "utf-8" -> utf8(b, off, len);
            case "utf-8-sig" -> startsWith(b, off, len, 0xEF, 0xBB, 0xBF) ? utf8(b, off + 3, len - 3) : utf8(b, off, len);
            case "utf-16" -> utf16(b, off, len, null);
            case "utf-16-le" -> utf16(b, off, len, Boolean.TRUE);
            case "utf-16-be" -> utf16(b, off, len, Boolean.FALSE);
            case "utf-32" -> utf32(b, off, len, null);
            case "utf-32-le" -> utf32(b, off, len, Boolean.TRUE);
            case "utf-32-be" -> utf32(b, off, len, Boolean.FALSE);
            case "table" -> table(b, off, len, TABLES[codec.table()]);
            case "euc_kr" -> korean(b, off, len, true);
            case "cp949" -> korean(b, off, len, false);
            default -> null;
        };
    }

    /** 미이식 코덱: 그 코덱에서도 원문 그대로 해석되는 ASCII 바이트만 있으면 원문, 아니면 null. */
    private static String asciiIdentity(byte[] b, int off, int len, String special) {
        if (special == null) {
            return null;
        }
        boolean[] bad = new boolean[128];
        for (int k = 0; k + 1 < special.length(); k += 2) {
            bad[Integer.parseInt(special.substring(k, k + 2), 16)] = true;
        }
        for (int i = off; i < off + len; i++) {
            int c = b[i] & 0xFF;
            if (c >= 0x80 || bad[c]) {
                return null;
            }
        }
        return new String(b, off, len, StandardCharsets.ISO_8859_1);
    }

    /** _decode_text(data[:len], content_type): charset → BOM → UTF-8, 해석 불가 바이트는 대체 문자. 미이식 코덱이고 원문 그대로가 아니면 null. */
    public static String decodeText(byte[] data, int len, String contentType) {
        String key = null;
        Matcher m = CHARSET_RX.matcher(contentType == null ? "" : contentType);
        if (m.find()) {
            key = lookup(m.group(1));
        }
        if (key == null) {
            if (startsWith(data, 0, len, 0xEF, 0xBB, 0xBF)) {
                return Py.safe(utf8(data, 3, len - 3));
            }
            if (startsWith(data, 0, len, 0xFF, 0xFE) || startsWith(data, 0, len, 0xFE, 0xFF)) {
                return Py.safe(utf16(data, 0, len, null));
            }
            return Py.safe(utf8(data, 0, len));
        }
        Codec codec = CODECS.get(key);
        if ("fallback".equals(codec.kind())) {
            return Py.safe(utf8(data, 0, len));
        }
        if ("unported".equals(codec.kind())) {
            return asciiIdentity(data, 0, len, codec.special());
        }
        return Py.safe(decodeCodec(key, data, 0, len));
    }
}
