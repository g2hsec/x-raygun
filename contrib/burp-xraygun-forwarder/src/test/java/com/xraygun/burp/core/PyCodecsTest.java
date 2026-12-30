package com.xraygun.burp.core;

import org.junit.jupiter.api.Test;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Python codecs 재현 (PyCodecs): 이름 해석·한국어 코덱·UTF 오류 처리·미이식 코덱 마스킹 신호. 기대값은 Python 3.13 의 실제 결과
 * (tests/test_contrib_burp.py 가 같은 규칙을 모든 2바이트 쌍·무작위 열로 Python 과 직접 비교).
 */
class PyCodecsTest {
    private static final Charset EUC_KR = Charset.forName("EUC-KR");

    private static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int at = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, at, p.length);
            at += p.length;
        }
        return out;
    }

    private static byte[] bytes(int... values) {
        byte[] out = new byte[values.length];
        for (int i = 0; i < values.length; i++) {
            out[i] = (byte) values[i];
        }
        return out;
    }

    private static String decode(String contentType, byte[] data) {
        return PyCodecs.decodeText(data, data.length, contentType);
    }

    @Test
    void charsetNamesResolveLikeCodecsLookup() {
        assertEquals("euc_kr", PyCodecs.lookup("ks_c_5601-1987"));
        assertEquals("euc_kr", PyCodecs.lookup("EUC-KR"));
        assertEquals("cp949", PyCodecs.lookup("UHC"));
        assertEquals("cp949", PyCodecs.lookup("ms949"));
        assertEquals("utf_16_le", PyCodecs.lookup("utf-16-le"));
        assertEquals("utf_16_le", PyCodecs.lookup("UTF-16LE"));
        assertEquals("latin_1", PyCodecs.lookup("latin-1"));
        assertEquals("latin_1", PyCodecs.lookup("iso8859.1"));
        assertEquals("latin_1", PyCodecs.lookup("iso8859\u01301"));           // 비ASCII 문자는 구두점으로 정규화 (CPython 이름 정규화)
        assertEquals("utf_8_sig", PyCodecs.lookup("utf-8-sig"));
        assertNull(PyCodecs.lookup("utf.8"));                              // '.' 포함 모듈 이름은 후보 아님
        assertNull(PyCodecs.lookup("x-euc-kr"));
        assertNull(PyCodecs.lookup("-"));
        assertEquals("iso8859-1", PyCodecs.codecName("latin_1"));
        assertEquals("unported", PyCodecs.codecKind("johab"));
        assertEquals("fallback", PyCodecs.codecKind("idna"));
    }

    @Test
    void eucKrJsonWithKoreanKeysAndMakeupSequenceDecodesLikePython() {
        byte[] body = cat("{\"계좌번호\":\"110-123-456789\",\"안내\":\"".getBytes(EUC_KR), bytes(0xA4, 0xD4, 0xA4, 0xA1, 0xA4, 0xBF, 0xA4, 0xD4),
                "\"}".getBytes(EUC_KR));
        assertEquals("{\"계좌번호\":\"110-123-456789\",\"안내\":\"가\"}", decode("application/json; charset=EUC-KR", body));
        Map<String, Object> desc = Bodies.descriptor(BodyCapture.capture(ByteSource.of(body), List.<String[]>of(new String[] {"Content-Type",
                "application/json; charset=EUC-KR"}), 262144), 262144, "full", "response_body", new ArrayList<>());
        assertEquals("{\"계좌번호\":\"<masked:14>\",\"안내\":\"가\"}", desc.get("text"));
        // 불완전한 조합 순서열(8바이트 미만)은 남은 바이트 전체에 대체 문자 1개, 잘못된 쌍은 앞 바이트만 대체
        assertEquals("a\uFFFD", decode("text/plain; charset=euc_kr", bytes('a', 0xA4, 0xD4, 0xA4, 0xA1)));
        assertEquals("\uFFFDA", decode("text/plain; charset=euc_kr", bytes(0xB0, 'A')));
    }

    @Test
    void ksc5601IsEucKrSoCp949OnlyCharactersAreReplacedButCp949KeepsThem() {
        byte[] ttom = "똠방".getBytes(Charset.forName("x-windows-949"));
        assertEquals("\uFFFDc방", decode("text/plain; charset=ks_c_5601-1987", ttom));
        assertEquals("똠방", decode("text/plain; charset=cp949", ttom));
        assertEquals("\uFFFD", decode("text/plain; charset=cp949", bytes(0xB0)));     // 끝의 선행 바이트
    }

    @Test
    void utf16Utf32AndLatin1LabelsUsePythonRules() {
        byte[] u16 = "{\"password\":\"hunter2\"}".getBytes(StandardCharsets.UTF_16LE);
        assertEquals("{\"password\":\"hunter2\"}", decode("application/json; charset=utf-16-le", u16));
        assertEquals("\uFFFD", decode("text/plain; charset=utf-16-le", bytes(0x00, 0xD8, 'A')));            // 끝의 상위 서로게이트 + 홀수 바이트
        assertEquals("A\uFFFDB", decode("text/plain; charset=utf-16-le", bytes('A', 0, 0x00, 0xD8, 'B', 0)));
        assertEquals("\uD83D\uDE00", decode("text/plain; charset=utf-32", bytes(0xFF, 0xFE, 0, 0, 0x00, 0xF6, 0x01, 0)));
        assertEquals("\uFFFD\uFFFD", decode("text/plain; charset=utf-32-be", bytes(0, 0, 0xD8, 0, 0, 0x11, 0, 0)));
        assertEquals("Ren\u00E9e", decode("text/plain; charset=latin-1", bytes('R', 'e', 'n', 0xE9, 'e')));
        assertEquals("\u20AC\uFFFD", decode("text/plain; charset=windows-1252", bytes(0x80, 0x81)));
    }

    @Test
    void utf8ReplacementFollowsPythonMaximalSubparts() {
        assertEquals("x\uFFFD\uFFFD\uFFFDy", decode("application/json", bytes('x', 0xED, 0xA0, 0x80, 'y')));
        assertEquals("\uFFFD\uFFFD\uFFFD", Py.unquote("%ED%A0%80"));
        assertEquals("\uFFFD", Py.unquote("%E2%82"));
        assertEquals("a\uFFFD(b", Py.unquote("a%C3%28b"));
        assertNull(PyCodecs.utf8Strict(bytes(0xED, 0xA0, 0x80), 0, 3));
        assertEquals("\u20AC", PyCodecs.utf8Strict(bytes(0xE2, 0x82, 0xAC), 0, 3));
        assertEquals("\uFEFFhi", decode("text/plain; charset=idna", bytes(0xEF, 0xBB, 0xBF, 'h', 'i')));      // 해석 예외 코덱 → UTF-8 (BOM 유지)
        assertEquals("hi", decode("text/plain; charset=bogus", bytes(0xEF, 0xBB, 0xBF, 'h', 'i')));           // 알 수 없는 이름 → BOM 판정
    }

    @Test
    void unportedCodecsSignalWholeBodyMaskingUnlessPlainAscii() {
        byte[] gbk = "账户 password=hunter2-gbk".getBytes(Charset.forName("GBK"));
        assertNull(decode("text/plain; charset=gbk", gbk));
        assertEquals("password=pw-1", decode("text/plain; charset=gbk", "password=pw-1".getBytes(StandardCharsets.US_ASCII)));
        assertNull(decode("text/plain; charset=iso-2022-kr", bytes(0x1B, '$', ')', 'C', 'a')));
        assertNull(decode("text/plain; charset=shift_jis_2004", bytes('a', '\\')));                         // 0x5C 는 엔 기호로 해석되는 코덱
        assertEquals("a~b", decode("text/plain; charset=shift_jis", bytes('a', '~', 'b')));
        for (String mode : Masking.MODES) {                                // 해석을 보장할 수 없는 본문은 off 에서도 자리표시자
            Map<String, Object> desc = Bodies.descriptor(BodyCapture.capture(ByteSource.of(gbk), List.<String[]>of(new String[] {"Content-Type",
                    "text/plain; charset=gbk"}), 262144), 262144, mode, "response_body", new ArrayList<>());
            assertEquals("<masked:" + gbk.length + ">", desc.get("text"));
            assertEquals("utf-8", desc.get("encoding"));
            assertFalse(String.valueOf(desc.get("text")).contains("hunter2"));
        }
        Map<String, Object> tiny = Bodies.descriptor(BodyCapture.capture(ByteSource.of(gbk), List.<String[]>of(new String[] {"Content-Type",
                "text/plain; charset=gbk"}), 4), 4, "full", "response_body", new ArrayList<>());
        assertEquals("", tiny.get("text"));                                // 자리표시자가 상한보다 길면 빈 문자열
        assertTrue((Boolean) tiny.get("truncated"));
    }

    @Test
    void tokenProblemsNameThePositionButNeverTheValue() {
        assertNull(ForwarderSettings.tokenProblem("xraygun_token", "tok-\u00E9-\u00FF ok"));
        String bad = ForwarderSettings.tokenProblem("xraygun_token", "tok-secret-value\n");
        assertEquals("xraygun_token 은 줄바꿈·제어 문자 없는 Latin-1 문자열 (현재 값: 17자, 17번째 문자 U+000A)", bad);
        assertEquals("xraygun_token 은 줄바꿈·제어 문자 없는 Latin-1 문자열 (현재 값: 3자, 2번째 문자 U+D1A0)",
                ForwarderSettings.tokenProblem("xraygun_token", "a토b"));
        assertFalse(bad.contains("tok-secret"));
    }
}
