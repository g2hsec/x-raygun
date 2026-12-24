package com.xraygun.burp.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Python 3.13 표준 동작 이식 시험 (기대값은 같은 입력을 Python 3.13.18 에서 실행한 결과). */
class PyTest {
    @Test
    void unquoteMatchesUrllib() {
        assertEquals("a%zzA€�", Py.unquote("a%zz%41%e2%82%ac%e2%82"));
        assertEquals("%", Py.unquote("%"));
        assertEquals("100%", Py.unquote("100%"));
        assertEquals("%4", Py.unquote("%4"));
        assertEquals("café+x", Py.unquote("caf%C3%A9+x"));
        assertEquals("café x", Py.unquotePlus("caf%C3%A9+x"));
        assertEquals("한A글", Py.unquote("한%41글"));
        assertEquals("𠮷", Py.unquote("%F0%A0%AE%B7"));
        assertEquals("plain", Py.unquote("plain"));
    }

    @Test
    void parseQslKeepsBlankValues() {
        List<String[]> r = Py.parseQsl("a=1&b=&c&&d=%20x+y&=z");
        assertEquals(5, r.size());
        String[][] expected = {{"a", "1"}, {"b", ""}, {"c", ""}, {"d", " x y"}, {"", "z"}};
        for (int i = 0; i < expected.length; i++) {
            assertEquals(List.of(expected[i]), List.of(r.get(i)));
        }
        assertTrue(Py.parseQsl("").isEmpty());
        assertTrue(Py.parseQsl("&&").isEmpty());
        assertEquals(List.of("k", "v=w"), List.of(Py.parseQsl("k=v=w").get(0)));
    }

    private static void split(String url, String scheme, String netloc, String path, String query, String fragment, String unsplit) {
        Py.SplitResult r = Py.urlsplit(url);
        assertEquals(new Py.SplitResult(scheme, netloc, path, query, fragment), r, url);
        assertEquals(unsplit, Py.urlunsplit(r.scheme(), r.netloc(), r.path(), r.query(), r.fragment()), url);
    }

    @Test
    void urlsplitAndUrlunsplitMatchUrllib() {
        split("HTTPS://User:Pw@Example.test:8443/p/a?x=1#f", "https", "User:Pw@Example.test:8443", "/p/a", "x=1", "f",
                "https://User:Pw@Example.test:8443/p/a?x=1#f");
        split("//host/p", "", "host", "/p", "", "", "//host/p");
        split("mailto:a@b", "mailto", "", "a@b", "", "", "mailto:a@b");
        split("no-scheme/path?q", "", "", "no-scheme/path", "q", "", "no-scheme/path?q");
        split("  http://h/\tx\ny", "http", "h", "/xy", "", "", "http://h/xy");
        split("1http://h/", "", "", "1http://h/", "", "", "1http://h/");
        split("http://[::1]:80/x", "http", "[::1]:80", "/x", "", "", "http://[::1]:80/x");
        split("http://[v1.fe]/x", "http", "[v1.fe]", "/x", "", "", "http://[v1.fe]/x");
        split("com.example.app://cb?code=1", "com.example.app", "cb", "", "code=1", "", "com.example.app://cb?code=1");
        split("http://h/p?", "http", "h", "/p", "", "", "http://h/p");
        split("http://h/p#", "http", "h", "/p", "", "", "http://h/p");
        split("/rel/path?x#y", "", "", "/rel/path", "x", "y", "/rel/path?x#y");
        split("a:b", "a", "", "b", "", "", "a:b");
        for (String bad : new String[] {"http://[::1/x", "http://::1]/x", "http://[1.2.3.4]/x", "http://[zz]/x", "http://a[::1]/x",
            "http://[::1]x/y"}) {
            assertThrows(IllegalArgumentException.class, () -> Py.urlsplit(bad), bad);
        }
    }

    @Test
    void floatReprMatchesPython() {
        assertEquals("1700007200.0", Py.floatRepr(1700007200.0));
        assertEquals("1763450001.1", Py.floatRepr(1763450001100L / 1000.0));
        assertEquals("0.0001", Py.floatRepr(0.0001));
        assertEquals("1e-05", Py.floatRepr(0.00001));
        assertEquals("1e+16", Py.floatRepr(1e16));
        assertEquals("1000000000000000.0", Py.floatRepr(1e15));
        assertEquals("2.0", Py.floatRepr(2.0));
        assertEquals("-1.5", Py.floatRepr(-1.5));
        assertEquals("1.2345678901234568e+17", Py.floatRepr(123456789012345680.0));
        assertEquals("1.7976931348623157e+308", Py.floatRepr(Double.MAX_VALUE));
        assertEquals("5e-324", Py.floatRepr(Double.MIN_VALUE));
        assertEquals("0.30000000000000004", Py.floatRepr(0.1 + 0.2));
        assertEquals("NaN", Json.compact(Double.NaN));
        assertEquals("-Infinity", Json.compact(Double.NEGATIVE_INFINITY));
    }

    @Test
    void floatReprMatchesAPythonGeneratedCorpus() throws java.io.IOException {
        // 줄 형식: <IEEE 754 비트(부호 없는 10진)> <Python repr> — 특수값 12개 + 무작위 비트 패턴 (정규·비정규·극값)
        try (java.io.InputStream in = PyTest.class.getResourceAsStream("/py-float-repr.txt")) {
            String[] lines = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).split("\n");
            assertEquals(1000, lines.length);
            for (String line : lines) {
                String[] parts = line.strip().split(" ");
                double value = Double.longBitsToDouble(Long.parseUnsignedLong(parts[0]));
                assertEquals(parts[1], Py.floatRepr(value), line);
            }
        }
    }

    @Test
    void round2MatchesPythonRound() {
        double[][] cases = {{0.125, 0.12}, {0.375, 0.38}, {2.675, 2.67}, {1.005, 1.0}, {2.0, 2.0}, {-0.125, -0.12}, {1.0000000000000002, 1.0}};
        for (double[] c : cases) {
            assertEquals(c[1], Py.round2(c[0]), String.valueOf(c[0]));
        }
    }

    @Test
    void ipAddressValidationMatchesIpaddress() {
        for (String ok : new String[] {"::1", "2001:db8::10", "1::", "::", "1:2:3:4:5:6:7:8", "::ffff:1.2.3.4", "fe80::1%eth0", "1:2:3:4:5:6:7::"}) {
            assertTrue(Py.isIPv6(ok), ok);
        }
        for (String bad : new String[] {"1:2:3:4:5:6:7:8:9", "1::2::3", ":1:2", "12345::", "g::1", "1.2.3.4"}) {
            assertFalse(Py.isIPv6(bad), bad);
        }
        assertTrue(Py.isIPv4("1.2.3.4"));
        assertFalse(Py.isIPv4("01.2.3.4"));
        assertFalse(Py.isIPv4("256.1.1.1"));
    }

    @Test
    void stringHelpersFollowPythonSemantics() {
        assertEquals("x", Py.strip("\u00a0\u2003 x \u3000\u001c"));
        assertEquals(1, Py.len("𠮷"));
        assertEquals("ab", Py.head("ab𠮷cd", 2));
        assertEquals("ab𠮷", Py.head("ab𠮷cd", 3));
        assertEquals("\"it's\"", Py.strRepr("it's"));
        assertEquals("'a\\nb\\x00'", Py.strRepr("a\nb\u0000"));
        List<Object> mixed = new java.util.ArrayList<>();
        mixed.add("a");
        mixed.add(1L);
        mixed.add(null);
        mixed.add(true);
        mixed.add(2.5);
        assertEquals("['a', 1, None, True, 2.5]", Py.repr(mixed));
        assertEquals("None", Py.str(null));
        assertEquals("True", Py.str(Boolean.TRUE));
        assertEquals("{'k': [1, 'v']}", Py.repr(java.util.Map.of("k", List.of(1L, "v"))));
    }
}
