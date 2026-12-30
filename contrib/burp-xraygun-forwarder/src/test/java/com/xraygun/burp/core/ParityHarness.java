package com.xraygun.burp.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 동등성 시험 구동기 (tests/test_contrib_burp.py 가 사용, Burp·JUnit 없이 실행): 표준 입력 JSON {"calls": [{fn, args}]} →
 * 표준 출력 JSON {"results": [{ok, value} | {ok: false, error}]}. 바이트 인자는 base64 문자열.
 * 출력은 ASCII 로만 기록 (비ASCII·고립 서로게이트는 \\u 이스케이프): 파이썬 쪽이 같은 문자열을 그대로 복원한다.
 */
public final class ParityHarness {
    private ParityHarness() {
    }

    @SuppressWarnings("unchecked")
    static List<String[]> pairs(Object o) {
        List<String[]> out = new ArrayList<>();
        for (Object p : (List<Object>) o) {
            List<Object> l = (List<Object>) p;
            out.add(new String[] {(String) l.get(0), (String) l.get(1)});
        }
        return out;
    }

    static byte[] bytes(Object o) {
        return Base64.getDecoder().decode((String) o);
    }

    static Map<String, Object> withOut(Object value, Object out) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("value", value);
        m.put("out", out);
        return m;
    }

    @SuppressWarnings("unchecked")
    static Object call(String fn, List<Object> a) {
        switch (fn) {
            case "normalize":
                return PyCodecs.normalize((String) a.get(0));
            case "lookup":
                return PyCodecs.lookup((String) a.get(0));
            case "decodeCodec": {
                byte[] b = bytes(a.get(1));
                return PyCodecs.decodeCodec((String) a.get(0), b, 0, b.length);
            }
            case "decodeMany": {
                List<Object> out = new ArrayList<>();
                for (Object item : (List<Object>) a.get(1)) {
                    byte[] b = bytes(item);
                    out.add(PyCodecs.decodeCodec((String) a.get(0), b, 0, b.length));
                }
                return out;
            }
            case "decodeText": {
                byte[] b = bytes(a.get(0));
                return Bodies.decodeText(b, b.length, (String) a.get(1));
            }
            case "utf8": {
                byte[] b = bytes(a.get(0));
                return PyCodecs.utf8(b, 0, b.length);
            }
            case "unquote":
                return Py.unquote((String) a.get(0));
            case "maskUrl": {
                List<String> tp = new ArrayList<>();
                return withOut(Masking.maskUrl((String) a.get(0), (String) a.get(1), tp), tp);
            }
            case "maskPath": {
                List<String> tp = new ArrayList<>();
                return withOut(Masking.maskPath((String) a.get(0), (String) a.get(1), tp), tp);
            }
            case "maskHeaderPairs": {
                List<String> tp = new ArrayList<>();
                return withOut(Masking.maskHeaderPairs(pairs(a.get(0)), (String) a.get(1), (Boolean) a.get(2), tp), tp);
            }
            case "event":
                return EnvelopeBuilder.build(Cases.exchange((Map<String, Object>) a.get(0), (String) a.get(1)));
            case "maskText":
                return Masking.maskText((String) a.get(0), (String) a.get(1), (String) a.get(2));
            case "descriptor": {
                int limit = ((Number) a.get(2)).intValue();
                BodySnapshot s = BodyCapture.capture(ByteSource.of(bytes(a.get(0))), pairs(a.get(1)), limit);
                List<Map<String, Object>> jwt = new ArrayList<>();
                return withOut(Bodies.descriptor(s, limit, (String) a.get(3), "response_body", jwt), jwt);
            }
            default:
                throw new IllegalArgumentException("unknown fn " + fn);
        }
    }

    // ------------------------------------------------------------------ ASCII JSON 출력

    static void write(StringBuilder sb, Object v) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof String s) {
            sb.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '"' || c == '\\') {
                    sb.append('\\').append(c);
                } else if (c >= 0x20 && c < 0x7F) {
                    sb.append(c);
                } else {
                    sb.append(String.format("\\u%04x", (int) c));
                }
            }
            sb.append('"');
        } else if (v instanceof Boolean || v instanceof Number) {
            sb.append(v instanceof Double d ? Py.floatRepr(d) : v.toString());
        } else if (v instanceof Map<?, ?> m) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                write(sb, String.valueOf(e.getKey()));
                sb.append(':');
                write(sb, e.getValue());
            }
            sb.append('}');
        } else if (v instanceof List<?> l) {
            sb.append('[');
            for (int i = 0; i < l.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                write(sb, l.get(i));
            }
            sb.append(']');
        } else {
            write(sb, v.toString());
        }
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        System.in.transferTo(buf);
        Map<String, Object> cmd = (Map<String, Object>) Json.parse(buf.toString(StandardCharsets.UTF_8));
        List<Object> results = new ArrayList<>();
        for (Object c : (List<Object>) cmd.get("calls")) {
            Map<String, Object> cm = (Map<String, Object>) c;
            Map<String, Object> r = new LinkedHashMap<>();
            try {
                Object value = call((String) cm.get("fn"), (List<Object>) cm.get("args"));
                r.put("ok", true);
                r.put("value", value);
            } catch (RuntimeException | StackOverflowError e) {
                r.put("ok", false);
                r.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
            }
            results.add(r);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("results", results);
        StringBuilder sb = new StringBuilder();
        write(sb, out);
        PrintStream stdout = new PrintStream(System.out, false, StandardCharsets.US_ASCII);
        stdout.print(sb);
        stdout.flush();
    }
}
