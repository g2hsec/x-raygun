package com.xraygun.burp.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** tests/test_proxy_addon.py 의 jwt() 와 같은 토큰 (같은 JSON 직렬화 → 같은 문자열). */
final class TestJwt {
    private TestJwt() {
    }

    static final String DEFAULT_SIG = "c2lnbmF0dXJlLXZhbHVlLTAxMjM0NTY3ODk";

    static String seg(Map<String, Object> obj) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Json.compact(obj).getBytes(StandardCharsets.UTF_8));
    }

    static String jwt(Map<String, Object> claims, String alg, String signature) {
        Map<String, Object> head = new LinkedHashMap<>();
        head.put("alg", alg);
        head.put("typ", "JWT");
        head.put("kid", "k1");
        return seg(head) + "." + seg(claims) + "." + signature;
    }

    static Map<String, Object> claims(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    static final String TOKEN = jwt(claims("sub", "user-1", "iat", 1700000000L, "exp", 1700007200L, "aud", List.of("app", "web")), "HS256",
            DEFAULT_SIG);
    static final String HEAD = TOKEN.split("\\.")[0];
    static final String CLAIMS = TOKEN.split("\\.")[1];
    static final String SIG = TOKEN.split("\\.")[2];
}
