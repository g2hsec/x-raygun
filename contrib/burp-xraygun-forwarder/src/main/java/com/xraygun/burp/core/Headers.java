package com.xraygun.burp.core;

import java.util.ArrayList;
import java.util.List;

/** [이름, 값] 헤더 목록 도우미 (mitmproxy Headers.get 과 같이 같은 이름의 값은 ", " 로 연결, 이름은 대소문자 무시). */
public final class Headers {
    private Headers() {
    }

    /** headers.get(name): 없으면 null. */
    public static String get(List<String[]> headers, String name) {
        List<String> values = new ArrayList<>();
        for (String[] pair : headers) {
            if (pair[0].equalsIgnoreCase(name)) {
                values.add(pair[1]);
            }
        }
        return values.isEmpty() ? null : String.join(", ", values);
    }

    /** headers.get(name, ""). */
    public static String getOrEmpty(List<String[]> headers, String name) {
        String value = get(headers, name);
        return value == null ? "" : value;
    }
}
