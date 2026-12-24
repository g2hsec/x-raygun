package com.xraygun.burp.core;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;

/** 배치 POST 한 번 (연결 실패는 IOException, HTTP 응답은 상태와 무관하게 Reply). */
public interface Transport {
    /** 응답 상태와 본문. */
    record Reply(int status, byte[] body) {
    }

    Reply post(String url, byte[] payload, Map<String, String> headers, Duration timeout) throws IOException;
}
