package com.xraygun.burp.core;

import java.io.ByteArrayInputStream;
import java.io.InputStream;

/** 다시 열 수 있는 본문 바이트 원천 (Burp ByteArray 또는 시험용 byte[]): 큰 본문을 한 번에 복사하지 않고 조각 단위로 읽는다. */
public interface ByteSource {
    /** 전체 길이 (바이트). */
    long length();

    /** 처음부터 읽는 새 스트림. */
    InputStream open();

    /** 빈 본문인지 (chunked 해제 원천은 첫 바이트만 읽어 판정). */
    default boolean isEmpty() {
        return length() == 0;
    }

    /** byte[] 원천. */
    static ByteSource of(byte[] data) {
        byte[] bytes = data == null ? new byte[0] : data;
        return new ByteSource() {
            @Override
            public long length() {
                return bytes.length;
            }

            @Override
            public InputStream open() {
                return new ByteArrayInputStream(bytes);
            }
        };
    }
}
