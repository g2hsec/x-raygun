package com.xraygun.burp.core;

/**
 * 캡처 시점 본문 참조 (proxy_addon.py _capture_body 의 사전과 같은 값): 전송 바이트 해제·자르기는 캡처 스레드에서 끝내고 마스킹·
 * 서술자 작성은 전송 스레드가 맡는다.
 *
 * @param content   해제된(또는 해제하지 못한 원문) 본문 앞부분, 4 MiB 이하 본문은 전체
 * @param decoded   Content-Encoding 해제 여부 (인코딩 없음은 true)
 * @param ctype     Content-Type (같은 이름 헤더는 ", " 로 연결)
 * @param size      전체 본문 크기, 해제 상한을 넘은 압축 본문은 null (크기 미상)
 * @param truncated 해제 상한 도달 여부
 * @param sha256    미리 계산한 해시 (해제 상한 초과 = 전송 바이트 해시, 4 MiB 초과 = 전체 본문 해시), 없으면 null
 */
public record BodySnapshot(byte[] content, boolean decoded, String ctype, Long size, boolean truncated, String sha256) {
    public BodySnapshot {
        content = content == null ? new byte[0] : content;
        ctype = ctype == null ? "" : ctype;
    }

    /** 보존 대기열 용량 계산용 바이트 수. */
    public int heldBytes() {
        return content.length;
    }
}
