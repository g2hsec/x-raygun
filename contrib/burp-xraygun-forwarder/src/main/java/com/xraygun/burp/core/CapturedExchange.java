package com.xraygun.burp.core;

import java.util.List;

/**
 * Burp Proxy 가 처리한 요청·응답 한 쌍의 캡처 (Montoya 객체와 무관한 값만 담아 전송 스레드로 넘긴다).
 *
 * @param flowId      플로우 id (확장 로드마다 다른 무작위 UUID, Burp messageId 는 재시작 시 다시 1부터라 쓰지 않음)
 * @param messageId   Burp messageId (metadata.burp_message_id)
 * @param burpVersion Burp 버전 문자열 (source.version)
 * @param listener    Proxy 리스너 "주소:포트" (Proxy Listeners 표기, client.sockname)
 * @param clientIp    요청을 보낸 기기 IP (요청 처리기의 sourceIpAddress, client.peername)
 * @param secure      HTTPS 여부 (HttpService.secure)
 * @param host        대상 호스트 (HttpService.host)
 * @param port        대상 포트 (HttpService.port)
 * @param serverIp    대상 IP (HttpService.ipAddress, 없으면 null)
 * @param times       처리 시점 (epoch ms, 확장이 기록)
 * @param notes       Burp 주석 (comment)
 * @param request     요청 (요청 처리 뒤 서버로 보낸 형태)
 * @param response    응답 (Proxy 처리 뒤 기기로 돌려준 형태)
 * @param cfg         캡처 시점 설정 (마스킹 수준·본문 상한·헤더 마스킹·세션)
 */
public record CapturedExchange(String flowId, int messageId, String burpVersion, String listener, String clientIp, boolean secure,
                               String host, int port, String serverIp, Times times, String notes, Request request, Response response,
                               CaptureConfig cfg) {

    /** 처리 시점 (epoch ms, 모르면 null). */
    public record Times(Long requestReceivedMs, Long requestSentMs, Long responseReceivedMs, Long responseSentMs) {
    }

    /** 요청: path 는 Burp path() (쿼리 포함, 절대 형식이면 원점 형식으로 바꿈). */
    public record Request(String method, String path, String httpVersion, List<String[]> headers, BodySnapshot body) {
    }

    /** 응답. */
    public record Response(int statusCode, String reason, String httpVersion, List<String[]> headers, BodySnapshot body) {
    }

    /** 캡처 시점 설정 사본 (대기 중 설정이 바뀌어도 이미 받은 이벤트의 마스킹 수준·세션은 그대로). */
    public record CaptureConfig(String maskMode, int bodyLimit, boolean maskHeaders, String session) {
    }

    /** 보존 대기열 용량 계산용 본문 바이트 수 (proxy_addon.py _snap_bytes). */
    public int heldBytes() {
        int total = 0;
        if (request != null && request.body() != null) {
            total += request.body().heldBytes();
        }
        if (response != null && response.body() != null) {
            total += response.body().heldBytes();
        }
        return total;
    }
}
