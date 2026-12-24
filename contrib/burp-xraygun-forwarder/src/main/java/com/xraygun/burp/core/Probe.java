package com.xraygun.burp.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

/**
 * 연결 시험: 빈 배치 {"schema": "xraygun.flow/1", "events": []} 를 수집 주소로 보내 응답을 해석 (저장소에 플로우를 남기지 않음).
 *
 * <p>xraygun 서버는 인증·Content-Length 검사를 통과한 빈 배치를 400 {"accepted": 0, "detail": "수락된 플로우 이벤트 없음 …"} 으로 답한다
 * → 연결·토큰 정상. 401 토큰 불일치, 403 루프백 외 피어·Origin, 404 트래픽 분석 비활성·경로 오류.
 */
public final class Probe {
    private Probe() {
    }

    /** ok = 연결·인증 정상, exitCode = 0 정상 · 1 서버 거부 · 2 연결 실패 · 64 토큰 형식·요청 작성 오류. */
    public record Result(boolean ok, int exitCode, String message) {
    }

    public static Result run(ForwarderSettings settings, Transport transport, UnaryOperator<String> env, String version) {
        String token = settings.resolvedToken(env);
        String problem = ForwarderSettings.tokenProblem(settings.token.isEmpty() ? "환경 변수 " + ForwarderSettings.TOKEN_ENV : "xraygun_token",
                token);
        if (problem != null) {
            return new Result(false, 64, problem + " → 토큰 값 확인 (끝의 줄바꿈 등 제어 문자 포함 여부)");
        }
        BatchEncoder.Encoded encoded = BatchEncoder.encode(List.of(), token, version);
        Transport.Reply reply;
        try {
            reply = transport.post(settings.url, encoded.wire(), encoded.headers(), Duration.ofSeconds(5));
        } catch (IOException e) {
            return new Result(false, 2, "연결 실패 (" + e.getClass().getSimpleName() + ": " + e.getMessage() + ") → xraygun serve 실행·수집 주소 확인");
        } catch (RuntimeException e) {
            return new Result(false, 64, "전송 요청 작성 실패 (" + e.getClass().getSimpleName() + ": " + e.getMessage() + ") → 수집 주소·토큰 형식 확인");
        }
        int status = reply.status();
        String detail = Forwarder.detail(reply.body());
        if (status == 400 && acceptedZero(reply.body())) {
            return new Result(true, 0, "수집 서버 응답 확인 (인증 통과, 빈 배치 400 은 정상) → " + settings.url);
        }
        if (status >= 200 && status < 300) {
            return new Result(true, 0, "수집 서버 응답 확인 (HTTP " + status + ") → " + settings.url);
        }
        String message = switch (status) {
            case 401 -> "수집 토큰 불일치(401) → 확장 설정의 수집 토큰 또는 환경 변수 " + ForwarderSettings.TOKEN_ENV + " 확인";
            case 403 -> "수집 거부(403): " + (detail.isEmpty() ? "루프백 외 피어" : detail)
                    + " → traffic.allow_remote_ingest 와 수집 토큰 또는 운영자 호스트의 ssh -L 터널 확인";
            case 404 -> "수집 경로 없음(404) → 트래픽 분석 비활성(traffic.enabled) 또는 수집 주소 경로(/api/flows) 확인";
            default -> "수집 서버 응답 HTTP " + status + (detail.isEmpty() ? "" : ": " + detail) + " → 수집 주소 확인";
        };
        return new Result(false, 1, message);
    }

    private static boolean acceptedZero(byte[] body) {
        try {
            Object value = Json.parse(new String(body, StandardCharsets.UTF_8));
            return value instanceof Map<?, ?> map && map.get("accepted") instanceof Number n && n.longValue() == 0;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
