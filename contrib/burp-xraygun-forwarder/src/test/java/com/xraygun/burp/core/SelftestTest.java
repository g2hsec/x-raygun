package com.xraygun.burp.core;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** jar 단독 연결 시험(Selftest·Probe): 빈 배치 응답 해석과 종료 코드. */
class SelftestTest {
    record Run(int code, String out, String err) {
    }

    static Run run(Transport transport, String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = Selftest.run(args, new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8),
                name -> ForwarderSettings.TOKEN_ENV.equals(name) ? "probe-token" : null, transport);
        return new Run(code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    static Transport replying(int status, String body, List<Map<String, String>> seen) {
        return (url, payload, headers, timeout) -> {
            seen.add(headers);
            assertEquals("{\"schema\":\"xraygun.flow/1\",\"events\":[]}", new String(payload, StandardCharsets.UTF_8));
            return new Transport.Reply(status, body.getBytes(StandardCharsets.UTF_8));
        };
    }

    @Test
    void tokenWithLineBreakIsReportedBeforeSending() {
        List<Map<String, String>> seen = new ArrayList<>();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = Selftest.run(new String[0], new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8),
                name -> ForwarderSettings.TOKEN_ENV.equals(name) ? "probe-token-value\r\n" : null, replying(200, "{}", seen));
        assertEquals(64, code);
        String text = err.toString(StandardCharsets.UTF_8);
        assertTrue(text.contains("환경 변수 XRAYGUN_INGEST_TOKEN 은 줄바꿈·제어 문자 없는 Latin-1 문자열 (현재 값: 19자, 18번째 문자 U+000D)"), text);
        assertFalse(text.contains("probe-token-value"));
        assertTrue(seen.isEmpty());
    }

    @Test
    void emptyBatchRejectedWithAcceptedZeroMeansReachableAndAuthorized() {
        List<Map<String, String>> seen = new ArrayList<>();
        Run r = run(replying(400, "{\"ok\":false,\"accepted\":0,\"rejected\":[],\"detail\":\"수락된 플로우 이벤트 없음 → rejected 사유 확인\"}", seen),
                "--url", "http://127.0.0.1:8765/api/flows");
        assertEquals(0, r.code());
        assertTrue(r.out().contains("수집 서버 응답 확인 (인증 통과"), r.out());
        assertEquals("Bearer probe-token", seen.get(0).get("Authorization"));
        assertEquals("39", seen.get(0).get("Content-Length"));
    }

    @Test
    void serverRefusalsMapToActionableMessages() {
        assertEquals(1, run(replying(401, "{\"detail\":\"플로우 수신 토큰 불일치 (traffic.ingest_token)\"}", new ArrayList<>())).code());
        Run r401 = run(replying(401, "{}", new ArrayList<>()));
        assertTrue(r401.err().contains("수집 토큰 불일치(401) → 확장 설정의 수집 토큰 또는 환경 변수 XRAYGUN_INGEST_TOKEN 확인"), r401.err());
        Run r403 = run(replying(403, "{\"detail\":\"루프백 외 피어의 플로우 수신 거부 (traffic.allow_remote_ingest)\"}", new ArrayList<>()));
        assertTrue(r403.err().contains("수집 거부(403): 루프백 외 피어의 플로우 수신 거부"), r403.err());
        Run r404 = run(replying(404, "{\"detail\":\"Not Found\"}", new ArrayList<>()));
        assertTrue(r404.err().contains("수집 경로 없음(404)"), r404.err());
        Run r500 = run(replying(500, "boom", new ArrayList<>()));
        assertTrue(r500.err().contains("수집 서버 응답 HTTP 500: boom"), r500.err());
    }

    @Test
    void connectionFailureAndBadArgumentsHaveTheirOwnExitCodes() {
        Transport refused = (url, payload, headers, timeout) -> {
            throw new ConnectException("Connection refused");
        };
        Run down = run(refused);
        assertEquals(2, down.code());
        assertTrue(down.err().contains("연결 실패 (ConnectException: Connection refused) → xraygun serve 실행·수집 주소 확인"), down.err());
        assertEquals(64, run(refused, "--url").code());
        assertEquals(64, run(refused, "--bogus").code());
        assertEquals(64, run(refused, "--url", "ftp://x").code());
        Run version = run(refused, "--version");
        assertEquals(0, version.code());
        assertEquals("xraygun-burp-forwarder " + Version.VALUE + "\n", version.out().replace("\r\n", "\n"));
        assertTrue(run(refused, "--help").out().contains("Extensions → Installed → Add"));
    }

    @Test
    void consoleCharsetFallsBackToUtf8WhenHangulCannotBeEncoded() {
        assertEquals(StandardCharsets.UTF_8, Selftest.consoleCharset("ANSI_X3.4-1968"));
        assertEquals(StandardCharsets.UTF_8, Selftest.consoleCharset("US-ASCII"));
        assertEquals(StandardCharsets.UTF_8, Selftest.consoleCharset("ISO-8859-1"));
        assertEquals(StandardCharsets.UTF_8, Selftest.consoleCharset("no-such-charset"));
        assertEquals(StandardCharsets.UTF_8, Selftest.consoleCharset("UTF-8"));
        assertEquals(java.nio.charset.Charset.forName("x-windows-949"), Selftest.consoleCharset("MS949"));
        assertEquals(java.nio.charset.Charset.forName("EUC-KR"), Selftest.consoleCharset("EUC-KR"));
    }

    @Test
    void ipv6AddressesUseTheCompressedForm() throws IOException {
        assertEquals("::1", Ips.format(InetAddress.getByName("0:0:0:0:0:0:0:1")));
        assertEquals("2001:db8::10", Ips.format(InetAddress.getByName("2001:db8:0:0:0:0:0:10")));
        assertEquals("2001:db8:0:1::1", Ips.format(InetAddress.getByName("2001:db8:0:1:0:0:0:1")));
        assertEquals("1:0:0:1::1", Ips.format(InetAddress.getByName("1:0:0:1:0:0:0:1")));
        assertEquals("1::1:0:0:1:1", Ips.format(InetAddress.getByName("1:0:0:1:0:0:1:1")));
        assertEquals("1:2:3:4:5:6:0:8", Ips.format(InetAddress.getByName("1:2:3:4:5:6:0:8")));
        assertEquals("10.0.2.2", Ips.format(InetAddress.getByName("10.0.2.2")));
        assertEquals(null, Ips.format(null));
    }
}
