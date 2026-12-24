package com.xraygun.burp.core;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 실서버 전송 시험 (tests/test_contrib_burp.py 가 -Pxraygun.sinkUrl=… 로 실행): 골든 사례 전부를 실제 Forwarder + JDK HttpTransport 로
 * xraygun 수집 서버(uvicorn 위의 xraygun.server)에 보내 서버 수락 건수를 확인한다. 속성이 없으면 건너뜀.
 */
class LiveSinkTest {
    @Test
    void goldenCasesAreAcceptedByARealCollector() throws Exception {
        String url = System.getProperty("xraygun.sinkUrl", "");
        Assumptions.assumeTrue(!url.isEmpty(), "xraygun.sinkUrl 미지정 → 실서버 전송 시험 생략");
        String token = System.getProperty("xraygun.sinkToken", "");
        ForwarderSettings settings = ForwarderSettings.fromMap(Map.of("xraygun_url", url, "xraygun_token", token, "xraygun_batch_size", "4",
                "xraygun_batch_ms", "50"));
        List<String> logs = new ArrayList<>();
        Forwarder.Log log = new Forwarder.Log() {
            @Override
            public void info(String message) {
                logs.add("INFO " + message);
            }

            @Override
            public void warn(String message) {
                logs.add("WARN " + message);
            }
        };
        Probe.Result probe = Probe.run(settings, new HttpTransport(), name -> null, Version.VALUE);
        assertTrue(probe.ok(), probe.message());
        Forwarder forwarder = new Forwarder(settings, new HttpTransport(), log, Version.VALUE);
        forwarder.start();
        List<Map<String, Object>> cases = Cases.load();
        for (Map<String, Object> c : cases) {
            assertTrue(forwarder.enqueue(Cases.exchange(c)), (String) c.get("name"));
        }
        long deadline = System.nanoTime() + 30_000_000_000L;
        while (forwarder.status().sent() + forwarder.status().failed() < cases.size() && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        int pending = forwarder.stop(5);
        Forwarder.Status status = forwarder.status();
        String report = "sent=" + status.sent() + " failed=" + status.failed() + " dropped=" + status.dropped() + " rejected=" + status.rejected()
                + " posts=" + status.posts() + " pending=" + pending + " probe=" + probe.message() + "\n" + String.join("\n", logs) + "\n"
                + forwarder.summary(pending) + "\n";
        String out = System.getProperty("xraygun.actualDir", "");
        if (!out.isEmpty()) {
            Files.createDirectories(Path.of(out));
            Files.writeString(Path.of(out, "live-sink-report.txt"), report, StandardCharsets.UTF_8);
        }
        assertEquals(cases.size(), status.sent(), report);
        assertEquals(0, status.failed(), report);
        assertEquals(0, status.dropped(), report);
        assertEquals(0, status.rejected(), report);
        assertEquals(0, pending, report);
    }

    @Test
    void probeReportsTokenMismatchAgainstARealCollector() throws IOException, ForwarderSettings.SettingsException {
        String url = System.getProperty("xraygun.sinkUrl", "");
        Assumptions.assumeTrue(!url.isEmpty(), "xraygun.sinkUrl 미지정 → 실서버 전송 시험 생략");
        ForwarderSettings wrong = ForwarderSettings.fromMap(Map.of("xraygun_url", url, "xraygun_token", "wrong-token-value"));
        Probe.Result result = Probe.run(wrong, new HttpTransport(), name -> null, Version.VALUE);
        String token = System.getProperty("xraygun.sinkToken", "");
        if (token.isEmpty()) {
            assertTrue(result.ok(), result.message());
        } else {
            assertEquals(1, result.exitCode(), result.message());
            assertTrue(result.message().startsWith("수집 토큰 불일치(401)"), result.message());
        }
    }
}
