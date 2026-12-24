package com.xraygun.burp.core;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 봉투 작성기 골든 시험: cases.json 의 각 사례 → xraygun.flow/1 이벤트 → golden/expected/이름.json 과 문자 단위 비교.
 * 갱신: gradle test -Dxraygun.updateGolden=true. 실제 출력은 build/golden-actual 에 남김.
 * tests/test_contrib_burp.py 가 같은 골든 파일을 xraygun 수집 계약(envelope_error·normalize_event·parse_ingest_body)과
 * proxy_addon.build_event 출력으로 다시 검증한다.
 */
class GoldenEnvelopeTest {
    static String render(Map<String, Object> c) {
        return Json.pretty(EnvelopeBuilder.build(Cases.exchange(c))) + "\n";
    }

    @TestFactory
    Stream<DynamicTest> everyCaseMatchesItsGoldenFile() {
        boolean update = Boolean.getBoolean("xraygun.updateGolden");
        String actualDir = System.getProperty("xraygun.actualDir", "");
        Path expectedDir = Cases.goldenDir().resolve("expected");
        return Cases.load().stream().map(c -> DynamicTest.dynamicTest((String) c.get("name"), () -> {
            String name = (String) c.get("name");
            String actual = render(c);
            if (!actualDir.isEmpty()) {
                Files.createDirectories(Path.of(actualDir));
                Files.writeString(Path.of(actualDir, name + ".json"), actual, StandardCharsets.UTF_8);
            }
            Path golden = expectedDir.resolve(name + ".json");
            if (update) {
                Files.createDirectories(expectedDir);
                Files.writeString(golden, actual, StandardCharsets.UTF_8);
            }
            assertTrue(Files.isRegularFile(golden), "골든 파일 없음: " + golden + " (gradle test -Dxraygun.updateGolden=true)");
            assertEquals(Files.readString(golden, StandardCharsets.UTF_8).replace("\r\n", "\n"), actual, name);
        }));
    }

    @Test
    @SuppressWarnings("unchecked")
    void secretsNeverAppearInTheSerializedEvents() {
        for (Map<String, Object> c : Cases.load()) {
            String compact = Json.compact(EnvelopeBuilder.build(Cases.exchange(c)));
            for (Object secret : (List<Object>) c.get("secrets")) {
                assertFalse(compact.contains((String) secret), c.get("name") + ": " + secret);
            }
        }
    }

    @Test
    void goldenDirectoryHasNoStaleFiles() throws IOException {
        List<String> names = new ArrayList<>();
        for (Map<String, Object> c : Cases.load()) {
            names.add(c.get("name") + ".json");
        }
        try (Stream<Path> files = Files.list(Cases.goldenDir().resolve("expected"))) {
            List<String> present = files.map(p -> p.getFileName().toString()).sorted().toList();
            assertEquals(names.stream().sorted().toList(), present);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void renderedEventsRoundTripThroughTheParser() {
        for (Map<String, Object> c : Cases.load()) {
            Map<String, Object> event = EnvelopeBuilder.build(Cases.exchange(c));
            Map<String, Object> parsed = (Map<String, Object>) Json.parse(Json.compact(event));
            assertEquals(Json.compact(event), Json.compact(parsed));
            assertEquals("xraygun.flow/1", parsed.get("schema"));
            assertEquals("response", parsed.get("event"));
            assertTrue(parsed.get("request") instanceof Map);
        }
    }
}
