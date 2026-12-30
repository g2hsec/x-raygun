package com.xraygun.burp.core;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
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

    /** 수준 off: 헤더·URL·쿼리·본문은 원문, derived 블록과 본문 크기·해시·절단 표시는 full 과 같음. */
    @Test
    @SuppressWarnings("unchecked")
    void offModeKeepsRawValuesAndTheDerivedBlockOfFullMode() {
        for (Map<String, Object> c : Cases.load()) {
            String name = (String) c.get("name");
            CapturedExchange x = Cases.exchange(c, Masking.OFF);
            Map<String, Object> off = EnvelopeBuilder.build(x);
            Map<String, Object> full = EnvelopeBuilder.build(Cases.exchange(c, Masking.FULL));
            assertFalse(Json.compact(off).contains("<masked:"), name);
            Map<String, Object> request = (Map<String, Object>) off.get("request");
            Map<String, Object> response = (Map<String, Object>) off.get("response");
            assertEquals(pairs(x.request().headers()), request.get("headers"), name);
            assertEquals(pairs(x.response().headers()), response.get("headers"), name);
            String path = EnvelopeBuilder.originForm(x.request().path());
            assertEquals(path, request.get("path"), name);
            assertEquals(EnvelopeBuilder.url((String) request.get("scheme"), x.host(), x.port(), path), request.get("url"), name);
            assertEquals(pairs(Py.parseQsl(Py.partition(path, "?")[2])), request.get("query"), name);
            for (String side : List.of("request", "response")) {
                Map<String, Object> raw = (Map<String, Object>) ((Map<String, Object>) off.get(side)).get("body");
                Map<String, Object> masked = new LinkedHashMap<>((Map<String, Object>) ((Map<String, Object>) full.get(side)).get("body"));
                BodySnapshot snap = side.equals("request") ? x.request().body() : x.response().body();
                if ("utf-8".equals(raw.get("encoding"))) {
                    int window = Math.min(snap.content().length, x.cfg().bodyLimit() + BodyCapture.TEXT_SLACK);
                    String text = Py.cutUtf8(Bodies.decodeText(snap.content(), window, snap.ctype()), x.cfg().bodyLimit());
                    assertEquals(text, raw.get("text"), name + " " + side);
                    masked.put("text", text);
                }
                assertEquals(masked, raw, name + " " + side);
            }
            Map<String, Object> derived = new LinkedHashMap<>((Map<String, Object>) full.get("derived"));
            derived.put("mask_mode", Masking.OFF);
            assertEquals(derived, off.get("derived"), name);
        }
    }

    /** 형식이 어긋난 Host 값은 mitmproxy 처럼 괄호 없이 원문 그대로 (감싼 URL 은 서버가 IPv6 오류로 버림), IPv6 주소만 괄호로 감쌈. */
    @Test
    void onlyIpv6HostsAreBracketedInTheRequestUrl() {
        for (String host : new String[] {"api.example.test:99999", "api.example.test:abc", "u:p@api.example.test", "[2001:db8::10]:8443",
            "api.example.test:8443"}) {
            EnvelopeBuilder.Authority a = EnvelopeBuilder.parseAuthority(host);
            String url = EnvelopeBuilder.unparse("https", a.host(), a.port() == null ? 443 : a.port(), "/v1/me?lang=ko");
            assertEquals("https://" + host + "/v1/me?lang=ko", url);
            assertEquals(host, Py.urlsplit(url).netloc(), host);
        }
    }

    private static List<List<String>> pairs(List<String[]> raw) {
        return raw.stream().map(p -> List.of(p[0], p[1])).toList();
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
