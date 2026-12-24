package com.xraygun.burp;

import com.xraygun.burp.core.ForwarderSettings;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.function.UnaryOperator;

/**
 * 설정 불러오기·저장: 기본값 → Burp 환경 설정(설정 화면의 적용 값) → 설정 파일(있으면 우선) 순서로 덮어쓴다.
 *
 * <p>설정 파일: 시스템 속성 xraygun.burp.config → 환경 변수 XRAYGUN_BURP_CONFIG → 사용자 홈의 .xraygun/burp-forwarder.properties
 * (UTF-8, 키는 mitmproxy 애드온 옵션과 같은 xraygun_* 이름). 수집 토큰은 Burp 환경 설정에 저장하지 않음 (설정 파일의 xraygun_token,
 * 환경 변수 XRAYGUN_INGEST_TOKEN, 또는 설정 화면 입력값을 이번 실행 동안만 사용).
 */
final class SettingsStore {
    static final String PROPERTY = "xraygun.burp.config";
    static final String ENV = "XRAYGUN_BURP_CONFIG";

    /** Burp Preferences 의 문자열 저장소 (시험에서 바꿔 끼움). */
    interface Prefs {
        String get(String key);

        void set(String key, String value);
    }

    /** 불러온 설정과 출처 설명, 오류 문구(없으면 null). */
    record Loaded(ForwarderSettings settings, String source, String error) {
    }

    private final Prefs prefs;
    private final Path file;

    SettingsStore(Prefs prefs, Path file) {
        this.prefs = prefs;
        this.file = file;
    }

    Path file() {
        return file;
    }

    /** 설정 파일 경로: 시스템 속성 → 환경 변수 → 홈 디렉터리. */
    static Path defaultPath(UnaryOperator<String> property, UnaryOperator<String> env) {
        String fromProperty = property.apply(PROPERTY);
        if (fromProperty != null && !fromProperty.isBlank()) {
            return Path.of(fromProperty.strip());
        }
        String fromEnv = env.apply(ENV);
        if (fromEnv != null && !fromEnv.isBlank()) {
            return Path.of(fromEnv.strip());
        }
        return Path.of(property.apply("user.home"), ".xraygun", "burp-forwarder.properties");
    }

    Loaded load() {
        Map<String, String> fromPrefs = new LinkedHashMap<>();
        for (String key : ForwarderSettings.KEYS) {
            if (key.equals("xraygun_token")) {
                continue;
            }
            String value = prefs == null ? null : prefs.get(key);
            if (value != null) {
                fromPrefs.put(key, value);
            }
        }
        List<String> problems = new ArrayList<>();
        Map<String, String> fromFile = new LinkedHashMap<>();
        boolean fileUsed = false;
        if (file != null && Files.isRegularFile(file)) {
            Properties props = new Properties();
            try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                props.load(reader);
                fileUsed = true;
                for (String name : props.stringPropertyNames()) {
                    if (ForwarderSettings.KEYS.contains(name)) {
                        fromFile.put(name, props.getProperty(name));
                    } else {
                        problems.add("설정 파일의 알 수 없는 키 무시: " + name);
                    }
                }
            } catch (IOException | IllegalArgumentException e) {
                problems.add("설정 파일 읽기 실패 (" + file + ": " + e.getMessage() + ") → Burp 환경 설정·기본값 사용");
            }
        }
        Map<String, String> merged = new LinkedHashMap<>(fromPrefs);
        merged.putAll(fromFile);
        String source = fileUsed ? "설정 파일 " + file + " (Burp 환경 설정보다 우선)"
                : fromPrefs.isEmpty() ? "기본값" : "Burp 환경 설정";
        try {
            return new Loaded(ForwarderSettings.fromMap(merged), source, problems.isEmpty() ? null : String.join(" · ", problems));
        } catch (ForwarderSettings.SettingsException e) {
            problems.add("설정 값 오류 → " + (fileUsed ? "설정 파일 제외 후 다시 해석" : "기본값 사용") + ": " + e.getMessage());
        }
        if (fileUsed) {
            try {
                return new Loaded(ForwarderSettings.fromMap(fromPrefs), fromPrefs.isEmpty() ? "기본값" : "Burp 환경 설정",
                        String.join(" · ", problems));
            } catch (ForwarderSettings.SettingsException e) {
                problems.add("Burp 환경 설정 값 오류 → 기본값 사용: " + e.getMessage());
            }
        }
        return new Loaded(ForwarderSettings.defaults(), "기본값", String.join(" · ", problems));
    }

    /** 설정 화면 적용 값을 Burp 환경 설정에 저장 (토큰 제외). */
    void save(ForwarderSettings settings) {
        if (prefs == null) {
            return;
        }
        for (Map.Entry<String, String> e : settings.toMap(false).entrySet()) {
            prefs.set(e.getKey(), e.getValue());
        }
    }
}
