package com.xraygun.burp;

import com.xraygun.burp.core.Forwarder;
import com.xraygun.burp.core.ForwarderSettings;
import com.xraygun.burp.core.Probe;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 설정 탭 (헤드리스): 입력란과 설정 값 변환, 적용 검증 문구, 상태 줄. */
class SettingsPanelTest {
    @Test
    void formRoundTripsAndRejectsInvalidValuesWithTheAddonMessage() {
        AtomicReference<ForwarderSettings> current = new AtomicReference<>(ForwarderSettings.defaults());
        List<ForwarderSettings> applied = new ArrayList<>();
        SettingsPanel panel = new SettingsPanel(current::get, s -> {
            applied.add(s);
            current.set(s);
        }, s -> new Probe.Result(true, 0, "ok"), () -> new Forwarder.Status(3, 1, 2, 0, 1, 4, 5, "HTTP 401 x", true), () -> 9, "기본값");
        Map<String, String> values = panel.formValues();
        assertEquals("http://127.0.0.1:8765/api/flows", values.get("xraygun_url"));
        assertEquals("full", values.get("xraygun_mask_mode"));
        ForwarderSettings next = new ForwarderSettings("http://127.0.0.1:8928/api/flows", "t", "s1", 0, false, "partial", 500, 60000, 100, true,
                false);
        panel.fill(next);
        assertEquals("적용 완료 → 다음 응답부터 새 설정 (대기 중 이벤트는 받은 시점 설정 유지)", panel.applyForm());
        assertEquals(next, applied.get(0));
        panel.fill(new ForwarderSettings("ftp://x", "", "auto", 1, true, "full", 1, 10, 100, false, true));
        assertEquals("적용 거부: xraygun_url 은 http:// 또는 https:// 주소 (현재 값: 'ftp://x')", panel.applyForm());
        assertEquals(1, applied.size());
        String status = panel.statusText();
        assertTrue(status.startsWith("캡처 9건 · 전송 3건 · 실패 1건 · 폐기 2건 · 서버 거부 0건 · 보존 4건 · 대기 5건"), status);
        assertTrue(status.contains("전송 중지 상태") && status.contains("마지막 오류: HTTP 401 x"), status);
        panel.startStatusTimer();
        panel.dispose();
    }
}
