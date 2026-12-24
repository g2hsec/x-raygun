package com.xraygun.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Preferences;
import com.xraygun.burp.core.Forwarder;
import com.xraygun.burp.core.ForwarderSettings;
import com.xraygun.burp.core.HttpTransport;
import com.xraygun.burp.core.Probe;
import com.xraygun.burp.core.Transport;
import com.xraygun.burp.core.Version;

/**
 * xraygun Burp Suite 전송 확장 (Montoya API): Burp Proxy 를 지난 요청·응답을 xraygun.flow/1 'response' 이벤트로 바꿔
 * xraygun serve 의 POST /api/flows 로 배치 전송한다 (mitmproxy 애드온 xraygun/proxy_addon.py 와 같은 봉투·마스킹·전송 규칙).
 *
 * <p>등록: Extensions → Installed → Add → Extension type Java → xraygun-burp-forwarder-버전.jar. 설정: "xraygun" 탭 또는 설정 파일.
 * 언로드: 캡처 중지 후 남은 이벤트를 최대 5초 동안 전송하고 요약 줄을 출력 탭에 남김.
 */
public final class XraygunForwarderExtension implements BurpExtension {
    static final String NAME = "xraygun forwarder";
    static final String TAB = "xraygun";

    private volatile ForwarderSettings current = ForwarderSettings.defaults();
    private volatile String lastSummary;
    private Logging logging;
    private Forwarder forwarder;
    private ProxyCapture capture;
    private SettingsPanel panel;

    @Override
    public void initialize(MontoyaApi api) {
        initialize(api, new HttpTransport());
    }

    void initialize(MontoyaApi api, Transport transport) {
        api.extension().setName(NAME);
        logging = api.logging();
        Forwarder.Log log = new Forwarder.Log() {
            @Override
            public void info(String message) {
                logging.logToOutput(message);
            }

            @Override
            public void warn(String message) {
                logging.logToError(message);
            }
        };
        Preferences preferences = api.persistence().preferences();
        SettingsStore store = new SettingsStore(new SettingsStore.Prefs() {
            @Override
            public String get(String key) {
                return preferences.getString(key);
            }

            @Override
            public void set(String key, String value) {
                preferences.setString(key, value);
            }
        }, SettingsStore.defaultPath(System::getProperty, System::getenv));
        SettingsStore.Loaded loaded = store.load();
        if (loaded.error() != null) {
            log.warn(loaded.error());
        }
        current = loaded.settings();
        forwarder = new Forwarder(current, transport, log, Version.VALUE);
        capture = new ProxyCapture(() -> current, forwarder::enqueue, burpVersion(api));
        api.proxy().registerRequestHandler(capture);
        api.proxy().registerResponseHandler(capture);
        forwarder.start();
        log.info("xraygun Burp 전송 확장 " + Version.VALUE + " → 설정 출처: " + loaded.source() + ", 대상: Proxy 트래픽"
                + (current.scopeOnly ? " (Target scope 안 요청만)" : "") + (current.enabled ? "" : ", 전송 중지 상태"));
        try {
            panel = new SettingsPanel(() -> current, next -> {
                current = next;
                forwarder.applySettings(next);
                store.save(next);
            }, target -> Probe.run(target, transport, System::getenv, Version.VALUE), forwarder::status, capture::captured,
                    loaded.source());
            api.userInterface().applyThemeToComponent(panel.component());
            api.userInterface().registerSuiteTab(TAB, panel.component());
            panel.startStatusTimer();
        } catch (RuntimeException e) {
            panel = null;
            log.warn("설정 화면 등록 실패 (" + e.getClass().getSimpleName() + ") → 설정 파일 " + store.file() + " 로 지정");
        }
        api.extension().registerUnloadingHandler(this::unload);
    }

    /** 언로드: 캡처 중지 → 상태 줄 중지 → 남은 이벤트 전송(최대 5초) → 요약 줄. */
    void unload() {
        if (capture != null) {
            capture.deactivate();
        }
        if (panel != null) {
            panel.dispose();
        }
        if (forwarder != null) {
            int pending = forwarder.stop(Forwarder.DRAIN_S);
            lastSummary = forwarder.summary(pending);
            if (logging != null) {
                logging.logToOutput(lastSummary);
            }
        }
    }

    String lastSummary() {
        return lastSummary;
    }

    ForwarderSettings currentSettings() {
        return current;
    }

    ProxyCapture capture() {
        return capture;
    }

    SettingsPanel panel() {
        return panel;
    }

    Forwarder forwarder() {
        return forwarder;
    }

    private static String burpVersion(MontoyaApi api) {
        try {
            String text = api.burpSuite().version().toString();
            return text == null || text.isBlank() ? "unknown" : text.length() > 80 ? text.substring(0, 80) : text;
        } catch (RuntimeException e) {
            return "unknown";
        }
    }
}
