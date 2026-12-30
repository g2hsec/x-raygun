package com.xraygun.burp;

import com.xraygun.burp.core.Forwarder;
import com.xraygun.burp.core.ForwarderSettings;
import com.xraygun.burp.core.Masking;
import com.xraygun.burp.core.Probe;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Burp 설정 탭 "xraygun": 수집 주소·토큰·세션·마스킹·본문 상한·배치·대기열·범위·사용 여부 입력, 적용·연결 시험·기본값 단추, 1초 간격 상태 줄.
 *
 * <p>적용 값은 Burp 환경 설정에 저장 (토큰 제외: 토큰 입력값은 이번 Burp 실행 동안만 사용). 검증 오류는 애드온과 같은 문구로 표시.
 */
final class SettingsPanel {
    /** 적용 콜백: 검증된 설정을 받아 전송기에 반영. */
    interface Applier {
        void apply(ForwarderSettings settings);
    }

    private final JPanel root = new JPanel(new BorderLayout());
    private final JTextField url = new JTextField(36);
    private final JPasswordField token = new JPasswordField(36);
    private final JTextField session = new JTextField(16);
    private final JComboBox<String> maskMode = new JComboBox<>(Masking.MODES.toArray(new String[0]));
    private final JCheckBox maskHeaders = new JCheckBox("자격증명 헤더 마스킹 (partial·full 에서만 적용, 해제 시 헤더 원문 전송)");
    private final JTextField bodyLimit = new JTextField(10);
    private final JTextField batchSize = new JTextField(6);
    private final JTextField batchMs = new JTextField(6);
    private final JTextField queue = new JTextField(8);
    private final JCheckBox scopeOnly = new JCheckBox("Burp 대상 범위(Target scope) 안 요청만 전송");
    private final JCheckBox enabled = new JCheckBox("전송 사용");
    private final JLabel message = new JLabel(" ");
    private final JLabel statusLine = new JLabel(" ");
    private final JLabel sourceLine = new JLabel(" ");
    private final Supplier<ForwarderSettings> current;
    private final Applier applier;
    private final Function<ForwarderSettings, Probe.Result> probe;
    private final Supplier<Forwarder.Status> status;
    private final LongSupplier captured;
    private Timer timer;

    SettingsPanel(Supplier<ForwarderSettings> current, Applier applier, Function<ForwarderSettings, Probe.Result> probe,
                  Supplier<Forwarder.Status> status, LongSupplier captured, String source) {
        this.current = current;
        this.applier = applier;
        this.probe = probe;
        this.status = status;
        this.captured = captured;
        build(source);
        fill(current.get());
    }

    JComponent component() {
        return root;
    }

    private void build(String source) {
        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        int row = 0;
        row = addRow(form, row, "수집 주소", url, "xraygun serve 의 POST /api/flows (기본 " + ForwarderSettings.DEFAULT_URL + ")");
        row = addRow(form, row, "수집 토큰", token, "비우면 환경 변수 " + ForwarderSettings.TOKEN_ENV + " · Burp 환경 설정에 저장하지 않음");
        row = addRow(form, row, "캡처 세션", session, "auto: 서버의 활성 캡처 세션");
        row = addRow(form, row, "마스킹 수준", maskMode, "off: 원문 그대로 전송, partial: JWT 는 서명만 가림, full: 비밀값 전체 가림");
        row = addRow(form, row, "", maskHeaders, null);
        row = addRow(form, row, "본문 상한 (바이트)", bodyLimit, "0 이상 4194304 이하, 전체 본문의 크기·SHA-256 은 항상 전송");
        row = addRow(form, row, "배치 건수", batchSize, "1 이상 500 이하");
        row = addRow(form, row, "배치 대기 (ms)", batchMs, "10 이상 60000 이하");
        row = addRow(form, row, "대기열 상한 (건)", queue, "100 이상 1000000 이하, 초과 이벤트 폐기");
        row = addRow(form, row, "", scopeOnly, null);
        row = addRow(form, row, "", enabled, null);

        JButton apply = new JButton("적용");
        apply.addActionListener(e -> applyForm());
        JButton test = new JButton("연결 시험");
        test.addActionListener(e -> runProbe());
        JButton defaults = new JButton("기본값");
        defaults.addActionListener(e -> {
            fill(ForwarderSettings.defaults());
            message.setText("기본값 입력 → 적용 단추로 반영");
        });
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        buttons.add(apply);
        buttons.add(test);
        buttons.add(defaults);
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 1;
        c.gridy = row++;
        c.anchor = GridBagConstraints.WEST;
        c.insets = new Insets(10, 4, 4, 4);
        form.add(buttons, c);
        for (JLabel label : new JLabel[] {message, statusLine, sourceLine}) {
            GridBagConstraints lc = new GridBagConstraints();
            lc.gridx = 0;
            lc.gridy = row++;
            lc.gridwidth = 3;
            lc.anchor = GridBagConstraints.WEST;
            lc.insets = new Insets(4, 4, 4, 4);
            form.add(label, lc);
        }
        sourceLine.setText("설정 출처: " + source);
        root.add(form, BorderLayout.NORTH);
    }

    private static int addRow(JPanel form, int row, String label, JComponent field, String hint) {
        GridBagConstraints lc = new GridBagConstraints();
        lc.gridx = 0;
        lc.gridy = row;
        lc.anchor = GridBagConstraints.EAST;
        lc.insets = new Insets(4, 4, 4, 8);
        form.add(new JLabel(label), lc);
        GridBagConstraints fc = new GridBagConstraints();
        fc.gridx = 1;
        fc.gridy = row;
        fc.anchor = GridBagConstraints.WEST;
        fc.insets = new Insets(4, 4, 4, 8);
        form.add(field, fc);
        if (hint != null) {
            GridBagConstraints hc = new GridBagConstraints();
            hc.gridx = 2;
            hc.gridy = row;
            hc.anchor = GridBagConstraints.WEST;
            hc.insets = new Insets(4, 4, 4, 4);
            form.add(new JLabel(hint), hc);
        }
        return row + 1;
    }

    /** 설정 → 입력란. */
    void fill(ForwarderSettings s) {
        url.setText(s.url);
        token.setText(s.token);
        session.setText(s.session);
        maskMode.setSelectedItem(s.maskMode);
        maskHeaders.setSelected(s.maskHeaders);
        bodyLimit.setText(Integer.toString(s.bodyLimit));
        batchSize.setText(Integer.toString(s.batchSize));
        batchMs.setText(Integer.toString(s.batchMs));
        queue.setText(Integer.toString(s.queue));
        scopeOnly.setSelected(s.scopeOnly);
        enabled.setSelected(s.enabled);
    }

    /** 입력란 → 설정 값 사전. */
    Map<String, String> formValues() {
        Map<String, String> v = new LinkedHashMap<>();
        v.put("xraygun_url", url.getText());
        v.put("xraygun_token", new String(token.getPassword()));
        v.put("xraygun_session", session.getText());
        v.put("xraygun_mask_mode", String.valueOf(maskMode.getSelectedItem()));
        v.put("xraygun_mask_headers", Boolean.toString(maskHeaders.isSelected()));
        v.put("xraygun_body_limit", bodyLimit.getText());
        v.put("xraygun_batch_size", batchSize.getText());
        v.put("xraygun_batch_ms", batchMs.getText());
        v.put("xraygun_queue", queue.getText());
        v.put("xraygun_scope_only", Boolean.toString(scopeOnly.isSelected()));
        v.put("xraygun_enabled", Boolean.toString(enabled.isSelected()));
        return v;
    }

    /** 적용 단추: 검증 성공 → 반영 문구, 실패 → 오류 문구 (반영하지 않음). 반환: 표시 문구. */
    String applyForm() {
        String text;
        try {
            ForwarderSettings next = ForwarderSettings.fromMap(formValues());
            applier.apply(next);
            text = "적용 완료 → 다음 응답부터 새 설정 (대기 중 이벤트는 받은 시점 설정 유지)";
        } catch (ForwarderSettings.SettingsException e) {
            text = "적용 거부: " + e.getMessage();
        }
        message.setText(text);
        return text;
    }

    /** 연결 시험 단추: 배경 스레드에서 빈 배치 전송 후 결과 문구 표시. */
    void runProbe() {
        ForwarderSettings target;
        try {
            target = ForwarderSettings.fromMap(formValues());
        } catch (ForwarderSettings.SettingsException e) {
            message.setText("연결 시험 거부: " + e.getMessage());
            return;
        }
        message.setText("연결 시험 중 → " + target.url);
        Thread worker = new Thread(() -> {
            Probe.Result result = probe.apply(target);
            SwingUtilities.invokeLater(() -> message.setText((result.ok() ? "연결 시험 통과: " : "연결 시험 실패: ") + result.message()));
        }, "xraygun-probe");
        worker.setDaemon(true);
        worker.start();
    }

    /** 상태 줄 문구. */
    String statusText() {
        Forwarder.Status s = status.get();
        String text = "캡처 " + captured.getAsLong() + "건 · 전송 " + s.sent() + "건 · 실패 " + s.failed() + "건 · 폐기 " + s.dropped() + "건 · 서버 거부 "
                + s.rejected() + "건 · 보존 " + s.held() + "건 · 대기 " + s.queued() + "건";
        if (!current.get().enabled) {
            text += " · 전송 중지 상태";
        }
        if (s.lastError() != null) {
            text += " · 마지막 오류: " + s.lastError();
        }
        return text;
    }

    void startStatusTimer() {
        timer = new Timer(1000, e -> statusLine.setText(statusText()));
        timer.setRepeats(true);
        timer.start();
        statusLine.setText(statusText());
    }

    void dispose() {
        if (timer != null) {
            timer.stop();
        }
    }

    String messageText() {
        return message.getText();
    }
}
