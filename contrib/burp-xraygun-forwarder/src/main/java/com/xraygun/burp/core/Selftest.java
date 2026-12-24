package com.xraygun.burp.core;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.UnaryOperator;

/**
 * jar 단독 실행 연결 시험 (Burp 없이): java -jar xraygun-burp-forwarder-버전.jar [--url 수집주소]
 *
 * <p>토큰은 환경 변수 XRAYGUN_INGEST_TOKEN 에서만 읽음 (명령줄 인자는 프로세스 목록에 노출). 종료 코드 0 정상, 1 서버 거부, 2 연결 실패,
 * 64 인자·토큰 형식 오류.
 */
public final class Selftest {
    private Selftest() {
    }

    static final String USAGE = String.join("\n",
            "사용법: java -jar xraygun-burp-forwarder-" + Version.VALUE + ".jar [--url 수집주소] [--version]",
            "  --url      xraygun 수집 주소 (기본 " + ForwarderSettings.DEFAULT_URL + ")",
            "  --version  확장 버전 출력",
            "토큰: 환경 변수 " + ForwarderSettings.TOKEN_ENV + " (xraygun.yaml traffic.ingest_token 과 같은 값)",
            "Burp 등록: Extensions → Installed → Add → Extension type Java → 이 jar 선택");

    public static void main(String[] args) {
        PrintStream out = new PrintStream(new FileOutputStream(FileDescriptor.out), true, consoleCharset(System.getProperty("stdout.encoding")));
        PrintStream err = new PrintStream(new FileOutputStream(FileDescriptor.err), true, consoleCharset(System.getProperty("stderr.encoding")));
        System.exit(run(args, out, err, System::getenv, new HttpTransport()));
    }

    /**
     * 출력 문자 집합: 콘솔 인코딩(stdout.encoding)이 한글을 표현하지 못하면(POSIX·C 로캘의 US-ASCII 등) UTF-8, 표현하면 그대로
     * (예: 한국어 Windows 콘솔 cp949). 해석 불가 이름도 UTF-8.
     */
    static Charset consoleCharset(String name) {
        Charset cs;
        try {
            cs = name == null || name.isBlank() ? Charset.defaultCharset() : Charset.forName(name);
        } catch (RuntimeException e) {
            return StandardCharsets.UTF_8;
        }
        return cs.canEncode() && cs.newEncoder().canEncode("수집 확인") ? cs : StandardCharsets.UTF_8;
    }

    static int run(String[] args, PrintStream out, PrintStream err, UnaryOperator<String> env, Transport transport) {
        Map<String, String> values = new LinkedHashMap<>();
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--version" -> {
                    out.println("xraygun-burp-forwarder " + Version.VALUE);
                    return 0;
                }
                case "--help", "-h" -> {
                    out.println(USAGE);
                    return 0;
                }
                case "--url" -> {
                    if (i + 1 >= args.length) {
                        err.println("--url 값 없음\n" + USAGE);
                        return 64;
                    }
                    values.put("xraygun_url", args[++i]);
                }
                default -> {
                    err.println("알 수 없는 인자: " + args[i] + "\n" + USAGE);
                    return 64;
                }
            }
        }
        ForwarderSettings settings;
        try {
            settings = ForwarderSettings.fromMap(values);
        } catch (ForwarderSettings.SettingsException e) {
            err.println(e.getMessage());
            return 64;
        }
        Probe.Result result = Probe.run(settings, transport, env, Version.VALUE);
        (result.ok() ? out : err).println(result.message());
        return result.exitCode();
    }
}
