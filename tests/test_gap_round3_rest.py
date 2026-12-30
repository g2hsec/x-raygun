"""인증·플랫폼·복원력·개인정보 항목, 매니페스트, 주석 처리, iOS 문자열의 세 번째 점검 회귀.

느린 정규식(긴 공백·반복 호출), JS 블록 주석(STORAGE-07), 차량 런처와 홈 화면(manifest.exported), 근거가 아닌 것을 근거로 세던 값
(PLATFORM-16 no, RESILIENCE-01 su 명령 실행, RESILIENCE-09 키 유도), AUTH-01 의 LocalBroadcastManager 이름표, AUTH-05 의 키 인증 조건,
본문 없는 PEM 머리글(STORAGE-06 iOS). 각 규칙은 틀리던 형태와 함께 상태가 바뀌면 안 되는 이웃 코드도 시험한다. 이름과 값은 모두 지어낸 것이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import plistlib
import re
import time

import pytest

from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_checklist_patterns import binstr, errors_for, hev, mk, observe_item
from tests.test_gap_round2_platform import exported, is_trace, tv
from tests.test_support_evidence import run_item, spec_of, write_app
from tests.test_unproven_static import is_proven, item_status, manifest, run
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def evidence(result, desc: str) -> list[str]:
    return [line for line in result.evidence if desc in line]


# --- 느린 정규식 ---------------------------------------------------------------------------------

def row_regexes(iid: str, row: int) -> list[re.Pattern]:
    """항목의 row 번째 점검(모든 점검의 순번)이 쓰는 정규식 전부."""
    params, found = ITEMS[iid]["checks"][row]["params"], []
    for key in ("patterns", "usage_patterns", "review_patterns"):
        for p in params.get(key) or []:
            p = p if isinstance(p, dict) else {"regex": p}
            flags = re.IGNORECASE if "i" in (p.get("flags") or "") else 0
            safe = p.get("safe") or []
            texts = [p["regex"], *([safe] if isinstance(safe, str) else safe), *([p["requires"]] if p.get("requires") else [])]
            found += [re.compile(t, flags | re.MULTILINE) for t in texts]
    return found


def scan_seconds(regexes: list[re.Pattern], text: str) -> float:
    """정규식 하나가 text 전체를 찾는 시간 중 가장 긴 것 (두 번 재어 짧은 쪽)."""
    def once(rx: re.Pattern) -> float:
        start = time.perf_counter()
        for _ in rx.finditer(text):
            pass
        return time.perf_counter() - start
    return max(min(once(rx), once(rx)) for rx in regexes)


HOSTILE = [
    ("AUTH-01", 1, "registerReceiver(", " "), ("AUTH-01", 1, "", "localBroadcast"), ("AUTH-02", 0, "", "putString("), ("AUTH-03", 0, "", "WKWebViewa"),
    ("AUTH-04", 0, "compare_PassCodeCODE", " "), ("AUTH-07", 0, "compare_PassCodeCODE", " "),
    ("PLATFORM-01", 1, "", "loadUrl("), ("PLATFORM-03", 1, "ClipboardManager)", "\t"), ("PLATFORM-03", 1, "ClipboardManager", " "),
    ("PLATFORM-05", 1, "", "_localBroadcast"), ("PLATFORM-06", 1, "Intent", " "), ("PLATFORM-06", 1, "Intent().apply {\n flags =", " "), ("PLATFORM-07", 0, "a=new\tIntent( )", "\n"),
    ("PLATFORM-09", 0, "", "\n"), ("PLATFORM-10", 0, "", "\n"), ("PLATFORM-10", 0, "", "WebView"),
    ("PLATFORM-13", 2, "window\t\t)", " "), ("PLATFORM-14", 2, "", "Mask"),
    ("RESILIENCE-02", 2, "", "canOpenURL("), ("RESILIENCE-04", 1, "", '"i386"'), ("RESILIENCE-07", 0, "", "sourceDir"), ("RESILIENCE-07", 0, "", "equals("),
    ("RESILIENCE-09", 0, "", "CRC32"), ("RESILIENCE-10", 0, "", "dladdr("), ("RESILIENCE-10", 0, "", "rebind_symbolsa"),
    ("RESILIENCE-11", 1, "-keepattributes  ", " "), ("RESILIENCE-11", 2, "", "Cipher"), ("RESILIENCE-11", 2, "", "a"), ("RESILIENCE-12", 0, "", "asset"), ("RESILIENCE-13", 0, "", "qa.."), ("RESILIENCE-13", 2, "", "qa."),
    ("RESILIENCE-14", 0, "sealaa(", " "),
    ("PRIVACY-02", 2, "", "NS"), ("PRIVACY-04", 0, "ev00()", " "), ("PRIVACY-04", 0, "musbZa00", "\n"), ("PRIVACY-07", 0, "", "tracking_"),
    ("PRIVACY-08", 0, "개인(  신용", " "), ("PRIVACY-08", 0, "", "http://?"), ("PRIVACY-09", 0, "musbZa00()", "\t"),
    ("PRIVACY-11", 0, "includeInApk\t", "\n"), ("PRIVACY-11", 0, "reproducibleFileOrder", " "),
]


@pytest.mark.parametrize("iid, row, prefix, unit", HOSTILE, ids=[f"{c[0]}-{n}" for n, c in enumerate(HOSTILE)])
def test_patterns_stay_fast_on_hostile_lines(iid, row, prefix, unit):
    """같은 조각이 96 KB 이어져도 정규식 하나가 2초 안에 끝난다 (고치기 전 형태는 길이의 제곱 이상으로 늘어 수 초에서 수 분)."""
    text = prefix + unit * (96 * 1024 // len(unit))
    assert scan_seconds(row_regexes(iid, row), text) < 2


@pytest.mark.parametrize("call", ["getBoolean (", "getFloat(", "getString(", "getInt(prefs,"])
def test_resilience09_stored_value_pattern_is_not_exponential(call):
    """저장값 읽기 정규식은 공백 1 KB 에 수십 초가 걸렸다. 같은 길이가 1초 안에 끝난다."""
    assert scan_seconds(row_regexes("RESILIENCE-09", 0), call + " " * 1024) < 1


@pytest.mark.parametrize("iid, row, text", [("AUTH-07", 0, "OTP =" + "\n?=" * 25), ("PLATFORM-13", 2, "x =" + "or." * 40)], ids=["otp-lines", "or-chain"])
def test_short_text_does_not_take_exponential_time(iid, row, text):
    """100자 안팎의 조각에 수 초가 걸리고 한 조각 늘 때마다 약 두 배가 되던 정규식이 1초 안에 끝난다."""
    assert scan_seconds(row_regexes(iid, row), text) < 1


@pytest.mark.parametrize("iid, text, desc", [
    ("AUTH-07", "String otp = fmt(\n    base\n    + new Random().nextInt(9));", "단말에서 난수로 만든 OTP 값"),
    ("AUTH-07", "val otp =\n    Random.nextInt(9)", "단말에서 난수로 만든 OTP 값"),
    ("PLATFORM-13", "a.b = a.b or FLAG_SECURE;", "WindowManager FLAG_SECURE 설정 호출"),
    ("PLATFORM-13", "a.b = a.b | c.d|LayoutParams.FLAG_SECURE;", "WindowManager FLAG_SECURE 설정 호출"),
], ids=["otp-operator-line", "otp-after-equals", "or", "bars"])
def test_exponential_patterns_still_find_the_same_code(tmp_path, iid, text, desc):
    """지수 시간을 없앤 두 정규식은 줄이 나뉜 난수 OTP 와 플래그 결합식을 그대로 찾는다."""
    r = grep_item(tmp_path, iid, j(text))
    assert evidence(r, desc), (r.summary, r.evidence)


@pytest.mark.parametrize("iid, row", [("PRIVACY-04", 0), ("PRIVACY-09", 0), ("PLATFORM-10", 0), ("RESILIENCE-11", 1), ("AUTH-02", 0)])
def test_rows_finish_on_runs_of_blank_text(tmp_path, iid, row):
    """공백·줄바꿈이 100,000자 이어지는 소스도 행 전체가 10초 안에 끝난다."""
    row = [n for n, c in enumerate(ITEMS[iid]["checks"]) if c["name"] == "source.grep"].index(row)
    gap = " " * 100000 + "\n" + "\n" * 100000
    files = j("  String password" + gap + "  byte[] key =" + gap + "  x.deviceId" + gap + "  WebView" + gap)
    start = time.perf_counter()
    grep_item(tmp_path, iid, files, row=row)
    assert time.perf_counter() - start < 10


SAME = [
    # 다시 쓴 정규식이 계속 찾아야 하는 형태와 계속 찾지 않아야 하는 형태
    ("RESILIENCE-09", "저장값 읽기", j('  boolean p(SharedPreferences s) { return s.getBoolean("is_premium", false); }'), True),
    ("RESILIENCE-09", "저장값 읽기", j('  boolean p(SharedPreferences s) { return s.getBoolean( "is_premium" , false); }'), True),
    ("RESILIENCE-09", "저장값 읽기", j('  boolean p(SharedPreferences s) { return s.getBoolean("dark_mode", false); }'), False),
    ("RESILIENCE-09", "체크섬 검증", j("  boolean ok(byte[] b) { CRC32 c = new CRC32(); c.update(b); return c.getValue() == EXPECTED_CHECKSUM; }"), True),
    ("PLATFORM-01", "딥링크 데이터의 WebView 로드", j("  void f() { web.loadUrl(link.getQueryParameter("u")); }"), True),
    ("PLATFORM-01", "딥링크 데이터의 WebView 로드", j('  void f() { web.loadUrl("https://shop.example/"); }'), False),
    ("PRIVACY-04", "식별자", j("  String f(TelephonyManager t) { return t.getImei(); }"), True),
    ("PRIVACY-04", "getDeviceId() 호출·정의", j("  int f(MotionEvent event) { return event.getDeviceId(); }"), False),
    ("PRIVACY-09", "기기 식별자 수집 API", j("  String f(TelephonyManager t) { return t.getDeviceId(); }"), True),
    ("PRIVACY-09", "기기 식별자 수집 API", j("  int f(MotionEvent event) { return event.getDeviceId(); }"), False),
]


@pytest.mark.parametrize("iid, desc, files, found", SAME)
def test_rewritten_patterns_keep_their_matches(tmp_path, iid, desc, files, found):
    """속도를 고친 정규식이 찾던 코드를 계속 찾고, 찾지 않던 코드는 계속 찾지 않는다."""
    row = 1 if iid == "PLATFORM-01" else 0
    grep_rows = [n for n, c in enumerate(ITEMS[iid]["checks"]) if c["name"] == "source.grep"]
    r = grep_item(tmp_path, iid, files, row=grep_rows.index(row))
    assert bool(evidence(r, desc)) is found, (r.summary, r.evidence)


@pytest.mark.parametrize("name, found", [("AcmeCipherManager", True), ("CipherSecretStoreHelper", True), ("_TtC4Acme20JailbreakDetector", True), ("CipherSuite", False), ("Cipher Manager", False)])
def test_resilience11_binary_class_names_keep_their_matches(tmp_path, name, found):
    """실행 파일의 보안 관련 클래스 이름을 찾는 정규식은 속도를 고친 뒤에도 같은 이름을 찾는다."""
    r = binstr(tmp_path, "07_resilience.yaml", "RESILIENCE-11", [name])
    assert bool(evidence(r, "보안 관련 클래스명 평문 노출")) is found and (r.status == "review") is found, (r.summary, r.evidence)


@pytest.mark.parametrize("text, found", [("https://qa.acme.example.com/v1", True), ("dev-api.acme.co.kr", True), ("qa.dev.acme.io", True), ("localhost:8080", True), ("qa.png", False), ("api.acme.example.com", False)])
def test_resilience13_binary_test_hosts_keep_their_matches(tmp_path, text, found):
    """실행 파일의 테스트·개발 서버 주소 정규식은 속도를 고친 뒤에도 같은 주소를 찾는다."""
    r = binstr(tmp_path, "07_resilience.yaml", "RESILIENCE-13", [text])
    assert bool(evidence(r, "테스트·개발 서버 주소 잔존")) is found, (r.summary, r.evidence)


# --- JS·TS 의 블록 주석 --------------------------------------------------------------------------

LEAK = 'console.log("password=" + password);'
APP_JS = "resources/assets/www/js/app.js"

COMMENTED = [
    ("block", f"/*\n  {LEAK}\n*/\nvar a = 1;\n"), ("star-lines", f"/**\n * {LEAK}\n */\nvar a = 1;\n"), ("indented", f"function f() {{\n  /* {LEAK} */\n}}\n"),
    ("two-blocks", f"/* a */\nvar a = 1;\n/*\n{LEAK}\n*/\n"), ("line", f"// {LEAK}\nvar a = 1;\n"), ("crlf", f"/*\r\n  {LEAK}\r\n*/\r\nvar a = 1;\r\n"),
    ("after-template", f"var t = `a`;\n/*\n{LEAK}\n*/\n"),
]


@pytest.mark.parametrize("text", [c[1] for c in COMMENTED], ids=[c[0] for c in COMMENTED])
def test_commented_out_js_block_is_review(tmp_path, text):
    """줄 처음에서 시작하는 블록 주석 안의 코드는 실행되지 않으므로 취약이 아니라 확인필요이고, 일치는 증적에 남는다."""
    r = grep_item(tmp_path, "STORAGE-07", {APP_JS: text})
    assert r.status == "review" and evidence(r, "주석"), (r.summary, r.evidence)
    assert any("console.log" in line for line in r.evidence), r.evidence


REAL_JS = [
    ("after-block", f"/* setup */\n{LEAK}\n"), ("same-line", f"/*! lib v1 */{LEAK}\n"), ("between-blocks", f"/* a */\n{LEAK}\n/* b */\n"),
    ("bundle", f'/*! lib v1 */var g="/*",r=/[/*]/;{LEAK}var h="*/";\n'),
    ("regex-literal", f"var r = /[/*]/;\n{LEAK}\nvar s = /[*/]/;\n"), ("regex-star", f"var r = /a/*2;\n{LEAK}\nvar s = 1 /* x */;\n"),
    ("string", f"var g = '/*';\n{LEAK}\nvar h = '*/';\n"), ("glob-list", f"var g = ['src/**/*.js',\n'/*'];\n{LEAK}\nvar h = '*/';\n"),
    ("continued-string", f"var g = '\\\n/*';\n{LEAK}\nvar h = '*/';\n"), ("template", f"var g = `\n/*`;\n{LEAK}\nvar h = `*/`;\n"),
    ("template-value", f"var g = `\n/* ${{{LEAK[:-1]}}} */`;\n"), ("unclosed", f"/* a\n{LEAK}\n"), ("empty", f"/*/\n{LEAK}\n"),
    ("jsx", f"var v = <b>\n/* </b>;\n{LEAK}\nvar h = '*/';\n"),
    ("jsx-text", f"var v = <b>\n  a\n  /* {{{LEAK[:-1]}}} */\n</b>;\n"), ("jsx-after-value", f"var v = (\n<>\n  {{a}}\n  /* {{{LEAK[:-1]}}} */\n</>);\n"),
]


@pytest.mark.parametrize("text", [c[1] for c in REAL_JS], ids=[c[0] for c in REAL_JS])
def test_js_code_next_to_a_comment_mark_stays_fail(tmp_path, text):
    """정규식·문자열·템플릿 문자열의 /* 나 한 줄 번들의 머리 주석이 실행되는 코드를 가리지 않는다. 주석인지 확실하지 않은 블록의 일치도 취약으로 남는다."""
    r = grep_item(tmp_path, "STORAGE-07", {APP_JS: text})
    assert r.status == "fail" and any("console.log" in line for line in r.evidence), (r.summary, r.evidence)


def test_js_comment_blanking_keeps_positions_and_is_linear():
    """지운 글자 수와 줄 번호가 원본과 같고, 닫히지 않은 블록이나 짧은 블록이 많아도 시간이 길이에 비례한다."""
    text = "var a = 1;\n/* one\n two */ var b = 2;\n// three\n"
    blanked = sg._blank_script_rows(text)
    assert len(blanked) == len(text) and blanked.count("\n") == text.count("\n")
    assert blanked.split() == ["var", "a", "=", "1;", "var", "b", "=", "2;"]
    for hostile in ("/*\n" * 300000, "/**/\n" * 200000, "`\n" + "/* ` */\n" * 100000, "/*" + " " * 900000):
        start = time.perf_counter()
        sg._blank_script_rows(hostile)
        assert time.perf_counter() - start < 3


# --- 차량 런처와 홈 화면 --------------------------------------------------------------------------

@pytest.mark.parametrize("category", ["CAR_LAUNCHER", "HOME"])
def test_screens_opened_by_the_car_launcher_or_home_are_launchers(tmp_path, category):
    """차량 런처가 여는 화면과 홈 화면은 다른 앱이 여는 화면이므로 권한으로 막을 수 없어 보호 없는 컴포넌트로 세지 않는다."""
    r = exported(tmp_path, tv(category=category))
    assert r.status == "pass", (r.summary, r.evidence)


@pytest.mark.parametrize("components", [
    tv(category="SECONDARY_HOME"), tv(category="DESK_DOCK"), tv(category="CAR_DOCK"), tv(category="CAR_MODE"),
    tv(category="HOME").replace("action.MAIN", "action.VIEW"), tv(category="CAR_LAUNCHER").replace("action.MAIN", "action.VIEW"),
    tv(category="HOME").replace("<activity", "<service").replace("</activity", "</service"),
    tv(".Home", category="HOME") + '<activity android:name=".Open" android:exported="true"/>',
], ids=["secondary-home", "desk-dock", "car-dock", "car-mode", "home-view", "car-view", "home-service", "home-and-open"])
def test_other_exported_components_stay_unprotected(tmp_path, components):
    """시스템이 여는 도크·보조 화면, MAIN 이 아닌 동작, 서비스, 홈 화면 옆의 다른 화면은 계속 취약이다."""
    r = exported(tmp_path, components)
    assert r.status == "fail", (r.summary, r.evidence)
    assert "보호 없는 exported 컴포넌트 1개" in r.summary, r.summary


@pytest.mark.parametrize("iid", ["AUTH-01", "PLATFORM-05"])
def test_exported_attribute_evidence_names_home_screens_as_launchers(tmp_path, iid):
    """코드 행도 홈·차량 런처 화면의 exported=true 를 권한 확인 대상이 아닌 런처 화면으로 적는다. 다른 화면의 표시는 그대로다."""
    def shown(sub: str, category: str):
        return grep_item(tmp_path / sub, iid, {"resources/AndroidManifest.xml": manifest(components=".Feature0", body="\n" + tv(".Feature1", category=category) + "\n")})
    for category in ("HOME", "CAR_LAUNCHER"):
        r = shown(category, category)
        assert r.status == "review" and evidence(r, "런처 화면") and not evidence(r, "exported=true 명시 컴포넌트"), (r.summary, r.evidence)
    r = shown("other", "DESK_DOCK")
    assert r.status == "review" and evidence(r, "exported=true 명시 컴포넌트"), (r.summary, r.evidence)


@pytest.mark.parametrize("iid", ["AUTH-01", "PLATFORM-05"])
@pytest.mark.parametrize("filters", [
    '<intent-filter><action android:name="com.example.fake.PAY"/><category android:name="android.intent.category.HOME"/></intent-filter>',
    '<intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>'
    '<intent-filter><action android:name="com.example.fake.PAY"/><category android:name="android.intent.category.CAR_LAUNCHER"/></intent-filter>',
], ids=["no-main", "main-in-another-filter"])
def test_home_category_without_main_is_not_named_a_launcher(tmp_path, iid, filters):
    """HOME·CAR_LAUNCHER 는 같은 intent-filter 에 MAIN 이 있을 때만 런처 화면이다. 코드 행의 이름표와 매니페스트 행의 취약 판정이 어긋나지 않는다."""
    body = f'<activity android:name=".Feature1" android:exported="true">{filters}</activity>'
    r = grep_item(tmp_path / "row", iid, {"resources/AndroidManifest.xml": manifest(components=".Feature0", body="\n" + body + "\n")})
    assert r.status == "review" and evidence(r, "exported=true 명시 컴포넌트") and not evidence(r, "런처 화면"), (r.summary, r.evidence)
    assert exported(tmp_path, body).status == "fail"


# --- PLATFORM-16 -------------------------------------------------------------------------------

NOT_LIMITED = "접근성 서비스 제한을 적용하지 않는 값"


def layout(value: str) -> dict[str, str]:
    return {"resources/res/layout/a.xml": '<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">'
            f'<TextView android:accessibilityDataSensitive="{value}"/></LinearLayout>'}


def style(value: str) -> dict[str, str]:
    return {"resources/res/values/styles.xml": f'<resources>\n<style name="Pin"><item name="android:accessibilityDataSensitive">{value}</item></style>\n</resources>'}


OFF = [
    ("style-no", style("no")), ("style-number", style("2")),
    ("xml-jadx", layout("accessibilityDataSensitiveNo")), ("xml-no", layout("no")), ("xml-number", layout("2")), ("xml-auto", layout("auto")), ("xml-auto-number", layout("0")),
    ("constant", j("  void f(View v) { v.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_NO); }")),
    ("number", j("  void f(View v) { v.setAccessibilityDataSensitive(2); }")),
    ("compat", j("  void f(View v) { ViewCompat.setAccessibilityDataSensitive(v, 2); }")),
]


@pytest.mark.parametrize("files", [c[1] for c in OFF], ids=[c[0] for c in OFF])
def test_platform16_values_that_turn_the_limit_off_are_not_protection(tmp_path, files):
    """accessibilityDataSensitive 의 no·auto 는 제한을 켜지 않으므로 보호 흔적이 아니라 확인할 값으로 적는다."""
    r = grep_item(tmp_path, "PLATFORM-16", files)
    assert r.status == "review" and evidence(r, NOT_LIMITED) and not evidence(r, "accessibilityDataSensitive 적용"), (r.summary, r.evidence)


@pytest.mark.parametrize("files", [
    layout("yes"), layout("accessibilityDataSensitiveYes"), layout("1"), style("yes"), j("  void f(View v) { v.setAccessibilityDataSensitive(1); }"),
    j("  void f(View v) { v.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES); }"),
    j("  void f(View v, int n) { v.setAccessibilityDataSensitive(2); v.setAccessibilityDataSensitive(1); }"),
])
def test_platform16_enabled_limit_stays_a_trace(tmp_path, files):
    """제한을 켜는 값은 계속 구현 흔적이다 (보조 근거)."""
    r = grep_item(tmp_path, "PLATFORM-16", files)
    assert is_trace("PLATFORM-16", r) and evidence(r, "accessibilityDataSensitive 적용"), (r.summary, r.evidence)


# --- RESILIENCE-01, RESILIENCE-09 --------------------------------------------------------------

def shell(call: str) -> dict[str, str]:
    return j(f"  void f(String cmd) throws Exception {{ Runtime.getRuntime().exec({call}); }}")


@pytest.mark.parametrize("call", ['"su -c reboot"', 'new String[]{"su", "-c", "reboot"}', '"su -c " + cmd', '"su 0 setprop a.b 1"'])
def test_resilience01_running_a_command_as_root_is_not_detection(tmp_path, call):
    """su 로 다른 명령을 실행하는 코드는 루트 권한을 쓰는 것이므로 탐지 흔적이 아니라 확인할 호출로 적는다."""
    r = grep_item(tmp_path, "RESILIENCE-01", shell(call))
    assert r.status == "review" and evidence(r, "루트 권한 사용, 탐지 근거 아님") and not evidence(r, "su 실행·조회 시도 검사"), (r.summary, r.evidence)


@pytest.mark.parametrize("call", ['"su"', '"which su"', 'new String[]{"/system/xbin/which", "su"}', '"su -c id"', 'new String[]{"su", "-c", "id"}', 'new String[]{"su", "ls /data/"}', '"su --version"'])
def test_resilience01_su_probes_stay_a_trace(tmp_path, call):
    """su 가 있는지·되는지 알아보는 호출은 계속 탐지 흔적이다."""
    r = grep_item(tmp_path, "RESILIENCE-01", shell(call))
    assert is_trace("RESILIENCE-01", r) and evidence(r, "su 실행·조회 시도 검사"), (r.summary, r.evidence)


@pytest.mark.parametrize("name", ["PBKDF2WithHmacSHA1", "PBKDF2WithHmacSHA256", "PBEWithHmacSHA256AndAES_128"])
def test_resilience09_key_derivation_is_not_an_integrity_check(tmp_path, name):
    """비밀번호에서 키를 만드는 알고리즘 이름 안의 HMAC 은 저장값·리소스의 무결성 검증이 아니다."""
    r = grep_item(tmp_path, "RESILIENCE-09", j(f'  Object f() throws Exception {{ return SecretKeyFactory.getInstance("{name}"); }}'))
    assert r.status == "review" and not evidence(r, "무결성 검증 API"), (r.summary, r.evidence)


@pytest.mark.parametrize("code", [
    '  Object f() throws Exception { return Mac.getInstance("HmacSHA256"); }',
    '  Object f() throws Exception { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); return Mac.getInstance("HmacSHA256"); }',
    '  static final String ALG = "HmacSHA512";',
])
def test_resilience09_hmac_stays_a_trace(tmp_path, code):
    """HMAC 계산은 키 유도와 함께 있어도 계속 무결성 검증 흔적이다."""
    r = grep_item(tmp_path, "RESILIENCE-09", j(code))
    assert is_trace("RESILIENCE-09", r) and evidence(r, "무결성 검증 API"), (r.summary, r.evidence)


def test_resilience09_stored_value_next_to_key_derivation_is_listed(tmp_path):
    """같은 파일의 키 유도는 저장값을 검증한다는 근거가 아니므로 보안 관련 저장값 읽기가 확인할 호출로 남는다."""
    read = '  boolean p(SharedPreferences s) { return s.getBoolean("is_premium", false); }\n'
    derived = grep_item(tmp_path / "a", "RESILIENCE-09", j(read + '  Object f() throws Exception { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); }'))
    assert derived.status == "review" and evidence(derived, "저장값 읽기"), (derived.summary, derived.evidence)


# --- AUTH-01, AUTH-05 --------------------------------------------------------------------------

PLAIN, LOCAL = "수신 권한 지정 없는 브로드캐스트 전송", "앱 안에만 전달되면 수신 권한 대상 아님"

LOCAL_SENDS = [
    ("chain", j("  void f(Intent i) { LocalBroadcastManager.getInstance(this).sendBroadcast(i); }")), ("field", j("  void f(Intent i) { this.localBroadcastManager.sendBroadcast(i); }")),
    ("short-name", j("  void f(LocalBroadcastManager lbm, Intent i) { lbm.sendBroadcast(i); }")),
    ("next-line", j("  void f(Intent i) {\n    LocalBroadcastManager.getInstance(this)\n        .sendBroadcast(i);\n  }")),
    ("kotlin", k("class A { fun f(i: Intent) { LocalBroadcastManager.getInstance(c).sendBroadcast(i) } }")),
]


@pytest.mark.parametrize("files", [c[1] for c in LOCAL_SENDS], ids=[c[0] for c in LOCAL_SENDS])
def test_auth01_local_broadcast_has_its_own_label(tmp_path, files):
    """LocalBroadcastManager 의 전송은 수신 권한이 없는 전송으로 적지 않는다. 확인필요 상태는 그대로여서 양호가 되지 않는다."""
    r = grep_item(tmp_path, "AUTH-01", files)
    assert r.status == "review" and evidence(r, LOCAL) and not evidence(r, PLAIN), (r.summary, r.evidence)


@pytest.mark.parametrize("files", [
    j("  void f(Intent i) { sendBroadcast(i); }"), j("  void f(Context c, Intent i) { c.sendOrderedBroadcast(i); }"), j("  void f(Intent i) { getContext().sendBroadcast(i); }"),
    j("  void f(Context c, Intent i) { LocalBroadcastManager.getInstance(c).sendBroadcast(i); c.sendBroadcast(i); }"),
    k("class A { fun f(c: Context, i: Intent) { c.sendBroadcast(i) } }"),
])
def test_auth01_plain_broadcast_keeps_its_label(tmp_path, files):
    """다른 앱에 나가는 전송은 같은 줄에 LocalBroadcastManager 가 있어도 계속 수신 권한 없는 전송으로 적는다."""
    r = grep_item(tmp_path, "AUTH-01", files)
    assert r.status == "review" and evidence(r, PLAIN), (r.summary, r.evidence)


def test_auth05_key_parameter_alone_is_not_proof(tmp_path):
    """setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG) 의 관측은 보조 근거여서 소스 행과 합쳐도 항목이 양호가 되지 않는다."""
    key = hev("biometric_android", "KeyGenParameterSpec.setUserAuthenticationParameters", ["biometric"], ["AUTH-04", "AUTH-05", "CRYPTO-12"],
              ["key", "timeout=0", "type=BIOMETRIC_STRONG"])
    seen = observe_item("AUTH-05", "android", key)
    assert seen.status == "pass" and not is_proven(seen), (seen.summary, seen.data)
    assert item_status(seen) is Status.REVIEW
    code = "  void f(KeyGenParameterSpec.Builder b) { b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG); }"
    source = grep_item(tmp_path / "row", "AUTH-05", j(code))
    assert is_trace("AUTH-05", source), (source.status, source.summary)          # 미발견은 보조 근거
    state = run_item([spec_of("AUTH-05", "source.grep")], source=write_app(tmp_path / "engine", code))
    assert state["status"] == "review", state


def test_auth05_device_credential_key_stays_review(tmp_path):
    """기기 자격증명을 허용하는 키는 생체 전용 키가 함께 관측되어도 확인필요다."""
    def key(tags, kind):
        return hev("biometric_android", "KeyGenParameterSpec.setUserAuthenticationParameters", ["biometric", *tags], ["AUTH-05"], ["key", "timeout=0", kind])
    assert observe_item("AUTH-05", "android", key([], "type=BIOMETRIC_STRONG"), key(["device-credential"], "type=DEVICE_CREDENTIAL")).status == "review"


# --- iOS 실행 파일의 PEM 머리글 --------------------------------------------------------------------

HEADER, END, BODY = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC1"
KEY_FOUND, HEADER_FOUND = "PEM 개인키 블록", "본문 없는 PEM 개인키 머리글"


def pem(tmp_path, *strings: str):
    return binstr(tmp_path, "01_storage.yaml", "STORAGE-06", list(strings))


@pytest.mark.parametrize("strings", [
    (HEADER, END), (HEADER,), (HEADER, "applicationDidFinishLaunching"), ("-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----"), (HEADER + "\\n", END),
], ids=["markers", "alone", "before-a-name", "two-kinds", "escaped"])
def test_pem_header_without_a_body_is_review(tmp_path, strings):
    """PEM 을 해석하는 코드의 머리글 상수는 키가 아니므로 취약이 아니고, 본문을 나누어 넣은 키일 수도 있으므로 양호도 아니다."""
    r = pem(tmp_path, *strings)
    assert r.status == "review" and evidence(r, HEADER_FOUND) and not evidence(r, KEY_FOUND), (r.summary, r.evidence)
    assert "본문을 나누어 넣은 키인지 확인" in r.summary, r.summary


@pytest.mark.parametrize("strings", [
    (HEADER + "\n" + BODY,), (HEADER + "\\n" + BODY,), (HEADER, "x-label", HEADER + "\n" + BODY), (HEADER, END, HEADER + "\n" + BODY + "\n" + END),
    ("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED",), ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA",),
    ("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIAbCdEfGhIjKlMnOpQrStUvWxYz0123456789abc",), (HEADER + "\nMC4CAQAwBQYDK2VwBCIEIAbCdEfGhIjKlMnOpQrStUvWxYz01",),
    (HEADER + "\\\\n" + BODY,), (HEADER + "\\u000a" + BODY,), (HEADER + "%0A" + BODY,), (HEADER + "&#10;" + BODY,),
], ids=["lines", "escaped", "after-a-constant", "after-both-markers", "encrypted", "openssh", "ec", "ed25519", "escaped-twice", "unicode-escape", "url-escape", "xml-escape"])
def test_pem_key_with_a_body_stays_fail(tmp_path, strings):
    """본문이 이어지는 개인키는 같은 머리글 상수가 앞에 있어도 계속 취약이다."""
    r = pem(tmp_path, *strings)
    assert r.status == "fail" and evidence(r, KEY_FOUND), (r.summary, r.evidence)


def test_pem_header_next_to_another_secret_keeps_the_fail(tmp_path):
    """다른 자격증명이 있으면 취약이 유지되고 머리글은 증적과 요약에 더해진다. 아무것도 없으면 상태가 바뀌지 않는다."""
    r = pem(tmp_path, HEADER, "AKIA" + "ABCDEFGH12345678")
    assert r.status == "fail" and evidence(r, "AWS Access Key ID") and evidence(r, HEADER_FOUND) and HEADER_FOUND in r.summary, (r.summary, r.evidence)
    clean = pem(tmp_path, "applicationDidFinishLaunching")
    assert clean.status == "pass" and "review_hits" not in clean.data, (clean.summary, clean.data)


def test_binary_review_patterns_in_every_mode(tmp_path):
    """review_patterns 는 미발견과 구현 흔적을 확인필요로 바꾸고, 취약·확인필요의 상태는 바꾸지 않는다. 잘못된 정규식은 오류로 알린다."""
    app = tmp_path / "Acme.app"
    app.mkdir()
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.acme.app", "CFBundleExecutable": "Acme"}))
    (app / "Acme").write_bytes(mk.build_macho(["alphaName", "betaName"], ["_main"], pie=True, canary=True, arc=True, dylibs=mk.DEFAULT_DYLIBS))

    def status(mode: str, name: str, ask: str):
        return run("ios.binary_strings", Target(platform="ios", package="com.acme.app", app_dir=str(app)),
                   {"mode": mode, "patterns": [{"regex": name, "desc": "이름"}], "review_patterns": [{"regex": ask, "desc": "확인 문자열"}],
                    "review_summary": "확인할 이름 발견 → 값인지 확인"})
    for mode, name, ask, expected in (
            ("match_is_fail", "alphaName", "betaName", "fail"), ("match_is_review", "alphaName", "betaName", "review"), ("match_is_pass", "alphaName", "betaName", "review"),
            ("match_is_fail", "gammaName", "betaName", "review"), ("match_is_pass", "gammaName", "betaName", "review"), ("match_is_pass", "alphaName", "gammaName", "pass"),
            ("match_is_fail", "alphaName", "(", "error")):
        r = status(mode, name, ask)
        assert r.status == expected, (mode, name, ask, r.status, r.summary)
        assert expected == "error" or "→" in r.summary and bool(evidence(r, "확인 문자열")) is (ask == "betaName"), (r.summary, r.evidence)


def test_validator_accepts_binary_review_patterns_without_source_fields():
    """검증기는 ios.binary_strings 의 review_patterns 를 받되, 소스 전용 필드(safe·requires)는 거부한다."""
    def errors(pattern: dict) -> list[str]:
        params = {"mode": "match_is_fail", "support_only": True, "patterns": [{"regex": "a", "desc": "이름"}], "review_patterns": [pattern], "review_summary": "이름 발견 → 값인지 확인",
                  "fail_summary": "값 발견 → 노출", "pass_summary": "값 없음 → 확인"}
        return errors_for(platform=["ios"], checks=[{"name": "ios.binary_strings", "params": params}])
    assert errors({"regex": "b", "desc": "이름"}) == []
    assert errors({"regex": "b", "desc": "이름", "safe": "c"}) and errors({"regex": "(", "desc": "이름"})
