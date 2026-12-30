"""AUTH 항목·노출 컴포넌트 규칙의 검토에서 확인한 오류 회귀.

넓게 쓴 제외식이 지운 실제 발견(rest/otp 엔드포인트, Keystore 클래스와 JS 번들의 PIN 비교, keychain 인자를 받는 검증 함수),
축소된 JS 상수와 결과 코드·고정 표시를 PIN 비교로 센 줄, 요청 번호를 OTP 로 센 줄, 양수 유효 시간이 허용하는 기기 자격증명(AUTH-05),
런처를 보호 대상처럼 적은 PLATFORM-05, android:permission 보다 우선하는 provider 의 읽기·쓰기 권한을 다룬다. 이름과 값은 모두 지어낸 것이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import time

import pytest

from tests.test_api_families import ITEMS, grep_item, j
from tests.test_gap_auth import LAUNCHER, PIN_COMPARE, PIN_FUNCTION, PIN_STORED, exported, found_in, many, missed, params_of, receiver
from tests.test_unproven_static import APP, PKG, android, item_status, manifest, run, write_tree
from xraygun.checks import android_manifest as am
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target

ENDPOINT = "추가 인증 API 엔드포인트 경로"
BOTH = pytest.mark.parametrize("iid", ["AUTH-04", "AUTH-07"])                 # 두 항목이 같은 PIN 정규식을 쓴다


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def scripts(lines: list[str]) -> dict[str, str]:
    """축소된 웹 스크립트 (파일마다 한 줄)."""
    return {f"assets/www/Case{i}.js": line + "\n" for i, line in enumerate(lines)}


# --- AUTH-07: 추가 인증 엔드포인트 ----------------------------------------------------------------------

@pytest.mark.parametrize("path", ["rest/otp/verify", "reset-password/otp", "restapi/v1/otp/send", "resources/v1/mfa", "rawdata/v1/otp"])
def test_endpoint_that_starts_like_a_resource_directory(tmp_path, path):
    """res·raw 로 시작하는 서버 경로는 리소스 디렉터리가 아니다."""
    r = grep_item(tmp_path, "AUTH-07", j(f'  @POST("{path}") Call<A> a();'))
    assert r.status == "review" and any(ENDPOINT in e and path in e for e in r.evidence), r.evidence


def test_resource_files_module_paths_and_descriptors_are_not_endpoints(tmp_path):
    java = ['String a = "res/layout-v22/otp.xml";', 'String a = "drawable-xhdpi/otp.png";', 'String a = "animator/otp_fade.xml";', 'String a = "animations/otp.json";',
            '@Metadata(d2 = {"getState", "()Lcom/example/fake/otp/OtpState;", "(ILcom/example/fake/otp/A;)V"}) void a() { }']
    r = grep_item(tmp_path / "java", "AUTH-07", many(java))
    assert not found_in(r, ENDPOINT), r.evidence
    r = grep_item(tmp_path / "js", "AUTH-07", scripts(['import x from "./components/otp";', 'import{a}from"../otp/a";', 'const x=require("./otp/index");', 'import("./otp/lazy");', 'post("../otp/send.do")']))
    assert found_in(r, ENDPOINT) == {4}, r.evidence                     # 상대 경로로 부르는 서버 주소는 남는다


# --- AUTH-04·07: 앱 자체 PIN 검증 -----------------------------------------------------------------------

@BOTH
def test_keystore_class_that_compares_a_pin_is_named(tmp_path, iid):
    """getPublicKey() 는 Keystore 를 쓰는 잠금 클래스에도 있다. 인증서를 다루는 표식이 함께 있을 때만 인증서 피닝으로 본다."""
    lock = '  PublicKey k() { return this.ks.getCertificate("app").getPublicKey(); }\n  boolean a(String s) { return s.equals(this.savedPin); }'
    assert any(PIN_COMPARE in e for e in grep_item(tmp_path / "lock", iid, j(lock)).evidence)
    tls = "  void a(X509Certificate c, String pin) { if (!pin.equals(sha(c.getPublicKey().getEncoded()))) { fail(); } }"
    assert "review_hits" not in grep_item(tmp_path / "tls", iid, j(tls)).data


@BOTH
def test_bundle_with_a_map_module_still_shows_the_pin_comparison(tmp_path, iid):
    """JS 번들은 모든 모듈이 한 파일이다. 지도 모듈의 이름이 다른 모듈의 PIN 비교를 가리지 않는다."""
    bundle = "var a=maps.LatLng;" + "function f(e){return e*2};" * 9000 + "if(t.enteredPin===n.storedPin){u()}\n"
    r = grep_item(tmp_path / "bundle", iid, {"assets/index.android.bundle.js": bundle})
    assert any(PIN_COMPARE in e and "storedPin" in e for e in r.evidence), r.evidence
    r = grep_item(tmp_path / "map", iid, j("  private GoogleMap map;\n  void a() { if (selectedPin == pin) { b(); } }"))
    assert "review_hits" not in r.data, r.evidence


PIN_FORMS = [
    "boolean verifyPin(String pin, Keychain keychain) { return keychain.a(pin); }", "boolean checkPin(String pin, boolean trustDevice) { return b(pin); }",
    "boolean a(String pin, String h) { return BCrypt.verifyer().verify(pin.toCharArray(), h).verified; }", "boolean a(String s) { return s.equals(Common.PIN); }",
    'boolean a(String s) {\n        String t = this.mmkv.decodeString("app_pin", null);\n        return t.equals(s);\n    }',
]


def test_pin_checks_in_other_common_forms(tmp_path):
    assert not missed(tmp_path / "a", "AUTH-04", PIN_FORMS, "java", PIN_FUNCTION, PIN_COMPARE, PIN_STORED)
    assert not missed(tmp_path / "b", "AUTH-07", PIN_FORMS[2:], "java", PIN_FUNCTION, PIN_COMPARE, PIN_STORED)      # 앞의 둘 중 verifyPin 은 patterns 가 센다
    js = ["const checkPin = async (v) => v === stored;", "x={checkPin:function(t){return a(t)}};", 'const s=await store.getItem("app_pin");if(s===v){ok()}', "if(t.enteredPin===n.storedPin){u()}"]
    r = grep_item(tmp_path / "js", "AUTH-04", scripts(js))
    assert found_in(r, PIN_FUNCTION, PIN_COMPARE, PIN_STORED) == {0, 1, 2, 3}, r.evidence


@BOTH
def test_minified_constants_are_not_a_pin_comparison(tmp_path, iid):
    """축소된 JS 는 undefined·true·false 를 void 0·!0·!1 로 적는다. 값의 유무를 보는 코드이다."""
    r = grep_item(tmp_path, iid, scripts(["t.pin===void 0||a()", "void 0===e.pin&&a()", "e.pin===!0&&a()", "e.pin!==!1&&a()", "!0===e.pin&&a()"]))
    assert not found_in(r), r.evidence


@BOTH
def test_result_codes_and_pinned_flags_are_not_a_pin_comparison(tmp_path, iid):
    """결과 코드 상수와 고정 표시(isPin)의 비교, 인증서 핀 설정값의 비교는 PIN 검증이 아니다."""
    code = ["void a() { if (error == ERROR_WRONG_PIN) { b(); } }", "void a() { if (code == ErrorCode.INVALID_PIN) { b(); } }", "void a() { if (result == RESULT_PIN_OK) { b(); } }",
            "void a() { if (o1.isPin != o2.isPin) { b(); } }", "void a() { if (a.isPin() == b.isPin()) { c(); } }",
            'void a() { String s = config.getString("cert_pin", ""); if (s.equals(t)) { b(); } }']
    r = grep_item(tmp_path, iid, many(code))
    assert not found_in(r), r.evidence


@BOTH
@pytest.mark.parametrize("code", [
    "void a() { checkHasPin(); checkNeedsPasscode(); }", "void a() { if (x == AuthType.PIN) { b(); } }", "void a() { if (lockType == pin) { b(); } }", "void a() { if (i == R.id.btn_pin) { b(); } }",
    'void a() { String s = prefs.getString("pin", null); if (null == s) { b(); } }',
    'void a(X509Certificate c) { String s = prefs.getString("pin", ""); if (s.equals(sha(c.getPublicKey().getEncoded()))) { b(); } }',
], ids=["presence", "enum", "kind", "resource-id", "null-first", "certificate"])
def test_each_exclusion_is_needed(tmp_path, iid, code):
    """제외식 하나만 걸리는 코드. 다른 제외식이 대신 막아 주지 않는다."""
    r = grep_item(tmp_path, iid, many([code]))
    assert not found_in(r), r.evidence


def test_verification_call_is_counted_once(tmp_path):
    """verifyPin( 은 AUTH-07 의 patterns 가 이미 세므로 확인할 코드에 다시 적지 않는다."""
    r = grep_item(tmp_path, "AUTH-07", j("  void a() { verifyPin(typed); }"))
    assert r.status == "review" and sum(r.data["counts"].values()) == 1 and "review_hits" not in r.data, r.summary


# --- AUTH-07: 단말에서 만든 OTP -------------------------------------------------------------------------

def test_request_number_is_not_an_otp_made_on_the_device(tmp_path):
    """발송 요청에 붙이는 UUID 는 OTP 값이 아니다. UUID 를 잘라 만든 OTP 는 여전히 알린다."""
    sent = ["void a() { String otp = this.repo.sendOtp(phone, UUID.randomUUID().toString()); }",
            "private void generateOtp(String phone) {\n        this.api.generateOtp(phone, UUID.randomUUID().toString());\n    }"]
    r = grep_item(tmp_path / "sent", "AUTH-07", many(sent))
    assert not found_in(r), r.evidence
    r = grep_item(tmp_path / "made", "AUTH-07", many(["void a() { String otp = UUID.randomUUID().toString().substring(0, 6); }"]))
    assert found_in(r, "단말에서 난수로 만든 OTP") == {0}, r.evidence


# --- AUTH-05: 키 인증 유효 시간 --------------------------------------------------------------------------

@pytest.mark.parametrize("seconds,text", [("30", "키 인증 유효 시간이 양수"), ("5 * 60", "키 인증 유효 시간이 양수"), ("0", "키 인증 유효 시간 지정"),
                                          ("this.seconds", "키 인증 유효 시간 지정"), ("\n        10", "키 인증 유효 시간 지정")], ids=["literal", "product", "zero", "field", "next-line"])
def test_positive_validity_lets_the_device_credential_unlock_the_key(tmp_path, seconds, text):
    """유효 시간을 정한 키는 잠금 화면 인증으로도 풀린다. 값이 보이지 않으면 묻는다."""
    r = grep_item(tmp_path, "AUTH-05", j(f"  void a() {{ b.setUserAuthenticationValidityDurationSeconds({seconds}); }}"))
    assert r.status == "review" and any(text in e for e in r.evidence), (r.summary, r.evidence)


def test_authentication_for_every_use_is_biometric_only(tmp_path):
    r = grep_item(tmp_path, "AUTH-05", j("  void a() { b.setUserAuthenticationValidityDurationSeconds(-1); }"))
    assert r.status == "pass" and "폴백 설정 흔적 없음" in r.summary, r.summary
    assert "setUserAuthenticationValidityDurationSeconds" in ITEMS["AUTH-05"]["howto"]


# --- PLATFORM-05: 노출된 컴포넌트의 증적 -------------------------------------------------------------------

SERVICE = '<service android:name=".SyncService" android:exported="true"/>'
SHARED = '<provider android:name=".Docs" android:authorities="a" android:exported="false" android:grantUriPermissions="true"/>'


def platform_row(tmp_path: Path, body: str):
    names = ("StartActivity", "SyncService", "Docs")
    code = {f"{APP}/{n}.java": f"package {PKG};\npublic class {n} {{ int v; }}\n" for n in names}
    return grep_item(tmp_path, "PLATFORM-05", {**code, "resources/AndroidManifest.xml": manifest(components=".Feature0", body=f"\n{body}\n")})


def test_platform_row_names_the_component_and_keeps_the_launcher_apart(tmp_path):
    r = platform_row(tmp_path, LAUNCHER + "\n" + SERVICE + "\n" + SHARED)
    shown = [e for e in r.evidence if "exported=true 명시 컴포넌트" in e]
    assert r.status == "review" and len(shown) == 1 and "SyncService" in shown[0], r.evidence
    assert sum("런처 화면" in e and "StartActivity" in e for e in r.evidence) == 1 and sum("URI 권한 위임" in e and "Docs" in e for e in r.evidence) == 1, r.evidence


def test_launcher_only_app_gets_no_proven_pass_from_the_platform_row(tmp_path):
    """런처를 노출 목록에서 빼도 행은 확인필요이고 항목은 양호가 되지 않는다."""
    r = platform_row(tmp_path, LAUNCHER)
    assert r.status == "review" and "런처 화면 존재" in r.summary and "보호 수준" not in r.summary, r.summary
    root = tmp_path / "jadx"
    check = run("manifest.exported", android(root, manifest=str(root / "resources/AndroidManifest.xml")))
    r.data["support_only"] = params_of("PLATFORM-05")["support_only"]
    assert check.status == "pass" and item_status(r, check) is Status.REVIEW


def test_component_rules_of_the_two_items_stay_the_same():
    """AUTH-01 과 PLATFORM-05 는 같은 태그를 센다. 한쪽만 고치면 두 항목이 서로 다른 수를 말한다."""
    first, second = params_of("AUTH-01"), params_of("PLATFORM-05")
    assert first["patterns"][0] == second["patterns"][0] and first["review_patterns"][0] == second["review_patterns"][0]
    assert all("런처 화면 존재" in p["review_summary"] and "Intent 값으로 로그인·인증 절차" in p["review_summary"] for p in (first, second))
    grant = [p["regex"] for p in second["patterns"] if "grantUriPermissions" in p["regex"]]
    assert grant == [first["patterns"][1]["regex"] + r"|<grant-uri-permission\b"]


# --- manifest.exported: 권한의 우선순위와 표 ----------------------------------------------------------------

OWN = '<permission android:name="com.example.fake.SIG" android:protectionLevel="signature"/><permission android:name="com.example.fake.LOW" android:protectionLevel="normal"/>'


def provider(attrs: str) -> str:
    return f'<provider android:name=".Docs" android:authorities="a" android:exported="true" {attrs}/>'


@pytest.mark.parametrize("attrs,key", [
    ('android:permission="com.example.fake.SIG" android:readPermission="com.example.fake.LOW"', "weak"),
    ('android:permission="com.example.fake.SIG" android:writePermission="android.permission.INTERNET"', "weak"),
    ('android:permission="com.example.fake.SIG" android:readPermission=""', "unprotected"),
], ids=["read", "write", "read-cleared"])
def test_read_and_write_permission_of_a_provider_win_over_permission(tmp_path, attrs, key):
    """readPermission·writePermission 은 android:permission 보다 우선한다. signature 권한이 함께 있어도 약한 쪽으로 접근할 수 있다."""
    r = exported(tmp_path, provider(attrs), OWN)
    assert r.status == "fail" and r.data[key] == [".Docs"], (r.summary, r.evidence)


def test_missing_side_of_a_provider_falls_back_to_permission(tmp_path):
    r = exported(tmp_path, provider('android:permission="com.example.fake.SIG" android:readPermission="com.example.fake.SIG"'), OWN)
    assert r.status == "review" and r.data["count"] == 0, r.summary


def test_empty_permission_clears_the_permission_of_the_application(tmp_path):
    xml = manifest(body='<service android:name=".SyncService" android:exported="true" android:permission=""/>', permissions=OWN, app_attrs='android:permission="com.example.fake.SIG"')
    root = write_tree(tmp_path / "m", {"AndroidManifest.xml": xml})
    r = run("manifest.exported", Target(platform="android", package=PKG, manifest=str(root / "AndroidManifest.xml")))
    assert r.status == "fail" and r.data["unprotected"] == [".SyncService"], r.summary


# 공식 문서(android.Manifest.permission, JobService)와 AOSP 의 core/res/AndroidManifest.xml 에서 수준을 확인한 이름
CONFIRMED_SIGNATURE = """BIND_ACCESSIBILITY_SERVICE BIND_AUTOFILL_SERVICE BIND_CALL_REDIRECTION_SERVICE BIND_CARRIER_MESSAGING_SERVICE BIND_CARRIER_SERVICES
BIND_CHOOSER_TARGET_SERVICE BIND_COMPANION_DEVICE_SERVICE BIND_CONDITION_PROVIDER_SERVICE BIND_CONTROLS BIND_CREDENTIAL_PROVIDER_SERVICE BIND_DEVICE_ADMIN
BIND_DREAM_SERVICE BIND_INCALL_SERVICE BIND_INPUT_METHOD BIND_JOB_SERVICE BIND_MIDI_DEVICE_SERVICE BIND_NFC_SERVICE BIND_NOTIFICATION_LISTENER_SERVICE
BIND_PRINT_SERVICE BIND_QUICK_SETTINGS_TILE BIND_REMOTEVIEWS BIND_SCREENING_SERVICE BIND_TELECOM_CONNECTION_SERVICE BIND_TEXT_SERVICE BIND_TV_INPUT
BIND_VISUAL_VOICEMAIL_SERVICE BIND_VOICE_INTERACTION BIND_VPN_SERVICE BIND_VR_LISTENER_SERVICE BIND_WALLPAPER BROADCAST_PACKAGE_REMOVED BROADCAST_SMS
BROADCAST_WAP_PUSH DUMP INSTALL_PACKAGES MANAGE_DOCUMENTS SEND_RESPOND_VIA_MESSAGE""".split()


def test_signature_table_holds_only_confirmed_names():
    """수준을 확인하지 않은 이름이 표에 들어오면 노출된 컴포넌트가 보호된 것으로 보인다."""
    assert am.PLATFORM_SIGNATURE_PERMISSIONS <= {f"android.permission.{n}" for n in CONFIRMED_SIGNATURE}


def test_new_platform_permission_on_an_old_minimum_version_stays_a_question(tmp_path):
    """권한이 없는 옛 Android 에서는 다른 앱이 같은 이름을 정의할 수 있다. minSdk 와 무관하게 signature 권한만으로 양호가 되지 않는다."""
    for sdk in (16, 34):
        xml = manifest(body=receiver("android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE"), min_sdk=sdk)
        root = write_tree(tmp_path / str(sdk), {"AndroidManifest.xml": xml})
        assert run("manifest.exported", Target(platform="android", package=PKG, manifest=str(root / "AndroidManifest.xml"))).status == "review"


def test_voicemail_permission_uses_its_real_name(tmp_path):
    """ADD_VOICEMAIL 의 값은 android.permission 으로 시작하지 않는다."""
    r = exported(tmp_path, receiver("com.android.voicemail.permission.ADD_VOICEMAIL"))
    assert r.status == "fail" and r.data["weak"] == [".Guarded"], r.summary


def test_unknown_permission_level_is_not_called_signature(tmp_path):
    """다른 앱이 선언한 권한은 normal 일 수도 있다. 수준을 모르는 컴포넌트를 'signature 수준으로 보호'라고 적지 않는다."""
    body = receiver("com.partner.hub.permission.CALL") + '<service android:name=".SyncService" android:exported="true" android:permission="com.example.fake.SIG"/>'
    r = exported(tmp_path, body, OWN)
    assert r.status == "review" and "2개 중 1개" in r.summary and "미확인" in r.summary and "모두 signature" not in r.summary, r.summary


@pytest.mark.parametrize("value", ["VanillaIceCream", "@integer/min_sdk"])
def test_minimum_version_that_is_not_a_number_is_not_called_missing(tmp_path, value):
    """개발용 이름이나 리소스 참조로 적은 minSdkVersion 은 선언이 있는 것이다."""
    xml = manifest(min_sdk=24).replace('minSdkVersion="24"', f'minSdkVersion="{value}"')
    root = write_tree(tmp_path / "m", {"AndroidManifest.xml": xml})
    r = run("manifest.min_sdk", Target(platform="android", package=PKG, manifest=str(root / "AndroidManifest.xml")))
    assert value in xml and r.status == "review" and "숫자로 적힌 minSdkVersion 없음" in r.evidence[0] and "minSdkVersion 선언 없음" not in r.evidence[0], r.evidence


# --- 소요 시간 --------------------------------------------------------------------------------------

HOSTILE = {"pin-get": 'String a=b.getString("pin",c);', "pin-verify": "verify(pin.trim().trim(),", "pin-fn": "checkPin:async function", "quote": '"a/b/', "descriptor": '"((([[[BL', "otp": "otp = a.b(c), ",
           "uuid": "otp=randomUUID().toString()", "validity": "setUserAuthenticationValidityDurationSeconds(", "compare": "x.equals(savedPin.", "guard": "a.pin==b X509 "}


@pytest.mark.parametrize("name", list(HOSTILE))
def test_changed_rules_stay_fast_on_near_matches(tmp_path, name):
    """실제 점검 함수로 잰다. 한 줄 16 KB 에서 0.03초 이하이던 규칙이 길이의 제곱으로 늘면 300 KB 에서 수십 초가 된다."""
    for size, limit in ((16 * 1024, 1.0), (300 * 1024, 12.0)):          # 두 항목의 모든 규칙을 합친 시간. 한가한 장비에서는 각각 0.1초·2초 안팎
        body = (HOSTILE[name] * (size // len(HOSTILE[name]) + 1))[:size]
        root = write_tree(tmp_path / f"{size}", {f"{APP}/Long.java": body})
        t = time.perf_counter()
        for iid in ("AUTH-05", "AUTH-07"):
            run("source.grep", android(root), params_of(iid), item=iid)
        assert time.perf_counter() - t < limit, (name, size)
