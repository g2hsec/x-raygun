"""AUTH 항목과 노출 컴포넌트 점검의 탐지 공백 회귀.

실제 앱을 디컴파일한 결과에서 확인한 놓침과 잘못된 설명을 지어낸 코드로 다시 만든다: 앱 자체 PIN 비교(AUTH-04·07), 숫자로 남은 인증 수단 상수(AUTH-05),
엔드포인트로 센 뷰 id 와 찾은 것과 다른 요약(AUTH-07), 라이브러리 레이아웃의 자동 완성 차단(AUTH-03), 단말에서 만든 OTP(AUTH-07),
플랫폼 권한의 보호 수준과 런처 표기(AUTH-01·PLATFORM-05), iOS 이름만 적은 안내(AUTH-06).
각 규칙은 놓치던 형태와 함께 모양이 비슷한 일상 코드도 시험한다. 이름과 값은 모두 지어낸 것이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import random
import re
import string
import time

import pytest

from tests.test_api_families import ITEMS, app, grep_item, j, k
from tests.test_unproven_static import APP, NS, PKG, android, item_status, manifest, run, write_tree
from xraygun.checks import android_manifest as am
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target

PIN_FUNCTION, PIN_COMPARE, PIN_STORED = "PIN·패스코드 검증 함수", "단말 내 비교", "저장된 PIN·패스코드를 읽어"
OTP_LOCAL, OTP_MAKER = "단말에서 난수로 만든 OTP", "단말에서 OTP 를 만드는 함수"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def params_of(iid: str) -> dict:
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")


def many(snippets: list[str], ext: str = "java") -> dict[str, str]:
    """코드 조각마다 클래스 하나 (Case0, Case1 …)."""
    if ext == "kt":
        return {f"{APP}/Case{i}.kt": f"package {PKG}\n\nclass Case{i} {{\n    {code}\n}}\n" for i, code in enumerate(snippets)}
    return {f"{APP}/Case{i}.{ext}": f"package {PKG};\n\npublic class Case{i} {{\n    {code}\n}}\n" for i, code in enumerate(snippets)}


def found_in(result, *descs: str) -> set[int]:
    """설명에 descs 중 하나가 든 증적이 가리키는 조각 번호."""
    return {int(m.group(1)) for line in result.evidence if (m := re.search(r"/Case(\d+)\.\w+:\d+: ", line)) and (not descs or any(d in line for d in descs))}


def missed(tmp_path: Path, iid: str, snippets: list[str], ext: str = "java", *descs: str) -> list[str]:
    out = []
    for n in range(0, len(snippets), 15):                               # 증적은 50줄까지만 남으므로 나누어 실행
        part = snippets[n:n + 15]
        r = grep_item(tmp_path / f"{ext}{n}", iid, many(part, ext))
        assert r.status == "review", r.summary
        out += [part[i] for i in sorted(set(range(len(part))) - found_in(r, *descs))]
    return out


def ios(tmp_path: Path, iid: str, files: dict[str, str]):
    root = write_tree(tmp_path / "ios", {"App/Info.plist": "<plist/>", **files})
    return run("source.grep", Target(platform="ios", package=PKG, source_dir=str(root)), params_of(iid), item=iid)


# --- 15: 앱 자체 PIN·패스코드 검증 ------------------------------------------------------------------

PIN_JAVA = [
    "private final boolean isPinCorrect(String typed) { return check(typed); }",
    "void a(EditText e) { if (this$0.isPinCorrect(e.getText().toString())) { open(); } }",
    "private final boolean checkPin(String typed) { return a(typed); }",
    "void a() { if (!this$0.checkPin(typed)) { shake(); } }",
    "private final void verifyPINView() { setContentView(R.layout.lock); }",
    "public static final void verifyPINView$lambda$2(Case5 this$0, View it) { }",
    "boolean isValidPin(String s) { return x(s); }",
    "boolean pinMatches(String s) { return x(s); }",
    "void a() { comparePasscode(typed); }",
    "void a() { validatePassCode(typed); }",
    "void a() { validateMPIN(typed); }",
    "void a() { checkAppLockPin(typed); }",
    "void a() { unlockWithPin(typed); }",
    "void a() { performPinVerification(typed); }",
    "boolean a(String typed) { return this.pinManager.verify(typed); }",
    "boolean a(String typed) { return Intrinsics.areEqual(storedPin, digest(typed)); }",
    "boolean a(String pin) { return Intrinsics.areEqual(pin, new String(raw, Charsets.UTF_8)); }",
    "boolean a(String s) { return Intrinsics.areEqual((Object) s, (Object) savedPin); }",
    "boolean a(String s) { return Intrinsics.areEqual(s, this$0.savedPin); }",
    "boolean a(String s) { return s.equals(this.savedPin); }",
    "boolean a(String s) { return savedPin.equals(s); }",
    "boolean a(String pin) { return \"482913\".equals(pin); }",
    "boolean a(int enteredPin) { return enteredPin == 482913; }",
    "boolean a(String s) { return TextUtils.equals(s, userPin); }",
    "boolean a(byte[] h) { return MessageDigest.isEqual(pinHash, h); }",
    "boolean a(String pin) { return hash(pin).equals(stored); }",
    "boolean a(String s) { return s.equals(prefs.getString(\"app_pin\", \"\")); }",
    "boolean a(String s) { return StringsKt.equals$default(passcode, s, false, 2, (Object) null); }",
    "boolean a(String s) { return s.contentEquals(savedPasscode); }",
    "boolean a(String s) { return Config.PIN_CODE.equals(s); }",
    "public void checkServerTrusted(X509Certificate[] chain, String type) { }\n    boolean a(String s) { return s.equals(savedPin); }",
]
PIN_KOTLIN = [
    "fun a(input: String) = input == savedPin",
    "fun a(input: String): Boolean { if (savedPin == input) return true; return false }",
    "fun a(input: String): Boolean { if (input != savedPin) return false; return true }",
    "fun a() { if (binding.pinInput.text.toString() == stored) open() }",
    "fun a(input: String) = prefs.getString(\"pin\", null) == input",
    "fun a(input: String) = input == prefs.getString(KEY_PIN, null)",
    "fun a(input: String) = hash(pin) == stored",
    "fun a(input: String) = input == user.pin",
    "fun a(input: String) = when { input == savedPin -> open(); else -> shake() }",
    "fun isPinValid(input: String) = store.matches(input)",
    "fun a(input: String) = input.equals(savedPin, ignoreCase = true)",
    "fun a(pin: String) = BCrypt.checkpw(pin, stored)",
]
PIN_STORED_JAVA = [                                                     # 릴리스 디컴파일 결과: 지역 변수의 이름이 사라지고 저장소의 키만 남는다
    'boolean a(String str) {\n        String string = this.prefs.getString("app_pin", null);\n        return string != null && string.equals(str);\n    }',
    'boolean a(Object o) {\n        String string2 = sharedPreferences.getString("pin", "");\n        return Intrinsics.areEqual(o, (Object) string2);\n    }',
]
PIN_INNOCENT_JAVA = [
    # 이름에 pin 이 든 다른 낱말과 인증서·지도·하드웨어의 핀
    "void a() { new CertificatePinner.Builder().build(); }", "boolean isPinned(Item x) { return x.top; }", "void checkSpinner(View v) { }",
    "void confirmShipping(Order o) { }", "void verifyPins(List<String> p) { }", "boolean isMappingPin(Marker m) { return true; }", "void validateShippingAddress(String a) { }",
    "void checkPing(String host) { }", "void checkCertPin(String host) { }", "void checkPin(X509Certificate[] chain) { }", "void checkMapPin(Marker m) { }", "void compareSnippets(int a) { }",
    "boolean a(X509Certificate c, String pin) { String h = sha(c.getPublicKey().getEncoded()); return pin.equals(h); }",
    # PIN 의 유무·길이·설정 상태만 보는 코드
    "boolean isPinEntered(String s) { return s != null; }", "boolean hasPin(User u) { return true; }", "boolean isPinSet() { return on; }", "void checkPinLength(String s) { }",
    "void validatePinFormat(String s) { }", "boolean checkPinExists() { return on; }", "boolean isPinRequired() { return on; }",
    "boolean a(String pin) { return pin == null; }", "boolean a(String pin) { return pin != null && on; }", "boolean a(String pin) { return pin.equals(\"\"); }",
    "boolean a(String pin) { return pin.length() == 6; }", "boolean a(int pinLength) { return pinLength == max; }", "boolean a(String pin) { return Intrinsics.areEqual(pin, \"\"); }",
    "boolean a(int pinAttempts) { return pinAttempts != max; }", "boolean a(String pin) { return \"\".equals(pin); }",
    # 화면·모드·요청 번호·키 이름과의 비교, 데이터 클래스의 equals
    "void a(int requestCode) { if (requestCode == REQUEST_PIN) { b(); } }", "void a(MenuItem item) { if (item.getItemId() == R.id.pin) { b(); } }",
    "void a(int mode) { if (mode == MODE_PIN) { b(); } }", "void a(Type type) { if (type == AuthType.PIN) { b(); } }", "void a(String key) { if (key.equals(KEY_PIN)) { b(); } }",
    "void a(String key) { if (\"pin\".equals(key)) { b(); } }", "void a(View v) { if (v == pinView) { b(); } }", "void a(View v) { if (v == binding.pinLayout) { b(); } }",
    "public boolean equals(Object other) { return Intrinsics.areEqual(this.pin, ((LoginRequest) other).pin); }", "public boolean equals(Object o) { return Objects.equals(pin, that.pin); }",
    "void a() { String string = prefs.getString(\"pin_type\", \"\"); if (string.equals(\"numeric\")) { b(); } }", "void a() { if (spinner == x) { b(); } }", "void a() { if (state == PINNED) { b(); } }",
    "void a() { if (MODE_SPINNER == x) { b(); } }", "void a() { if (shippingId == x) { b(); } }", "void a(int gpioPin) { if (gpioPin == other) { b(); } }",
]


@pytest.mark.parametrize("iid", ["AUTH-04", "AUTH-07"])
def test_own_pin_check_on_the_device_is_named(tmp_path, iid):
    """앱 자체 PIN 만 쓰는 앱도 로컬 인증이 있는 앱이다. 함수 이름과 비교식(equals, areEqual, Kotlin ==)을 모두 증적으로 남긴다."""
    assert not missed(tmp_path, iid, PIN_JAVA)
    assert not missed(tmp_path, iid, PIN_KOTLIN, "kt")


@pytest.mark.parametrize("iid", ["AUTH-04", "AUTH-07"])
def test_stored_pin_compared_after_release_renaming(tmp_path, iid):
    assert not missed(tmp_path, iid, PIN_STORED_JAVA, "java", PIN_STORED)


@pytest.mark.parametrize("iid", ["AUTH-04", "AUTH-07"])
def test_words_that_only_look_like_a_pin_check(tmp_path, iid):
    """checkSpinner·isPinned·verifyPins 같은 이름과 PIN 의 유무·길이·화면 비교는 PIN 검증이 아니다."""
    r = grep_item(tmp_path, iid, many(PIN_INNOCENT_JAVA))
    assert not found_in(r), [e for e in r.evidence if "/Case" in e]
    assert "review_hits" not in r.data and r.status == ("review" if iid == "AUTH-07" else "pass"), r.summary


@pytest.mark.parametrize("iid,own,other", [
    ("AUTH-04", "서버 검증 또는 Keystore·Keychain 결속 없이 단말에서만 비교하는지", "로컬 인증 API 사용 흔적"),
    ("AUTH-07", "서버 측 검증 없이 단말 판정만으로 통과하는지", "추가 인증 관련 참조 발견")])
def test_pin_check_is_a_question_and_never_a_reason_to_pass(tmp_path, iid, own, other):
    """PIN 비교 코드는 인증이 안전하다는 근거가 아니다: 확인필요로만 쓰고, 찾지 않은 생체 인증을 찾았다고 적지 않는다."""
    code = "  boolean a(String s) { return Intrinsics.areEqual(s, this.savedPin); }"
    r = grep_item(tmp_path / "pin", iid, j(code))
    assert r.status == "review" and own in r.summary and other not in r.summary, r.summary
    assert any(PIN_COMPARE in e and "savedPin" in e for e in r.evidence), r.evidence
    both = grep_item(tmp_path / "both", iid, j(code + "\n  BiometricPrompt prompt;"))
    assert both.status == "review" and other in both.summary and PIN_COMPARE in both.summary, both.summary


def test_library_pin_code_is_not_the_app(tmp_path):
    """라이브러리의 인증서 피닝·PIN 코드만 있는 앱에서는 아무것도 찾지 않는다."""
    lib = {"sources/okhttp3/CertificatePinner.java": "package okhttp3;\npublic class CertificatePinner {\n  boolean a(Pin pin, Pin o) { return Intrinsics.areEqual(pin, o.pin) && pin.equals(savedPin); }\n}\n",
           "sources/com/google/android/material/timepicker/A.java": "package com.google.android.material.timepicker;\nclass A { boolean checkPin(String s) { return s.equals(savedPin); } }\n"}
    for iid in ("AUTH-04", "AUTH-07"):
        r = grep_item(tmp_path / iid, iid, lib)
        assert "review_hits" not in r.data, (iid, r.evidence)


def test_objective_c_and_swift_pin_checks(tmp_path):
    files = {"App/Lock.m": "- (BOOL)checkPin:(NSString *)typed {\n  return [typed isEqualToString:self.savedPin];\n}\n",
             "App/Lock.swift": "func open(_ input: String) -> Bool {\n  guard input == storedPin else { return false }\n  return true\n}\n",
             "App/Menu.swift": "func a(m: Method) { if m == .pin { show() } }\n", "App/List.m": "- (void)a { if ([key isEqualToString:@\"pin\"]) { [self checkPinLength:x]; } }\n"}
    r = ios(tmp_path, "AUTH-04", files)
    lines = "\n".join(e for e in r.evidence if "PIN" in e)
    assert r.status == "review" and all(x in lines for x in ("Lock.m:1", "Lock.m:2", "Lock.swift:2")) and "Menu" not in lines and "List" not in lines, r.evidence


def test_pin_rules_of_the_two_items_stay_the_same():
    """AUTH-04 와 AUTH-07 은 같은 PIN 정규식을 쓴다. 한쪽만 고치면 두 항목이 같은 코드를 다르게 말한다."""
    first, second = params_of("AUTH-04")["review_patterns"], params_of("AUTH-07")["review_patterns"][:3]
    assert [(p["regex"], p["desc"]) for p in first] == [(p["regex"], p["desc"]) for p in second]
    assert [p["safe"] for p in first][1:] == [p["safe"] for p in second][1:] and first[0]["safe"] == second[0]["safe"][:-1]


# --- 16: 디컴파일 코드에 숫자로 남은 인증 수단 상수 -------------------------------------------------------

FALLBACK = [
    "builder.setAllowedAuthenticators(32768);", "builder.setAllowedAuthenticators(32783);", "new PromptInfo.Builder().setTitle(\"a\").setAllowedAuthenticators(33023).build();",
    "spec.setUserAuthenticationParameters(0, 1);", "spec.setUserAuthenticationParameters(30, 3);", "spec.setUserAuthenticationParameters((int) Math.max(1, t), 3);",
    "builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL);",
    "builder.setAllowedAuthenticators(15).setDeviceCredentialAllowed(true);",
]
VARIABLE = ["builder.setAllowedAuthenticators(this.allowed);", "builder.setAllowedAuthenticators(\n        32783);", "spec.setUserAuthenticationParameters(0, kind);",
            "builder.setDeviceCredentialAllowed(z);"]
BIOMETRIC_ONLY = ["builder.setAllowedAuthenticators(15);", "builder.setAllowedAuthenticators(255);", "spec.setUserAuthenticationParameters(0, 2);",
                  "builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);", "spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);",
                  "builder.setAllowedAuthenticators(15).setDeviceCredentialAllowed(false);", "builder.setAllowedAuthenticators(BIOMETRIC_STRONG | BIOMETRIC_WEAK);", "f(32768); g(0, 3);"]


@pytest.mark.parametrize("call", FALLBACK)
def test_inlined_device_credential_constants_allow_the_fallback(tmp_path, call):
    r = grep_item(tmp_path, "AUTH-05", j(f"  void a() {{ {call} }}"))
    assert r.status == "review" and "비생체 폴백 허용 설정 흔적" in r.summary and sum(r.data["counts"].values()) == 1, r.summary


@pytest.mark.parametrize("call", VARIABLE)
def test_authenticators_that_the_code_does_not_show_are_asked(tmp_path, call):
    """값이 변수이거나 다음 줄에 있으면 폴백 여부를 모른다. 흔적 없음으로 넘기지 않는다."""
    r = grep_item(tmp_path, "AUTH-05", j(f"  void a() {{ {call} }}"))
    assert r.status == "review" and "안전 여부가 코드에 드러나지 않는" in r.summary, r.summary


@pytest.mark.parametrize("call", BIOMETRIC_ONLY)
def test_biometric_only_constants_are_not_a_fallback(tmp_path, call):
    r = grep_item(tmp_path, "AUTH-05", j(f"  void a() {{ {call} }}"))
    assert r.status == "pass" and "폴백 설정 흔적 없음" in r.summary, r.summary
    assert params_of("AUTH-05")["support_only"] is True                 # 설정 흔적이 없다는 사실만으로 항목이 양호가 되지 않는다


# --- 17·18: 엔드포인트가 아닌 문자열, 찾은 것과 맞는 요약 -----------------------------------------------------

ENDPOINTS = ['@POST("api/v2/verify-pin") Call<A> a();', 'String u = "https://api.example.test/otp/send";', 'String u = "/verifyPin";', 'String u = "/api/otp/verify";',
             'String u = "/verify-pin";', 'String u = "/auth/step-up";', 'String u = "login/v1/mfa";']


def test_endpoint_strings_still_count(tmp_path):
    assert not missed(tmp_path, "AUTH-07", ENDPOINTS, "java", "추가 인증 API 엔드포인트 경로")


@pytest.mark.parametrize("files", [
    {"resources/res/layout/activity_pay.xml": f'<LinearLayout {NS}>\n<Button android:id="@+id/otp_button"/>\n<TextView android:labelFor="@id/otpField"/>\n<View android:background="?attr/otpColor"/></LinearLayout>'},
    {"resources/res/layout/activity_pay.xml": f'<LinearLayout {NS}><include layout="@layout/otp_box"/></LinearLayout>'},
    j('  @Metadata(d2 = {"Lcom/example/fake/otp/OtpActivity;", "(Lcom/example/fake/otp/Step;)V", "com/example/fake/otp/OtpActivity$bind$1"}) void a() { }'),
    j('  String a = "layout/otp_dialog_0"; String b = "res/drawable/otp.xml";'),
], ids=["view-id", "layout-reference", "class-names", "resource-paths"])
def test_resource_and_class_names_are_not_endpoints(tmp_path, files):
    """뷰 id·리소스·클래스 이름은 서버의 경로가 아니다. 그 일치가 유일했던 앱은 미발견이며 여전히 확인필요다."""
    r = grep_item(tmp_path, "AUTH-07", files)
    assert not sum(r.data["counts"].values()) and r.status == "review" and "구현 흔적 없음" in r.summary, (r.summary, r.evidence)


def test_summary_says_only_what_was_found(tmp_path):
    """생체 인증 화면 하나만 찾은 앱에 OTP 검증과 인증 결속 키가 있다고 적지 않는다. 무엇을 찾았는지는 패턴별 건수로 알린다."""
    r = grep_item(tmp_path, "AUTH-07", j("  private BiometricPrompt prompt;"))
    assert r.status == "review" and r.summary.startswith("추가 인증 관련 참조 발견") and "로컬 재인증 API 참조: 1" in r.summary, r.summary
    assert "OTP" not in r.summary and "결속 키" not in r.summary and "서버 측 검증 수동 확인" in r.summary, r.summary
    binary = next(c["params"] for c in ITEMS["AUTH-07"]["checks"] if c["name"] == "ios.binary_strings")
    assert binary["fail_summary"].startswith("주 실행파일에 추가 인증 관련 참조 발견 →") and binary["absent_status"] == "review"


# --- 19: 라이브러리 레이아웃의 자동 완성 차단 -----------------------------------------------------------------

FIELD = f'<EditText {NS} android:id="@+id/a" android:importantForAutofill="no"/>'


def test_library_layout_does_not_block_autofill_for_the_app(tmp_path):
    r = grep_item(tmp_path, "AUTH-03", {"resources/res/layout/mtrl_search_view.xml": FIELD, "resources/res/layout/abc_search_view.xml": FIELD})
    assert r.status == "review" and "차단" not in r.summary and r.data["library_hits"] == 2, r.summary
    assert any("앱의 사용으로 세지 않음" in e for e in r.evidence), r.evidence


@pytest.mark.parametrize("name", ["activity_login", "design_login", "material_signup"])
def test_app_layout_that_blocks_autofill_is_reported(tmp_path, name):
    """앱이 라이브러리와 비슷한 이름을 붙인 화면도 앱의 화면이다."""
    r = grep_item(tmp_path, "AUTH-03", {f"resources/res/layout/{name}.xml": FIELD, "resources/res/layout/mtrl_search_view.xml": FIELD})
    assert r.status == "review" and "자동 완성 차단 속성: 1" in r.summary and any(f"{name}.xml" in e for e in r.evidence), r.summary


# --- 21: 단말에서 만든 OTP --------------------------------------------------------------------------

OTP_JAVA = [
    "void a() { int otp = ((Number) CollectionsKt.first(CollectionsKt.shuffled(new IntRange(1000, 9999)))).intValue(); }",
    "void a() { String otpCode = String.valueOf(new Random().nextInt(9000) + 1000); }", "void a() { this.otp = String.format(\"%06d\", this.random.nextInt(999999)); }",
    "void a() { int otp = (int) (Math.random() * 9000.0d) + 1000; }", "void a() { int verificationCode = secureRandom.nextInt(8999) + 1000; }",
    "void a() { mOtp = RandomStringUtils.randomNumeric(6); }", "void a() { String otp = String.valueOf(\n            new SecureRandom().nextInt(999999)); }",
]
OTP_KOTLIN = ["val otp = (1000..9999).random()", "val otp: String = Random.nextInt(100000, 999999).toString()", "val otp = (1000..9999)\n        .shuffled()\n        .first()",
              "val otp = buildString {\n        repeat(6) { append(Random.nextInt(10)) }\n    }"]
OTP_FUNCTION = ["private final String generateOtp() {\n        return String.valueOf(Random.INSTANCE.nextInt(1000, 9999));\n    }"]
OTP_INNOCENT = [
    "void a() { otpLength = random.nextInt(4); }", "void a() { otpHash = sha(random); }", "void a() { if (otpInput == randomString) { b(); } }", "void a() { if (otp == random.nextInt(4)) { b(); } }",
    "void a() { totp = random.nextInt(4); }", "void a() { String otp = this.input.getText().toString(); int r = new Random().nextInt(); }", "void a() { String otp = api.request(randomId); }",
    "void a() { otpRequestId = UUID.randomUUID().toString(); }", "void a() { laptop = random.nextInt(); }", "String generateOtpSecret() { return hex(random.nextLong()); }",
    "private void createOtp() {\n        api.request();\n    }\n\n    int b() {\n        return random.nextInt(4);\n    }",
]


def test_otp_made_on_the_device_is_named(tmp_path):
    """단말이 스스로 만든 OTP 는 인증을 더하지 않는다. 값이 만들어지는 줄을 증적으로 남긴다."""
    assert not missed(tmp_path, "AUTH-07", OTP_JAVA, "java", OTP_LOCAL)
    assert not missed(tmp_path, "AUTH-07", OTP_KOTLIN, "kt", OTP_LOCAL)
    assert not missed(tmp_path, "AUTH-07", OTP_FUNCTION, "java", OTP_MAKER)


def test_otp_received_from_elsewhere_is_not_a_local_otp(tmp_path):
    r = grep_item(tmp_path, "AUTH-07", many(OTP_INNOCENT))
    assert not found_in(r, OTP_LOCAL, OTP_MAKER) and r.status == "review", r.evidence


# --- 23·37: 플랫폼 권한의 보호 수준, 런처 표기 -----------------------------------------------------------

def exported(tmp_path: Path, body: str, permissions: str = ""):
    root = write_tree(tmp_path / "m", {"AndroidManifest.xml": manifest(body=body, permissions=permissions)})
    return run("manifest.exported", Target(platform="android", package=PKG, manifest=str(root / "AndroidManifest.xml")))


def receiver(permission: str, name: str = ".Guarded") -> str:
    return f'<receiver android:name="{name}" android:exported="true" android:permission="{permission}"/>'


LAUNCHER = ('<activity android:name=".StartActivity" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/>'
            '<category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>')


@pytest.mark.parametrize("name", ["DUMP", "BIND_JOB_SERVICE", "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_DEVICE_ADMIN"])
def test_platform_signature_permission_is_known(tmp_path, name):
    """플랫폼이 signature 로 정의한 권한은 외부 정의가 아니다. 모두 signature 여도 양호가 아니라 확인필요다."""
    r = exported(tmp_path, receiver(f"android.permission.{name}"))
    assert r.status == "review" and "외부 정의" not in r.summary and any("protectionLevel=signature, 플랫폼 정의" in e for e in r.evidence), r.evidence


@pytest.mark.parametrize("name", ["INTERNET", "CAMERA", "RECEIVE_BOOT_COMPLETED", "BROADCAST_STICKY"])
def test_platform_permission_that_every_app_gets_is_no_guard(tmp_path, name):
    r = exported(tmp_path, receiver(f"android.permission.{name}"))
    assert r.status == "fail" and r.data["weak"] == [".Guarded"], r.summary


@pytest.mark.parametrize("name", ["com.partner.hub.permission.DUMP", "com.google.android.c2dm.permission.SEND", "android.permission.NOT_IN_THE_TABLE", "android.permission.DUMP_ALL", "DUMP"])
def test_permission_of_another_app_stays_external(tmp_path, name):
    """이름이 정확히 같은 플랫폼 권한만 수준을 안다. 다른 앱의 권한과 표에 없는 이름은 확인 대상으로 남는다."""
    r = exported(tmp_path, receiver(name))
    assert r.status == "review" and "외부 정의" in r.summary and any("보호 수준 확인 필요" in e for e in r.evidence), r.summary


def test_permission_table_holds_no_permission_an_app_can_get():
    """표의 잘못된 이름은 노출된 컴포넌트를 보호된 것으로 만든다. 일반 앱이 얻거나 사용자가 허용하는 권한은 없어야 한다."""
    table = am.PLATFORM_SIGNATURE_PERMISSIONS
    assert not table & (am.RUNTIME_DANGEROUS_PERMISSIONS | am.PLATFORM_NORMAL_PERMISSIONS) and all(p.startswith("android.permission.") for p in table)
    for name in ("PACKAGE_USAGE_STATS", "SYSTEM_ALERT_WINDOW", "WRITE_SETTINGS", "REQUEST_INSTALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE", "SCHEDULE_EXACT_ALARM", "QUERY_ALL_PACKAGES"):
        assert f"android.permission.{name}" not in table, name


def test_declaration_in_the_app_wins_over_the_table(tmp_path):
    """앱이 같은 이름을 약한 수준으로 선언했으면 그 선언을 따른다 (보호된 것으로 보지 않는 쪽)."""
    own = '<permission android:name="android.permission.DUMP" android:protectionLevel="normal"/>'
    assert exported(tmp_path, receiver("android.permission.DUMP"), own).status == "fail"


def test_count_says_that_the_launcher_is_left_out(tmp_path):
    """보호 없는 컴포넌트는 signature 권한의 컴포넌트가 함께 있어도 취약이며, 총계가 런처를 뺀 수라고 적는다."""
    open_ones = "".join(f'<service android:name=".Open{i}" android:exported="true"/>' for i in range(4))
    r = exported(tmp_path, LAUNCHER + open_ones + receiver("android.permission.DUMP"))
    assert r.status == "fail" and r.data["count"] == 4 and "컴포넌트 4개" in r.summary and "런처 제외 exported 총 5개" in r.summary, r.summary
    assert not any("StartActivity" in e for e in r.evidence)


def test_launcher_alone_is_not_a_failure(tmp_path):
    r = exported(tmp_path, LAUNCHER)
    assert r.status != "fail" and "런처 외" in r.summary, r.summary


# jadx 는 속성을 한 줄에 하나씩, apktool 은 태그를 한 줄에 적는다. 문서 전체가 한 줄인 파일도 있다
JADX = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest {NS} package="{PKG}">
    <application android:label="x">
        <activity
            android:theme="@style/A"
            android:name="{PKG}.StartActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <activity
            android:name="{PKG}.PayActivity"
            android:exported="true"/>
        <receiver
            android:name="{PKG}.PushReceiver"
            android:permission="android.permission.DUMP"
            android:exported="true"/>
        <activity
            android:name="{PKG}.HiddenActivity"
            android:exported="false"/>
        <provider
            android:name="{PKG}.DocProvider"
            android:exported="false"
            android:grantUriPermissions="true"/>
    </application>
</manifest>
"""
APKTOOL = re.sub(r"\n +(?=android:)", " ", JADX)


def row(tmp_path: Path, xml: str):
    return grep_item(tmp_path, "AUTH-01", {"resources/AndroidManifest.xml": xml})


@pytest.mark.parametrize("xml", [JADX, APKTOOL, APKTOOL.replace("\n", "\r\n")], ids=["jadx", "apktool", "crlf"])
def test_exported_evidence_names_the_component(tmp_path, xml):
    """속성 한 줄(android:exported="true")만으로는 어느 컴포넌트인지 모른다. 런처에는 권한 확인을 요구하지 않는다."""
    r = row(tmp_path, xml)
    shown = [e for e in r.evidence if "exported=true 명시 컴포넌트" in e]
    assert r.status == "review" and len(shown) == 2 and "PayActivity" in shown[0] and "PushReceiver" in shown[1], r.evidence
    assert sum("런처 화면" in e and "StartActivity" in e for e in r.evidence) == 1 and not any("HiddenActivity" in e for e in r.evidence), r.evidence
    assert sum("URI 권한 위임 허용" in e for e in r.evidence) == 1, r.evidence


def test_manifest_on_one_line_still_counts(tmp_path):
    r = row(tmp_path, re.sub(r"\s*\n\s*", " ", JADX))
    assert r.status == "review" and any("exported=true 명시 컴포넌트" in e and "PayActivity" in e for e in r.evidence), r.evidence


def test_launcher_only_app_asks_about_the_intent_not_about_a_permission(tmp_path):
    xml = manifest(components=".Feature0", body=LAUNCHER.replace(".StartActivity", ".Feature1"))
    r = row(tmp_path, xml)
    assert r.status == "review" and "런처 화면 존재" in r.summary and "Intent 값" in r.summary and "보호 수준" not in r.summary, r.summary
    root = tmp_path / "jadx"
    r.data["support_only"] = True
    check = run("manifest.exported", android(root, manifest=str(root / "resources/AndroidManifest.xml")))
    assert item_status(r, check) is Status.REVIEW                       # 런처를 노출 목록에서 빼도 항목이 양호로 바뀌지 않는다


@pytest.mark.parametrize("body", [
    '<activity android:name=".A" android:exported="true"><!-- <category android:name="android.intent.category.LAUNCHER"/> --></activity>',
    '<activity android:name=".A" android:exported="true"><intent-filter><category android:name="android.intent.category.LEANBACK_SETTINGS"/></intent-filter></activity>',
    '<activity android:name=".A" android:exported="true"/>' + LAUNCHER.replace("true", "false"),
    '<activity-alias android:name=".A" android:targetActivity=".B" android:exported="true"><intent-filter><action android:name="a.b"/></intent-filter></activity-alias>',
], ids=["commented", "tv-settings", "next-is-launcher", "alias"])
def test_component_that_is_not_the_launcher_is_listed(tmp_path, body):
    r = row(tmp_path, manifest(components=".Feature0", body="\n" + body + "\n"))
    assert any("exported=true 명시 컴포넌트" in e and 'android:name=".A"' in e for e in r.evidence), r.evidence


# --- 24: 두 플랫폼에 모두 맞는 안내 -----------------------------------------------------------------------

def test_key_invalidation_note_names_both_platforms(tmp_path):
    """Android 앱에 iOS 전용 API 만 확인하라고 적지 않는다. 미발견은 여전히 단독으로 항목을 양호로 만들지 않는다."""
    r = grep_item(tmp_path / "none", "AUTH-06", j(""))
    assert r.status == "pass" and params_of("AUTH-06")["support_only"] is True
    assert "setInvalidatedByBiometricEnrollment" in r.summary and "biometryCurrentSet" in r.summary and "생체 결속 키 존재 여부" in r.summary, r.summary
    assert grep_item(tmp_path / "android", "AUTH-06", j("  void a() { b.setInvalidatedByBiometricEnrollment(false); }")).status == "fail"
    assert ios(tmp_path, "AUTH-06", {"App/Key.swift": "let f: SecAccessControlCreateFlags = [.biometryAny]\n"}).status == "fail"


# --- 정규식의 소요 시간 ---------------------------------------------------------------------------------

def test_new_rules_stay_linear_on_long_lines():
    """한 줄 16 KB 와 200 KB 파일에서 소요 시간이 길이에 비례한다 (길이의 제곱이면 200 KB 에서 수십 초)."""
    rules = [p for iid in ("AUTH-01", "AUTH-04", "AUTH-05", "AUTH-07") for key in ("patterns", "usage_patterns", "review_patterns") for p in params_of(iid).get(key, [])]
    compiled = [re.compile(rx, re.M | (re.I if p.get("flags") else 0)) for p in rules for rx in [p["regex"], *(p.get("safe") or [])]]
    rnd = random.Random(5)
    words = ["pin", "savedPin", "equals(", "areEqual(", ")", "==", ",", ".", " ", '"', "(", "otp", "=", "check", "{", "}", "this.", "null", "code", "<activity ", ">", 'android:exported="true"', "/otp"]
    texts = {"base64": lambda n: "".join(rnd.choice(string.ascii_letters + string.digits + "+/") for _ in range(n)), "mix": lambda n: "".join(rnd.choice(words) for _ in range(n // 4))[:n],
             "pin": lambda n: "pin" * (n // 3), "otp": lambda n: "otp = " * (n // 6), "tag": lambda n: '<activity android:exported="true">' * (n // 34), "blank": lambda n: " " * n}
    slow = []
    for name, make in texts.items():
        for size, limit in ((16 * 1024, 0.4), (200 * 1024, 4.0)):       # 한가한 장비에서는 각각 0.03초·0.5초 이하
            text = make(size)
            for rx in compiled:
                t = time.perf_counter()
                sum(1 for _ in rx.finditer(text))
                if (spent := time.perf_counter() - t) > limit:
                    slow.append((name, size, round(spent, 2), rx.pattern[:60]))
    assert not slow, slow
