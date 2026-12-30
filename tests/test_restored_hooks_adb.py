"""오탐을 줄이면서 함께 사라졌던 후킹·adb 판정의 회귀 시험.

규칙마다 두 쪽을 함께 본다: 직접 증거가 있는 표본은 취약이고, 오탐이던 표본은 그대로 취약이 아니다. 기기 불필요.
"""
from __future__ import annotations

import json
import re

import pytest

from xraygun import known
from tests import test_android_checks as adb
from tests import test_builtin_scripts_android as droid
from tests import test_builtin_scripts_ios as ios
from tests import test_fp_hooks as fp
from tests.test_checklist_b_patterns import check_params, item
from tests.test_unproven_hooks import SPECS, droid_run, ios_run, replay, tags_of
from xraygun.checks import android_storage as storage
from xraygun.checks import code_scope

node_only = pytest.mark.skipif(droid.NODE is None, reason="node 없음 → 스크립트 실행 검사 생략")

# ---------------------------------------------------------------------------- 약한 암호의 호출자 (CRYPTO-01)

CIPHER = "javax.crypto.Cipher.getInstance"
JCA = "at javax.crypto.Cipher.getInstance(Cipher.java:560)"
TINK = "at com.google.crypto.tink.subtle.PrfAesCmac.instance(PrfAesCmac.java:26)"
APP = "at com.example.demoapp.Login.enc(Login.java:20)"


def cipher(tmp_path, *calls: tuple[str, list[str]], **kw) -> list[dict]:
    return [m for m in droid_run(tmp_path, "crypto_params_android", [{"hook": CIPHER, "args": [t], "bt": bt} for t, bt in calls], **kw) if m.get("kind") == "evidence"]


@node_only
@pytest.mark.parametrize("caller", ["a.b.c.a(SourceFile)", "x5.a(Unknown Source:12)", "rx.a(Unknown Source:3)", "kr.realname.app.Aes.enc(Aes.java:3)", "com.example.core.Aes.enc(Aes.kt:8)",
                                    "com.googleplus.app.Aes.enc(Aes.java:3)"])
def test_a_weak_cipher_of_an_unknown_caller_is_a_weakness(tmp_path, caller):
    """배포 빌드의 이름은 난독화되고 코드의 패키지는 applicationId 와 다를 수 있다. 모르는 이름이라는 이유로 실행 중에 본 DES·ECB 를 빼지 않는다."""
    sent = cipher(tmp_path, *((t, [JCA, "at " + caller, APP]) for t in ("AES/ECB/PKCS5Padding", "DES/CBC/PKCS5Padding", "AES")))
    assert [m["tags"] for m in sent] == [["cipher", "ecb"], ["cipher", "broken-alg"], ["cipher", "ecb-default"]] and all(len(m["args"]) == 1 for m in sent)
    assert replay(droid_run(tmp_path, "crypto_params_android", [{"hook": CIPHER, "args": ["DES"], "bt": ["at " + caller]}]), "crypto_params_android", "CRYPTO-01", "android").status == "fail"


@node_only
@pytest.mark.parametrize("caller", [TINK, "at org.bouncycastle.jce.provider.X.a(SourceFile:3)", "at com.kakao.sdk.common.util.AESCipher.a(SourceFile)", "at com.android.internal.net.VpnProfile.a(VpnProfile.java:3)",
                                    "at androidx.security.crypto.MasterKeys.a(MasterKeys.java:3)"])
def test_a_weak_cipher_of_a_known_library_is_a_question(tmp_path, caller):
    """라이브러리가 부른 것은 바로 아래가 앱 코드여도 앱의 암호화가 아니다 (Tink 의 AES-CMAC). 플랫폼 코드는 앱 프레임이 없을 때만 그렇게 본다."""
    below = [APP] if not caller.startswith(("at com.android.", "at androidx.")) else []
    sent = cipher(tmp_path, *((t, [JCA, caller, *below]) for t in ("AES/ECB/NoPadding", "DES")))
    assert [m["tags"] for m in sent] == [["cipher"]] * 2 and all("호출 스택 확인" in m["args"][-1] and m["backtrace"] for m in sent)


@node_only
def test_a_single_block_transformation_is_never_certain_at_run_time(tmp_path):
    """AES/ECB/NoPadding 은 CMAC 처럼 한 블록만 넣는 구현도 쓰고, 넣은 블록 수는 후킹에 보이지 않는다 → 누가 불러도 확인필요."""
    unknown, own, tink = cipher(tmp_path, ("AES/ECB/NoPadding", [JCA, "at d4.k.a(SourceFile:8)", APP]), ("AES/ECB/NoPadding", [JCA, APP]), ("AES/ECB/NoPadding", [JCA, TINK, APP]))
    assert unknown["tags"] == tink["tags"] == own["tags"] == ["cipher"] and "한 블록" in unknown["args"][-1] and "한 블록" in own["args"][-1]
    assert cipher(tmp_path, ("AES/ECB/PKCS5Padding", [JCA, APP]))[0]["tags"] == ["cipher", "ecb"]
    # 카카오·구글처럼 SDK 와 앱이 같은 접두를 쓰는 회사의 앱: 앱 자신의 패키지는 라이브러리가 아니다
    talk = cipher(tmp_path, ("DES", [JCA, "at com.kakao.talk.util.Aes.enc(Aes.java:3)"]), package="com.kakao.talk")
    assert talk[0]["tags"] == ["cipher", "ecb-default", "broken-alg"]


def test_the_library_list_of_the_hook_is_the_one_of_the_source_rules():
    listed = json.loads(re.search(r"const LIBRARIES = (\[[^\]]+\]);", droid.source_of("crypto_params_android"))[1])
    platform = re.search(r"return /\^\(\(([^)]+)\)\\\.", droid.source_of("_prelude"))[1].replace("\\", "").split("|")
    names = {p.rstrip("/").replace("/", ".") for p in code_scope._known_library_prefixes()}
    shortest = {n for n in names if not any(n.startswith(m + ".") for m in names | set(platform)) and n not in platform}
    assert len(listed) == len(set(listed)) and set(listed) == shortest


# ---------------------------------------------------------------------------- 외부 저장소에 쓴 자격증명의 모양 (STORAGE-03)

READABLE_FILES = [
    ("user.xml", "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"password\">Hong!234</string>\n</map>\n"), ("user.xml", "<user><id>kim</id><password>Hong!234</password></user>"),
    ("user.xml", '<map>\n    <int name="user_pin" value="482913" />\n</map>'), ("user.xml", f"<access_token>{fp.OPAQUE}</access_token>"), ("user.json", '{"pw":"Hong!234"}'), ("user.json", '{"id":"kim","loginPw":"Hong!234"}'),
    ("a.txt", "login_pw=qwer1234"), ("user.csv", "name,password\nkim,Hong!234"), ("user.csv", '"customer_id";"customer_name";"login_user_pw"\r\n"1";"kim";"Hong!234"\r\n')]
HARMLESS_FILES = [
    ("a.xml", '<string name="login">Sign in with your registered account to continue</string><string name="password">비밀번호</string>'), ("a.xml", '<string name="password">Password</string>'), ("a.xml", '<boolean name="use_password" value="true" />'),
    ("a.xml", f'<string name="password">{fp.BCRYPT}</string>'), ("a.xml", f'<string name="access_token">{fp.BLOB}</string>'), ("a.xml", f'<string name="push_token">{fp.OPAQUE}</string>'), ("a.xml", "<session>A-12</session>"),
    ("a.json", '{"hpw":"1280"}'), ("a.csv", "title,session\nKeynote,A-12"), ("a.csv", "Reset your password, please\nHello, world1"), ("a.csv", f"id,password\n1,{fp.BCRYPT}"), ("a.csv", "city,color\nseoul,red1"),
    ("a.csv", "id,password\n" + "".join(f"{i},\n" for i in range(70)) + "9," + fp.OPAQUE)]


@node_only
def test_a_password_on_shared_storage_counts_in_every_common_file_form(tmp_path):
    """XML(안드로이드 환경설정 형식 포함)·CSV·pw 라는 이름으로 적은 평문은 취약, 화면 문구·설정·해시·암호문과 256바이트에서 잘린 값은 아니다."""
    assert fp.judged(tmp_path, "external_storage_android", READABLE_FILES) == {s: True for s in READABLE_FILES}
    assert fp.judged(tmp_path, "external_storage_android", HARMLESS_FILES) == {s: False for s in HARMLESS_FILES}
    noted = {m["args"][3] for m in fp.record(tmp_path, "external_storage_android", HARMLESS_FILES) if len(m["args"]) > 3}
    assert noted == {storage.HASH_NOTE, storage.BLOB_NOTE}


# ---------------------------------------------------------------------------- 클립보드의 주인 (PLATFORM-03)

@pytest.mark.parametrize("uids, status, said", [
    (f"package:{adb.PKG} uid:10123\npackage:com.example.notes uid:10124\n", "fail", "클립보드에 민감정보 추정 문자열 노출 1건"),
    (f"package:{adb.PKG} uid:10200\npackage:com.example.notes uid:10123\n", "review", "다른 앱(com.example.notes, uid 10123)이 복사한"),
    ("", "review", "복사한 앱 미확인"),
    (f"package:{adb.PKG} uid:10200\n", "review", "복사한 앱 미확인"),
    (f"package:{adb.PKG} uid:10123\npackage:com.example.sibling uid:10123\n", "review", "복사한 앱 미확인"),
], ids=["own", "other", "no-list", "not-listed", "shared-uid"])
def test_a_clipboard_that_names_only_the_uid_is_compared_by_uid(uids, status, said):
    """소유 패키지를 적지 않는 기기에서 점검 대상 앱이 복사한 비밀번호를 다른 앱의 것이라고 하지 않는다."""
    clip = "Clipboard for user 0:\n  mPrimaryClip=ClipData { text/plain {T:password=qwer1234} }\n  mPrimaryClipUid=10123\n"
    res = adb.run("adb.clipboard", adb.make_ctx(adb.android_target(), adb=adb.FakeAdb(shell={"dumpsys clipboard": clip, "pm list packages -U": uids})))
    assert res.status == status and said in res.summary and any("(소유 " in line and "uid 10123" in line for line in res.evidence), (res.summary, res.evidence)
    named = clip.replace("mPrimaryClipUid=10123", f"mPrimaryClipPackage={adb.PKG}")
    assert adb.run("adb.clipboard", adb.make_ctx(adb.android_target(), adb=adb.FakeAdb(shell={"dumpsys clipboard": named}))).status == "fail"


def test_an_unlisted_uid_does_not_ask_the_device_when_nothing_was_found():
    device = adb.FakeAdb(shell={"dumpsys clipboard": "ClipData { text/plain {T:hello world} }\n  mPrimaryClipUid=10123\n"})
    assert adb.run("adb.clipboard", adb.make_ctx(adb.android_target(), adb=device)).status == "pass" and not [c for c in device.commands if "pm list" in c]


# ---------------------------------------------------------------------------- 선언만 하고 범위를 좁히지 않는 백업 규칙 (STORAGE-08)

def full(rules: str) -> str:
    return f"<full-backup-content>{rules}</full-backup-content>"


def extraction(cloud: str, transfer: str) -> str:
    return f"<data-extraction-rules><cloud-backup>{cloud}</cloud-backup><device-transfer>{transfer}</device-transfer></data-extraction-rules>"


PREFS_IN, PREFS_OUT = '<include domain="sharedpref" path="."/>', '<exclude domain="sharedpref" path="auth.xml"/>'


@pytest.mark.parametrize("attrs, files, status, said", [
    ({"fullBackupContent": "b"}, {"b": full("")}, "fail", "제외 규칙 없음"),
    ({"fullBackupContent": "b"}, {"b": full(PREFS_IN)}, "fail", "sharedpref 전체 포함"),
    ({"fullBackupContent": "b"}, {"b": full('<include domain="database"/><include domain="file" path="notes/"/>')}, "fail", "database 전체 포함"),
    ({"dataExtractionRules": "r"}, {"r": extraction("", "")}, "fail", "제외 규칙 없음"),
    ({"fullBackupContent": "b", "dataExtractionRules": "r"}, {"b": full(""), "r": extraction("", PREFS_IN)}, "fail", "제외 규칙 없음, sharedpref 전체 포함"),
    ({"fullBackupContent": "b"}, {"b": full(PREFS_OUT)}, "review", "규칙의 범위로"),
    ({"fullBackupContent": "b"}, {"b": full(PREFS_IN + PREFS_OUT)}, "review", "규칙의 범위로"),
    ({"fullBackupContent": "b"}, {"b": full('<include domain="sharedpref" path="theme.xml"/>')}, "review", "규칙의 범위로"),
    ({"fullBackupContent": "b"}, {"b": full('<include domain="sharedpref" path="." requireFlags="clientSideEncryption"/>')}, "review", "규칙의 범위로"),
    ({"fullBackupContent": "b"}, {"b": "<full-backup-content>"}, "review", "규칙의 범위로"),
    ({"fullBackupContent": "b"}, {}, "review", "규칙의 범위로"),
    ({"fullBackupContent": "b", "dataExtractionRules": "r"}, {"b": full(""), "r": extraction(PREFS_OUT, "")}, "review", "규칙의 범위로"),
], ids=["empty", "prefs-included", "db-included", "empty-new", "both-open", "exclude", "include-and-exclude", "one-file", "flagged-include", "broken", "missing", "one-narrows"])
def test_a_backup_rule_that_narrows_nothing_does_not_drop_the_weakness(tmp_path, attrs, files, status, said):
    """규칙을 선언했다는 사실만으로는 보호가 아니다. 규칙 파일이 실제로 범위를 좁히거나 읽을 수 없을 때만 확인필요이다."""
    target = adb.write_manifest(tmp_path, target_sdk=30, app_attrs=" ".join(f'android:{k}="@xml/{v}"' for k, v in attrs.items()))
    for name, text in files.items():
        adb.write_res_xml(target, name, text)
    device = adb.FakeAdb(shell={"dumpsys package": adb._dumpsys("HAS_CODE ALLOW_BACKUP", 30), "getprop": "33\n"})
    res = adb.run("adb.allow_backup", adb.make_ctx(target, adb=device))
    assert res.status == status and said in res.summary, (res.summary, res.evidence)
    assert any("규칙 파일" in line for line in res.evidence)


# ---------------------------------------------------------------------------- 기기 로그에 남은 식별자 (PRIVACY-04)

IDENTIFIER_LINES = ["imei=356938035643809", "IMEI 356938035643809", "android_id=9774d56d682e549c", "advertisingId: 38400000-8cf0-11bd-b23e-10b96e40000d", "mac 02:1a:3f:4b:5c:6d"]


def logcat(lines: list[str], params: dict, state: dict | None = None, alive: bool = True):
    device = adb.CursorAdb([f"12-30 10:00:0{i}.100 100 100 D/Tracker: {line}" for i, line in enumerate(lines)], {100: adb.PKG} if alive else {})
    return adb.run("adb.logcat_sensitive", adb.make_ctx(adb.android_target(), adb=device, state=state if state is not None else {}), params)


def test_an_identifier_in_logcat_is_a_lead_of_the_tracking_item():
    """로그에 남은 IMEI·광고 ID 는 증적으로 모으되 추적의 판정은 사람이 한다. 같은 줄을 판정에 쓰는 행에서는 그대로 취약이다."""
    params = check_params(item("08_privacy.yaml", "PRIVACY-04"), "adb.logcat_sensitive")
    state: dict = {}
    res = logcat(IDENTIFIER_LINES, params, state)
    assert res.status == "review" and f"{len(IDENTIFIER_LINES)}건" in res.summary and all(any(line in e for e in res.evidence) for line in IDENTIFIER_LINES), res.summary
    stopped = logcat([], params, state, alive=False)
    assert stopped.status == "review" and "앱 미실행" in stopped.summary and any(IDENTIFIER_LINES[0] in e for e in stopped.evidence)
    assert logcat(IDENTIFIER_LINES, {**params, "evidence_only": False}).status == "fail"
    quiet = logcat(["onResume", "serial port ready", "device_id=null"], params)
    assert quiet.status == "pass" and quiet.data["support_only"] is True


# ---------------------------------------------------------------------------- 분석 SDK 에 넘긴 값 (PRIVACY-09)

RESIDENT, CARD = "900101-1234567", "4111 1111 1111 1111"
SDK_NUMBERS = [("note", CARD), ("card_number", "4539148803436467"), ("rrn", RESIDENT), ("memo", f"주민번호 {RESIDENT}")]
SDK_DECLARED = [("user_email", "kim@demo.test"), ("phone", "010-1234-5678"), ("order_no", "2026122812345678"), ("note", RESIDENT), ("card_number", "****-****-****-1111"), ("card_number", "1234567812345678"), ("screen", "home")]


def sdk_row(tmp_path, os: str, pairs: list[tuple[str, str]], params: dict | None = None):
    """(판정, 이벤트마다의 태그). 이벤트 하나에 키와 값 하나를 넘긴다."""
    if os == "android":
        calls = [{"hook": "com.google.firebase.analytics.FirebaseAnalytics.setUserProperty", "args": [k, v]} for k, v in pairs]
        sent = droid_run(tmp_path, "sdk_data_android", calls, params={"rate": 1000, **(params or {})})
    else:
        calls = [f'__objc("FIRAnalytics", "+ setUserPropertyString:forName:", {{cls: "FIRAnalytics"}}, [{json.dumps(v)}, {json.dumps(k)}]);' for k, v in pairs]
        sent = ios_run(tmp_path, "sdk_data_ios", "__run(function () { " + " ".join(calls) + " });", rate=1000, **(params or {}))
    return replay(sent, f"sdk_data_{os}", "PRIVACY-09", os), tags_of(sent)


@node_only
@pytest.mark.parametrize("os", ["android", "ios"])
def test_a_resident_or_card_number_given_to_an_sdk_is_a_weakness_and_declared_data_is_a_lead(tmp_path, os):
    found, tags = sdk_row(tmp_path, os, SDK_NUMBERS)
    assert found.status == "fail" and "4건" in found.summary and "id-number" in found.summary and all("id-number" in t for t in tags), (found.summary, tags)
    asked, tags = sdk_row(tmp_path, os, SDK_DECLARED)
    assert asked.status == "review" and "대조" in asked.summary and not any("id-number" in t for t in tags), (asked.summary, tags)


@node_only
@pytest.mark.parametrize("os", ["android", "ios"])
def test_a_number_registered_as_a_marker_is_still_a_card_number(tmp_path, os):
    found, tags = sdk_row(tmp_path, os, [("note", CARD)], {"pii_markers": [CARD]})
    assert found.status == "fail" and {"marker", "id-number"} <= set(tags[0]), tags


@node_only
@pytest.mark.parametrize("os", ["android", "ios"])
def test_a_registered_password_given_to_an_sdk_is_a_weakness(tmp_path, os):
    """비밀번호는 모양이 없다. 등록한 값과 같을 때만 확정하고, 등록한 이메일과 전화번호는 선언한 수집일 수 있어 확인필요로 둔다."""
    password = "Zeta!" + "Kilo482"
    pairs = [("note", password), ("user_email", "kim@demo.test"), ("phone", "010-1234-5678")]
    with known.using([("kim@demo.test", "이메일"), ("010-1234-5678", "전화번호")]):
        assert sdk_row(tmp_path, os, pairs)[0].status == "review"
    with known.using([(password, "비밀번호"), ("kim@demo.test", "이메일")]):
        found, _ = sdk_row(tmp_path, os, pairs)
        assert found.status == "fail" and "1건" in found.summary and any(password in line and "비밀번호" in line.rpartition("[")[2] for line in found.evidence), found.evidence
        assert sdk_row(tmp_path, os, pairs[1:])[0].status == "review"
    with known.using(learned=[known.Value(password, "비밀번호", known.LEARNED, "로그인 요청의 password")]):
        assert sdk_row(tmp_path, os, pairs)[0].status == "fail"


@node_only
def test_a_registered_number_is_certain_and_a_registered_token_is_not(tmp_path):
    """이름 없이 넘긴 주민등록번호는 등록한 값과 같으면 확실하다. 토큰은 그 SDK 에 넘기려고 발급한 것일 수 있다."""
    token = "tk9" + "Qm2VbT5nR8wLx4Zc7"
    with known.using([(RESIDENT, "주민등록번호"), (token, "토큰")]):
        assert [sdk_row(tmp_path, "android", [("note", value)])[0].status for value in (RESIDENT, token)] == ["fail", "review"]


@node_only
def test_a_mark_on_a_stored_mail_address_does_not_decide_the_sdk_row(tmp_path):
    mail = known.Value("kim@demo.test", "이메일", known.REGISTERED, "점검자가 민감하다고 표시한 값", marked=True)
    with known.using([mail]):
        assert sdk_row(tmp_path, "android", [("user_email", mail.value)])[0].status == "review"


# ---------------------------------------------------------------------------- 입력 필드: 일회용 번호와 비밀번호 표시 버튼 (PLATFORM-11)

FAILS = {"unmasked", "sensitive-field-unmasked", "sensitive-field-cache-eligible"}


def ios_field(ident: str, hint: str = "", secure: int = 0, content: str | None = None, **extra) -> dict:
    return {"cls": "UITextField", "m": {"isSecureTextEntry": secure, "autocorrectionType": 0, "spellCheckingType": 0, "textContentType": content, "keyboardType": 0, "placeholder": hint,
                                        "accessibilityIdentifier": ident, "accessibilityLabel": None, "text": "", **extra}}


def ios_field_row(tmp_path, steps: list[str], **objects: dict):
    """(판정, 이벤트마다의 태그). steps 는 objects 의 이름을 쓰는 JS 문장이다."""
    declared = "".join(f"const {name} = {json.dumps(spec, ensure_ascii=False)}; " for name, spec in objects.items())
    sent = ios_run(tmp_path, "text_fields_ios", "__run(function () { " + declared + " ".join(steps) + " });", rate=1000)
    return replay(sent, "text_fields_ios", "PLATFORM-11", "ios"), tags_of(sent)


def focus(name: str) -> str:
    return f'__objc("UITextField", "- becomeFirstResponder", {name}, [], 1);'


def leave(name: str) -> str:
    return f'__objc("UITextField", "- resignFirstResponder", {name}, [], 1);'


def show(name: str) -> str:
    return f'__objc("UITextField", "- setSecureTextEntry:", {name}, [0]); {name}.m.isSecureTextEntry = 0;'


@node_only
@pytest.mark.parametrize("ident, hint, code", [("", "", True), ("code", "6자리 숫자", True), ("login.email", "이메일", True), ("et_otp", "OTP", True), ("login.password", "비밀번호", False), ("pin", "PIN", False)])
def test_the_one_time_code_content_type_does_not_make_a_secret_field(tmp_path, ident, hint, code):
    """문자로 받은 번호를 자동으로 채우는 필드는 화면에 보이는 것이 관례이다. 비밀번호 필드에 자동 완성을 막으려고 지정한 oneTimeCode 는 비밀번호이다."""
    res, tags = ios_field_row(tmp_path, [leave("f")], f=ios_field(ident, hint, content="one-time-code"))
    assert ("one-time-code" in tags[0], bool(FAILS & set(tags[0])), res.status) == ((True, False, "review") if code else (False, True, "fail")), (tags, res.summary)


@node_only
def test_a_password_content_type_stays_a_password_field(tmp_path):
    res, tags = ios_field_row(tmp_path, [leave("f")], f=ios_field("otp", "OTP", content="password"))
    assert res.status == "fail" and "one-time-code" not in tags[0]


@node_only
@pytest.mark.parametrize("steps", [[focus("f"), show("f"), leave("f")], [show("f"), focus("f"), leave("f")], [leave("f"), show("f"), focus("f")]], ids=["after-focus", "before-focus", "again"])
def test_showing_a_password_with_the_eye_button_is_not_a_missing_mask(tmp_path, steps):
    res, tags = ios_field_row(tmp_path, steps, f=ios_field("login.password", "비밀번호", secure=1, window={"cls": "UIWindow"}))
    assert res.status == "review" and not FAILS & set(sum(tags, [])) and {"unmask-toggle", "sensitive-field"} <= set(tags[-1]), (tags, res.summary)


@node_only
@pytest.mark.parametrize("steps", [[focus("f")], [show("s"), focus("s")], [focus("s"), show("s"), leave("s"), leave("f")]], ids=["never-secure", "off-before-shown", "another-field"])
def test_a_password_field_that_was_never_masked_on_screen_is_a_weakness(tmp_path, steps):
    """화면에 나오기 전에 보안 입력을 끈 필드와, 이름이 같아도 다른 필드는 가려진 적이 없다."""
    res, tags = ios_field_row(tmp_path, steps, f=ios_field("login.password", "비밀번호"), s=ios_field("login.password", "비밀번호", secure=1))
    assert res.status == "fail" and FAILS - {"unmasked"} <= set(tags[-1]), (tags, res.summary)
