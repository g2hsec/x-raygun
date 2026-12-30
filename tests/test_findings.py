"""근거 표(xraygun.findings): 점검이 남긴 증적 줄을 위치·이름·값으로 나누고, 드러난 값을 표시하고, 빠지거나 두 번 나오는 근거가 없게 한다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import time

import pytest

import xraygun.checks  # noqa: F401  플러그인 등록
from xraygun import findings, knowledge
from xraygun.checklist import builtin_checklists, load_checklist
from xraygun.checks.base import REGISTRY, CheckContext
from xraygun.checks.demo import DemoAdb
from xraygun.config import demo_project
from xraygun.models import CheckItem, CheckSpec, ItemState, Status

JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ.sig"
AUTH = "shared_prefs/auth.xml"
OFFLINE = ("source.", "secrets.", "manifest.", "adb.", "apk.")          # 네트워크와 후킹 서비스 없이 실행하는 점검


def result(status: str, *evidence: str, **data) -> dict:
    return {"status": status, "summary": "", "evidence": list(evidence), "data": data}


def item(*checks, id: str = "TEST-01", severity: str = "high") -> CheckItem:
    specs = [CheckSpec(name=c) if isinstance(c, str) else CheckSpec(name=c[0], params=c[1]) for c in checks]
    return CheckItem(id=id, group="TEST", title="시험 항목", severity=severity, checks=specs)


def state(status: str, **results) -> ItemState:
    return ItemState(status=Status(status), results={name.replace("__", "."): row for name, row in results.items()})


def table(check: str, status: str, *evidence: str, params: dict | None = None, id: str = "TEST-01", **data) -> list[dict]:
    """점검 하나의 결과로 만든 표. 모든 줄이 표나 조건 가운데 한 곳에만 있는지도 함께 본다."""
    one, now = item((check, params or {}), id=id), ItemState(status=Status(status), results={check: result(status, *evidence, **data)})
    found = findings.rows(one, now)
    accounted(evidence, found, findings.notes(one, now))
    return found


def accounted(evidence, found, noted) -> None:
    raws = [line for row in found for line in row["raw"].split("\n")]
    for text in evidence:
        for line in filter(str.strip, text.split("\n")):
            shown, aside = line in raws, line.strip() in "\n".join(noted)
            assert shown != aside, line
    for row in found:
        assert all(0 <= start < end <= len(row["value"]) for start, end in row["spans"]), row
        assert row["spans"] or not row["exposed"], row


def short(found: list[dict]) -> list[tuple[str, str, str]]:
    return [(row["where"], row["name"], row["value"]) for row in found]


def marked(row: dict) -> list[str]:
    return [row["value"][start:end] for start, end in row["spans"]]


# ---------------------------------------------------------------------------- 저장소
def test_store_line_becomes_the_contract_row():
    line = f'민감 키: {AUTH}: <string name="user_pw">P@ssw0rd!</string>'
    assert table("adb.prefs_plaintext", "fail", line) == [{
        "where": AUTH, "name": "user_pw", "value": "P@ssw0rd!", "exposed": True, "spans": [[0, 9]], "kind": "store", "check": "adb.prefs_plaintext",
        "status": "fail", "ref": {"tab": "stores", "path": AUTH, "key": "user_pw"}, "raw": line}]


def test_same_key_found_by_two_rules_is_one_row():
    unsigned = JWT.rpartition(".")[0]
    found = table("adb.prefs_plaintext", "fail", f"[JWT] {unsigned} ({AUTH}: auth_token)", f'민감 키: {AUTH}: <string name="auth_token">{JWT}</string>')
    assert short(found) == [(AUTH, "auth_token", JWT)]
    assert marked(found[0]) == [JWT] and len(found[0]["raw"].split("\n")) == 2


def test_same_value_under_two_keys_stays_two_rows():
    found = table("adb.prefs_plaintext", "fail", *(f'민감 키: {AUTH}: <string name="{name}">P@ssw0rd!</string>' for name in ("user_pw", "user_pw_confirm")))
    assert [row["name"] for row in found] == ["user_pw", "user_pw_confirm"]


def test_database_rows_name_table_and_column():
    found = table("adb.sqlite_scan", "fail", "app.db: 20480 bytes, SQLite 3 형식, 테이블 3개 5행 조회",
                  "    CREATE TABLE users: 민감 컬럼 password=P@ssw0rd! 1행, card_number=1234-5678-9012-3456 1행", "    CREATE TABLE members: 민감 컬럼 pin_code (저장 값 없음)")
    assert short(found) == [("databases/app.db", "users.password", "P@ssw0rd!"), ("databases/app.db", "users.card_number", "1234-5678-9012-3456"),
                            ("databases/app.db", "members.pin_code", "저장 값 없음")]
    assert found[0]["ref"] == {"tab": "stores", "path": "databases/app.db", "key": "users.password"}
    assert [row["exposed"] for row in found] == [True, True, False]
    assert found[2]["status"] == "review"               # 저장된 값이 없는 컬럼은 취약의 근거가 아니다


def test_open_file_mode_and_shared_file_value():
    found = table("adb.file_permissions", "fail", "파일: -rw-rw-r-- files/debug_report.txt (world-readable)",
                  "[휴대폰번호] 010-1234-5678 (/sdcard/Android/data/app/files/a.csv) 외 1건")
    assert short(found) == [("/sdcard/Android/data/app/files/a.csv", "휴대폰번호 외 1건", "010-1234-5678"), ("files/debug_report.txt", "파일 권한", "-rw-rw-r-- (world-readable)")]


# ---------------------------------------------------------------------------- 코드
CODE = "com/demo/A.java"


def test_grep_order_decides_status_and_unknown_calls_do_not_count():
    evidence = (f'[키 상수] {CODE}:15: private static final String DES_KEY = "12345678";', f"[키 사용] {CODE}:18: new SecretKeySpec(DES_KEY.getBytes(), \"DES\")",
                "그 밖의 확인 대상 호출 1건 (안전 여부를 코드만으로 알 수 없음)", f"[암호 호출] {CODE}:30: Cipher.getInstance(name)")
    params = {"mode": "match_is_fail"}
    found = table("source.grep", "fail", *evidence, params=params, counts={"키 상수": 1}, review_hits=1)
    assert [(row["name"], row["status"]) for row in found] == [("키 상수", "fail"), ("키 사용", "review"), ("암호 호출", "review")]
    assert found[0]["where"] == "A.java 15줄" and found[0]["ref"] == {"tab": "code", "file": CODE, "line": 15}
    assert marked(found[0]) == ["12345678"]             # 취약으로 판정한 줄의 상수만 드러난 값이다
    only_unknown = state("review", source__grep=result("review", *evidence[2:], counts={}, review_hits=0))
    assert not findings.suspect(item(("source.grep", params)), only_unknown)


def test_implementation_trace_is_pass_and_ask_is_review():
    found = table("source.grep", "review", f"[검사 없음] {CODE}:4: a()", f"[루팅 검사] {CODE}:9: isRooted()", params={"mode": "match_is_pass"}, counts={"루팅 검사": 1}, review_hits=1)
    assert {row["name"]: row["status"] for row in found} == {"검사 없음": "review", "루팅 검사": "pass"}


def test_code_row_is_never_worse_than_its_check():
    row, = table("source.grep", "review", f"[키 사용] {CODE}:18: new SecretKeySpec(raw, \"AES\")", params={"mode": "match_is_fail"}, counts={"키 사용": 1})
    assert row["status"] == "review"


def test_secret_in_a_resource_is_named_by_its_attribute():
    """주소 안의 값에 `https` 나 태그 이름이 붙지 않아야 한다."""
    one = item("source.grep", "secrets.scan")
    now = state("fail", source__grep=result("fail", '[주소의 계정] res/values/strings.xml:42: <string name="test_url">https://adm1n:passw0rd@dev.demo.test</string>', counts={"주소의 계정": 1}),
                secrets__scan=result("fail", "res/values/strings.xml:42: URL 내 Basic 인증 자격증명 adm1n:passw0rd"))
    assert short(findings.rows(one, now)) == [("strings.xml 42줄", "test_url", "adm1n:passw0rd")]


def test_secret_and_its_code_line_are_one_row_named_by_the_variable():
    key = "AKIAIOSFODNN7EXAMPLE"
    one = item("source.grep", "secrets.scan")
    now = state("fail", source__grep=result("fail", f'[하드코딩 키] {CODE}:7: String awsKeyId = "{key}";', counts={"하드코딩 키": 1}),
                secrets__scan=result("fail", f"{CODE}:7: AWS Access Key ID {key}"))
    found = findings.rows(one, now)
    assert short(found) == [("A.java 7줄", "awsKeyId", key)] and marked(found[0]) == [key]
    assert len(found[0]["raw"].split("\n")) == 2


def test_secret_and_its_string_in_the_binary_are_one_row():
    one, now = item("secrets.scan", "ios.binary_strings"), state(
        "fail", secrets__scan=result("fail", "DemoApp.app/DemoApp: AWS Access Key ID AKIAIOSFODNN7EXAMPLE"),
        ios__binary_strings=result("fail", "[AWS Access Key ID] DemoApp: aws_access_key_id=AKIAIOSFODNN7EXAMPLE"))
    row, = findings.rows(one, now)
    assert (row["name"], row["status"], marked(row)) == ("aws_access_key_id", "fail", ["AKIAIOSFODNN7EXAMPLE"])


def test_public_key_is_listed_but_not_exposed():
    found = table("secrets.scan", "review", "res/values/strings.xml:3: Google API 키 AIzaSyD-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK")
    assert found[0]["name"] == "Google API 키" and not found[0]["exposed"]


# ---------------------------------------------------------------------------- 설정
def test_components_with_the_same_value_stay_apart():
    found = table("manifest.exported", "fail", *(f"[activity] com.demo.{name} exported=명시 permission=없음 → 보호 없음" for name in ("PayActivity", "LinkActivity")),
                  "[service] com.demo.Sync exported=명시 permission=com.demo.S(protectionLevel=signature) → signature 수준 보호")
    assert [(row["name"], row["status"]) for row in found] == [("PayActivity (화면)", "fail"), ("LinkActivity (화면)", "fail"), ("Sync (서비스)", "pass")]
    assert {row["kind"] for row in found} == {"manifest"}


def test_network_config_counts_only_the_weakness_of_the_item():
    lines = ("AndroidManifest.xml: networkSecurityConfig=@xml/nsc, usesCleartextTraffic=None", "NSC 파일: res/xml/nsc.xml (domain-config 1개)",
             "    cleartextTrafficPermitted=true: base-config", '    사용자 CA 신뢰: base-config: certificates src="user"', "    pin-set: domain-config[a.test]: pin 2개, 만료 2030-12-31")
    seen = {id: {row["name"]: row["status"] for row in table("manifest.nsc", "fail", *lines, id=id)} for id in ("NETWORK-01", "NETWORK-05")}
    assert seen == {"NETWORK-01": {"평문 허용": "fail", "사용자 CA 신뢰": "review", "pin-set": "pass"},
                    "NETWORK-05": {"평문 허용": "review", "사용자 CA 신뢰": "fail", "pin-set": "pass"}}
    only_other = state("review", manifest__nsc=result("review", *lines))
    assert not findings.suspect(item("manifest.nsc", id="NETWORK-06"), only_other)


@pytest.mark.parametrize("check, line, name, value", [
    ("manifest.debuggable", '<application android:debuggable="true">', "android:debuggable", "true"),
    ("manifest.min_sdk", "minSdk=21(Android 5.0) (apktool.yml)", "minSdk", "21 (Android 5.0)"),
    ("manifest.target_sdk", "AndroidManifest.xml: targetSdk=28", "targetSdk", "28"),
    ("manifest.allow_backup", "device-transfer(기기 간 전송(D2D)): 규칙 없음 → 전체 허용", "device-transfer(기기 간 전송(D2D))", "규칙 없음 → 전체 허용"),
    ("manifest.permissions", "위험 권한(런타임): android.permission.CAMERA", "위험 권한(런타임)", "android.permission.CAMERA"),
    ("ios.plist_ats", "NSAllowsArbitraryLoads=true → 모든 도메인에 대해 ATS 비활성화", "NSAllowsArbitraryLoads", "true → 모든 도메인에 대해 ATS 비활성화"),
    ("ios.plist_url_schemes", "URL 스킴 demoapp:// (CFBundleURLName=-, CFBundleTypeRole=-)", "URL 스킴", "demoapp:// (CFBundleURLName=-, CFBundleTypeRole=-)"),
])
def test_setting_lines_split_into_name_and_value(check, line, name, value):
    assert short(table(check, "fail", line)) == [(short(table(check, "fail", line))[0][0], name, value)]


# ---------------------------------------------------------------------------- 기기, 로그, 라이브러리
@pytest.mark.parametrize("check, line, where, name, value, secret", [
    ("adb.logcat_sensitive", "[비밀번호] 12-29 10:00:00.123  1234  1250 D Login   : user=demo password=P@ssw0rd!", "기기 로그 Login", "비밀번호", "user=demo password=P@ssw0rd!", ["P@ssw0rd!"]),
    ("adb.clipboard", "10:00:00 [카드번호] 1234-5678-9012-3456 (label=계좌번호)", "클립보드", "카드번호", "1234-5678-9012-3456", ["1234-5678-9012-3456"]),
    ("adb.flag_secure", "Window{s1 u0 com.demo/com.demo.LoginActivity} → FLAG_SECURE 없음", "화면 LoginActivity", "FLAG_SECURE", "없음", []),
    ("adb.webview_debug", "페이지: 계좌 조회 (https://bank.test/a)", "열린 웹 페이지", "계좌 조회", "https://bank.test/a", []),
    ("adb.frida_detection", "TCP 27042(frida-server 기본 포트) LISTEN", "점검 휴대폰", "열린 포트", "TCP 27042(frida-server 기본 포트) LISTEN", []),
    ("adb.debuggable", "flags=[ DEBUGGABLE HAS_CODE ]", "설치된 앱", "flags", "DEBUGGABLE", []),
    ("sca.osv", "com.squareup.okhttp3:okhttp@3.12.0: CVE-2021-0341", "앱에 든 라이브러리", "okhttp", "com.squareup.okhttp3:okhttp@3.12.0: CVE-2021-0341", []),
])
def test_device_log_and_library_lines(check, line, where, name, value, secret):
    row, = table(check, "fail", line)
    assert (row["where"], row["name"], row["value"], marked(row)) == (where, name, value, secret)


def test_environment_traces_count_only_when_the_app_ran():
    line = "su 바이너리: /system/xbin/su"
    assert findings.suspect(item("adb.root_detection"), state("review", adb__root_detection=result("review", line))) is False
    assert table("adb.root_detection", "fail", line)[0]["status"] == "fail"


def test_the_running_app_comes_before_the_traces_of_the_phone():
    """휴대폰의 흔적만으로는 결함이 아니다. 그 휴대폰에서 앱이 실행된 것이 제목의 근거이다."""
    found = table("adb.root_detection", "fail", "su 바이너리: /system/xbin/su", "build.tags: test-keys", "앱 프로세스: 실행 중 (pid 12345)")
    assert [row["name"] for row in found] == ["앱 프로세스", "su 바이너리", "build.tags"]


def test_libraries_without_a_known_defect_are_not_a_ground():
    """등록된 취약점이 없거나 조회하지 못한 라이브러리의 목록은 의심할 근거가 아니다."""
    line = "com.squareup.okhttp3:okhttp@4.12.0 (Maven, META-INF/okhttp.version)"
    assert [row["status"] for row in table("sca.osv", "pass", line)] == ["pass"]
    data = findings.payload(item("sca.osv"), state("review", sca__osv=result("review", line)), "android")
    assert (data["suspect"], data["finding_count"], data["top"]) == (False, 0, None)
    assert findings.suspect(item("manifest.min_sdk"), state("review", manifest__min_sdk=result("review", "minSdk=21 (Android 5.0)")))


def test_failure_known_only_from_the_summary_has_a_row():
    """값이 없다는 사실로 취약인 결과(보호 구현 없음)도 표에 이유가 보여야 한다."""
    absent = {**result("fail", "점검 파일 12개"), "summary": "보호 구현 없음 → 취약"}
    row, = findings.rows(item("source.grep"), state("fail", source__grep=absent))
    assert (row["where"], row["name"], row["value"], row["status"]) == ("점검 결과", "판정", "보호 구현 없음 → 취약", "fail")
    shown = {**result("fail", "android:debuggable=true"), "summary": "디버그 빌드"}
    assert [row["name"] for row in findings.rows(item("manifest.debuggable"), state("fail", manifest__debuggable=shown))] == ["android:debuggable"]


def test_only_the_certificate_subject_fails_a_signature():
    found = table("apk.signing_cert", "fail", "서명 체계: v1, v2", "서명자 인증서: CN=Android Debug, O=Android, C=US")
    assert {row["name"]: row["status"] for row in found} == {"서명자 인증서": "fail", "서명 체계": "review"}


# ---------------------------------------------------------------------------- iOS 앱 묶음
def test_ats_failure_keeps_other_exceptions_as_questions():
    found = table("ios.plist_ats", "fail", "NSAllowsArbitraryLoads=true → 모든 도메인에 대해 ATS 비활성화 (평문 HTTP·취약 TLS 허용)",
                  "예외 도메인 cdn.demo.test: NSExceptionRequiresForwardSecrecy=false → 전방향 비밀성 미보장 암호 스위트 허용",
                  "PlugIns/DemoShare.appex: NSAllowsArbitraryLoadsInWebContent=true → WebView 콘텐츠에 한해 ATS 예외, 로드 콘텐츠 출처 확인")
    assert [(row["where"], row["name"], row["status"]) for row in found] == [
        ("Info.plist", "NSAllowsArbitraryLoads", "fail"), ("Info.plist", "예외 도메인 cdn.demo.test", "review"),
        ("Info.plist (DemoShare.appex)", "NSAllowsArbitraryLoadsInWebContent", "review")]


def test_entitlement_and_its_effect_are_one_row():
    found = table("ios.entitlements", "fail", "get-task-allow=true → 디버거 연결(task_for_pid) 허용, 배포 빌드 부적합", "get-task-allow=true",
                  "PlugIns/DemoShare.appex: entitlements 출처: 실행파일 코드서명 블록", "application-identifier=ABCDE12345.com.demo.app")
    assert [(row["name"], row["status"]) for row in found] == [("get-task-allow", "fail"), ("application-identifier", "review")]
    absent = table("ios.entitlements", "review", "PlugIns/DemoShare.appex: com.apple.developer.default-data-protection 미설정 → 기본 보호 클래스 적용",
                   "PlugIns/DemoShare.appex: com.apple.developer.default-data-protection=미설정")
    assert [(row["where"], row["name"]) for row in absent] == [("entitlements (DemoShare.appex)", "com.apple.developer.default-data-protection")]


def test_binary_without_protection_fails_and_a_swift_note_asks():
    found = table("ios.binary_protections", "fail", "arm64 PIE 미적용 → ASLR 효과 저하", "실행파일: DemoApp (1개 아키텍처)",
                  "PlugIns/DemoShare.appex/DemoShare arm64 Swift 전용 바이너리 → 스택 보호 심볼 부재는 언어 특성")
    assert [(row["where"], row["name"], row["status"]) for row in found] == [
        ("실행 파일", "arm64 PIE 미적용", "fail"), ("실행 파일 (DemoShare.appex)", "arm64 Swift 전용 바이너리", "review")]


# ---------------------------------------------------------------------------- 후킹
FRAME = "    at com.demo.OtpActivity.copyCode(OtpActivity.java:52)"


def hook(*evidence: str, status: str = "fail", **data) -> list[dict]:
    return table("hook.observe", status, *evidence, params={"fail_tags": ["plaintext-sensitive", "sensitive"], "pass_tags": ["encrypted"]}, **data)


def test_hook_call_keeps_key_value_stack_and_event_link():
    found = hook("[10:00:00] 신규 android.app.SharedPreferencesImpl$EditorImpl.putString(user_pw, hunter2!x) [prefs, plaintext-sensitive] ×2", FRAME, event_refs=["hk-1:17"])
    row, = found
    assert (row["where"], row["name"], row["value"]) == ("SharedPreferencesImpl$EditorImpl.putString", "user_pw", "hunter2!x")
    assert row["frame"] == FRAME.strip() and row["exposed"] and row["ref"] == {"tab": "hooks", "ref": "hk-1:17"}


def test_hook_event_without_reference_has_no_link():
    assert hook("[10:00:00] api.call(x) → y [other]", status="review")[0]["ref"] is None


@pytest.mark.parametrize("line, name, value, secret", [
    ("android.content.ClipboardManager.setPrimaryClip(label=otp, 482913, items=1) [clipboard, sensitive]", "otp", "482913, items=1", ["482913"]),
    ("a.B.putString(auth_token) [prefs]", "auth_token", "값 기록 없음", []),
    (f"-[NSUserDefaults setObject:forKey:](key=auth_token, value={JWT}, suite=standard, type=text) [plaintext-sensitive]", "auth_token", JWT, [JWT]),
    ("a.B.putString(auth_token, <masked:28>) [plaintext-sensitive]", "auth_token", "<masked:28>", []),
])
def test_hook_argument_forms(line, name, value, secret):
    row, = hook(f"[10:00:00] {line}")
    assert (row["name"], row["value"], marked(row)) == (name, value, secret)


KEYCHAIN = "[10:00:0{}] SecItemAdd(genp, service=com.example.demoapp, account=alice.kim@demo.test, accessible=WhenUnlocked) → status=0 [keychain{}]"


def test_the_account_name_of_a_keychain_item_is_not_an_exposed_value():
    row, = hook(KEYCHAIN.format(0, ", always"), status="review")
    assert not row["exposed"] and marked(row) == [] and "account=alice.kim@demo.test" in row["value"]
    row, = hook("[10:00:00] SecItemAdd(genp, account=alice.kim@demo.test, label=password=P@ssw0rd!) [keychain]", status="review")
    assert marked(row) == ["P@ssw0rd!"]                         # 이름이 아닌 자리에 적힌 값은 그대로 표시한다


def test_keychain_use_is_no_ground_for_a_plaintext_store():
    """키체인은 값을 암호화해 저장한다. 사용한 기록만으로는 평문 저장을 의심하지 않고, 실제로 저장한 기록보다 뒤에 놓인다."""
    params = {"fail_tags": ["plaintext-sensitive"], "review_tags": ["keychain", "prefs-write"]}
    lines = [KEYCHAIN.format(0, ""), KEYCHAIN.format(1, ", always"), "[10:00:02] -[NSUserDefaults setObject:forKey:](saved_password) [prefs-write]"]
    found = table("hook.observe", "review", *lines, params=params)
    assert (found[0]["where"], found[0]["name"], found[0]["value"]) == ("-[NSUserDefaults setObject:forKey:]", "saved_password", "값 기록 없음")
    assert not findings.suspect(item(("hook.observe", params)), state("review", hook__observe=result("review", lines[0])))


def test_hook_status_follows_the_tags():
    found = hook("[10:00:00] a.B.one(k) [encrypted]", "[10:00:01] a.B.two(k) [sensitive]", "[10:00:02] a.B.three(k) [other]")
    assert {row["where"]: row["status"] for row in found} == {"B.one": "pass", "B.two": "fail", "B.three": "review"}


def test_event_matching_a_pattern_takes_the_status_of_the_pattern():
    line = "[10:00:00] a.B.run(x) [other, 패턴:키 노출]"
    for given, status in (("review", "review"), ("fail", "fail")):
        row, = table("hook.observe", "fail", line, params={"pattern_status": given})
        assert row["status"] == status


@pytest.mark.parametrize("line, counted", [
    ("okhttp3.CertificatePinner.check(api.demo.test, pins=2) → ok [pin-ok]", False),
    ("javax.crypto.Cipher.getInstance(AES/GCM/NoPadding) → Cipher [cipher]", False),
    ("javax.crypto.Cipher.getInstance(AES/CBC/PKCS5Padding) → Cipher [cipher]", True),
    ("javax.net.ssl.HostnameVerifier.verify(api.demo.test) → true [hostname-verifier-true]", True),
])
def test_protective_event_is_not_a_ground_for_suspicion(line, counted):
    params = {"review_tags": ["pin-ok", "cipher", "hostname-verifier-true"]}
    assert findings.suspect(item(("hook.observe", params)), state("review", hook__observe=result("review", f"[10:00:00] {line}"))) is counted


def test_ios_block_call_and_script_verdict_are_split():
    row, = hook("[10:00:00] completionHandler(NSURLSessionAuthChallengeDisposition)(disposition=useCredential, host=a.test) [trust-eval]", status="review")
    assert (row["where"], row["value"]) == ("completionHandler(NSURLSessionAuthChallengeDisposition)", "disposition=useCredential, host=a.test")
    row, = hook("[10:00:00] 판정 메시지(fail) 고정 IV 사용 (-[DemoCrypto encrypt:]) [iv-fixed]")
    assert (row["where"], row["name"], row["value"]) == ("-[DemoCrypto encrypt:]", "스크립트 판정", "고정 IV 사용")


# ---------------------------------------------------------------------------- 트래픽
def test_flow_row_links_to_its_request():
    found = table("flow.sensitive", "fail", "[10:00:00] HTTP POST https://api.demo.test:443/v1/login?a=1 → 200 | 1차 | [비밀번호] 요청 본문: user=kim&password=Demo-Pass-2026",
                  "[10:00:01] HTTP GET https://api.demo.test:443/v1/me → 200 | 1차 | [휴대폰번호] 응답 본문: {\"phone\": \"010-1234-5678\"}", flow_ids=["f-1", "f-2"])
    assert [(row["where"], row["name"], marked(row)) for row in found] == [("POST api.demo.test/v1/login", "비밀번호 (요청 본문)", ["Demo-Pass-2026"]),
                                                                       ("GET api.demo.test/v1/me", "휴대폰번호 (응답 본문)", ["010-1234-5678"])]
    assert [row["ref"] for row in found] == [{"tab": "flows", "id": "f-1"}, {"tab": "flows", "id": "f-2"}]


def test_cleartext_request_and_host_verdict():
    row, = table("flow.cleartext", "fail", "[10:00:00] HTTP GET http://cdn.demo.test:80/c.json → 200 | cleartext", flow_ids=["f-3"])
    assert (row["where"], row["value"], row["status"], row["kind"]) == ("GET cdn.demo.test/c.json", "http://cdn.demo.test/c.json", "fail", "flow")
    host, = table("flow.pinning", "review", "[호스트] api.demo.test 복호화 0건 · 핸드셰이크 실패 1건 | review: 원인 확인")
    assert (host["where"], host["name"], host["value"], host["status"]) == ("api.demo.test", "인증서 고정", "원인 확인", "review")


def test_pinning_verdict_of_a_host_comes_before_its_requests():
    """인증서 고정의 근거는 호스트의 판정이다. 요청 줄은 내용이 보였다는 뜻이므로 요청에 있는 다른 문제의 이름을 붙이지 않는다."""
    found = table("flow.pinning", "fail", "[10:00:00] HTTP GET https://api.demo.test:443/v1/me?access_token=rt_9f8e7d6c5b4a3f2e1d0c → 200 | token_in_url, decrypted",
                  "[호스트] api.demo.test 복호화 1건 | fail: 프록시 CA 로 내용이 보임", flow_ids=["f-1"])
    assert [(row["where"], row["name"], row["status"]) for row in found] == [("api.demo.test", "인증서 고정", "fail"), ("GET api.demo.test/v1/me", "복호화된 요청", "fail")]
    assert marked(found[1]) == ["rt_9f8e7d6c5b4a3f2e1d0c"]


def test_tls_rows_follow_the_floor_of_the_check():
    old = "[10:00:00] TLS 협상 api.demo.test:443 → client=TLSv1.2 server=TLSv1.2 | client=TLSv1.2 server=TLSv1.2 cipher=ECDHE-RSA-AES128-GCM-SHA256"
    floor = "프록시 최소 버전 TLSv1, 기준 {}"
    status = [next(row["status"] for row in table("flow.cleartext", "fail", floor.format(version), old) if row["kind"] == "flow") for version in ("TLSv1.2", "TLSv1.3")]
    assert status == ["review", "fail"]


def test_host_without_a_verdict_is_an_observation():
    line = "[호스트] api.demo.test 다른 신뢰 조건에서 복호화 3건"
    row, = table("flow.pinning", "review", line)
    assert (row["where"], row["name"]) == ("api.demo.test", "인증서 고정")
    assert not findings.suspect(item("flow.pinning"), state("review", flow__pinning=result("review", line)))


# ---------------------------------------------------------------------------- 표 전체
@pytest.mark.parametrize("check", sorted(set(REGISTRY) | {"custom.plugin"}))
def test_malformed_lines_are_kept_once(check):
    """잘리거나 짝이 맞지 않는 줄도 버리거나 두 번 보여 주지 않으며, 행의 판정은 점검의 결과보다 나쁘지 않다."""
    lines = ("((((", ": ", ": a", "=", "[", "[a] ", "[a] b:", "→ 값", "이름 → ", "[10:00:00] ", "[10:00:00] a.b(", "PlugIns/X.appex: ", "민감 키: ", "\u200b", "a" * 5000, "\x00\t|{}", "<a", "값\n    들여쓴 줄")
    for status, limit in (("fail", 0), ("review", 1), ("pass", 2)):
        for row in (row for line in lines for row in table(check, status, line)):
            assert row["where"].strip() and row["name"].strip() and findings.STATUS_ORDER[row["status"]] >= limit


def test_condition_lines_go_to_notes():
    lines = ("접근 방식: run-as(debuggable)", "이번 읽기 0 bytes, 변경 없는 파일 4개는 이전 판정 재사용", "증적 파일: evidence/prefs.txt")
    one, now = item("adb.prefs_plaintext"), state("review", adb__prefs_plaintext=result("review", *lines))
    assert findings.rows(one, now) == [] and findings.notes(one, now) == list(lines)
    assert not findings.suspect(one, now)


def test_skipped_check_has_notes_only():
    one, now = item("adb.clipboard"), state("pending", adb__clipboard=result("skip", "기기 연결 없음"))
    assert (findings.rows(one, now), findings.notes(one, now)) == ([], ["기기 연결 없음"])


def test_unknown_line_keeps_the_whole_text():
    assert short(table("custom.plugin", "review", "나눌 수 없는 줄 그대로")) == [("점검 결과", "확인 내용", "나눌 수 없는 줄 그대로")]


def test_exposed_rows_come_first_and_limit_cuts_the_end():
    lines = [f'민감 키: shared_prefs/s{i}.xml: <string name="refresh_token">rt_9f8e7d6c5b4a3f2e1d0c{i}</string>' for i in range(5)]
    one, now = item("adb.file_permissions", "adb.prefs_plaintext"), state(
        "fail", adb__file_permissions=result("fail", "파일: -rw-rw-r-- files/a.txt (world-readable)"), adb__prefs_plaintext=result("fail", *lines))
    found = findings.rows(one, now)
    assert [row["exposed"] for row in found] == [True] * 5 + [False]
    assert findings.rows(one, now, limit=2) == found[:2]


def test_worse_verdict_comes_before_an_exposed_value():
    """제목은 취약 행이 뒷받침한다. 드러난 값이 있어도 확인필요 행은 그 뒤에 놓인다."""
    one, now = item("adb.file_permissions", "adb.prefs_plaintext"), state(
        "fail", adb__file_permissions=result("fail", "파일: -rw-rw-r-- files/a.txt (world-readable)"),
        adb__prefs_plaintext=result("review", f'민감 키: {AUTH}: <string name="refresh_token">rt_9f8e7d6c5b4a3f2e1d0c</string>'))
    found = findings.rows(one, now)
    assert [(row["status"], row["exposed"]) for row in found] == [("fail", False), ("review", True)]
    top = findings.payload(one, now, "android")["top"]
    assert top["name"] == found[0]["name"] and not top["exposed"]


def test_conclusion_of_a_check_comes_after_an_exposed_value():
    """판정 문구만 옮긴 행은 근거가 아니라 결론이다. 드러난 값이 없으면 취약의 이유를 적은 유일한 행이므로 먼저 놓인다."""
    def names(*calls: str) -> list[str]:
        lines = [f"[10:00:0{i}] a.B.putString({call}) [prefs-write]" for i, call in enumerate(calls)]
        told = {**result("fail", *lines), "summary": "저장 호출 관측 → 취약"}
        return [row["name"] for row in findings.rows(item(("hook.observe", {"scripts": ["custom_demo"]})), state("fail", hook__observe=told))]
    assert names("theme, dark", "user_pw, hunter2!x") == ["user_pw", "판정", "theme"] and names("theme, dark", "auth_token") == ["판정", "theme", "auth_token"]


def test_a_name_in_a_binary_comes_after_a_line_of_code():
    names = "[NSUserDefaults 참조] DemoApp: standardUserDefaults"
    code = "[UserDefaults 저장] LoginViewController.swift:35: UserDefaults.standard.set(token, forKey: name)"
    found = findings.rows(item("ios.binary_strings", "source.grep"), state("review", ios__binary_strings=result("review", names), source__grep=result("review", code)))
    assert [row["check"] for row in found] == ["source.grep", "ios.binary_strings"], short(found)


def test_dict_and_object_inputs_agree():
    one, now = item("adb.prefs_plaintext"), state("fail", adb__prefs_plaintext=result("fail", f'민감 키: {AUTH}: <string name="user_pw">P@ssw0rd!</string>'))
    flat = {**one.to_dict(), "checks": ["adb.prefs_plaintext"]}
    assert findings.rows(flat, now.to_dict()) == findings.rows(one, now)
    assert findings.payload(flat, now.to_dict(), "android") == findings.payload(one, now, "android")
    assert findings.rows(one, ItemState()) == [] and findings.rows({}, {}) == []


def test_changing_a_returned_row_does_not_change_the_next_call():
    one, now = item("adb.prefs_plaintext"), state("fail", adb__prefs_plaintext=result("fail", f'민감 키: {AUTH}: <string name="user_pw">P@ssw0rd!</string>'))
    findings.rows(one, now)[0]["ref"].clear()
    assert findings.rows(one, now)[0]["ref"]["path"] == AUTH


# ---------------------------------------------------------------------------- 제목과 순서
def test_headline_follows_the_verdict():
    one, known = item(id="STORAGE-01"), knowledge.explain("STORAGE-01", "android")
    titles = {status: findings.headline(one, state(status), "android") for status in ("fail", "review", "pending", "pass", "na")}
    assert titles == {"fail": known["title_fail"], "review": known["title_review"], "pending": known["title_review"], "pass": one.title, "na": one.title}
    assert findings.headline(item(id="NONE-99"), state("fail"), "android") == "시험 항목"


def test_order_is_severity_then_exposed_values():
    exposed = state("fail", adb__prefs_plaintext=result("fail", f'민감 키: {AUTH}: <string name="user_pw">P@ssw0rd!</string>'))
    keys = {name: findings.order_key(one, now) for name, one, now in (
        ("high-exposed", item("adb.prefs_plaintext", id="STORAGE-01"), exposed), ("high", item(id="STORAGE-01"), state("fail")),
        ("medium-exposed", item("adb.prefs_plaintext", id="STORAGE-01", severity="medium"), exposed), ("unknown", item(id="NONE-99"), state("fail")))}
    assert sorted(keys, key=keys.get) == ["high-exposed", "high", "unknown", "medium-exposed"]


def test_payload_has_the_list_fields():
    one = item("adb.prefs_plaintext", id="STORAGE-01")
    now = state("review", adb__prefs_plaintext=result("review", f'민감 키: {AUTH}: <string name="user_pw">P@ssw0rd!</string>', "접근 방식: run-as"))
    data = findings.payload(one, now, "android")
    assert json.loads(json.dumps(data)) == data
    assert data == {"headline": knowledge.explain("STORAGE-01", "android")["title_review"], "risk": knowledge.explain("STORAGE-01", "android")["risk"], "suspect": True,
                    "lane": "result", "finding_count": 1, "exposed_count": 1, "top": {"name": "user_pw", "value": "P@ssw0rd!", "exposed": True}, "order": list(findings.order_key(one, now))}
    assert findings.payload(one, state("pass"), "android")["top"] is None


def test_list_value_starts_at_the_exposed_part_when_it_is_far():
    line = "[비밀번호] 12-29 01:01:01.123  10  10 D Login: " + "단계 확인 " * 40 + "password=P@ssw0rd!"
    top = findings.payload(item("adb.logcat_sensitive"), state("fail", adb__logcat_sensitive=result("fail", line)), "android")["top"]
    assert (top["value"], top["exposed"]) == ("P@ssw0rd!", True)


def test_exposed_spans_of_free_text():
    text = "login password=P@ssw0rd! ok"
    assert findings.exposed_spans(text) == [[15, 24]] and findings.exposed_spans("") == []


# ---------------------------------------------------------------------------- 실제 점검의 출력
@pytest.fixture(scope="module")
def simulated() -> list[tuple[CheckItem, ItemState]]:
    """시뮬레이션 앱과 기기로 실행한 내장 체크리스트의 결과 (실제 기기와 네트워크를 쓰지 않는다)."""
    target, adb = demo_project("android").target, DemoAdb(seed=1)
    out = []
    for one in load_checklist(builtin_checklists()[0]).items:
        specs = [spec for spec in one.checks if spec.name.startswith(OFFLINE) and "android" in REGISTRY[spec.name].platforms]
        results = {spec.name: REGISTRY[spec.name].fn(CheckContext(target=target, item=one, state={}, adb=adb), spec.params).to_dict() for spec in specs}
        if "android" in one.platform and results:
            verdict = next((s for s in ("fail", "review", "pass") if any(row["status"] == s for row in results.values())), "pending")
            out.append((one, ItemState(status=Status(verdict), results=results)))
    return out


@pytest.mark.parametrize("check, line, value", [
    ("adb.prefs_plaintext", '민감 키: shared_prefs/a.xml: <string name="password_hash">' + "6b86b273" * 8 + "</string> (해시 추정, 알고리즘·솔트·반복 횟수 확인)", "6b86b273" * 8),
    ("adb.sqlite_scan", "CREATE TABLE t: 민감 추정 컬럼 session_id=k3J9xQ2mV7bT5nR8pL4wZ6cD1fG0hS2y 1행 (용도를 적지 않은 토큰이나 세션 값, 로그인 인증에 쓰는 값인지 확인)", "k3J9xQ2mV7bT5nR8pL4wZ6cD1fG0hS2y"),
    ("adb.logcat_sensitive", "[카드번호 형식, 다른 번호일 수 있음] 12-30 10:00:00.000  1234  1234 D Pay: memo=4539148803436467", "4539148803436467"),
])
def test_a_row_left_to_check_marks_its_value_and_not_the_reason(check, line, value):
    (row,) = table(check, "review", line)
    assert row["status"] == "review" and [row["value"][start:end] for start, end in row["spans"]] == [value], row


def test_simulated_results_lose_no_line(simulated):
    assert len(simulated) > 30
    for one, now in simulated:
        quiet = findings.quiet_rows(now)                 # 나온 것이 없는 검색은 줄이 아니라 점검 이름으로 남는다
        accounted([line for name, row in now.results.items() if name not in quiet for line in row["evidence"]], findings.rows(one, now, limit=10_000), findings.notes(one, now))
        assert all(not any(row["data"]["counts"].values()) for row in quiet.values())
    assert sum(len(findings.quiet_rows(now)) for _, now in simulated) > 10


def test_simulated_storage_item_shows_the_stored_secrets(simulated):
    one, now = next(pair for pair in simulated if pair[0].id == "STORAGE-01")
    exposed = {(row["where"], row["name"]) for row in findings.rows(one, now) if row["exposed"]}
    assert {(AUTH, "user_pw"), (AUTH, "auth_token"), ("databases/app.db", "users.password")} <= exposed


def test_lists_are_built_from_the_cache(simulated):
    for one, now in simulated:
        findings.payload(one, now, "android")
    begin = time.perf_counter()
    for one, now in simulated:
        findings.payload(one, now, "android")
    assert time.perf_counter() - begin < 0.25
