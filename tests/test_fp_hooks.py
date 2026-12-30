"""후킹 스크립트의 오탐 회귀 시험 — 저장·로그·클립보드·알림·SDK·입력 필드·백업·WebView 스크립트.

민감 표시(판정의 취약 근거)는 프리루드의 xr.value 하나로 정한다. 해가 없는 값마다 바로 옆의 실제 취약한 값이 그대로 취약인지 함께 고정하고,
판단이 기기 파일·logcat 점검(checks/adb.py, checks/android_storage.py)과 같은지 비교한다. 값은 모두 지어낸 시험 값이다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import re

import pytest

from tests.test_builtin_scripts_android import BUILTIN, EDITOR, node_only, run_with_stubs, source_of
from tests.test_builtin_scripts_ios import run_in_node
from tests.test_phone_recheck_host import prelude
from tests.test_phone_recheck_scripts_a import LOG_SCRIPTS, device, log_rows  # noqa: F401 (device 는 픽스처)
from tests.test_unproven_hooks import BACKUP_CFG, replay
from xraygun.checks import adb
from xraygun.checks import android_storage as storage
from xraygun.flows.masking import PUBLIC_API_KEY_RX

pytestmark = node_only
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"
BLOB = "yMnKy8zNzs/Q0dLTH0D8ktokFpR1CXnubPWC8tXX0o4YM13gWrxU0FYOD1MCq9Zt3wF5cXkL2mN8pQ=="                 # 58바이트: 암호문
SEALED = "yMnKy8zNzs/Q0dLT:H0D8ktokFpR1CXnubPWC8tXX0o4YM13gWrxU0FYOD1M="       # IV:암호문
OPAQUE = "k3J9xQ2mV7bT5nR8pL4wZ6cD1fG0hS2y"                                    # 임의로 만든 32자 토큰
FCM = "fGh7:APA91bH_kd82mQpL4vTz7RbN3wXy1Zc5Hj9Ue0Ig2Fs8Ao6PlQw"
KEY44, KEY30 = "9k" + "Qz7+" * 14 + "w=", "Zx9+" * 10                                    # 44바이트(암호화한 키의 크기), 30바이트(토큰의 크기)
LONG_TOKENS = ["AQoDYXdz" + "Qz7+" * 40, "FwoGZXIvYXdz" + "Qz7+" * 40]              # 앞에 글이 있는 서버의 토큰
KEY32 = "H0D8ktokFpR1CXnubPWC8tXX0o4YM13gWrxU0FYOD1M="                                 # 32바이트: 같은 크기의 토큰과 가를 수 없다
SHA256 = "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"
BCRYPT = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
VISIT, VISIT_HEX = "3f1c9a52-7b0e-4d86-9f35-c2a8e4617d90", "3f1c9a527b0e4d869f35c2a8e4617d90"        # 분석 도구가 방문을 세는 번호의 모양
GOOGLE_KEY, STRIPE_KEY = "AI" + "za" + "SyD0123456789abcdefghijklmnopqrstuv", "pk_" + "live_" + "51Hq0123456789abcd"


# ---------------------------------------------------------------------------- 판단의 규칙: Python 과 같은 답

def test_the_word_lists_are_the_same_in_python_and_in_the_prelude():
    source = source_of("_prelude")
    lists = {name: set("".join(re.findall(r'"([^"]*)"', texts)).split()) for name, texts in re.findall(r'\b([A-Z_]+) = words\(("[^"]*"(?:\s*\+\s*"[^"]*")*)\)', source)}
    python = {"PUSH_TOKENS": adb._PUSH_TOKENS, "OTHER_TOKENS": adb._OTHER_TOKENS, "TOKEN_MATES": adb._STRONG_PAIRS["token"], "STATE_WORDS": adb._STATE_WORDS, "SEALED_NAMES": storage._SEALED_NAMES,
              "SEAL_PARTS": storage._SEAL_PARTS, "SEAL_SIZES": adb._SEAL_SIZES, "HASH_NAMES": storage._HASH_NAMES, "STATE_NAMES": storage._STATE_NAMES, "TIME_NAMES": storage._TIME_NAMES - {"last"},
              "COUNT_NAMES": storage._COUNT_NAMES, "SECRET_ENDS": storage._NAME_WORDS,
              "DB_KEY_WORDS": storage._DB_KEY_WORDS, "PLAIN_ENDS": adb._SQL_PLAIN, "PHONE_WORDS": storage._PHONE_WORDS, "USER_WORDS": storage._USER_WORDS, "USER_MATES": storage._USER_MATES,
              "SESSION_NAMES": storage._SESSION_NAMES, "LOGIN_SESSION": storage._LOGIN_SESSION, "NUMBER_NAMES": storage._NUMBER_NAMES, "CUT_WORDS": storage._CUT_WORDS}
    assert {name: lists[name] ^ set(words) for name, words in python.items() if lists[name] != set(words)} == {}
    assert set(lists) - set(python) == {"TOKEN_WORDS", "KEY_WORDS", "PHRASE_NAMES"} and source.count(" = words(") == len(lists)
    notes = {adb.RESIDENT_NOTE, adb.CARD_NOTE, adb.CARD_FORM, adb.CARD_ALONE, storage.KIND_NOTE, storage.SEALED_NOTE, storage.HASH_NOTE, storage.MASKED_NOTE, storage.SEAL_PART_NOTE, storage.DATE_NOTE, storage.BLOB_NOTE, storage.WORDS_NOTE, storage.COUNT_NOTE,
             storage.FRONT_NOTE, storage.SESSION_NOTE, storage.PUBLIC_NOTE, adb.PHONE_NOTE}
    assert all(f'"{note}"' in source for note in notes) and f"DIGIT_NOUN_RX = /{storage._DIGIT_NOUNS.pattern}/;" in source
    assert f"PUBLIC_KEY_RX = /{PUBLIC_API_KEY_RX.pattern.replace('^(', '^(?:', 1)}/;" in source and f"PHONE_FORM_RX = /^{adb._PHONE_FORM.pattern}$/;" in source


NAMES = ["access_token", "accessToken", "refreshToken", "token", "authToken", "enc_access_token", "encrypted_pin", "enc_password", "enc_key", "access_token_iv", "pin_salt", "pin_hash", "password_hash", "password", "user_pw",
         "passphrase", "db_passphrase", "wifi_password", "password2", "password_yn", "password_type", "pin_length", "pin_status", "password_change_date", "pwd_expire_date", "password_changed_at", "password_change_dt",
         "secret", "client_secret", "session_id", "api_key", "rrn", "card_no", "pin", "otp", "비밀번호", "새 비밀번호2", "비밀번호 변경일", "비밀번호유형", "userPswd", "loginPass", "member_pin", "memo",
         "encrypted_key", "session_key", "db_password", "otp_secret", "otp_code", "card_key", "seed_phrase", "password_label", "password_primary", "token_expires_in", "password_reset_url", "api_key_hash", "비밀번호_해시", "aes_key", "session_token",
         "account_no", "계좌번호", "private_key", "enc_api_key", "secret_answer", "app_credential", "password_field_id", "pin_error_code", "verification_code", "sha1_secret", "rrnFront", "rrnBack", "card_id", "account_type", "otp_length", "token_count",
         "sessionId", "sessionid", "sessid", "sess_id", "last_session_id", "auth_session_id", "login_session", "session_cookie", "session.id", "firebase_api_key"]
VALUES = [BLOB, SEALED, OPAQUE, SHA256, BCRYPT, JWT, "H0D8ktokFpR1CXnubPWC8tXX0o4YM13gWrxU0FYOD1M=", "ENC(ab12cd34)", "{cipher}5f2a", "vault:v1:abcd", "v1:" + SEALED, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
          BLOB + "\n", "ab" * 65, "ab" * 32, "5409260012345678", "a81f3c9e7b24d605", "a81f3c9e7b24d605af1e", "123456", "4829", "Summer2026!", "qwer1234", "Y", "N", "7", "REGISTERED", "not_set", "PIN6", "NUMERIC_6", "SHA256", "PBKDF2-SHA256", "120000 iterations", "180", "none",
          "20260102", "19900101", "2026-12-31", "20260102103055", "2026-01-02T10:30:55Z", "1767319855000", "900101-1******", "1234-56**-****-3456", "1234-XXXX-XXXX-3456", "홍*동", "ab***yz", "ab*******yz", "kim***@demo.test", "user@bank", KEY44, KEY30, "", "  ", "null", "12", "hong gil dong", "영문, 숫자를 섞어 8자 이상", "please enter your password",
          "비밀번호는 Hong!234 로 변경", "DragonflySummer2026", "Dragon fly 2026!", "비밀번호 입력", "a8XXXX1kd92k", "[REDACTED]", "eyJ…x9Qk", "https://m.shop.co.kr/reset", "Wed Dec 30 10:20:30 GMT+09:00 2026", "2026년 12월 30일",
          "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "U2FsdGVkX1+H0D8ktokFpR1CXnubPWC8tXX0o4YM13g=", "ENC[AES256,data:x1]", "[" + ", ".join(str(n * 37 % 256 - 128) for n in range(16)) + "]", "900101", "10000", "8-20", "token:" + OPAQUE,
          "k3J9xQ2mV7bT5nR8:" + SHA256, "H0D8ktokFpR1CXnubPWC8tXX0o4YM13gWrxU0FYOD1MCq9Zt3w==", BLOB.replace("+", "%2B").replace("/", "%2F"), "서*늘|" + OPAQUE, *LONG_TOKENS,
          "우리 집 강아지 이름", "1980427", "880417", "880417-1", "5409260012345",  "-1839201742", "1234-5678-9012-3***", "Dragon99", "Password", "Enter 8-20 characters", "aes/ab12cd34", "vault/kv/app", "keystore/alias", "login failed", "7f" * 20 + "ff" * 20, VISIT, VISIT_HEX, VISIT_HEX.upper(), VISIT_HEX[:7], GOOGLE_KEY, STRIPE_KEY, GOOGLE_KEY + "x"]
TOKENS = ["fcm_token", "push_token", "deviceToken", "device_access_token", "gcmToken", "registration_token", "csrf_token", "XSRF-TOKEN", "csrfToken", "nextPageToken", "pageToken", "sync_token", "cancellationToken", "cancel_token",
          "card_token", "adToken", "login_push_token", "user_fcm_token", "instance_id_token", "google_id_token", "auth_csrf_token", "push_token_secret", "token_push", "access_token_page", "access_token", "refresh_token", "id_token", "token", "tokens", "pushtoken", "user_token", "session_token", "auth_token_device", "paginationToken", "address_token", "loginToken", "tokenType", "page", "device"]


def test_names_and_values_are_judged_as_the_device_file_checks_judge_them(tmp_path):
    out = prelude(tmp_path, "const V = xr.value, names = %s, values = %s; return { tokens: %s.map(V.otherToken), shapes: values.map(function (v) { return V.cipherShape(v, false); }), "
                  "unread: names.map(function (n) { return values.map(function (v) { return V.unread(n, v); }); }), state: names.map(function (n) { return values.map(function (v) { return V.stateValue(n, v); }); }) };"
                  % tuple(json.dumps(x, ensure_ascii=False) for x in (NAMES, VALUES, TOKENS)))
    assert dict(zip(TOKENS, out["tokens"])) == {t: adb.other_token(t) for t in TOKENS}
    assert dict(zip(VALUES, out["shapes"])) == {v: storage.cipher_shape(v) for v in VALUES}
    wrong = [(n, v, out["unread"][i][j], storage.unread(n, v)) for i, n in enumerate(NAMES) for j, v in enumerate(VALUES) if out["unread"][i][j] != storage.unread(n, v)]
    wrong += [(n, v, out["state"][i][j], storage.state_value(n, v)) for i, n in enumerate(NAMES) for j, v in enumerate(VALUES) if out["state"][i][j] is not storage.state_value(n, v)]
    assert wrong == []


NUMBERS = ["900101-1234568", "rrn=900101-1234568", "주민등록번호 900101-1234568", "110111-1234567", "110111-1234567 주식회사", "주민등록번호 900101-1234568, 법인등록번호 110111-1234567", "991332-1234567", "ssn: 123456-1234567",
           "residentNo=900101-1234568", "900101-1234568 (주민)", "주민번호\n900101-1234568", "4539 1488 0343 6467", "4539-1488-0343-6467", "4539148803436467", "2026122900012347", "주문번호 2026122900012347",
           "1234-5678-1234-5678", "카드 1234-5678-1234-5678", "card_no=1234 5678 1234 5678", "1000-2000-3000-4000", "010101-3234567", "350101-3234567", "x" * 60 + " rrn 900101-1234568", "rrn " + "x" * 60 + " 900101-1234568",
           "rrn " + "x" * 120 + " 900101-1234568", "주민등록번호: 110111-1234567", "resident 110111-1234567", "주민센터 110111-1234567", "주민등록번호 확인. 110111-1234567", "접수번호 900101-1234568",
           "주민등록번호 대신 접수번호 900101-1234568", "접수번호 주민등록번호 900101-1234568", "<b>주민등록번호</b>\n<td>900101-1234568</td>", "주민등록번호\n이름 900101-1234568", "주민등록번호\n\n  900101-1234568", "250101-1234568",
           "270101-1234568", "쿠폰 1234-5678-1234-5678 카드 할인", "1234-5678-1234-5678 (카드)", "카드 " + "x" * 50 + " 1234-5678-1234-5678", "상품권번호 1234-5678-1234-5678", "카드번호 1234-5678-1234-5678",
           *(f"{name} 1234-5678-1234-5678" for name in ("cardList", "card_template_code=", "my card is", "card:", "cardNumber", "crd_no=", "creditCard:", "카드뉴스", "카드로", "신용카드번호", '"pan": "', "card_id", "card no.", "(card)", "card_pin", "카드 결제"))]


def test_numbers_are_judged_as_the_log_and_file_checks_judge_them(tmp_path):
    out = prelude(tmp_path, "return %s.map(function (t) { return xr.value.numbers(t, \"\", false).map(function (n) { return n.sure ? n.kind : n.note; }).filter(Boolean).sort(); });" % json.dumps(NUMBERS, ensure_ascii=False))
    said = {adb.RESIDENT: "rrn", adb.CARD: "card"}
    assert dict(zip(NUMBERS, out)) == {t: sorted(said.get(kind, kind) for kind, _a, _b in {span for sure in (True, False) for span in adb.shaped_spans(t, sure)}) for t in NUMBERS}


# 이름, 번호를 적은 글
PHONES = [(name, "010-1234-5678") for name in ("", "memo", "phone", "user_phone", "userPhone", "user.phone", "users.phone", "stores.phone", "cs.phone", "customer_center_tel", "customerPhone", "my.tel", "member.phone_no", "휴대폰번호", "login.id",
                                               "profile.휴대폰번호", "store_user_tel", "User.contact.mobile", "phone1", "user2.phone2")] + [
    ("", text) for text in ("010-1234-5678", "고객센터 010-1234-5678", "phone=010-1234-5678", "user_phone=01012345678", '{"userPhone":"010-1234-5678"}', '{"user":{"id":7,"phone":"010-1234-5678"}}', '{"store":{"id":7,"phone":"010-1234-5678"}}',
                            '{\\"user\\":{\\"phone\\":\\"01012345678\\"}}', "User(id=7, phone=010-1234-5678)", "Store(id=7, phone=010-1234-5678)", "store_tel: 010-1234-5678", "customer_center_tel=010-1234-5678", "tel:010-1234-5678",
                            "https://m.shop.co.kr/call?user.phone=01012345678", "휴대폰번호: 010-1234-5678", "user_010-1234-5678.txt", "phone=010-1111-2222 user_phone=010-1234-5678")] + [
    ("user.profile", "phone=010-1234-5678"), ("stores", "phone=010-1234-5678"), ("user", "store_tel=010-1234-5678")]


def test_the_owner_of_a_phone_number_is_judged_as_the_log_and_file_checks_judge_it(tmp_path):
    """번호만으로는 고객센터의 번호와 구분할 수 없다: 이름이 사용자를 뜻하거나 점검자가 등록한 번호일 때만 사용자의 번호이다."""
    out = prelude(tmp_path, "xr.params = { pii_markers: ['+82 10-9999-0000'] }; return %s.map(function (s) { return [xr.value.userPhone(s[1], s[0]), xr.value.doubt(s[1], s[0])]; });"
                  % json.dumps([*PHONES, ("memo", "010-9999-0000"), ("", "고객 01099990000")], ensure_ascii=False))
    assert out[-2:] == [[True, ""]] * 2
    for (name, text), (user, note) in zip(PHONES, out):
        kinds = [adb.phone_kind(text, *m.span(), name) for m in re.finditer(r"\b010-?\d{4}-?\d{4}\b", text)]
        assert user is any(sure for _kind, sure in kinds) and (note == adb.PHONE_NOTE) is any(not sure for _kind, sure in kinds), (name, text)
    assert sum(user for user, _note in out) > 10 and sum(note == adb.PHONE_NOTE for _user, note in out) > 15


# ---------------------------------------------------------------------------- 스크립트 실행

FIREBASE = "com.google.firebase.analytics.FirebaseAnalytics"
FIELD = ('{cls: "UITextField", m: {isSecureTextEntry: 0, autocorrectionType: 0, spellCheckingType: 0, textContentType: null, keyboardType: 0, placeholder: "", accessibilityIdentifier: %s, '
         'accessibilityLabel: null, text: %s}}')
# 스크립트마다 표본 하나(이름, 값)를 기록하는 호출. 이름이 없는 곳은 값만 쓴다
IOS_CALLS = {
    "storage_writes_ios": lambda n, v: '__objc("NSUserDefaults", "- setObject:forKey:", {cls: "NSUserDefaults"}, [%s, %s]);' % (v, n),
    "backup_eligible_ios": lambda n, v: '__objc("NSUbiquitousKeyValueStore", "- setString:forKey:", {cls: "NSUbiquitousKeyValueStore"}, [%s, %s]);' % (v, n),
    "sdk_data_ios": lambda n, v: '__objc("FIRAnalytics", "+ setUserPropertyString:forName:", {cls: "FIRAnalytics"}, [%s, %s]);' % (v, n),
    "pasteboard_ios": lambda n, v: '__objc("UIPasteboard", "- setString:", {cls: "UIPasteboard", m: {name: "com.apple.UIKit.pboard.general"}}, [%s]);' % v,
    "text_fields_ios": lambda n, v: '__objc("UITextField", "- resignFirstResponder", %s, [], 1);' % (FIELD % (n, v)),
    "webview_bridge_ios": lambda n, v: '__objc("WKWebView", "- evaluateJavaScript:completionHandler:", {cls: "WKWebView"}, [%s, null]);' % v,
}


def android_calls(script: str, i: int, name: str, value: str) -> list[dict]:
    if script == "storage_writes_android":
        return [{"hook": f"{EDITOR}.putString", "args": [name, value]}]
    if script == "clipboard_android":
        return [{"hook": "android.content.ClipboardManager.setText", "args": [{"__obj__": {"toString": value}}]}]
    if script == "notifications_android":
        note = {"extras": {"value": {"__map__": {"android.title": name, "android.text": value}}}, "visibility": 0, "getChannelId": "x"}
        return [{"hook": "android.app.NotificationManager.notify", "args": [i, {"__obj__": note}]}]
    if script == "external_storage_android":
        return [{"hook": "impl:java.io.FileOutputStream.$init", "args": [f"/sdcard/Download/{name}"], "self": {"hashCode": i}},
                {"hook": "java.io.FileOutputStream.write", "args": [[b - 256 if b > 127 else b for b in value.encode()]], "self": {"hashCode": i}}]
    return [{"hook": f"{FIREBASE}.setUserProperty", "args": [name, value]}]


def record(tmp_path: Path, script: str, samples: list[tuple[str, str]], mask: str = "off") -> list[dict]:
    """표본마다 남은 증적 하나. 저장 이벤트가 아닌 것(파일 열기, 스크립트 준비)은 뺀다."""
    if script in LOG_SCRIPTS:
        return log_rows(tmp_path, script, [value for _name, value in samples], mask, rate=1000)
    if script.endswith("_android"):
        calls = [c for i, (name, value) in enumerate(samples) for c in android_calls(script, i, name, value)]
        sent = run_with_stubs(tmp_path, script, calls, mask=mask, params={"rate": 1000, "prefs_rate": 1000, "poll_seconds": 0})
    else:
        run = "__run(function () { %s });" % " ".join(IOS_CALLS[script](json.dumps(name, ensure_ascii=False), json.dumps(value, ensure_ascii=False)) for name, value in samples)
        sent = run_in_node(tmp_path, script, {"run": run, "stage": "early" if script == "webview_bridge_ios" else "late", "params": {"rate": 1000, "poll_seconds": 0}}, mask)
    assert not [m for m in sent if m.get("stub") or m.get("kind") == "log" and m.get("level") == "warn"], sent
    rows = [m for m in sent if m.get("kind") == "evidence" and not m["api"].endswith("FileOutputStream.$init")]
    assert len(rows) == len(samples), (script, mask, len(rows), len(samples))
    return rows


FAIL_TAGS = {"storage_writes_android": "plaintext-sensitive", "storage_writes_ios": "plaintext-sensitive", "external_storage_android": "external-sensitive", "backup_eligible_ios": "backup-sensitive",
             "sdk_data_android": "pii-pattern", "sdk_data_ios": "pii-pattern", "text_fields_ios": "sensitive-field-unmasked"}


def judged(tmp_path: Path, script: str, samples: list[tuple[str, str]]) -> dict[tuple[str, str], bool]:
    """표본마다 취약의 근거인 태그가 붙었는지. 표시 방식(mask)이 판단을 바꾸지 않고, 민감하지 않은 값도 원문과 함께 증적에 남는다."""
    off, full = record(tmp_path, script, samples), record(tmp_path, script, samples, "full")
    assert [m["tags"] for m in off] == [m["tags"] for m in full]
    if script != "backup_eligible_ios":                                                # 이 스크립트는 앞 48자만 적는다
        assert [s for s, m in zip(samples, off) if s[1][:40].replace("\n", " ") not in " ".join(map(str, m["args"])).replace("\n", " ")] == []
    return {s: FAIL_TAGS.get(script, "sensitive") in m["tags"] for s, m in zip(samples, off)}


# ---------------------------------------------------------------------------- 저장: 비밀값의 이름 아래 적은 암호문·해시·상태·날짜·다른 토큰

STORES = ["storage_writes_android", "storage_writes_ios", "backup_eligible_ios"]
HARMLESS_STORED = {
    storage.SEALED_NOTE: [("access_token", SEALED), ("enc_access_token", KEY32), ("encrypted_pin", BLOB), ("password", "ENC(ab12cd34ef)"), ("encryptedPassword", "AES/CBC/PKCS5Padding")],
    storage.BLOB_NOTE: [("access_token", BLOB)],
    storage.MASKED_NOTE: [("password", "[REDACTED]"), ("password", "ab*******yz")],
    storage.WORDS_NOTE: [("password", "비밀번호를 입력해 주세요"), ("password", "REGISTERED"), ("password_hash", "SHA-256"), ("password_hash", "pbkdf2_sha256")],
    storage.COUNT_NOTE: [("access_token", "482913")],
    storage.HASH_NOTE: [("pin_hash", SHA256), ("password", BCRYPT), ("password", SHA256)],
    storage.SEAL_PART_NOTE: [("access_token_iv", "H0D8ktokFpR1CXnu"), ("pin_salt", "a81f3c9e7b24d605")],
    adb.RESIDENT_NOTE: [("memo", "900101-1234568")],
    adb.CARD_NOTE: [("memo", "1234-5678-1234-5678")],
    adb.CARD_ALONE: [("memo", "4539148803436467")],
    adb.PHONE_NOTE: [("memo", "010-1234-5678"), ("store_tel", "010-1234-5678"), ("cs", '{"center":{"phone":"010-1234-5678"}}')],
    storage.SESSION_NOTE: [("session_id", VISIT), ("sessionId", VISIT_HEX)],
    storage.KIND_NOTE: [("session_id", OPAQUE), ("token", OPAQUE), ("user_token", VISIT_HEX)],
    storage.PUBLIC_NOTE: [("maps_api_token", GOOGLE_KEY)],
    "": [("password_change_date", "20260102"), ("pwd_expire_date", "2026-12-31"), ("password_changed_at", "2026-01-02"), ("card_no", "1234-56**-****-3456"), ("rrn", "900101-1******"), ("rrn", "900101"), ("password_yn", "Y"),
         ("password_policy_text", "영문, 숫자를 섞어 8자 이상"), ("password_type", "PIN6"), ("order_no", "2026122900012347"), ("memo", "110111-1234567"), ("fcm_token", FCM), ("push_token", FCM), ("deviceToken", FCM), ("csrf_token", "a81f3c9e7b24d605af1e"),
         ("nextPageToken", "a81f3c9e7b24d605af1e"), ("cancellationToken", "a81f3c9e7b24d605af1e")]}
READABLE_STORED = [("password", "qwer1234"), ("access_token", OPAQUE), ("access_token", SHA256), ("refreshToken", KEY32), ("encrypted_pin", "123456"), ("enc_password", "Summer2026!"), ("password_hash", "Summer2026!"), ("enc_password", "DragonflySummer2026"),
                   ("password", "a8XXXX1kd92k"), ("otp_secret", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"), ("session_token", f"k3J9xQ2mV7bT5nR8:{OPAQUE}"),
                   ("wifi_password", "19900101"), ("user_pin", "4829"), ("device_access_token", OPAQUE), ("rrn", "900101-1234568"), ("card_no", "1234-5678-1234-5678"), ("memo", "4539 1488 0343 6467"),
                   ("memo", "주민등록번호 900101-1234568"), ("user_phone", "010-1234-5678"), ("memo", '{"user":{"phone":"010-1234-5678"}}'), ("card_no", "4539148803436467"), ("session_token", VISIT_HEX),
                   ("auth_session_id", VISIT_HEX), ("maps_api_token", OPAQUE), ("memo", f"x {JWT}"), ("memo", "Bearer abcdef1234567890"), ("csrf_token", JWT)]


@pytest.mark.parametrize("script", STORES)
def test_values_that_cannot_be_read_are_not_plain_secrets_and_readable_ones_still_are(tmp_path, script):
    harmless = [s for group in HARMLESS_STORED.values() for s in group]
    assert judged(tmp_path, script, harmless) == {s: False for s in harmless}
    assert judged(tmp_path, script, READABLE_STORED) == {s: True for s in READABLE_STORED}


@pytest.mark.parametrize("script", STORES)
def test_the_reason_of_a_doubtful_value_is_written_next_to_it(tmp_path, script):
    for note, samples in HARMLESS_STORED.items():
        known = {adb.CARD_FORM, storage.DATE_NOTE, *HARMLESS_STORED} - {""}
        assert {s: [a for a in m["args"] if a in known] for s, m in zip(samples, record(tmp_path, script, samples))} == {s: [note] if note else [] for s in samples}


@pytest.mark.parametrize("script", STORES)
def test_values_that_lost_the_tag_are_still_hidden_when_masked(tmp_path, script):
    """태그만 좁혔다: 이름이 비밀값을 뜻하는 암호문·해시·번호는 마스킹 사용 시 여전히 보이지 않는다."""
    samples = [s for group in HARMLESS_STORED.values() for s in group if s[0] not in ("order_no", "password_change_date", "pwd_expire_date", "password_changed_at", "password_yn", "password_type")]
    shown = [json.dumps(m["args"], ensure_ascii=False) for m in record(tmp_path, script, samples, "full")]
    kept = {"password_policy_text", "rrn"} | ({"access_token_iv", "pin_salt"} if script != "backup_eligible_ios" else set())      # 종전에도 비밀값으로 보지 않아 그대로 적었다
    assert [s for s, text in zip(samples, shown) if s[1][:12] in text and s[0] not in kept] == []


@pytest.mark.parametrize("platform, name", [("android", "storage_writes_android"), ("ios", "storage_writes_ios")])
def test_the_row_stays_at_review_for_doubtful_values_and_fails_for_a_plain_secret(tmp_path, platform, name):
    def verdict(samples):
        if platform == "android":
            sent = run_with_stubs(tmp_path, name, [c for i, (n, v) in enumerate(samples) for c in android_calls(name, i, n, v)], mask="off")
        else:
            sent = run_in_node(tmp_path, name, {"run": "__run(function () { %s });" % " ".join(IOS_CALLS[name](json.dumps(n), json.dumps(v)) for n, v in samples)}, "off")
        return replay(sent, name, "STORAGE-01", platform).status

    doubtful = [("access_token", BLOB), ("pin_hash", SHA256), ("fcm_token", FCM), ("memo", "900101-1234568"), ("password_yn", "Y"), ("store_phone", "010-1234-5678"), ("session_id", VISIT_HEX), ("maps_api_token", GOOGLE_KEY)]
    assert verdict(doubtful) == "review" and verdict([*doubtful, ("password", "qwer1234")]) == "fail"
    assert verdict([*doubtful, ("user_phone", "010-1234-5678")]) == verdict([*doubtful, ("session_token", VISIT_HEX)]) == "fail"


@pytest.mark.parametrize("script", ["storage_writes_android", "storage_writes_ios"])
def test_a_phone_number_the_assessor_registered_is_the_users_wherever_it_is_written(tmp_path, script):
    """등록한 번호는 적은 모양이 달라도 같은 번호이다. 등록하지 않은 번호는 누구의 것인지 확인해야 한다."""
    samples, params = [("memo", "010-1234-5678"), ("notice", "문의 01012345678"), ("memo2", "010-9999-0000")], {"pii_markers": ["+82 10-1234-5678"], "rate": 1000, "prefs_rate": 1000}
    if script == "storage_writes_android":
        sent = run_with_stubs(tmp_path, script, [c for i, (n, v) in enumerate(samples) for c in android_calls(script, i, n, v)], mask="off", params=params)
    else:
        sent = run_in_node(tmp_path, script, {"run": "__run(function () { %s });" % " ".join(IOS_CALLS[script](json.dumps(n), json.dumps(v, ensure_ascii=False)) for n, v in samples), "params": params}, "off")
    rows = [m for m in sent if m.get("kind") == "evidence"]
    assert [("plaintext-sensitive" in m["tags"], adb.PHONE_NOTE in m["args"]) for m in rows] == [(True, False), (True, False), (False, True)]


def test_a_phone_number_in_an_ios_sql_statement_is_left_to_check(tmp_path):
    def tagged(sql: str) -> tuple[bool, bool]:
        run = '__run(function () { const db = Memory.alloc(8); __c("sqlite3_prepare_v2", [db, __cstr(%s), -1, null, null], 0); });' % json.dumps(sql)
        row = next(m for m in run_in_node(tmp_path, "storage_writes_ios", {"run": run}, "off") if m.get("kind") == "evidence")
        return "plaintext-sensitive" in row["tags"], adb.PHONE_NOTE in row["args"]

    assert tagged("INSERT INTO stores (name, tel) VALUES ('gangnam', '010-1234-5678')") == (False, True)
    assert tagged("INSERT INTO notes (body) VALUES ('주민등록번호 900101-1234568')") == (True, False)
    assert tagged("INSERT INTO notes (body) VALUES ('hello')") == (False, False)


def stored(tmp_path: Path, hook: str, args: list, mask: str = "off") -> dict:
    rows = [m for m in run_with_stubs(tmp_path, "storage_writes_android", [{"hook": f"{EDITOR}.{hook}", "args": args}], mask=mask) if m.get("kind") == "evidence"]
    assert len(rows) == 1
    return rows[0]


def test_numbers_and_sets_under_a_secret_name_follow_the_same_rule(tmp_path, device):  # noqa: F811
    def tagged(hook, *args):
        return "plaintext-sensitive" in stored(tmp_path, hook, list(args))["tags"]

    assert tagged("putInt", "pin", 482913) and not tagged("putInt", "pin_change_date", 20260102) and not tagged("putInt", "push_token", 482913)
    assert tagged("putStringSet", "access_tokens", {"__set__": [OPAQUE]}) and not tagged("putStringSet", "access_tokens", {"__set__": [BLOB]}) and not tagged("putStringSet", "fcm_tokens", {"__set__": [FCM]})
    assert tagged("putStringSet", "access_tokens", {"__set__": [BLOB, OPAQUE]})                      # 하나라도 평문이면 취약이다
    masked = stored(tmp_path, "putStringSet", ["access_tokens", {"__set__": [BLOB]}], "full")
    assert BLOB[:12] not in json.dumps(masked["args"]) and storage.BLOB_NOTE in masked["args"]


# ---------------------------------------------------------------------------- 클립보드

CLIPBOARDS = ["clipboard_android", "pasteboard_ios"]
HARMLESS_COPIED = ["주문번호 2026122900012347", "https://m.shop.co.kr/item/2026122900012347", "https://m.shop.co.kr/share?token=abc123", "https://m.shop.co.kr/share?id=7&token=welcome-event",
                   "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "20261229", "110111-1234567", "900101-1234568", "1234-5678-1234-5678", "csrf_token=a81f3c9e7b24d605af1e",
                   f"pushToken: {FCM}", "tokenType=Bearer pageToken=CAUQAA1234xyzabcd", "4539148803436467", f"https://m.shop.co.kr/reset?token={OPAQUE}", f"https://m.shop.co.kr/reset?uid=3&token={SHA256}", "token=abc123"]
SECRET_COPIED = ["4539 1488 0343 6467", "카드번호 4539148803436467", "주민등록번호 900101-1234568", "Bearer abcdef1234567890", JWT, "password=qwer1234", OPAQUE, SHA256, "비밀번호: Hong!234", "인증번호: 482913",
                 f"https://m.shop.co.kr/reset?access_token={OPAQUE}", f"https://m.shop.co.kr/reset?uid=3&auth_token={SHA256}", "access_token=abc123", "https://m.shop.co.kr/login?password=qwer1234", "tokenType=Bearer access_token=CAUQAA1234xyzabcd",
                 "minsu@example.com password=qwer1234", "010-1234-5678 인증번호: 482913"]
# 고객센터 번호, 문의 메일, 초대 코드와 모양이 같아 누구의 무슨 값인지 알 수 없다: 확인필요
UNSURE_COPIED = ["482913", "20261399", "7391842", "010-1234-5678", "+82 10-1234-5678", "대표번호 010-1234-5678", "help@example.com", "문의: help@example.com, 010-1234-5678"]


@pytest.mark.parametrize("script", CLIPBOARDS)
def test_order_numbers_addresses_and_dates_are_not_copied_secrets(tmp_path, script):
    assert judged(tmp_path, script, [("", v) for v in HARMLESS_COPIED]) == {("", v): False for v in HARMLESS_COPIED}
    assert judged(tmp_path, script, [("", v) for v in SECRET_COPIED]) == {("", v): True for v in SECRET_COPIED}
    assert judged(tmp_path, script, [("", v) for v in UNSURE_COPIED]) == {("", v): False for v in UNSURE_COPIED}
    assert [v for v, m in zip(UNSURE_COPIED, record(tmp_path, script, [("", v) for v in UNSURE_COPIED])) if "contact-or-code" not in m["tags"]] == []
    rows = record(tmp_path, script, [("", "900101-1234568"), ("", "1234-5678-1234-5678"), ("", "110111-1234567")])
    assert [adb.RESIDENT_NOTE in rows[0]["args"], adb.CARD_NOTE in rows[1]["args"], {adb.RESIDENT_NOTE, adb.CARD_NOTE} & set(map(str, rows[2]["args"]))] == [True, True, set()]
    platform = script.rsplit("_", 1)[1]
    if platform == "android":
        def verdict(texts):
            return replay(run_with_stubs(tmp_path, script, [c for v in texts for c in android_calls(script, 0, "", v)], mask="off"), script, "PLATFORM-03", platform).status
    else:
        def verdict(texts):
            return replay(run_in_node(tmp_path, script, {"run": "__run(function () { %s });" % " ".join(IOS_CALLS[script]("", json.dumps(v)) for v in texts)}, "off"), script, "PLATFORM-03", platform).status
    assert verdict(HARMLESS_COPIED[:4]) == "review" and verdict([*HARMLESS_COPIED[:4], "4539 1488 0343 6467"]) == "fail"
    assert verdict(UNSURE_COPIED) == "review" and verdict([*UNSURE_COPIED, "인증번호: 482913"]) == "fail"


# ---------------------------------------------------------------------------- 알림

HARMLESS_NOTICES = ["주문번호 2026122900012347 상품 출발", "배송기사 010-1234-5678", "02-1234-5678 로 문의", "운송장 6881-2345-678901", "잔액 1,000P", "포인트 잔액 1,000 포인트", "balance 1,200 points", "900101-1234568", "계좌 110-***-****89 입금",
                    "110111-1234567 주식회사", f"push_token={FCM}", "문의는 help@example.com", "minsu@example.com 님이 댓글을 남겼습니다", "비밀번호 2026년부터 변경", "잔액 0원이어도 OK", f"token={OPAQUE}"]
SECRET_NOTICES = ["인증번호 482913", "인증번호는 [482913] 입니다, 인증번호: 482913", "OTP 482913", "Your verification code 482913", "카드 4539-1488-0343-6467 승인", "계좌 110-123-456789 입금", "110-123-456789 계좌로 입금", "계좌번호: 11012345678901",
                  "잔액 1,234,567원", "잔액 1,000", "balance 1,200 USD", "주민등록번호 900101-1234568", "password=qwer1234", f"access_token={OPAQUE}", f"x {JWT}", "배송기사 010-1234-5678, 인증번호 482913",
                  "minsu@example.com 인증번호 482913", "비밀번호 482913", "2026년 인증번호 482913", "출금 후 잔액 5,000원"]


def test_order_phone_and_point_notices_are_not_sensitive(tmp_path):
    script = "notifications_android"
    assert judged(tmp_path, script, [("안내", v) for v in HARMLESS_NOTICES]) == {("안내", v): False for v in HARMLESS_NOTICES}
    assert judged(tmp_path, script, [("안내", v) for v in SECRET_NOTICES]) == {("안내", v): True for v in SECRET_NOTICES}
    rows = record(tmp_path, script, [("안내", "110-123-456789 입금"), ("안내", "900101-1234568")])
    assert "계좌번호 형식, 주문·운송장 번호일 수 있음" in rows[0]["args"] and adb.RESIDENT_NOTE in rows[1]["args"]


# ---------------------------------------------------------------------------- 로그

HARMLESS_LINES = ["tokenType=Bearer pageToken=CAUQAA1234xyzabcd", "tokenType=Bearer nextPageToken=CAUQAA1234xyzabcd", "Bearer csrf_token=a81f3c9e7b24d605af1e", f"FCM registration token: {FCM}", f"fcm_token={FCM}",
                  "110111-1234567 주식회사", "900101-1234568", "1234-5678-1234-5678", "order 2026122900012347", "주민등록번호 대신 접수번호 900101-1234568", "쿠폰 1234-5678-1234-5678 카드 할인과 중복 불가",
                  f"access_token={BLOB}", f"access_token={SEALED}", f"enc_access_token={KEY32}", f"password={SHA256}", f"INSERT INTO t (id, access_token) VALUES (1, '{BLOB}')", f"login_push_token={OPAQUE}",
                  "고객센터 010-1234-5678", "store_tel=010-1234-5678", f"session_id={VISIT_HEX}", f"session_id={VISIT_HEX}a81f3c9e", f"firebase_api_key={GOOGLE_KEY}", "4539148803436467", f"token={OPAQUE}"]
SECRET_LINES = ["tokenType=Bearer access_token=CAUQAA1234xyzabcd", "Authorization: Bearer abcdef1234567890", "tokenType=Bearer pageToken=CAUQAA1234xyzabcd Bearer abcdef1234567890", "주민등록번호 900101-1234568", "rrn=110111-1234567",
                "주민등록번호 " + "x" * 90 + " 900101-1234568", "card_no: 5409260012345678", f"access_token={OPAQUE}", f"login_push_token={OPAQUE} access_token={OPAQUE}", f"access_token={BLOB} password=qwer1234",
                f"INSERT INTO t (id, access_token) VALUES (1, '{OPAQUE}')", "카드 1234-5678-1234-5678", "4539 1488 0343 6467", "card_no=4539148803436467", f"token {JWT}", "password=qwer1234",
                "user_phone=010-1234-5678", '{"user":{"id":7,"phone":"010-1234-5678"}}', f"session_token={VISIT_HEX}a81f3c9e", f"Cookie: JSESSIONID={VISIT_HEX}", f"api_key={OPAQUE}"]


@pytest.mark.parametrize("script", LOG_SCRIPTS)
def test_page_tokens_and_unnamed_numbers_are_not_secrets_in_a_log(tmp_path, device, script):  # noqa: F811
    assert judged(tmp_path, script, [("", v) for v in HARMLESS_LINES]) == {("", v): False for v in HARMLESS_LINES}
    assert judged(tmp_path, script, [("", v) for v in SECRET_LINES]) == {("", v): True for v in SECRET_LINES}
    noted = {"900101-1234568": adb.RESIDENT_NOTE, "1234-5678-1234-5678": adb.CARD_NOTE, "1000-2000-3000-4000": adb.CARD_FORM, f"access_token={BLOB}": storage.BLOB_NOTE, f"access_token={SEALED}": storage.SEALED_NOTE,
             f"INSERT INTO t (id, access_token) VALUES (1, '{BLOB}')": storage.BLOB_NOTE, "고객센터 010-1234-5678": adb.PHONE_NOTE, f"session_id={VISIT_HEX}a81f3c9e": storage.SESSION_NOTE,
             f"firebase_api_key={GOOGLE_KEY}": storage.PUBLIC_NOTE, "4539148803436467": adb.CARD_ALONE, f"token={OPAQUE}": storage.KIND_NOTE}
    assert {line: m["args"][-1] for line, m in zip(noted, record(tmp_path, script, [("", line) for line in noted]))} == noted
    # 태그만 좁혔다: 비밀 이름 뒤의 값은 마스킹 사용 시 여전히 보이지 않는다
    named = [f"access_token={BLOB}", f"access_token={SEALED}", f"enc_access_token={KEY32}", f"password={SHA256}", f"INSERT INTO t (id, access_token) VALUES (1, '{BLOB}')", f"login_push_token={OPAQUE}", "900101-1234568"]
    hidden = [json.dumps(m["args"], ensure_ascii=False) for m in record(tmp_path, script, [("", line) for line in named], "full")]
    assert [text for text in hidden if any(value[:12] in text for value in (BLOB, SEALED, OPAQUE, KEY32, SHA256, "900101-1234568"))] == []


# ---------------------------------------------------------------------------- 외부 저장소, SDK, 입력 필드, WebView, 파일

def test_files_on_shared_storage_are_judged_by_readable_values(tmp_path):
    script = "external_storage_android"
    harmless = [("a.txt", v) for v in ("2026122900012347", "110111-1234567", "900101-1234568", "1234-5678-1234-5678", f"enc_token={BLOB}", f"password={BCRYPT}", "csrf_token=a81f3c9e7b24d605af1e", "010-1234-5678", "4539148803436467", f"token={OPAQUE}")] + [
        ("push_token.txt", FCM), ("auth_token.txt", "ab"), ("session.json", '{"theme":"dark"}'), ("config.json", '{"theme":"dark"}'), ("map_cache.db", "tile 12 34"), ("card_news.jpg", "caption"), ("backup.csv", "id,color")]
    secret = [("a.txt", v) for v in ("card_no=4539148803436467", "rrn=900101-1234568", "a" * 200 + " 주민등록번호 900101-1234568", "a" * 226 + " 주민번호 900101-1234568 가나", "password=qwer1234", f"access_token={OPAQUE}", "encrypted_pin=123456", JWT, "user_phone=010-1234-5678")] + [("auth_token.txt", OPAQUE), ("push_token.txt", "password=qwer1234"), ("config.json", '{"password":"qwer1234!"}'),
                                                                                         ("a.txt", "-----BEGIN PRIVATE " + "KEY-----")]
    assert judged(tmp_path, script, harmless) == {s: False for s in harmless} and judged(tmp_path, script, secret) == {s: True for s in secret}


def test_a_backed_up_file_is_judged_by_its_content(tmp_path):
    plist = "<?xml version=\"1.0\"?><plist><dict><key>%s</key><string>%s</string></dict></plist>"
    harmless = [("settings.plist", plist % ("theme", "dark")), ("keyboard_layout.json", '{"layout":"qwerty"}'), ("cardnews.txt", "headline of the day"), ("session.json", '{"page":3}'), ("wallet_guide.txt", "how to pay"),
                ("a.plist", plist % ("access_token", BLOB)), ("a.txt", "010-1234-5678")]
    secret = [("a.plist", plist % ("access_token", OPAQUE)), ("a.plist", plist % ("password", "qwer1234")), ("a.json", '{"refreshToken":"%s"}' % KEY32), ("auth_token.txt", OPAQUE), ("a.txt", JWT), ("a.json", '{"user":{"phone":"010-1234-5678"}}'),
              ("a.txt", "api_key=" + OPAQUE), ("a.txt", "-----BEGIN PRIVATE " + "KEY-----")]
    for samples, expected in ((harmless, False), (secret, True)):
        writes = " ".join('__objc("NSData", "- writeToFile:atomically:", {cls: "NSConcreteData", text: %s}, [__HOME + "/Documents/%d/" + %s, 1], 1);' % (json.dumps(text), i, json.dumps(name))
                          for i, (name, text) in enumerate(samples))
        spec = {"cfg": BACKUP_CFG, "run": "__EX.value = 0; __run(function () { %s });" % writes, "wait": 1.0, "params": {"rate": 1000, "settle_ms": 100}}
        rows = {m["args"][0]: "backup-sensitive" in m["tags"] for m in run_in_node(tmp_path, "backup_eligible_ios", spec, "off") if m.get("kind") == "evidence"}
        assert len(rows) == len(samples) and set(rows.values()) == {expected}, rows


def test_a_file_name_on_shared_storage_is_not_evidence_by_itself(tmp_path):
    names = ["card_news.jpg", "map_cache.db", "export.csv", "auth_token.txt"]
    calls = [{"hook": "impl:java.io.FileOutputStream.$init", "args": [f"/sdcard/Download/{name}"], "self": {"hashCode": i}} for i, name in enumerate(names)]
    calls += [{"hook": "impl:java.io.FileWriter.$init", "args": [f"/sdcard/Download/{name}"]} for name in names]
    calls += [{"hook": "impl:android.content.ContentResolver.insert", "args": ["content://media/external/file", {"__map__": {"_display_name": name}}], "ret": None} for name in names]
    rows = [m for m in run_with_stubs(tmp_path, "external_storage_android", calls, params={"rate": 1000}) if m.get("kind") == "evidence"]
    assert [m["tags"] for m in rows] == [["external", "shared"]] * 12


@pytest.mark.parametrize("script", ["sdk_data_android", "sdk_data_ios"])
def test_a_registration_number_sent_to_an_sdk_is_not_a_resident_number(tmp_path, script):
    harmless = [("memo", "110111-1234567"), ("memo", "900101-1234568"), ("corp_no", "110111-1234567"), ("order_no", "2026122900012347"), ("memo", "쿠폰 1234-5678-1234-5678 카드 할인"), ("memo", "주민등록번호 대신 접수번호 900101-1234568"),
                ("memo", "4539148803436467")]
    secret = [("rrn", "900101-1234568"), ("memo", "주민등록번호 900101-1234568"), ("memo", "4539 1488 0343 6467"), ("card_number", "4539148803436467"), ("memo", "kim@demo.test"), ("memo", "010-1234-5678")]
    assert judged(tmp_path, script, harmless) == {s: False for s in harmless} and judged(tmp_path, script, secret) == {s: True for s in secret}
    assert adb.RESIDENT_NOTE in record(tmp_path, script, harmless)[1]["args"]
    hidden = json.dumps([m["args"] for m in record(tmp_path, script, harmless[:3], "full")], ensure_ascii=False)
    assert "900101-1234568" not in hidden and "110111-1234567" not in hidden


def test_an_order_number_typed_into_a_field_does_not_make_it_a_secret_field(tmp_path):
    """이메일·전화번호는 가리지 않고 입력하는 것이 관례이므로 personal-field 로 남긴다 (MASTG-TEST-0347)."""
    personal = [("memo", "010-1234-5678"), ("login.id", "minsu@example.com"), ("memo", JWT)]
    harmless = [("order.search", "2026122900012347"), ("corp.number", "110111-1234567"), ("memo", "900101-1234568"), ("memo.joined", "9001011234568"), *personal]
    secret = [("residentNo", "900101-1234568"), ("resident.joined", "9001011234568"), ("password", "qwer1234")]
    script = "text_fields_ios"
    assert judged(tmp_path, script, harmless) == {s: False for s in harmless} and judged(tmp_path, script, secret) == {s: True for s in secret}
    rows = record(tmp_path, script, harmless)
    assert adb.RESIDENT_NOTE in rows[2]["args"] and ["personal-field" in m["tags"] for m in rows] == [False] * 4 + [True] * 3


def test_a_script_that_carries_an_order_number_is_not_sensitive(tmp_path):
    harmless = ["openOrder('2026122900012347')", "setCompany('110111-1234567')", "load({pageToken: 'CAUQAA1234xyzabcd'})", '{"password":"","page":3}', f"login({{token: '{OPAQUE}'}})", "pay('4539148803436467')"]
    secret = [f"setToken('{JWT}')", f"login({{accessToken: '{OPAQUE}'}})", "pay('4539 1488 0343 6467')", '{"password":"Hong!234","page":3}']
    for samples, expected in ((harmless, False), (secret, True)):
        assert [("sensitive" in m["tags"]) for m in record(tmp_path, "webview_bridge_ios", [("", v) for v in samples])] == [expected] * len(samples)
    assert [m["args"][-1] for m in record(tmp_path, "webview_bridge_ios", [("", v) for v in harmless[-2:]])] == [storage.KIND_NOTE, adb.CARD_ALONE]


def test_a_file_written_by_an_ios_app_is_judged_by_its_readable_content(tmp_path):
    def tagged(path: str, text: str) -> tuple[bool, list]:
        run = '__run(function () { __objc("NSData", "- writeToFile:atomically:", {cls: "NSConcreteData", bytes: %s}, [__HOME + %s, 1], 1); });' % (list(text.encode()), json.dumps(path))
        rows = [m for m in run_in_node(tmp_path, "storage_writes_ios", {"run": run}, "off") if m.get("kind") == "evidence"]
        assert len(rows) == 1
        return "plaintext-sensitive" in rows[0]["tags"], rows[0]["args"]

    for path, text, secret, note in (("/Documents/access_token.txt", OPAQUE, True, None), ("/Documents/access_token.txt", BLOB, False, storage.BLOB_NOTE), ("/Documents/push_token.txt", FCM, False, None),
                                     ("/Documents/note.txt", "110111-1234567", False, None), ("/Documents/note.txt", "900101-1234568", False, adb.RESIDENT_NOTE), ("/Documents/note.txt", "주민등록번호 900101-1234568", True, None),
                                     ("/Documents/note.txt", "주민등록번호 900101-1234568 " + "가" * 300, True, None), ("/Documents/note.txt", "a주민등록번호 900101-1234568 " + "가" * 300, True, None),
                                     ("/Documents/note.txt", "password=qwer1234", True, None), ("/Documents/note.txt", f"pushToken={FCM}", False, None)):
        found, args = tagged(path, text)
        assert found is secret and (note is None or note in args), (path, text, args)


def test_no_script_keeps_a_judgement_of_its_own_for_numbers():
    """주민등록번호·카드번호와 모양이 같은 번호의 판단은 프리루드에만 있다. 스크립트에 남은 정규식은 마스킹 사용 시 가릴 범위이다."""
    left = {(p.stem, m[1]) for p in BUILTIN.glob("[!_]*.js") for m in re.finditer(r"const ([A-Z_]+) = .*\\d\{6\}-", p.read_text(encoding="utf-8"))}
    left -= {(script, name) for script in LOG_SCRIPTS for name in ("PIN_RX", "SQL_NUMBERS")}            # SQL 문의 열 이름에 맞는 값의 모양이다
    assert left == {("pasteboard_ios", "GUARDED_RX"), ("sdk_data_ios", "RESIDENT_SHAPE_RX"), ("storage_writes_android", "SENSITIVE_VALUE_RX"), ("storage_writes_ios", "VALUE_RX")}


def test_the_prelude_has_no_syntax_that_the_v8_of_frida_rejects():
    """Frida 의 V8 은 유니코드 속성(\\p{L})을 읽지 못한다: 정규식 리터럴로 적으면 모든 스크립트가 시작하지 못한다."""
    assert re.findall(r"/[^/\n]*\\p\{[^/\n]*/[a-z]*u", source_of("_prelude")) == []
