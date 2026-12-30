"""드러난 값의 구간(xraygun.exposure): 판정 규칙을 그대로 쓰며, 읽어서 바로 쓸 수 있는 원문만 칠한다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import time

import pytest

from tests.test_fp_hooks import GOOGLE_KEY
from tests.test_value_parity import ANON, MAP_PUBLIC, MAP_SECRET, SERVICE
from xraygun import exposure

JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ.4pcPyMD09olPSyXnrXCjTwXyr4BsezdI1AVTmud2fU4"
HEX32 = "5f4dcc3b5aa765d61d8327deb882cf99"


def shown(text: str) -> list[tuple[str, str]]:
    return [(text[s:e], label) for s, e, label in exposure.spans(text)]


@pytest.mark.parametrize("name, value, label", [
    ("user_pw", "P@ssw0rd!", "비밀번호"), ("password", "letmein", "비밀번호"), ("auth_token", JWT, "토큰"),
    ("refresh_token", "rt_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1", "토큰"), ("access_token", HEX32, "토큰"),
    ("card_number", "1234-5678-9012-3456", "카드번호"), ("card_no", "4111111111111111", "카드번호"), ("rrn", "900101-1234567", "주민등록번호"),
    ("phone", "010-1234-5678", "휴대폰번호"), ("contact", "01012345678", "휴대폰번호"), ("birth", "1990-01-01", "생년월일"), ("email", "kim@demo.test", "이메일"),
    ("account_no", "110-234-567890", "계좌번호"), ("pin", "1234", "PIN·인증번호"), ("db_key", "00112233445566778899aabbccddeeff", "DB 암호화 키"),
    ("session_id", "9f8e7d6c5b4a3f2e1d0c", "세션 값"), ("client_secret", "demo-secret-key1", "비밀 키"),
])
def test_named_values_are_exposed_as_a_whole(name, value, label):
    assert exposure.of(name, value) == (True, label)
    assert exposure.parts(name, value) == (label, [(0, len(value), label)])


@pytest.mark.parametrize("name, value", [
    ("user_pw", ""), ("password", "null"), ("password", "********"), ("password", "비밀번호를 입력하세요"), ("password", "password"), ("token", "guest"),
    ("password_hash", "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"), ("password", HEX32), ("encrypted_token", "AbC123xYz9876QwErTy55"),
    ("auth_token", "ENC(9f8e7d6c5b4a3f2e1d0c)"), ("fcm_token", "fGh3aB:APA91bExampleToken"),
    ("theme", "dark"), ("last_login", "1735430000000"), ("token_count", "1200"), ("order_id", "4111111111111111"), ("id", "1012345678"), ("username", "demo_user"),
])
def test_values_that_cannot_be_used_as_is_are_not_exposed(name, value):
    """해시·암호문·가린 값·화면 문구·식별자는 노출이 아니다."""
    assert exposure.of(name, value) == (False, "")
    assert exposure.parts(name, value) == ("", [])


OPAQUE = "Zx9TfQ2pL7mN4vB8kQaW3eR5tY7u"


@pytest.mark.parametrize("name, value, label", [
    ("alice.kim@demo.test", OPAQUE, "토큰"), ("alice.kim@demo.test", JWT, "토큰"), ("alice.kim@demo.test", "P@ssw0rd!", "비밀번호"), ("010-1234-5678", OPAQUE, "토큰"),
    ("alice@demo.test_token", OPAQUE, "토큰"), ("token_alice@demo.test", OPAQUE, "토큰"),
    ("alice.kim@demo.test", "dark", ""), ("alice.kim@demo.test", "1012", ""), ("alice.kim@demo.test", "alice", ""), ("last_login_alice@demo.test", "2026-12-01", ""),
    ("4111-1111-1111-1111", "visa", ""),
])
def test_a_value_stored_under_an_address_is_named_by_its_own_form(name, value, label):
    """키체인은 계정을 이름으로 쓴다. 이메일이나 전화번호는 값의 주인일 뿐이므로 값의 종류가 아니다."""
    assert exposure.parts(name, value) == (label, [(0, len(value), label)] if label else [])


def test_a_value_that_holds_the_address_itself_keeps_the_mark():
    assert exposure.parts("alice.kim@demo.test", "mail alice.kim@demo.test")[0] == "이메일"


@pytest.mark.parametrize("name", ["shared_token", "partner_token", "app_token", "shared_token_v3", "refresh_token_v2", "tokenV2", "access_token_v10"])
def test_token_names_agree_in_stores_and_in_text(name):
    """같은 이름과 값은 저장소 표, 로그, 폼 자료, JSON, 후킹 인자에서 같은 표시를 받는다."""
    assert exposure.parts(name, OPAQUE) == ("토큰", [(0, len(OPAQUE), "토큰")])
    for text in (f"{name}={OPAQUE}", f"a=1&{name}={OPAQUE}&b=2", json.dumps({"id": 7, name: OPAQUE}), f"putString({name}, {OPAQUE})"):
        assert shown(text) == [(OPAQUE, "토큰")], text


@pytest.mark.parametrize("name, value", [
    ("fcm_token", OPAQUE), ("sync_token", OPAQUE), ("page_token", OPAQUE), ("token_type", "Bearer"), ("token_count_v2", "1200"), ("token_expires", "2026-12-01T00:00:00"),
    ("shared_token", "guest"), ("shared_token", "********"), ("shared_token", HEX32[:4]), ("theme_v2", "dark"), ("app_token", "{}"), ("settings_v2", OPAQUE),
])
def test_other_names_with_the_same_word_stay_unmarked(name, value):
    assert exposure.parts(name, value) == ("", []) and shown(f"a=1&{name}={value}&b=2") == [] and shown(f"putString({name}, {value})") == []


@pytest.mark.parametrize("text, value", [
    ("비밀번호는 letmein99", "letmein99"), ("비밀번호는 letmein99 입니다", "letmein99"), ("비밀번호는 letmein99입니다.", "letmein99"), ("비밀번호가 letmein99", "letmein99"),
    ("초기 비밀번호는 'Demo!2026' 입니다", "Demo!2026"), ("암호는 hunter2x", "hunter2x"), ("password is letmein99", "letmein99"), ("Password -TestPass1234", "TestPass1234"),
])
def test_password_written_as_a_sentence_is_marked(text, value):
    assert shown(text) == [(value, "비밀번호")]


@pytest.mark.parametrize("text", [
    "비밀번호는 8자 이상", "비밀번호는 영문과 숫자 조합", "비밀번호는 SHA-256으로 저장", "비밀번호는 AES256으로 암호화", "비밀번호는 90일마다 변경", "비밀번호는 2026-12-01 변경",
    "비밀번호는 ********", "비밀번호는 abc123 같은 쉬운 값 금지", "비밀번호는 abc1234 형식으로 설정하세요", "password is required", "password is SHA256 hashed", "password is " + HEX32,
    "Reset password - INC0012345", "공용암호는 TestPass1234", "비밀번호가 일치하지 않음",
])
def test_sentences_about_a_password_are_not_marked(text):
    assert shown(text) == []


def test_nested_values_mark_only_the_exposed_part():
    body = json.dumps({"name": "kim", "auth_token": JWT, "email": "kim@demo.test", "note": "가나다"}, ensure_ascii=False)
    label, found = exposure.parts("user", body)
    assert label == "토큰" and [body[s:e] for s, e, _ in found] == [JWT, "kim@demo.test"]
    url = "https://api.demo.test/v1/x?access_token=abcd1234efgh5678&x=1"
    assert [url[s:e] for s, e, _ in exposure.parts("last_url", url)[1]] == ["abcd1234efgh5678"]
    cookie = "sid=9f8e7d6c5b4a3f2e1d0c; Path=/; theme=dark"
    assert [cookie[s:e] for s, e, _ in exposure.parts("cookie", cookie)[1]] == ["9f8e7d6c5b4a3f2e1d0c"]


def test_encoded_value_is_exposed_as_a_whole():
    """base64 는 암호화가 아니다: 풀면 비밀번호가 나오는 값은 값 전체가 드러난 것으로 본다."""
    value = "eyJwYXNzd29yZCI6IlBAc3N3MHJkISJ9"          # {"password":"P@ssw0rd!"}
    assert exposure.parts("blob", value) == ("비밀번호", [(0, len(value), "비밀번호")])


@pytest.mark.parametrize("text, expected", [
    ("12-29 03:18:44.123  4242  4242 D Login: password=P@ssw0rd! user=kim", [("P@ssw0rd!", "비밀번호")]),
    ("Authorization: Bearer abcdefghijklmnop12345", [("abcdefghijklmnop12345", "토큰")]),
    ("Authorization: Basic dXNlcjpwYXNzMTIz", [("dXNlcjpwYXNzMTIz", "토큰")]),
    ("Cookie: sid=9f8e7d6c5b4a3f2e1d0c; theme=dark", [("9f8e7d6c5b4a3f2e1d0c", "세션 값")]),
    ("grant_type=password&username=kim&password=P%40ssw0rd%21&x=1", [("P%40ssw0rd%21", "비밀번호")]),
    ('{"password":"P@ssw0rd!","phone":"010-1234-5678","birth":"1990-01-01","ok":true}',
     [("P@ssw0rd!", "비밀번호"), ("010-1234-5678", "휴대폰번호"), ("1990-01-01", "생년월일")]),
    ("android.app.SharedPreferencesImpl$EditorImpl.putString(auth_token, rT8sK2mQ9vX4bN7cL1pZ6wH3jF5gD0aE)", [("rT8sK2mQ9vX4bN7cL1pZ6wH3jF5gD0aE", "토큰")]),
    ("INSERT INTO users(id,password) VALUES (1,'P@ssw0rd!')", [("P@ssw0rd!", "비밀번호")]),
    ('private static final String API_SECRET = "q7Zr2pL9xV4sW8nB1kM6tY3uH0jF5gD2";', [("q7Zr2pL9xV4sW8nB1kM6tY3uH0jF5gD2", "비밀 키")]),
    ('new SecretKeySpec("demo-secret-key1".getBytes(), "AES")', [("demo-secret-key1", "암호화 키")]),
    ("로그인 성공 https://kim:p4ssw0rd@demo.host/a", [("kim:p4ssw0rd", "계정과 비밀번호")]),
    ('String dbPassword = "letmein";', [("letmein", "비밀번호")]),
    ("v=2&em=kim%40demo.test&ph=%2B821012345678&en=login", [("kim%40demo.test", "이메일"), ("%2B821012345678", "휴대폰번호")]),
    ("redirect=https%3A%2F%2Fa.test%2Fcb%3Ftoken%3D9f8e7d6c5b4a3f2e1d0c", [("9f8e7d6c5b4a3f2e1d0c", "토큰")]),
    ("GET https://api.demo.test/v1/me?token=9f8e7d6c5b4a3f2e1d0c&x=1", [("9f8e7d6c5b4a3f2e1d0c", "토큰")]),
    ("Username: (kim) password: (TestPass1234)", [("TestPass1234", "비밀번호")]),
    (r"password: hunter2x\nUsername: kim", [("hunter2x", "비밀번호")]),
    ("{\n    password = hunter2x;\n    user = kim;\n}", [("hunter2x", "비밀번호")]),
])
def test_spans_of_free_text(text, expected):
    assert shown(text) == expected


@pytest.mark.parametrize("text", [
    "", 'editor.putString("user_pw", password);', 'values.put("card_number", cardNumber);', "putString(KEY_PASSWORD, password)",
    'db.execSQL("CREATE TABLE users (id INTEGER, password TEXT)");', 'Log.d(TAG, "token=" + token);', "비밀번호: 8자 이상", "password: required",
    "http://cdn.demo.test/config.json", 'String KEY = "AIzaSyD-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK";', "Cache-Control: max-age=600", '{"password":null,"token":""}',
    'String PREF_PASSWORD = "user_password";', 'public static final String PASSWORD = "password";',
    "String q = \"INSERT INTO users (username, password) VALUES('\" + name + \"','\" + pw.getText() + \"')\";",
    "this.password = password;", "self.password = field1", "String password = etPassword;", "public static final int ERROR_WRONG_PASSWORD = 17009;", "if (password == savedPw1) {",
    "String password = etPassword.getText().toString();", "final TextInputEditText password = (TextInputEditText) view.findViewById(R.id.password);",
    r'NSLog("login password=\(password)")', 'builder.append("; password: ").append(isPassword());', "super(PrivateKeyToken.class, PublicKeyToken.class, x)",
    "git@github.com:demo/app.git", "com.example.demoapp.security.TokenStore", "2026-12-29T10:00:00+09:00 v1.4.2 (142)", "/data/user/0/com.example.demoapp/shared_prefs/auth.xml",
    "sha1=da39a3ee5e6b4b0d3255bfef95601890afd80709 classes.dex", "session 603d87eb-57f4-56fe-8f3e-b57e3368eb07", "GET https://cdn.demo.test/img?code=kr&key=main",
])
def test_code_and_descriptions_have_no_spans(text):
    assert exposure.spans(text) == []


@pytest.mark.parametrize("name, value", [
    ("password_changed_at", "2026-12-01 10:00"), ("passcode_type", "alphanumeric6"), ("비밀번호 변경일", "2026-12-01"), ("advertising_id", "38400000-8cf0-11bd-b23e-10b96e40000d"),
    ("master_keyset", "12a901b7c5d4e3f2a1908f7e6d5c4b3a"),
])
def test_a_name_about_a_secret_or_a_public_identifier_is_not_exposed(name, value):
    """비밀번호를 바꾼 날짜나 잠금 방식의 이름은 비밀번호가 아니고, 광고 식별자는 외부에 넘기려고 만든 값이다."""
    assert exposure.of(name, value) == (False, "")


@pytest.mark.parametrize("name, value, inside", [
    ("password", "password=hunter2!", "hunter2!"), ("Authorization", "Bearer 9f8e7d6c5b4a3f2e1d0c9b8a", "9f8e7d6c5b4a3f2e1d0c9b8a"), ("otp", "otp 482913", "482913"),
    ("session", "sid=9f8e7d6c5b4a3f2e1d0c", "9f8e7d6c5b4a3f2e1d0c"), ("password", "a=b#1Zx9!", "a=b#1Zx9!"),
])
def test_a_name_repeated_in_the_value_is_not_part_of_the_span(name, value, inside):
    _, found = exposure.parts(name, value)
    assert [value[start:end] for start, end, _ in found] == [inside]


def test_spans_keep_positions_over_lines_and_merge_overlaps():
    text = f"첫 줄\r\nAuthorization: Bearer {JWT}\n\nphone=010-1234-5678"
    found = exposure.spans(text)
    assert [text[s:e] for s, e, _ in found] == [JWT, "010-1234-5678"]
    assert all(a[1] <= b[0] for a, b in zip(found, found[1:]))


def test_large_body_stays_fast():
    body = '{"items":[' + ",".join(f'{{"id":{i},"phone":"010-1234-{i:04d}","memo":"hello"}}' for i in range(3000)) + "]}"
    begin = time.perf_counter()
    assert len(exposure.spans(body)) == 3000
    assert time.perf_counter() - begin < 3
    assert exposure.spans("x" * (exposure.TEXT_LIMIT + 10) + " password=P@ssw0rd!") == []


@pytest.mark.parametrize("name, label", [("my_token", "토큰"), ("session_id", "세션 값"), ("user_pw", "비밀번호"), ("client_secret", "비밀 키")])
def test_name_label_reads_the_kind_from_the_name(name, label):
    assert exposure.name_label(name) == label


@pytest.mark.parametrize("name, value", [
    ("auth_token", "<masked:28>"), ("password", "<masked:9>"), ("user_pw", "P@******d!"), ("token", "sha256:3f9a1c77e2b0"), ("password", "len=12"), ("auth_token", "<marker:1>"),
])
def test_values_already_hidden_by_a_script_are_not_exposed(name, value):
    assert exposure.of(name, value) == (False, "") and exposure.spans(f"{name}={value}") == []


@pytest.mark.parametrize("rule, value, label", [
    ("AWS Access Key ID", "AKIAIOSFODNN7EXAMPLE", "AWS Access Key ID"), ("시크릿 변수 고엔트로피 리터럴", "q7Zr2pL9xV4sW8nB1kM6tY3uH0jF5gD2", "비밀 키"),
    ("PEM 개인키 블록", "-----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEA", "개인키"), ("PEM 개인키 블록", "-----BEGIN ENCRYPTED PRIVATE KEY----- MIIE", ""),
    ("Google API 키", "AIzaSyD-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK", ""), ("하드코딩 비밀번호", HEX32, ""),
])
def test_label_of_a_scanned_constant(rule, value, label):
    assert exposure.coded(rule, value) == label


@pytest.mark.parametrize("code, expected", [
    ('private static final String DES_KEY = "12345678";', ["12345678"]), ('String dbPassword = "letmein1";', ["letmein1"]),
    ("db.execSQL(\"INSERT INTO pins (username, pin) VALUES ('root', 'toor');\");", ["toor"]),
    ('byte[] KEY_BYTES = "demo-secret-key1".getBytes(StandardCharsets.UTF_8);', ["demo-secret-key1"]), ('String AES_KEY = "demo-secret-key1";', ["demo-secret-key1"]),
    ('KEY_ALIAS = "my_key_alias"', []), ('PREF_KEY = "theme_mode"', []), ('String title = "12345678";', []), ('db.execSQL("INSERT INTO pins (pin) VALUES (?)")', []),
    ("db.execSQL(\"INSERT INTO pins (pin) VALUES ('\" + pin.getText() + \"')\");", []),
])
def test_literals_of_a_line_judged_as_a_defect(code, expected):
    assert [code[start:end] for start, end, _ in exposure.assigned(code)] == expected


@pytest.mark.parametrize("name, value, said", [
    ("maps_api_key", GOOGLE_KEY, "공개용 앱 키"), ("access_token", GOOGLE_KEY, "공개용 앱 키"), ("mapbox_token", MAP_PUBLIC, "공개용 앱 키"), ("supabase_anon_key", ANON, "공개용 앱 키"), ("memo", ANON, "공개용 앱 키"),
    ("mapbox_token", MAP_SECRET, "토큰"), ("supabase_key", SERVICE, "토큰"),
], ids=lambda v: v[:16])
def test_a_public_key_is_marked_and_named_as_public(name, value, said):
    """유출이 아니라 확인할 값이지만, 확인하려면 어느 글자인지 보여야 한다. 서버에만 두는 키는 토큰이다."""
    label, marks = exposure.parts(name, value)
    assert said in label or any(said in one for _start, _end, one in marks), (label, marks)
    assert marks and value.endswith(value[marks[-1][0]:marks[-1][1]])
    line = f"{name}={value}"
    assert any(value.endswith(line[start:end]) for start, end, _label in exposure.spans(line))


def test_a_key_block_is_a_private_key_only_with_its_body():
    """머리말만 있는 상수(형식을 비교하는 코드)는 키가 아니다. 유출된 키 검사(secrets)와 같은 답이다."""
    begin, end, body = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 3
    assert exposure.spans(f'if (text.startsWith("{begin}")) return parse(text);') == []
    for text in (f'String KEY = "{begin}\\n{body}\\n{end}";', f"{begin}\n{body}\n{end}\n"):
        assert any(body in text[start:stop] for start, stop, _label in exposure.spans(text)), text[:60]


@pytest.mark.parametrize("text, expected", [
    ("memo=4539148803436467", ["4539148803436467"]), ("store_tel=+82 10-1234-5678", ["+82 10-1234-5678"]), ("token=" + OPAQUE, [OPAQUE]), ("order_no=4539148803436467", []), ("theme=dark", []),
])
def test_values_left_to_check_are_located_too(text, expected):
    assert [text[start:end] for start, end, _label in exposure.asked(text)] == expected


def test_long_text_is_not_kept_in_the_cache():
    exposure._spans.cache_clear()
    long = "a " * exposure.CACHE_LIMIT + "password=P@ssw0rd!"
    assert [long[start:end] for start, end, _ in exposure.spans(long)] == ["P@ssw0rd!"]
    assert exposure._spans.cache_info().currsize == 0


@pytest.mark.parametrize("text", ["a=" * 3000 + "%z", "a=" * 400 + "%" + "25" * 400 + "41", "AKIA" * 15_000, "https://a.test/?a=" * 3000, "password=" * 6000])
def test_hostile_text_neither_fails_nor_blocks_the_screen(text):
    """여러 번 부호화한 글이 끝없이 풀리거나 긴 한 덩어리의 글이 화면을 멈추지 않아야 한다."""
    begin = time.perf_counter()
    exposure.spans(text)
    exposure.parts("카드번호", text)
    assert time.perf_counter() - begin < 3
