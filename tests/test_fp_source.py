"""source.grep 오탐 회귀: 이름은 민감하지만 값이 해롭지 않은 일치 (params 의 harmless).

- STORAGE-01: 앞줄에서 암호화·해시한 변수를 저장하는 호출, 푸시 등록 토큰의 키
- STORAGE-07: 디버그 빌드에서만 실행되는 로그, 몇 글자만 남긴 값, 푸시·페이지·작업 취소 토큰

해롭지 않은 예는 확인필요로 두고 사유를 증적에 남긴다. 그 옆의 실제 약점(REAL_*)은 그대로 취약이어야 한다. 코드·이름·값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from scripts import validate_checklist as vc
from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_gap_round4_engine import grows_linearly
from tests.test_unproven_static import APP, PKG, android, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.checks import value_origin

SEALED, OTHER, DEBUG, CUT, PLAIN = (sg.HARMLESS[name].why for name in ("sealed_value", "other_token", "debug_build", "cut_value", "plain_token"))
INIT = "cipher.init(Cipher.ENCRYPT_MODE, key);\n"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def put(value: str = "enc", key: str = "access_token") -> str:
    return f'prefs.edit().putString("{key}", {value}).apply();'


def java(body: str, args: str = "String token, boolean x") -> dict[str, str]:
    return j(f"  void save({args}) {{\n    {body}\n  }}")


def kotlin(body: str) -> dict[str, str]:
    return k(f"fun save(token: String, x: Boolean) {{\n    {body.replace(';', '')}\n}}")


def store(body: str) -> dict[str, str]:
    """DataStore 를 쓰는 Kotlin 클래스. 키의 이름은 KEY 이다."""
    return k("class Store(private val ds: DataStore<Preferences>) {\n" + body + "\n}")


def only_reviewed(r, why: str) -> None:
    """취약으로 세지 않고 확인필요로 두며, 뺀 일치와 사유가 증적에 남는다."""
    assert r.status == "review", (r.summary, r.evidence)
    assert r.data["counts"] == {} and r.data["doubt_hits"] == 1
    assert [line for line in r.evidence if line.startswith(f"취약 근거에서 제외 ({why}): [")], r.evidence


# --- STORAGE-01: 저장하는 변수에 담긴 값 --------------------------------------------------------------

SEALED_STORES = [
    ("변수에 담은 암호문", java(f"String enc = crypto.encrypt(token);\n    {put()}")),
    ("디컴파일한 이름", j('  public void a(String str) {\n    String str2 = this.b.encrypt(str);\n    SharedPreferences.Editor edit = this.a.edit();\n'
                   '    edit.putString("access_token", str2);\n    edit.apply();\n  }')),
    ("인자에 다시 대입", java(f"token = crypto.encrypt(token);\n    {put('token')}")),
    ("변수에서 변수로", java(f"byte[] out = crypto.encrypt(token);\n    String enc = Base64.encodeToString(out, 0);\n    {put()}")),
    ("null 로 선언하고 try 에서 대입", java(f"String enc = null;\n    try {{ enc = crypto.encrypt(token); }} catch (Exception e) {{ log(e); }}\n    {put()}")),
    ("갈래마다 암호화", java(f"String enc;\n    if (x) {{ enc = aes.encrypt(token); }} else {{ enc = rsa.encrypt(token); }}\n    {put()}")),
    ("값이 없으면 null", java(f"String enc = token != null ? crypto.encrypt(token) : null;\n    {put()}")),
    ("머리말을 붙인 암호문", java(f'String enc = "v1:" + crypto.encrypt(token);\n    {put()}')),
    ("해시", java(f"String enc = sha256(token);\n    {put()}")),
    ("암호화 모드의 doFinal", java(f"{INIT}String enc = Base64.encodeToString(cipher.doFinal(token.getBytes()), 0);\n    {put()}")),
    ("상수가 숫자로 남은 doFinal", java(f"cipher.init(1, key);\n    String enc = Base64.encodeToString(cipher.doFinal(token.getBytes()), 0);\n    {put()}")),
    ("같은 메서드에서 정한 필드", j(f"  String enc;\n  void save(String token) {{\n    this.enc = crypto.encrypt(token);\n    {put('this.enc')}\n  }}")),
    ("ContentValues", java('String enc = crypto.encrypt(token);\n    ContentValues cv = new ContentValues();\n    cv.put("access_token", enc);\n    db.insert("t", null, cv);')),
    ("Kotlin 변수", kotlin(f"val enc = crypto.encrypt(token)\n    {put()}")),
    ("Kotlin 확장 함수", kotlin(f"val enc = token.encrypt()\n    {put()}")),
    ("Kotlin apply 로 정한 모드", kotlin('val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }\n'
                                  f"    val enc = Base64.encodeToString(c.doFinal(token.toByteArray()), 0)\n    {put()}")),
    ("Mac", java(f'Mac mac = Mac.getInstance("HmacSHA256");\n    mac.init(key);\n    String enc = Base64.encodeToString(mac.doFinal(token.getBytes()), 0);\n    {put()}')),
    ("Kotlin if 식", kotlin(f"val enc = if (x) aes.encrypt(token) else rsa.encrypt(token)\n    {put()}")),
    ("Kotlin 재대입", kotlin(f"var enc = token\n    log(enc)\n    enc = crypto.encrypt(token)\n    {put()}")),
    ("DataStore 에 바로 적은 키", store('  suspend fun save(token: String) {\n    val enc = crypto.encrypt(token)\n    ds.edit { it[stringPreferencesKey("access_token")] = enc }\n  }')),
    ("DataStore 의 이름 붙인 키", store('  private val KEY = stringPreferencesKey("access_token")\n  suspend fun save(token: String) {\n    val enc = crypto.encrypt(token)\n'
                               '    ds.edit { prefs -> prefs[KEY] = enc }\n  }\n  suspend fun clear() = ds.edit { it.remove(KEY) }\n  fun read() = ds.data.map { crypto.decrypt(it[KEY]) }')),
]
REAL_STORES = [
    ("평문", java(put("token"))),
    ("평문을 다시 대입", java(f"String enc = crypto.encrypt(token);\n    enc = token;\n    {put()}")),
    ("조건에 따라 평문을 대입", java(f"String enc = crypto.encrypt(token);\n    if (!x) enc = token;\n    {put()}")),
    ("평문으로 시작해 조건에 따라 암호화", java(f"String enc = token;\n    if (x) {{ enc = crypto.encrypt(token); }}\n    {put()}")),
    ("중괄호 없는 if 의 암호화", java(f"String enc = token;\n    if (x) enc = crypto.encrypt(token);\n    {put()}")),
    ("switch 의 한 갈래만 암호화", java(f"String enc = token;\n    switch (mode) {{ case 1: log(); enc = crypto.encrypt(token); break; default: break; }}\n    {put()}")),
    ("else 는 평문", java(f"String enc;\n    if (x) {{ enc = crypto.encrypt(token); }} else {{ enc = token; }}\n    {put()}")),
    ("삼항식의 평문", java(f"String enc = x ? crypto.encrypt(token) : token;\n    {put()}")),
    ("반복문의 뒤에서 평문을 대입", java(f"String enc = crypto.encrypt(token);\n    for (int i = 0; i < 2; i++) {{\n      {put()}\n      enc = token;\n    }}")),
    ("암호문에 이어 붙인 평문", java(f"String enc = crypto.encrypt(token);\n    enc += token;\n    {put()}")),
    ("평문과 이은 식", java(f"String enc = crypto.encrypt(token) + token;\n    {put()}")),
    ("다른 변수의 암호문", java(f"String enc = crypto.encrypt(token);\n    log(enc);\n    {put('token')}")),
    ("다른 메서드의 같은 이름", j(f"  void a(String token) {{ String enc = crypto.encrypt(token); log(enc); }}\n  void b(String enc) {{\n    {put()}\n  }}")),
    ("다른 메서드에서 정한 필드", j(f"  String enc;\n  void a(String token) {{ this.enc = crypto.encrypt(token); }}\n  void b() {{\n    {put()}\n  }}")),
    ("복호화", java(f"String enc = crypto.decrypt(token);\n    {put()}")),
    ("암호문의 복호화", java(f"String enc = crypto.decrypt(crypto.encrypt(token));\n    {put()}")),
    ("복호화 모드의 doFinal", java(f"cipher.init(2, key);\n    String enc = new String(cipher.doFinal(data));\n    {put()}")),
    ("모드를 알 수 없는 doFinal", java(f"cipher.init(mode, key);\n    String enc = new String(cipher.doFinal(data));\n    {put()}")),
    ("다른 암호 객체의 doFinal", java(f"wrap.init(1, key);\n    String enc = new String(opened.doFinal(data));\n    {put()}")),
    ("암호화 저장소를 여는 호출", java(f"String enc = vault.openCryptoStore(token);\n    {put()}")),
    ("Base64", java(f"String enc = Base64.encodeToString(token.getBytes(), 0);\n    {put()}")),
    ("암호화 저장소에서 읽은 평문", java(f'String enc = vault.getEncryptedString("t");\n    {put()}')),
    ("새로 만든 암호화 키", java(f"String enc = crypto.generateEncryptionKey();\n    {put()}")),
    ("주석 처리된 암호화", java(f"String enc = token;\n    // enc = crypto.encrypt(token);\n    {put()}")),
    ("문자열 안의 암호화", java(f'String enc = "crypto.encrypt(token)" + token;\n    {put()}')),
    ("Kotlin if 식의 평문", kotlin(f"val enc = if (x) crypto.encrypt(token) else token\n    {put()}")),
    ("Kotlin 기본값의 평문", kotlin(f"val enc = crypto.encrypt(token) ?: token\n    {put()}")),
    ("Kotlin 줄바꿈한 if", kotlin(f"var enc = token\n    if (x)\n        enc = crypto.encrypt(token)\n    {put()}")),
    ("Kotlin 문자열 안의 평문", kotlin(f'val enc = "$token:" + crypto.encrypt(token)\n    {put()}')),
    ("DataStore 의 평문", store('  suspend fun save(token: String) {\n    val enc = crypto.encrypt(token)\n    ds.edit { it[stringPreferencesKey("access_token")] = token }\n    log(enc)\n  }')),
    ("DataStore 의 키에 평문도 저장", store('  private val KEY = stringPreferencesKey("access_token")\n  suspend fun a(token: String) = ds.edit { it[KEY] = crypto.encrypt(token) }\n'
                                 '  suspend fun b(token: String) = ds.edit { it[KEY] = token }')),
    ("DataStore 의 키를 다른 함수에 전달", store('  private val KEY = stringPreferencesKey("access_token")\n  suspend fun a(token: String) = ds.edit { it[KEY] = crypto.encrypt(token) }\n'
                                   '  suspend fun b(token: String) = write(KEY, token)')),
]


@pytest.mark.parametrize("name,files", SEALED_STORES, ids=[n for n, _ in SEALED_STORES])
def test_an_encrypted_variable_is_not_a_plaintext_store(tmp_path, name, files):
    only_reviewed(grep_item(tmp_path, "STORAGE-01", files), SEALED)


@pytest.mark.parametrize("name,files", REAL_STORES, ids=[n for n, _ in REAL_STORES])
def test_a_plaintext_store_still_fails(tmp_path, name, files):
    r = grep_item(tmp_path, "STORAGE-01", files)
    assert r.status == "fail" and "doubt_hits" not in r.data, (r.summary, r.evidence)


def test_a_datastore_key_written_in_another_file_still_fails(tmp_path):
    """다른 파일에서도 쓰는 키는 그 파일에서 평문을 넣을 수 있다. private 이 아니어도 다른 파일에 이름이 없으면 이 파일의 저장이 전부이다."""
    key = ('object Keys {\n  val SESSION = stringPreferencesKey("access_token")\n}\n'
           "suspend fun save(ds: DataStore<Preferences>, token: String) = ds.edit { it[Keys.SESSION] = crypto.encrypt(token) }")
    only_reviewed(grep_item(tmp_path / "a", "STORAGE-01", k(key)), SEALED)
    other = {f"{APP}/Other.kt": f"package {PKG}\nsuspend fun raw(ds: DataStore<Preferences>, t: String) = ds.edit {{ it[Keys.SESSION] = t }}\n"}
    sg.clear_file_cache()
    assert grep_item(tmp_path / "b", "STORAGE-01", {**k(key), **other}).status == "fail"


def test_one_plain_store_next_to_an_encrypted_one_is_counted_alone(tmp_path):
    r = grep_item(tmp_path, "STORAGE-01", java(f"String enc = crypto.encrypt(token);\n    {put()}\n    {put('token', 'refresh_token')}"))
    assert r.status == "fail" and sum(r.data["counts"].values()) == 1 and r.data["doubt_hits"] == 1
    assert "refresh_token" in r.evidence[0] and any(line.startswith(f"취약 근거에서 제외 ({SEALED}): [") and '"access_token"' in line for line in r.evidence)
    sg.clear_file_cache()
    chained = java('String enc = crypto.encrypt(token);\n    prefs.edit().putString("access_token", enc).putString("refresh_token", token).apply();')
    assert grep_item(tmp_path / "chain", "STORAGE-01", chained).status == "fail"


# --- 인증값이 아닌 토큰의 이름 --------------------------------------------------------------------

@pytest.mark.parametrize("key", ["fcm_token", "push_token", "device_token", "fcmToken"])
def test_a_push_token_key_is_reviewed(tmp_path, key):
    only_reviewed(grep_item(tmp_path, "STORAGE-01", java(put("fcmToken", key), "String fcmToken")), OTHER)


@pytest.mark.parametrize("key,value", [("device_access_token", "t"), ("push_auth_token", "t"), ("access_token", "fcmToken"), ("token", "t"),
                                       ("fcm_token", "accessToken"), ("push_token", "session.getPassword()")])
def test_a_credential_key_or_value_still_fails(tmp_path, key, value):
    assert grep_item(tmp_path, "STORAGE-01", java(put(value, key), "String t, String fcmToken, String accessToken")).status == "fail"


def test_an_access_token_next_to_a_push_token_still_fails(tmp_path):
    body = 'prefs.edit().putString("fcm_token", fcm).putString("access_token", t).apply();'
    assert grep_item(tmp_path, "STORAGE-01", java(body, "String fcm, String t")).status == "fail"


@pytest.mark.parametrize("call", ['Log.d(TAG, "pageToken=" + pageToken);', 'Log.d(TAG, "cancel " + cancellationToken);', 'Log.d(TAG, "FCM token: " + fcmToken);',
                                  'System.out.println("next " + res.getNextPageToken() + nextPageToken);'])
def test_logging_a_non_credential_token_is_reviewed(tmp_path, call):
    only_reviewed(grep_item(tmp_path, "STORAGE-07", java(call)), OTHER)


@pytest.mark.parametrize("name", ["accessToken", "deviceAccessToken", "session.token", "getSession().getToken()", "authManager.currentToken()"])
def test_logging_a_credential_token_still_fails(tmp_path, name):
    assert grep_item(tmp_path / "a", "STORAGE-07", java(f'Log.d(TAG, "t " + {name});')).status == "fail"
    sg.clear_file_cache()
    assert grep_item(tmp_path / "b", "STORAGE-07", java(f'Log.d(TAG, pageToken + " " + {name});')).status == "fail"


def test_a_kotlin_template_holding_both_tokens_still_fails(tmp_path):
    only_reviewed(grep_item(tmp_path / "a", "STORAGE-07", kotlin('Log.d(TAG, "p=$pageToken")')), OTHER)
    sg.clear_file_cache()
    assert grep_item(tmp_path / "b", "STORAGE-07", kotlin('Log.d(TAG, "x$accessToken$pageToken")')).status == "fail"


@pytest.mark.parametrize("files", [
    java('Log.d(TAG, "t " + token);'), java('Log.d(TAG, "w=" + windowToken);'), java('Log.d(TAG, "t " + kakaoToken);'), java('Log.d(TAG, "t " + response.getToken());'),
    j('  public void onNewToken(String token) {\n    Log.d(TAG, "token: " + token);\n  }'), kotlin('Log.d(TAG, "t=$token")')])
def test_logging_a_token_of_unknown_kind_is_reviewed(tmp_path, files):
    """token 이라는 이름만으로는 로그인 토큰인지 창·푸시 토큰인지 알 수 없다. 값을 남기는 로그이므로 줄은 증적에 남긴다."""
    only_reviewed(grep_item(tmp_path, "STORAGE-07", files), PLAIN)


# --- STORAGE-07: 디버그 빌드에서만 실행되는 로그 --------------------------------------------------------

LOG = 'Log.d(TAG, "token=" + accessToken);'
KLOG = 'Log.d(TAG, "token=$accessToken")'
DEBUG_LOGS = [
    java(f"if (BuildConfig.DEBUG) {LOG}"), java(f"if (BuildConfig.DEBUG)\n      {LOG}"), java(f"if (BuildConfig.DEBUG) {{ {LOG} }}"),
    java(f"if (BuildConfig.DEBUG) {{\n      int a = 1;\n      {LOG}\n    }}"), java(f"if (BuildConfig.DEBUG && x) {LOG}"),
    java(f"if (x && (com.app.BuildConfig.DEBUG)) {{ {LOG} }}"), java(f'if (BuildConfig.DEBUG) {{ // }}\n      b("}}");\n      {LOG}\n    }}'),
    java(f"if ((x || y) && BuildConfig.DEBUG) {{ if (y) {{ b(); }} else {{ {LOG} }} }}"), java('if (BuildConfig.DEBUG) System.out.println("t " + token);'),
    java('if (BuildConfig.DEBUG) Timber.d("t %s", token);'),
    kotlin(f"if (BuildConfig.DEBUG) {KLOG}"), kotlin(f"if (BuildConfig.DEBUG)\n        {KLOG}"), kotlin(f"if (BuildConfig.DEBUG && x) {{\n        val a = 1\n        {KLOG}\n    }}"),
    kotlin(f"if (BuildConfig.DEBUG && user?.id != null) {{ {KLOG} }}"),
]
REAL_LOGS = [
    java(f"if (!BuildConfig.DEBUG) {{ {LOG} }}"), java(f"if (!(BuildConfig.DEBUG && x)) {{ {LOG} }}"), java(f"if (BuildConfig.DEBUG == false) {{ {LOG} }}"),
    java(f"if (BuildConfig.DEBUG || x) {{ {LOG} }}"), java(f"if (BuildConfig.DEBUG && x || y) {{ {LOG} }}"), java(f"if (BuildConfig.DEBUG ? x : y) {{ {LOG} }}"),
    java(f"if (enabled(BuildConfig.DEBUG)) {{ {LOG} }}"), java(f"if (BuildConfig.DEBUG) {{ b(); }} else {{ {LOG} }}"), java(f"if (BuildConfig.DEBUG) b(); else {LOG}"),
    java(f"if (BuildConfig.DEBUG) {{ b(); }}\n    {LOG}"), java(f"if (BuildConfig.DEBUG) b();\n    {LOG}"), java(f"if (BuildConfig.DEBUG) b(); {LOG}"),
    java(f"if (BuildConfig.DEBUG) for (int i = 0; i < 2; i++) {{ b(); }}\n    {LOG}"), java(f'if (BuildConfig.DEBUG) {{ b("{{"); }}\n    {LOG}'),
    java(f"// if (BuildConfig.DEBUG) {{\n    {LOG}\n    // }}"), java(f'String s = "if (BuildConfig.DEBUG) {{"; {LOG} s = "}}";'),
    java(f"if (BuildConfig.DEBUG) {{ {LOG} }} {LOG}"),
    kotlin(f"if (BuildConfig.DEBUG) b()\n    {KLOG}"), kotlin(f"if (BuildConfig.DEBUG) b() else {KLOG}"), kotlin(f"if (BuildConfig.DEBUG or x) {KLOG}"),
    kotlin(f"if (!BuildConfig.DEBUG) {KLOG}"), kotlin(f"if (BuildConfig.DEBUG) {{\n        b()\n    }}\n    {KLOG}"),
]


@pytest.mark.parametrize("files", DEBUG_LOGS)
def test_a_log_in_a_debug_only_statement_is_reviewed(tmp_path, files):
    only_reviewed(grep_item(tmp_path, "STORAGE-07", files), DEBUG)


@pytest.mark.parametrize("files", REAL_LOGS)
def test_a_log_that_a_release_build_reaches_still_fails(tmp_path, files):
    r = grep_item(tmp_path, "STORAGE-07", files)
    assert r.status == "fail" and sum(r.data["counts"].values()) == 1, (r.summary, r.evidence)


def test_a_release_log_next_to_a_debug_log_is_counted_alone(tmp_path):
    r = grep_item(tmp_path, "STORAGE-07", java(f'if (BuildConfig.DEBUG) {{ {LOG} }}\n    Log.e(TAG, "t " + accessToken);'))
    assert r.status == "fail" and sum(r.data["counts"].values()) == 1 and "Log.e(" in r.evidence[0]
    assert any(line.startswith(f"취약 근거에서 제외 ({DEBUG}): [") and "Log.d(" in line for line in r.evidence)


# --- STORAGE-07: 몇 글자만 남긴 값 ------------------------------------------------------------------

@pytest.mark.parametrize("files", [
    java('Log.d(TAG, "token=" + token.substring(0, 4) + "****");'), java('Timber.d("token=%s****", token.substring(0, 4));'), java('Log.d(TAG, "t " + token.substring(0, 8));'),
    java('Log.d(TAG, "t " + token.substring(token.length() - 4));'), java('Log.d(TAG, "p " + password.substring(0, 2) + "**");'),
    kotlin('Log.d(TAG, "t " + token.take(4))'), kotlin('Log.d(TAG, "t ${token.take(4)}****")'), kotlin('Log.d(TAG, "t ${token?.takeLast(4)}")')])
def test_logging_a_few_characters_is_reviewed(tmp_path, files):
    only_reviewed(grep_item(tmp_path, "STORAGE-07", files), CUT)


@pytest.mark.parametrize("files", [
    java('Log.d(TAG, "t " + accessToken.substring(0, 40));'), java('Log.d(TAG, "t " + accessToken.substring(0, 9));'), java('Log.d(TAG, "t " + accessToken.substring(4));'),
    java('Log.d(TAG, "t " + accessToken.substring(0, n));'), java('Log.d(TAG, accessToken.substring(0, 4) + " " + accessToken);'), java('Log.d(TAG, accessToken.substring(0, 8) + accessToken.substring(8, 16));'),
    java('Log.d(TAG, "p " + password.substring(0, 8));'), java('Log.d(TAG, accessToken.substring(0, 4) + " " + refreshToken);'),
    kotlin('Log.d(TAG, "t ${accessToken.take(40)}")'), kotlin('Log.d(TAG, "t $accessToken.take(4)")')])
def test_logging_most_of_a_value_still_fails(tmp_path, files):
    assert grep_item(tmp_path, "STORAGE-07", files).status == "fail"


@pytest.mark.parametrize("name,kept", [("token", 8), ("res.accessToken", 8), ("apiKey", 8), ("session.password", 4), ("user.getPin()", 2), ("otp", 2), ("cvv", 2)])
def test_the_number_of_characters_left_depends_on_the_value(name, kept):
    """네 자리 PIN 이나 여덟 자 비밀번호는 몇 글자만 잘라도 값 전체일 수 있다."""
    assert sg._cut_limit(name) == kept


# --- 행의 설정과 엔진 -----------------------------------------------------------------------------

def test_two_reasons_on_one_line_are_enough(tmp_path):
    only_reviewed(grep_item(tmp_path, "STORAGE-07", java("Log.d(TAG, pageToken + token.substring(0, 4));")), CUT)


def test_a_row_without_the_option_counts_every_match(tmp_path):
    row = {"mode": "match_is_fail", "fail_summary": "기록 → 노출", "pass_summary": "없음 → 확인", "patterns": [{"regex": r"Log\.d\([^\n]*\btoken\b", "desc": "로그"}]}
    ctx = android(write_tree(tmp_path / "jadx", java(f"if (BuildConfig.DEBUG) {LOG}")))
    assert run("source.grep", ctx, row).status == "fail"
    assert run("source.grep", ctx, {**row, "harmless": ["debug_build"]}).status == "review"
    r = run("source.grep", ctx, {**row, "harmless": ["debug"]})
    assert r.status == "error" and "debug" in r.summary and "debug_build" in r.summary


def test_the_two_rows_use_the_rules():
    used = {iid: c["params"]["harmless"] for iid, item in ITEMS.items() for c in item.get("checks") or ()
            if isinstance(c, dict) and c.get("name") == "source.grep" and "harmless" in (c.get("params") or {})}
    assert {iid: used[iid] for iid in ("STORAGE-01", "STORAGE-07")} == {
        "STORAGE-01": ["sealed_value", "other_token"],
        "STORAGE-07": ["debug_build", "other_token", "cut_value", "plain_token", "session_name", "constant_name", "object_value", "other_input"]}


@pytest.mark.parametrize("change,message", [({}, ""), ({"harmless": ["cut"]}, "harmless 값 오류"), ({"harmless": "cut_value"}, "harmless 값 오류"),
                                            ({"mode": "match_is_review"}, "harmless 는 match_is_fail 전용")])
def test_the_validator_checks_the_option(change, message):
    errors: list[str] = []
    row = {"mode": "match_is_fail", "fail_summary": "a → b", "pass_summary": "a → b", "patterns": ["x"], "harmless": ["cut_value"], **change}
    vc.check_grep_params("X: ", "source.grep", row, errors)
    assert [e for e in errors if "harmless" in e] == errors and (message in errors[0] if message else not errors), errors


def test_the_sealing_words_are_the_words_of_the_checklist():
    """암호화 호출로 보는 이름은 같은 줄의 암호화를 가르는 체크리스트의 낱말이어야 한다 (새 이름 규칙이 아니다)."""
    known = re.compile(r"(?<!de)crypt|(?<!de)cipher|hash(?!map|set)|digest|hmac|pbkdf|sha_?\d|\bseal|obfus", re.I)
    patterns = " ".join(p["regex"] for p in ITEMS["STORAGE-01"]["checks"][0]["params"]["patterns"])
    assert all(word in patterns for word in ("(?<!de)crypt", "(?<!de)cipher", "hash(?!map|set)", "digest", "hmac", "pbkdf", "seal", "obfus"))
    for name in ("encrypt", "encryptToken", "aesEncrypt", "encipher", "bcrypt", "hashPassword", "sha256", "toSHA256", "digest", "hmacSha256", "pbkdf2", "seal", "obfuscate"):
        assert value_origin.SEAL_RX.search(name) and not value_origin._NOT_SEAL_RX.search(name) and known.search(name), name
    for name in ("decrypt", "getEncryptedString", "generateEncryptionKey", "isEncrypted", "encryptOrDecrypt", "unseal", "getHashKey", "hmacKey", "HashMap", "vaultRead", "openCryptoStore", "tokenCipherText"):
        assert not value_origin.SEAL_RX.search(name) or value_origin._NOT_SEAL_RX.search(name), name


HOSTILE = {
    "같은 변수의 많은 대입": ("A.java", "sealed_value", lambda n: "class A { void a(String token) { String v = null; for (;;) { " + 'if (x) { v = trim(v); encrypt(v); } e.putString("access_token", v); ' * n + "} } }"),
    "변수 사슬": ("A.java", "sealed_value", lambda n: "class A { void a(String token) { String v0 = encrypt(token); " + "".join(f"String v{i} = v{i - 1}; " for i in range(1, n))
              + f'e.putString("access_token", v{n - 1}); }} }}'),
    "겹친 호출": ("A.java", "sealed_value", lambda n: "class A { void a() { encrypt(1); " + 'e.putString("access_token", ' * n + "1" + ")" * n + "; } }"),
    "DataStore 의 많은 키": ("A.kt", "sealed_value", lambda n: "class A { " + "".join(f'val K{i} = stringPreferencesKey("access_token")\n fun f{i}() {{ it[K{i}] = encrypt(t) }}\n' for i in range(n)) + "}"),
    "겹친 디버그 블록": ("A.java", "debug_build", lambda n: "class A { void a() { " + "if (BuildConfig.DEBUG) { " * n + "}" * n + " } }"),
    "중괄호 없이 겹친 디버그 조건": ("A.java", "debug_build", lambda n: "class A { void a() { " + "if (BuildConfig.DEBUG) " * n + "b(); } }"),
    "닫히지 않은 조건": ("A.kt", "debug_build", lambda n: "if (BuildConfig.DEBUG " * n),
    "많은 이름": ("A.js", "other_token", lambda n: 'putString("fcm_token", ' * n),
    "많은 자르기": ("A.js", "cut_value", lambda n: "token.substring(0, 4) + " * n + "a.b.c." * n),
}


@pytest.mark.parametrize("name", HOSTILE)
def test_the_rules_run_in_linear_time(name):
    rel, rule, make = HOSTILE[name]
    assert grows_linearly(lambda n: list(sg.HARMLESS[rule].find(make(n), rel, sg._App(lambda _: False, 24))), 1500)
