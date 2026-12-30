"""source.grep 회귀: 값과 저장소·조건이 코드에 드러난 것은 취약, 이름만 보이는 것은 확인필요.

STORAGE-01(입력 칸의 비밀번호를 평문 저장소에 넣는 코드), STORAGE-07(로그), NETWORK-03(이전 TLS 버전), PLATFORM-09(WebView 의 file 출처)의 행을
두 방향에서 확인한다: 드러난 약점은 취약으로 남고, 그 옆의 해롭지 않은 예는 취약이 아니다. 코드·이름·값은 모두 지어낸 값이다.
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
from tests.test_api_families import ITEMS, app, j, k
from tests.test_gap_round4_engine import grows_linearly
from tests.test_unproven_static import APP, PKG, android, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.checks import typed_values
from xraygun.models import Target

SECRET = "Qw7k" + "Lm92x!"
TYPED = "etPassword.getText().toString()"
PREFS = 'getSharedPreferences("u", 0).edit()'


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def java(body: str, args: str = "") -> dict[str, str]:
    return j(f"  void f({args}) throws Exception {{\n    {body}\n  }}")


def row(iid: str) -> dict:
    """항목의 source.grep 행에 적은 params 그대로."""
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")


def grep_item(tmp_path: Path, iid: str, files: dict[str, str]):
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files))), row(iid), item=iid)


def ios(tmp_path: Path, iid: str, source: str, name: str = "F.swift"):
    root = write_tree(tmp_path / "ios", {"App/Main.swift": "import UIKit\n", f"App/{name}": source})
    return run("source.grep", Target(platform="ios", package=PKG, source_dir=str(root)), row(iid), item=iid)


def verdicts(tmp_path: Path, iid: str, files: dict[str, str]) -> str:
    result = grep_item(tmp_path, iid, files)
    return str(getattr(result.status, "value", result.status))


# --- STORAGE-07: 실행되지 않는 로그 ---------------------------------------------------------------------

PW = 'Log.d("x", "pw " + password);'
FLAGS = [
    ("같은 클래스의 상수", j(f"  static final boolean D = false;\n  void f(String password) {{ if (D) {{ {PW} }} }}"), "review"),
    ("클래스 이름을 적은 상수", j(f"  static final boolean D = false;\n  void f(String password) {{ if (Box.D) {{ {PW} }} }}"), "review"),
    ("안쪽 클래스에서 쓴 바깥 상수", j(f"  static final boolean D = false;\n  class In {{ void f(String password) {{ if (D) {{ {PW} }} }} }}"), "review"),
    ("Kotlin 의 companion", k(f'class Box {{\n  fun f(password: String) {{ if (D) {{ {PW[:-1]} }} }}\n  companion object {{ private const val D = false }}\n}}'), "review"),
    ("이름이 같은 다른 파일의 상수", {**j(f"  static final boolean DEBUG = false;\n  void f(String password) {{ if (Conf.DEBUG) {{ {PW} }} }}"),
                         f"{APP}/Conf.java": f"package {PKG};\npublic class Conf {{ public static final boolean DEBUG = true; }}\n"}, "fail"),
    ("같은 파일의 다른 클래스", {f"{APP}/Box.java": f"package {PKG};\nclass A {{ static final boolean LOG = false; }}\n"
                                      f"class B {{ static final boolean LOG = true;\n void f(String password) {{ if (LOG) {{ {PW} }} }} }}\n"}, "fail"),
    ("상수를 가리는 인자", j(f"  static final boolean debug = false;\n  void f(String password, boolean debug) {{ if (debug) {{ {PW} }} }}"), "fail"),
    ("상수를 가리는 지역 변수", j(f"  static final boolean debug = false;\n  void f(String password) {{ boolean debug = on(); if (debug) {{ {PW} }} }}"), "fail"),
    ("다른 객체의 필드", j(f"  static final boolean verbose = false;\n  void f(String password, Cfg c) {{ if (c.verbose) {{ {PW} }} }}"), "fail"),
]


@pytest.mark.parametrize("files, want", [case[1:] for case in FLAGS], ids=[case[0] for case in FLAGS])
def test_only_the_constant_itself_turns_a_log_off(tmp_path, files, want):
    assert verdicts(tmp_path, "STORAGE-07", files) == want


# --- STORAGE-07: 값 앞의 문구 -------------------------------------------------------------------------

@pytest.mark.parametrize("call, want", [
    ('Log.d("x", "access token: " + token);', "fail"),
    ('Log.d("x", "Authorization: Bearer " + token);', "fail"),
    ('Log.d("x", "accessToken=" + token);', "fail"),
    ('Timber.d("access token: %s", token);', "fail"),
    ('Log.d("x", String.format("%s access token: %s", id, token));', "fail"),
    ('Log.d("x", "token: " + token);', "review"),
    ('Log.d("x", "fcm token: " + token);', "review"),
    ('Log.d("x", "instance id token: " + token);', "review"),
    ('Log.d("x", "access token saved, window " + windowToken);', "review"),
])
def test_a_token_is_a_login_token_when_the_log_says_so(tmp_path, call, want):
    assert verdicts(tmp_path, "STORAGE-07", java(call, "String token, String windowToken, String id")) == want


@pytest.mark.parametrize("text, want", [("Bearer $token", "fail"), ("access token = ${token}", "fail"), ("token = $token", "review")])
def test_the_text_around_a_kotlin_template_is_read(tmp_path, text, want):
    assert verdicts(tmp_path, "STORAGE-07", k(f'fun f(token: String) {{ Log.d("x", "{text}") }}')) == want


# --- STORAGE-07: 비밀값이 아닌 이름 --------------------------------------------------------------------

@pytest.mark.parametrize("call, args, want", [
    ('Log.d("x", "v " + button.getText());', "", "review"),
    ('Log.d("x", "v " + searchEditText.getText().toString());', "", "review"),
    ('Log.d("x", "v " + etPassword.getText());', "", "fail"),
    ('Log.d("x", "password: " + et.getText());', "", "fail"),
    ('EditText e = (EditText) findViewById(R.id.password); Log.d("x", "v " + e.getText());', "", "fail"),
    ('Log.d("x", button.getText() + " " + pinInput.getText());', "", "fail"),
    ('Log.d("x", "v " + sessionId);', "String sessionId", "review"),
    ('Log.d("x", "v " + gaSessionId);', "long gaSessionId", "review"),
    ('Log.d("x", "analytics session: " + sessionId);', "String sessionId", "review"),
    ('Log.d("x", "JSESSIONID=" + sessionId);', "String sessionId", "fail"),
    ('Log.d("x", "login session id: " + sessionId);', "String sessionId", "fail"),
    ('Log.d("x", "Cookie: " + sessionId);', "String sessionId", "fail"),
    ('Log.d("x", "v " + loginSessionId);', "String loginSessionId", "fail"),
    ('Log.d("x", "v " + sessionToken);', "MediaSession.Token sessionToken", "review"),
    ('Log.d("x", "v " + sessionToken);', "String sessionToken", "fail"),
    ('Log.d("x", "v " + accessToken);', "Optional<String> accessToken", "fail"),
    ('Log.d("x", "v " + pin);', "MapPin pin", "review"),
    ('Log.d("x", "v " + pin);', "String pin", "fail"),
    ('Log.d("x", "v " + pin);', "int pin", "fail"),
    ('Log.d("x", "v " + Error.WRONG_PASSWORD);', "", "review"),
    ('Log.d("x", "v " + BuildConfig.DB_PASSWORD);', "", "fail"),
    ('Log.d("x", "v " + Conf.API_KEY);', "", "fail"),
])
def test_names_that_do_not_hold_a_secret_are_reviewed(tmp_path, call, args, want):
    assert verdicts(tmp_path, "STORAGE-07", java(call, args)) == want


def test_a_constant_with_a_secret_in_this_file_stays_a_weakness(tmp_path):
    log = '  void f() {{ Log.d("x", "v " + {0}); }}'
    assert verdicts(tmp_path / "a", "STORAGE-07", j(f'  static final String DB_PASSWORD = "{SECRET}";\n' + log.format("DB_PASSWORD"))) == "fail"
    assert verdicts(tmp_path / "b", "STORAGE-07", j('  static final String KEY_PASSWORD = "password";\n' + log.format("KEY_PASSWORD"))) == "review"


@pytest.mark.parametrize("kind, want", [("MapPin", "review"), ("String", "fail")])
def test_the_type_of_a_kotlin_template_value_is_read(tmp_path, kind, want):
    assert verdicts(tmp_path, "STORAGE-07", k(f'fun f(pin: {kind}) {{ Log.d("x", "p $pin") }}')) == want


# --- STORAGE-01: 값과 저장소가 모두 보이는 저장 -----------------------------------------------------------

STORES = [
    ("설정에 바로", java(f'{PREFS}.putString("password", {TYPED}).apply();'), "fail"),
    ("편집기와 지역 변수", java(f'String p = {TYPED};\n    SharedPreferences.Editor e = getSharedPreferences("u", 0).edit();\n    e.putString("password", p);'), "fail"),
    ("표기만 바꾼 값", java(f'{PREFS}.putString("password", Base64.encodeToString({TYPED}.getBytes(), 0)).apply();'), "fail"),
    ("뜻이 없는 키", java(f'{PREFS}.putString("p", {TYPED}).apply();'), "fail"),
    ("코드에 적은 비밀번호", java(f'{PREFS}.putString("password", "{SECRET}").apply();'), "fail"),
    ("파일", java('FileWriter fw = new FileWriter(f);\n    fw.write("password is " + ((Object) $password.getText()) + "\\n");', "EditText $password"), "fail"),
    ("파일에 쓸 글을 만든 변수", java('String data = "Password -" + ((Object) $password.getText());\n    FileWriter fw = new FileWriter(f);\n    fw.write(data);', "EditText $password"), "fail"),
    ("openFileOutput", java(f'FileOutputStream o = openFileOutput("creds.txt", 0);\n    o.write({TYPED}.getBytes());'), "fail"),
    ("ContentValues", j(f'  void a(SQLiteDatabase db) {{ ContentValues cv = new ContentValues(); cv.put("password", {TYPED}); db.insert("users", null, cv); }}',
                        "import android.database.sqlite.SQLiteDatabase;"), "fail"),
    ("Kotlin", k('class B { fun a() { val p = getSharedPreferences("u", 0)\n p.edit().putString("password", binding.etPassword.text.toString()).apply() } }'), "fail"),
    ("이름만 아는 값", java(f'{PREFS}.putString("password", password).apply();', "String password"), "review"),
    ("암호화한 설정", java(f'SharedPreferences sp = EncryptedSharedPreferences.create(this, "s", k, a, b);\n    sp.edit().putString("password", {TYPED}).apply();'), "review"),
    ("만든 곳이 보이지 않는 편집기", java(f'editor.putString("password", {TYPED}).apply();', "SharedPreferences.Editor editor"), "review"),
    ("암호화한 값", java(f'{PREFS}.putString("password", encrypt({TYPED})).apply();'), "review"),
    ("다시 대입한 변수", java(f'String p = {TYPED};\n    p = encrypt(p);\n    {PREFS}.putString("password", p).apply();'), "review"),
    ("상태를 적은 글자", java(f'{PREFS}.putString("password", "none").apply();'), "review"),
    ("다른 키의 이름", java(f'{PREFS}.putString("password", "user_password").apply();'), "review"),
    ("디버그 빌드", java(f'if (BuildConfig.DEBUG) {{ {PREFS}.putString("password", {TYPED}).apply(); }}'), "review"),
    ("주석", java(f'// {PREFS}.putString("password", {TYPED}).apply();'), "review"),
    ("비밀번호 힌트", java(f'{PREFS}.putString("password_hint", etPasswordHint.getText().toString()).apply();'), "pass"),
    ("글자 수", java(f'{PREFS}.putInt("password_length", etPassword.getText().length()).apply();'), "pass"),
    ("저장소가 아닌 Map", java(f'Map m = new HashMap(); m.put("password", {TYPED});'), "pass"),
]


@pytest.mark.parametrize("files, want", [case[1:] for case in STORES], ids=[case[0] for case in STORES])
def test_a_typed_password_in_a_plain_store_is_a_weakness(tmp_path, files, want):
    result = grep_item(tmp_path, "STORAGE-01", files)
    assert result.status == want, (result.summary, result.evidence)
    assert (result.data.get("typed_hits", 0) > 0) is (want == "fail")
    if want == "fail":                                       # 근거가 되는 줄이 증적의 처음에 있다
        assert re.match(r"\[입력값·비밀번호 평문 저장\] .+Box\.(?:java|kt):\d+: ", result.evidence[0]), result.evidence


@pytest.mark.parametrize("stream", ["EncryptedFile f = build(); FileOutputStream o = f.openFileOutput();", "FileOutputStream f = new FileOutputStream(x); Sealer o = new Sealer(f, key);",
                                    "FileOutputStream f = new FileOutputStream(x); CipherOutputStream o = new CipherOutputStream(f, c);", "OutputStream o = socket.getOutputStream();"])
def test_a_stream_that_may_encrypt_is_not_a_plain_file(tmp_path, stream):
    assert grep_item(tmp_path, "STORAGE-01", java(f"{stream}\n    o.write({TYPED}.getBytes());")).status != "fail"


@pytest.mark.parametrize("source, name, want", [
    ('func a() { UserDefaults.standard.set(self.passwordTextField.text!, forKey: "password") }', "F.swift", "fail"),
    ('func a() { let d = UserDefaults.standard\n d.set(passwordField.text ?? "", forKey: "password") }', "F.swift", "fail"),
    (f'func a() {{ UserDefaults.standard.set("{SECRET}", forKey: "password") }}', "F.swift", "fail"),
    ('@implementation F\n- (void)a { [[NSUserDefaults standardUserDefaults] setObject:self.passwordField.text forKey:@"password"]; }\n@end', "F.m", "fail"),
    ('func a(password: String) { UserDefaults.standard.set(password, forKey: "password") }', "F.swift", "review"),
    ('func a() { UserDefaults.standard.set(encrypt(passwordField.text!), forKey: "password") }', "F.swift", "review"),
    ('func a() { vault.set(passwordField.text, forKey: "password"); let d = UserDefaults.standard }', "F.swift", "pass"),
])
def test_a_typed_password_in_user_defaults_is_a_weakness(tmp_path, source, name, want):
    result = ios(tmp_path, "STORAGE-01", source + "\n", name)
    assert result.status == want, (result.summary, result.evidence)


# --- 라이브러리에만 있는 일치 ----------------------------------------------------------------------------

@pytest.mark.parametrize("iid, body", [("STORAGE-07", "void a(String password) { " + PW + " }"), ("NETWORK-03", 'void a(SSLSocket s) { s.setEnabledProtocols(new String[]{"TLSv1"}); }')])
def test_matches_only_in_a_library_are_not_reported_as_none(tmp_path, iid, body):
    library = {"sources/com/kakao/sdk/K.java": f"package com.kakao.sdk;\nclass K {{ {body} }}\n"}
    only = grep_item(tmp_path / "a", iid, library)
    assert only.status == "review" and "모두 라이브러리 코드" in only.summary and "없음" not in only.summary, only.summary
    assert "com/kakao/sdk/K.java" in only.evidence[0]
    both = grep_item(tmp_path / "b", iid, {**library, **j("  " + body)})
    assert both.status == "fail" and "1건, 라이브러리 코드 1건 제외" in both.summary, both.summary


# --- NETWORK-03 -------------------------------------------------------------------------------------

CLIENT = "new OkHttpClient.Builder().connectionSpecs"
OLD, NEW = "ConnectionSpec.COMPATIBLE_TLS", "ConnectionSpec.MODERN_TLS"
SPECS = [
    ("변수", java(f"ConnectionSpec spec = {OLD};\n    {CLIENT}(Collections.singletonList(spec)).build();"), "fail"),
    ("목록 변수", java(f"List<ConnectionSpec> specs = Arrays.asList({NEW}, {OLD});\n    {CLIENT}(specs).build();"), "fail"),
    ("목록에 추가", java(f"List<ConnectionSpec> specs = new ArrayList<>();\n    specs.add({OLD});\n    {CLIENT}(specs).build();"), "fail"),
    ("mutableListOf", k(f"fun a() = OkHttpClient.Builder().connectionSpecs(mutableListOf({OLD})).build()"), "fail"),
    ("버전을 정하지 않은 빌더", java(f"{CLIENT}(Collections.singletonList(new ConnectionSpec.Builder({OLD}).build()));"), "fail"),
    ("버전을 다시 정한 빌더", java(f"ConnectionSpec spec = new ConnectionSpec.Builder({OLD}).tlsVersions(TlsVersion.TLS_1_2).build();\n    {CLIENT}(Collections.singletonList(spec));"), "pass"),
    ("다시 대입한 변수", java(f"ConnectionSpec spec = {OLD};\n    spec = {NEW};\n    {CLIENT}(Collections.singletonList(spec)).build();"), "review"),
    ("쓰지 않은 변수", java(f"ConnectionSpec spec = {OLD};\n    {CLIENT}(Collections.singletonList({NEW})).build();"), "review"),
    ("다른 메서드의 같은 이름", j(f"    void a() {{\n        ConnectionSpec spec = {OLD};\n    }}\n    void b(ConnectionSpec spec) {{\n        {CLIENT}(Collections.singletonList(spec));\n    }}"), "review"),
    ("비교", java(f"if (s == {OLD}) log();", "ConnectionSpec s"), "review"),
    ("설치할 수 없는 버전", java(f"if (Build.VERSION.SDK_INT < 22) {{ {CLIENT}(Arrays.asList({OLD})); }}"), "review"),
    ("minSdk 를 포함하는 버전", java(f"if (Build.VERSION.SDK_INT <= 24) {{ {CLIENT}(Arrays.asList({OLD})); }}"), "fail"),
    ("최신 버전", java(f"if (Build.VERSION.SDK_INT >= 22) {{ {CLIENT}(Arrays.asList({OLD})); }}"), "fail"),
    ("디버그 빌드", java(f"if (BuildConfig.DEBUG) {{ {CLIENT}(Arrays.asList({OLD})); }}"), "review"),
]


@pytest.mark.parametrize("files, want", [case[1:] for case in SPECS], ids=[case[0] for case in SPECS])
def test_old_tls_versions_reach_the_client(tmp_path, files, want):
    result = grep_item(tmp_path, "NETWORK-03", files)
    assert result.status == want, (result.summary, result.evidence)


@pytest.mark.parametrize("source, name, want", [
    ("func a() { sec_protocol_options_set_min_tls_protocol_version(\n    tls.securityProtocolOptions,\n    .TLSv10) }", "F.swift", "fail"),
    ("func a() { let v: tls_protocol_version_t = .TLSv10\n c.tlsMinimumSupportedProtocolVersion = v }", "F.swift", "fail"),
    ("func a() { let v: tls_protocol_version_t = .TLSv10\n c.tlsMinimumSupportedProtocolVersion = .TLSv12 }", "F.swift", "review"),
    ("func a() { c.tlsMinimumSupportedProtocolVersion = .TLSv12 }", "F.swift", "pass"),
    ("- (void)a { SSLSetProtocolVersionMin(ctx,\n    kTLSProtocol1); }", "F.m", "fail"),
    ("- (void)a { sec_protocol_options_set_min_tls_protocol_version(\n    opts,\n    tls_protocol_version_TLSv12);\n  x = tls_protocol_version_TLSv10; }", "F.m", "review"),
])
def test_a_minimum_version_may_be_split_over_lines(tmp_path, source, name, want):
    result = ios(tmp_path, "NETWORK-03", source + "\n", name)
    assert result.status == want, (result.summary, result.evidence)


# --- PLATFORM-09 ------------------------------------------------------------------------------------

WEAK = "s.setAllowFileAccessFromFileURLs(true);"


@pytest.mark.parametrize("files, want", [
    (java(f"s.setJavaScriptEnabled(false); {WEAK}", "WebSettings s"), "review"),
    (java(f"if (BuildConfig.DEBUG) {{ {WEAK} }}", "WebSettings s"), "review"),
    (k("fun a(w: WebView) { w.settings.apply { javaScriptEnabled = false\n allowUniversalAccessFromFileURLs = true } }"), "review"),
    (java(f"s.setJavaScriptEnabled(true); {WEAK}", "WebSettings s"), "fail"),
    (java(WEAK, "WebSettings s"), "fail"),
    (java(f"s.setJavaScriptEnabled(false); {WEAK} s.setJavaScriptEnabled(true);", "WebSettings s"), "fail"),
    (java(f"t.setJavaScriptEnabled(false); {WEAK}", "WebSettings s, WebSettings t"), "fail"),
    (j(f"  void b(WebSettings s) {{ s.setJavaScriptEnabled(false); }}\n  void a(WebSettings s) {{ {WEAK} }}"), "fail"),
    (java(f"if (BuildConfig.DEBUG) {{ }} else {{ {WEAK} }}", "WebSettings s"), "fail"),
], ids=["JavaScript 끔", "디버그 빌드", "Kotlin 에서 끔", "JavaScript 켬", "JavaScript 설정이 보이지 않음", "껐다가 켬", "다른 WebView 를 끔", "다른 메서드에서 끔", "배포 빌드의 갈래"])
def test_a_file_origin_setting_without_scripts_is_reviewed(tmp_path, files, want):
    result = grep_item(tmp_path, "PLATFORM-09", files)
    assert result.status == want and "확정" not in result.summary, (result.summary, result.evidence)


# --- 스펙과 시간 -------------------------------------------------------------------------------------

@pytest.mark.parametrize("change, message", [({}, ""), ({"typed_summary": "저장"}, "typed_summary 에 판단 절"), ({"mode": "match_is_review", "typed_shared": True}, ""),
                                             ({"mode": "match_is_pass"}, "typed_summary 는 match_is_fail·match_is_review 전용")])
def test_the_validator_checks_the_typed_summary(change, message):
    errors: list[str] = []
    vc.check_grep_params("X: ", "source.grep", {"mode": "match_is_fail", "fail_summary": "a → b", "pass_summary": "a → b", "patterns": ["x"], "typed_summary": "a → b", **change}, errors)
    assert (message in " ".join(errors)) and bool(errors) is bool(message), errors
    alone: list[str] = []
    vc.check_grep_params("X: ", "source.grep", {"mode": "match_is_review", "fail_summary": "a → b", "pass_summary": "a → b", "patterns": ["x"], "typed_shared": True}, alone)
    assert alone == ["X: source.grep: typed_shared 는 typed_summary 와 함께 지정"]


HOSTILE = {
    "plain_token": ("A.kt", lambda n: '"access token ' * n + "$token " * n),
    "session_name": ("A.java", lambda n: 'a.b("x", ' * n + "sessionId + " * n),
    "constant_name": ("A.java", lambda n: "WRONG_PASSWORD = " * n + "".join(f"PASSWORD_{i} " for i in range(n))),
    "object_value": ("A.java", lambda n: "class A { void a(MapPin pin) { " + "x(pin); a.b.c.password; " * n + "} }"),
    "other_input": ("A.java", lambda n: "class A { void a() { " + "x(((" * n + "b.getText()" + " + b.getText()" * n),
    "script_off": ("A.java", lambda n: "class A { void a(WebSettings s) { " + "s.setJavaScriptEnabled(false); s.setAllowFileAccessFromFileURLs(true); " * n + "} }"),
    "old_version": ("A.java", lambda n: "class A { void a() { " + "if (Build.VERSION.SDK_INT < 22) { " * n + "}" * n + " } }"),
}


@pytest.mark.parametrize("rule", HOSTILE)
def test_the_rules_run_in_linear_time(rule):
    rel, make = HOSTILE[rule]
    assert grows_linearly(lambda n: list(sg.HARMLESS[rule].find(make(n), rel, sg._App(lambda _: False, 24))), 1000)


@pytest.mark.parametrize("make", [
    lambda n: "class A { void a() { " + f'getSharedPreferences("u", 0).edit().putString("password", {TYPED}); ' * n + "} }",
    lambda n: "class A { void a() { String v0 = etPassword.getText().toString(); " + "".join(f"String v{i} = v{i - 1}; " for i in range(1, n)) + f'e.putString("password", v{n - 1}); }} }}',
    lambda n: 'class A { void a() { e.putString("password", ' + "(" * n + "x" + ")" * n + "); } }",
], ids=["많은 저장", "변수 사슬", "깊은 괄호"])
def test_typed_stores_are_found_in_linear_time(make):
    origins = list(sg._Rules(row("STORAGE-01")["patterns"]).origins.values())

    def work(n: int) -> None:
        content = make(n)
        list(typed_values.plain_stores(content, sg._bare_code(content, "A.java"), "A.java", origins))
    assert grows_linearly(work, 400)


@pytest.mark.parametrize("make", [
    lambda n: f"ConnectionSpec spec = {OLD};\n" * n, lambda n: f"specs.add({OLD}); " * n, lambda n: "connectionSpecs(" * n + "a, " * n,
    lambda n: "sec_protocol_options_set_min_tls_protocol_version(" * n + "(a)" * n, lambda n: "let v: tls_protocol_version_t = .TLSv10\n" * n,
], ids=["규격 변수", "목록에 추가", "겹친 호출", "최소 버전 호출", "Swift 상수"])
def test_the_tls_patterns_run_in_linear_time(make):
    regexes = [re.compile(p["regex"], re.M) for p in row("NETWORK-03")["patterns"] if p.get("multiline")]
    assert len(regexes) >= 6 and grows_linearly(lambda n: [rx.findall(make(n)) for rx in regexes], 1000)
