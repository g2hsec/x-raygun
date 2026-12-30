"""STORAGE 행의 누락·표시 오류 회귀.

로그(API 키 이름, 값으로 만든 문자열 변수), 파일 스트림 기록, 상수 키로 저장하는 설정, SQL 초기 데이터, DownloadManager 저장 위치,
secrets.scan 의 규칙별 건수를 시험한다. 놓치던 표기마다 비슷하게 생긴 무해한 코드를 함께 둔다. 코드가 약점을 그대로 보일 때만 취약이고,
이름이나 위치로 짐작한 일치는 확인필요이다. 코드·키·토큰·계정 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_unproven_static import APP, PKG, android, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target

KEY_LOG = "[로그·크래시 리포트 호출에 API 키·비밀키 변수 전달]"
BUILT_LOG = "[비밀번호·토큰 이름의 값으로 만든 문자열을 남기는 로그 호출]"
FILE_OUT = "[비밀번호·토큰 이름의 값을 쓰는 파일 출력]"
PREF_KEY = "[비밀번호·토큰 이름의 상수를 키로 쓰는 설정 저장]"
SEED_FAIL = ("[SQL 초기 데이터의 비밀번호 리터럴]", "[SQL 초기 데이터의 PIN 리터럴]")
SEED_ASK = "[SQL 초기 데이터의 "
AWS_ID, AWS_KEY = "AKIAQ3EGR7TU5VWX2YZB", "kZ7pQ2vN9xR4mT6wB8yD1fG3hJ5sL0aC/eU+iOqW"
AWS_OLD = "AKIAM4NP6QR8ST2UV7WX"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def method(*lines: str, imports: str = "") -> dict[str, str]:
    """본문을 메서드 하나에 담은 디컴파일 출력 꼴의 클래스. 뒤에 이름이 같은 변수를 쓰는 다른 메서드가 있다."""
    body = "\n".join("        " + line if line else "" for line in lines)
    return j(f"    void save(View v) {{\n{body}\n    }}\n\n    void other(String msg, String data) {{\n        track(msg, data);\n    }}", imports)


def ios(tmp_path: Path, iid: str, files: dict[str, str]):
    """체크리스트 항목의 source.grep 행을 iOS 소스 트리에 실행한다."""
    params = next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")
    return run("source.grep", Target(platform="ios", source_dir=str(write_tree(tmp_path / "src", files))), params, item=iid)


def supports(res, iid: str) -> bool:
    """미발견이며, 행이 보조 근거라서 단독으로 양호가 되지 않는다."""
    params = next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")
    return res.status == Status.PASS and params.get("support_only") is True


def labelled(res, label: str) -> list[str]:
    return [line for line in res.evidence if line.startswith(label)]


# --- 2: 로그에 남기는 API 키·비밀키 ----------------------------------------------------------------------------

@pytest.mark.parametrize("files", [
    method('Log.d("[Net]", "Linked with Access key " + this$0.cloud_access_key_id + " and secret key " + this$0.cloud_secret_access_key);'),
    method('Log.d(TAG, "key=" + apiKey);'), method("Log.i(TAG, BuildConfig.API_KEY);"), method('Log.w(TAG, String.format("k=%s", config.getApiKey()));'),
    method('System.out.println((Object) ("k " + ((Object) this.mSecretKey)));'), method('Log.d(TAG, "k " + Base64.encodeToString(secretKey.getEncoded(), 0));'),
    method('Log.d(TAG, "state (" + check(x) + ") " + getConfig(ctx).apiKey);'), method('FirebaseCrashlytics.getInstance().setCustomKey("k", apiKey);'),
    method('Timber.tag("net").d("key %s", accessKeyId);'), method('Log.d(TAG, "k " + privateKeyPem);'),
    k('fun a(c: Conf) { Log.d("net", "key=${c.apiKey}") }'), k('fun a(signingKey: String) { println("k=$signingKey") }'), k('fun a(k: SecretKey) { Log.d("a", "k ${secretKey.encoded}") }'),
    {"App/Net.swift": 'func a() { print("key \\(apiKey)") }\n'}, {"App/Net.m": '- (void)a { NSLog(@"key %@", self.apiKey); }\n'},
], ids=range(15))
def test_logged_api_and_secret_keys_are_a_finding(tmp_path, files):
    """API 키·비밀키 이름의 변수를 남기는 로그 호출은 비밀번호·토큰과 같이 취약."""
    res = grep_item(tmp_path, "STORAGE-07", files)
    assert res.status == Status.FAIL and len(labelled(res, KEY_LOG)) == 1, res.summary


@pytest.mark.parametrize("line", [
    'Log.d(TAG, "k " + secretKey.getAlgorithm());', 'Log.d(TAG, "k " + secretKey.getFormat());', 'Log.d(TAG, "h " + privateKey.hashCode());',
    "Log.d(TAG, privateKey.getClass().getName());", 'Log.d(TAG, "len " + apiKey.length());', 'Log.d(TAG, "missing " + (apiKey == null));', 'Log.d(TAG, "ok " + hasApiKey());',
    'Log.d(TAG, "h " + sha256(apiKey));', "Log.d(TAG, maskString(apiKey));", 'Log.d(TAG, "k " + apiKey.substring(0, 4) + "***");',
    'Log.d(TAG, "no value for " + PREF_API_KEY);', "Log.d(TAG, KEY_API_KEY);", 'Log.d(TAG, "read " + Prefs.API_KEY);', 'Log.d(TAG, "read " + Keys.SECRET_KEY);', 'Log.d(TAG, "read " + HEADER_API_KEY);',
    'Log.d(TAG, "missing " + apiKeyName);', 'Log.d(TAG, "k " + publicKey);', 'Log.d(TAG, "k " + secretKeySpec);', 'Log.d(TAG, "k " + encryptedApiKey);', 'Log.d(TAG, "k " + monkey);',
    'Log.d(TAG, "apiKey is missing");', 'Log.d(TAG, "text " + R.string.api_key);', 'Log.d(TAG, "sent"); send(apiKey);', "printer.print(apiKey);",
])
def test_key_names_and_key_properties_are_not_a_finding(tmp_path, line):
    """값이 드러나지 않는 속성·비교·가린 값과 키의 이름표 상수는 취약으로 보지 않는다."""
    res = grep_item(tmp_path, "STORAGE-07", method(line))
    assert res.status != Status.FAIL and not labelled(res, KEY_LOG), res.evidence


@pytest.mark.parametrize("line", ['Log.d(TAG,"current value: " + secret);', 'Log.d("X","User typed: " + secret.getText().toString());', 'Log.d("X", "t " + accessToken);'])
def test_password_and_token_logs_stay_a_finding(tmp_path, line):
    """기존 이름의 로그 호출은 그대로 취약이며 새 패턴과 겹쳐 두 번 세지 않는다."""
    res = grep_item(tmp_path, "STORAGE-07", method(line))
    assert res.status == Status.FAIL and "(1건" in res.summary and not labelled(res, KEY_LOG), res.summary


def test_kotlin_template_marks_in_java_text_are_not_a_variable(tmp_path):
    """Java 문자열의 $apiKey 는 템플릿이 아니다."""
    assert grep_item(tmp_path, "STORAGE-07", method('Log.d(TAG, "usage: $apiKey");')).status != Status.FAIL


# --- 3: 비밀번호로 만든 문자열을 뒤에서 남기는 로그 ----------------------------------------------------------------

JOINED = 'String line = "Name: " + ((Object) $nick.getText()) + " and Password: " + ((Object) $password.getText()) + " end";'


@pytest.mark.parametrize("files,at", [
    (method(JOINED, 'Log.i("Info:", line);'), 6),
    (method('String sql = "INSERT INTO t VALUES(\'" + ((Object) $password.getText()) + "\')";', "", "button.setOnClickListener(new Click() {", "    public void onClick(View v) {", "        go();",
            "    }", "});", 'Log.v("Sql", sql);'), 12),
    (method("StringBuilder sb = new StringBuilder();", 'sb.append("t=");', "sb.append(token);", "if (debug) {", "    Log.d(TAG, sb.toString());", "}"), 9),
    (method('StringBuilder sb = new StringBuilder("t=").append(token);', "Log.d(TAG, sb.toString());"), 6),
    (method("String line;", 'line = "p " + pinCode;', "System.out.println(line);"), 7), (method('String line = String.format("%s", accessToken);', "Log.d(TAG,", '        "x " + line);'), 6),
    (method('String line = "a " +', '        "b " + password;', "Log.d(TAG, line);"), 7), (method('String line = "k=" + apiKey;', "Log.d(TAG, line);"), 6),
    (k('fun a(password: String) {\n    val line = "pw=$password"\n    Log.d("a", "x $line")\n}'), 6), (k('fun a(u: User) {\n    val line = "pw=${u.password}"\n    Timber.d(line)\n}'), 6),
], ids=range(10))
def test_strings_built_from_a_password_and_logged_later_are_named(tmp_path, files, at):
    """비밀번호·토큰 이름의 값으로 만든 문자열을 같은 메서드의 뒤쪽에서 남기는 호출은 무엇을 남기는지 표시하고 확인필요로 둔다."""
    res = grep_item(tmp_path, "STORAGE-07", files)
    rows = labelled(res, BUILT_LOG)
    assert res.status == Status.REVIEW and len(rows) == 1 and f":{at}: " in rows[0], res.evidence
    assert res.summary.startswith("비밀번호·토큰 이름의 값으로 만든 문자열을 로그로 남기는 호출 존재 (1건"), res.summary
    assert "패턴 없음" not in res.summary


def test_swift_strings_built_from_a_password_are_named(tmp_path):
    """Swift 문자열 보간으로 만든 값도 같다."""
    res = ios(tmp_path, "STORAGE-07", {"App/Login.swift": 'func a(password: String) {\n    let line = "pw \\(password)"\n    print(line)\n}\n'})
    assert res.status == Status.REVIEW and ":3: " in labelled(res, BUILT_LOG)[0], res.evidence


def test_second_log_of_the_same_string_keeps_the_general_label(tmp_path):
    """같은 문자열의 두 번째 출력은 일반 문구로 남는다."""
    res = grep_item(tmp_path, "STORAGE-07", method(JOINED, 'Log.i("Info:", line);', "System.out.println(line);"))
    assert any("고정 문구가 아닌 값을 남기는 콘솔" in row and ":7: " in row for row in res.evidence), res.evidence


@pytest.mark.parametrize("lines", [
    ('String line = "enter your password";', "Log.d(TAG, line);"), ('String line = "x" + password;', "send(line);"), ('String line = "x" + password.length();', "Log.d(TAG, line);"),
    ("String line = sha256(password);", "Log.d(TAG, line);"), ("boolean ok = password != null;", 'Log.d(TAG, "x" + ok);'), ("boolean ok = verify(token);", 'Log.d(TAG, "x" + ok);'),
    ('String line = "x" + password;', 'line = "done";', "Log.d(TAG, line);"), ('String line = "x" + password;', 'Log.d(TAG, "line");'), ("int id = R.string.password;", 'Log.d(TAG, "x" + id);'),
    ('String line = "x" + mapping + shipping;', "Log.d(TAG, line);"), ('String line = "x" + encryptedToken;', "Log.d(TAG, line);"), ("int n = tokens.size();", 'Log.d(TAG, "" + n);'),
    ("StringBuilder sb = new StringBuilder();", "sb.append(nick);", "verify(token);", "Log.d(TAG, sb.toString());"), ('String line = "x" + password;', 'Log.d(TAG, "size " + line.length());'),
    ("int type = InputType.TYPE_TEXT_VARIATION_PASSWORD;", 'Log.d(TAG, "" + type);'), ("String word = parser.nextToken();", "Log.d(TAG, word);"), ("IBinder b = view.getWindowToken();", 'Log.d(TAG, "" + b);'),
    ("boolean on = this.rememberPassword;", 'Log.d(TAG, "" + on);'), ('String line = password.isEmpty() ? "a" : "b";', "Log.d(TAG, line);"),
], ids=range(19))
def test_strings_without_the_value_keep_the_general_label(tmp_path, lines):
    """고정 문구, 길이·비교·해시 결과, 다시 대입한 변수, 다른 단어의 일부(mapping, shipping), 구문 분석·창 토큰은 표시하지 않는다."""
    assert not labelled(grep_item(tmp_path, "STORAGE-07", method(*lines)), BUILT_LOG)


def test_the_string_is_not_followed_into_another_method(tmp_path):
    """다른 메서드의 같은 이름 변수는 이 문자열이 아니다."""
    files = j(f"    void a() {{\n        {JOINED}\n        send(line);\n    }}\n\n    void b(String line) {{\n        Log.i(TAG, line);\n    }}")
    res = grep_item(tmp_path, "STORAGE-07", files)
    assert res.status == Status.REVIEW and not labelled(res, BUILT_LOG), res.evidence


# --- 4: 파일 스트림에 쓰는 비밀번호 -------------------------------------------------------------------------------

WRITER = "FileWriter fw = new FileWriter(target);"


@pytest.mark.parametrize("files,at", [
    (method('File target = File.createTempFile("memo", "tmp", dir);', WRITER, 'fw.write("password is " + ((Object) $password.getText()) + "\\n");', "fw.close();"), 7),
    (method('String data = "Password -" + ((Object) $password.getText());', "try {", "    " + WRITER, "    fw.write(data);", "} catch (IOException e) {", "}"), 8),
], ids=range(2))
def test_a_typed_password_written_to_a_file_is_a_weakness(tmp_path, files, at):
    """입력 칸의 비밀번호를 파일에 쓰는 코드는 값과 저장소가 모두 보이므로 취약이고, 기록하는 줄이 증적의 처음에 있다."""
    res = grep_item(tmp_path, "STORAGE-01", files)
    assert res.status == Status.FAIL and f":{at}: " in res.evidence[0] and "비밀번호·토큰 이름의 값을 파일·설정에 저장하는 호출 존재 (1건" in res.summary, (res.summary, res.evidence)


@pytest.mark.parametrize("files,at", [
    (method(WRITER, 'String data = "t " + token;', "fw.write(data);"), 7), (method('FileOutputStream out = openFileOutput("memo", 0);', "out.write(password.getBytes());"), 6),
    (method("FileOutputStream out = new FileOutputStream(f);", "OutputStreamWriter w = new OutputStreamWriter(out);", "w.write(token);"), 7),
    (method("BufferedWriter w = new BufferedWriter(new FileWriter(f));", 'w.append("t").append(token);'), 6), (method("try (FileWriter w = new FileWriter(f)) {", "    w.write(secret);", "}"), 6),
    (method('FilesKt.writeText$default(file, "pw " + password, null, 2, null);'), 5), (method("Files.write(path, token.getBytes());"), 5),
    (k('fun a(file: File, password: String) {\n    file.bufferedWriter().use { it.write("pw=$password") }\n}'), 5),
    (k('fun a(c: Context, token: String) {\n    c.openFileOutput("memo", 0).use { out ->\n        out.write(token.toByteArray())\n    }\n}'), 6),
    (k('fun a(file: File, pin: String) {\n    file.appendText("pin=$pin")\n}'), 5),
], ids=range(10))
def test_passwords_written_through_a_file_stream_are_shown(tmp_path, files, at):
    """파일을 여는 줄과 값을 쓰는 줄이 달라도 기록 위치를 증적에 남기고 확인필요로 둔다."""
    res = grep_item(tmp_path, "STORAGE-01", files)
    rows = labelled(res, FILE_OUT)
    assert res.status == Status.REVIEW and len(rows) == 1 and f":{at}: " in rows[0], res.evidence
    assert res.summary.startswith("비밀번호·토큰 이름의 값을 파일·설정에 저장하는 호출 존재 (1건"), res.summary


@pytest.mark.parametrize("files", [
    method("OutputStream out = connection.getOutputStream();", 'out.write(("password=" + secret).getBytes());'),
    method("Socket s = open();", "PrintWriter out = new PrintWriter(s.getOutputStream());", "out.println(password);"),
    method("CipherOutputStream out = new CipherOutputStream(new FileOutputStream(f), cipher);", "out.write(password.getBytes());"),
    method(WRITER, "OutputStream out = connection.getOutputStream();", "out.write(password.getBytes());", 'fw.write("sent");'),
    method("StringBuilder sb = new StringBuilder();", 'sb.append("password: (" + password);', "view.setText(sb);"), method(WRITER, "sb.append(password);", "fw.write(line);"),
    method(WRITER, "fw.write(encrypt(password));"), method(WRITER, 'fw.write("password file");'), method(WRITER, "fw.write(password.length());"), method(WRITER, "fw.write(nick);", "send(password);"),
    k("fun a(s: Socket, password: String) {\n    s.outputStream().use { it.write(password.toByteArray()) }\n}"), k("fun a(file: File, password: String) {\n    file.bufferedWriter().use { it.write(nick) }\n    send(password)\n}"),
], ids=range(12))
def test_network_cipher_and_unrelated_output_is_not_file_storage(tmp_path, files):
    """소켓·HTTP·암호화 스트림, 화면용 StringBuilder, 값이 없는 기록은 파일 저장이 아니다."""
    res = grep_item(tmp_path, "STORAGE-01", files)
    assert not labelled(res, FILE_OUT) and supports(res, "STORAGE-01"), res.evidence


# --- 5: 상수 키로 저장하는 설정 ----------------------------------------------------------------------------------

EDITOR = "SharedPreferences.Editor ed = getSharedPreferences(NAME, 0).edit();"


@pytest.mark.parametrize("files", [
    method(EDITOR, "ed.putString(VaultProvider.PIN, hashPIN(typed));"), method(EDITOR, "ed.putString(KEY_PIN_CODE, typed);"), method(EDITOR, "ed.putInt(PIN_CODE, 4821);"),
    method(EDITOR, 'ed.putString("nick", nick).putString(PASSWORD_KEY, login.password).commit();'), method(EDITOR, "ed.putString(Companion.getTOKEN(), t);"), method(EDITOR, "ed.putString(Keys.authToken, t);"),
    method(EDITOR, "ed.putString(KEY_USER_PASS, t);"), k("fun a(p: SharedPreferences, t: String) {\n    p.edit { putString(KEY_TOKEN, t) }\n}"),
    k("fun a(p: SharedPreferences, t: String) {\n    p.edit()\n        .putString(ACCESS_TOKEN, t)\n        .apply()\n}"), k("val TOKEN = stringPreferencesKey(KEY_TOKEN)"),
], ids=range(10))
def test_sensitive_constant_preference_keys_are_review(tmp_path, files):
    """키가 상수면 이름만 보이므로 취약이 아니라 확인필요."""
    res = grep_item(tmp_path, "STORAGE-01", files)
    assert res.status == Status.REVIEW and len(labelled(res, PREF_KEY)) == 1, res.evidence


@pytest.mark.parametrize("files,label", [
    ({"App/Store.swift": "func a(t: String) { UserDefaults.standard.set(t, forKey: Keys.authToken) }\n"}, True), ({"App/Store.m": "- (void)a { [[NSUserDefaults standardUserDefaults] setObject:t forKey:kPassword]; }\n"}, True),
    ({"App/Store.swift": "func a() { UserDefaults.standard.set(true, forKey: Keys.showPasswordHint) }\n"}, False), ({"App/Store.swift": "func a() { UserDefaults.standard.set(nil, forKey: kAuthToken) }\n"}, False),
], ids=range(4))
def test_sensitive_constant_user_defaults_keys_are_review(tmp_path, files, label):
    """UserDefaults 의 상수 키도 같은 기준. 설정값과 지우는 호출은 제외."""
    res = ios(tmp_path, "STORAGE-01", files)
    assert bool(labelled(res, PREF_KEY)) is label and res.status == (Status.REVIEW if label else Status.PASS), res.evidence


def test_literal_preference_keys_stay_a_finding(tmp_path):
    """문자열로 적은 민감 키는 그대로 취약이고 상수 키는 증적으로 더한다."""
    res = grep_item(tmp_path, "STORAGE-01", method(EDITOR, 'ed.putString("password", typed);', "ed.putString(KEY_TOKEN, t);"))
    assert res.status == Status.FAIL and len(labelled(res, PREF_KEY)) == 1 and "SharedPreferences 민감 키 저장: 1" in res.summary, res.summary


@pytest.mark.parametrize("line", [
    "ed.putString(SPIN, x);", "ed.putString(SHIPPING, x);", "ed.putString(PINNED, x);", "ed.putString(KEY_PINNED_ID, x);", "ed.putString(KEY_PIN_ENABLED, x);", "ed.putInt(PIN_LENGTH, 4);",
    "ed.putLong(TOKEN_EXPIRES_AT, x);", "ed.putString(PASSWORD_HASH, x);", "ed.putString(ENCRYPTED_TOKEN, x);", "ed.putString(KEY_TOKEN, null);", 'ed.putString(KEY_TOKEN, "");', "ed.putString(key, value);",
    "ed.putString(KEY_NICK, token);", "bundle.putString(KEY_TOKEN, t);", "outState.putString(KEY_PASSWORD, t);", "new Data.Builder().putString(KEY_TOKEN, t);", "ed.putBoolean(HAS_PIN, true);", "ed.putInt(KEY_SHOW_PASSWORD, 1);", "ed.putString(KEY_NEXT_PAGE_TOKEN, t);",
])
def test_other_constant_keys_are_not_listed(tmp_path, line):
    """다른 단어의 일부, 설정값·만료 시각·해시, 지우는 호출, 화면 상태(Bundle)는 저장된 비밀번호가 아니다."""
    assert not labelled(grep_item(tmp_path, "STORAGE-01", method(EDITOR, line)), PREF_KEY)


def test_bundle_block_in_a_preference_class_is_not_listed(tmp_path):
    """같은 파일에 SharedPreferences 가 있어도 Bundle().apply 블록의 putString 은 설정 저장이 아니다."""
    files = k('fun a(p: SharedPreferences, t: String) {\n    p.edit { putString(KEY_NICK, t) }\n    fragment.arguments = Bundle().apply {\n        putString(KEY_TOKEN, t)\n    }\n}')
    assert not labelled(grep_item(tmp_path, "STORAGE-01", files), PREF_KEY)


# --- 8: SQL 초기 데이터 -----------------------------------------------------------------------------------------

def seed(target: str, values: str) -> dict[str, str]:
    return method(f'db.execSQL("INSERT INTO {target} VALUES ({values});");')


@pytest.mark.parametrize("files", [
    seed("user_pins (username, pin)", "'mina', 'mango'"), seed("members (id, pin_code)", "3, 4821"), seed("users (nick, password)", "'mina', 'mango77'"),
    seed("users (id, nick, password, memo)", "1, 'mina', 'mango77', NULL"), seed("users (password)", "'mango77'"), seed("users (nick, login_pwd)", "'mina', 'it''s77'"),
    method('db.execSQL("INSERT OR REPLACE INTO " + TABLE + " (nick, passwd) VALUES (\'mina\', \'mango77\')");'), method('db.execSQL("INSERT INTO users (nick, password) " +', "        \"VALUES ('mina', 'mango77')\");"),
    k('fun a(db: SQLiteDatabase) {\n    db.execSQL("""\n        INSERT INTO users\n          (nick, password)\n        VALUES (\'mina\', \'mango77\')\n    """)\n}'),
    {f"{APP}/Db.smali": "const-string v0, \"INSERT INTO users (nick, pwd) VALUES (\\'mina\\', \\'mango77\\')\"\n"}, {"resources/assets/init.sql": "INSERT INTO users (nick, password) VALUES ('kim', ''), ('mina', 'mango77');\n"},
], ids=range(11))
def test_plain_credentials_in_seed_rows_are_a_finding(tmp_path, files):
    """비밀번호·PIN 컬럼과 같은 위치의 평문 리터럴은 패키지에 든 자격증명."""
    res = grep_item(tmp_path, "STORAGE-06", files)
    assert res.status == Status.FAIL and len([row for row in res.evidence if row.startswith(SEED_FAIL)]) == 1, res.evidence


@pytest.mark.parametrize("target,values", [
    ("users (nick, password)", "'mina', '0f1e2d3c4b5a69788796a5b4c3d2e1f0'"), ("users (nick, password)", "'mina', '$2a$10$kT9sVbQ1'"), ("session (id, token)", "1, 'mango77'"),
    ("users (nick, password_hash)", "'mina', 'mango77'"), ("marks (id, pin)", "1, 'red'"),
])
def test_hashes_and_other_sensitive_columns_in_seed_rows_are_review(tmp_path, target, values):
    """해시와 토큰 컬럼, 사용자 테이블이 아닌 pin 컬럼은 실제 자격증명인지 코드로 알 수 없어 확인필요."""
    res = grep_item(tmp_path, "STORAGE-06", seed(target, values))
    assert res.status == Status.REVIEW and len(labelled(res, SEED_ASK)) == 1, res.evidence
    assert res.summary.startswith("SQL 초기 데이터에 비밀번호 해시·토큰·PIN 리터럴 존재"), res.summary


@pytest.mark.parametrize("files", [
    method('String sql = "INSERT INTO users (nick, password) VALUES(\'" + ((Object) $nick.getText()) + "\', \'" + ((Object) $password.getText()) + "\')";'),
    method('String sql = "INSERT INTO users (nick, password) VALUES (\'mina\', \'" + pw + "\')";'), seed("users (password, role)", "?, 'admin'"), seed("users (nick, password)", "'mina', ''"),
    seed("users (nick, password)", "'mina', NULL"), seed("users (nick, password)", "'mina', '****'"), seed("users (nick, password)", "'mina', '%s'"), seed("users (nick, password)", "'mina', ':pw'"),
    seed("users (nick, password_hint)", "'mina', 'cat'"), seed("users (nick, compass)", "'mina', 'north'"), seed("users (nick, spin)", "'mina', 'left'"), seed("trips (id, boarding_pass)", "1, 'A12'"), seed("prefs (id, show_password)", "1, 'on'"), seed("memo (user, note)", "'mina', 'password'"),
    k("fun a(db: SQLiteDatabase, pw: String) { db.execSQL(\"INSERT INTO users (nick, password) VALUES ('mina', '$pw')\") }"),
], ids=range(15))
def test_bound_runtime_and_empty_seed_values_are_not_listed(tmp_path, files):
    """바인드 인자, 실행 중에 이어 붙인 값, 빈 값·가린 값, 다른 컬럼의 리터럴은 패키지에 든 자격증명이 아니다."""
    res = grep_item(tmp_path, "STORAGE-06", files)
    assert supports(res, "STORAGE-06"), res.evidence


# --- 9: secrets.scan 의 규칙별 건수 --------------------------------------------------------------------------------

def leaked(tmp_path: Path, *, apk: bool = True) -> Target:
    """같은 키가 소스 두 파일과 APK 에 있고, 규칙 하나에 값이 둘인 앱."""
    root = write_tree(tmp_path / "jadx", {
        f"{APP}/Cloud.java": f'package {PKG};\npublic class Cloud {{\n  String cloud_access_key_id = "{AWS_ID}";\n  String aws_secret_access_key = "{AWS_KEY}";\n  String again = "{AWS_ID}";\n}}\n',
        f"{APP}/Old.java": f'package {PKG};\npublic class Old {{ String a = "{AWS_OLD}"; String b = "{AWS_ID}"; }}\n'})
    path = tmp_path / "app.apk"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("assets/cloud.properties", f"id={AWS_ID}\n")
    return android(root, apk=str(path)) if apk else android(root)


def test_secret_counts_in_the_summary_are_distinct_values(tmp_path):
    """규칙별 건수는 고유 값 수이고 합이 고유 탐지 건수와 같다. 위치는 모두 증적에 남는다."""
    res = run("secrets.scan", leaked(tmp_path))
    assert res.status == Status.FAIL
    assert "고유 3건 탐지 (AWS Access Key ID 2건, AWS Secret Access Key 1건)" in res.summary, res.summary
    assert sum(res.data["unique_counts"].values()) == res.data["unique"] == 3 and res.data["counts"]["AWS Access Key ID"] == 5
    text = "\n".join(res.evidence)
    assert len(res.evidence) == 3 and all(place in text for place in ("Cloud.java:3", "Cloud.java:4", "Old.java:2", "app.apk!assets/cloud.properties"))
    assert "Cloud.java:5" not in text                                          # 같은 파일 안의 반복은 위치를 더하지 않는다


def test_every_rule_is_listed_and_public_identifiers_are_counted_apart(tmp_path):
    """규칙이 다섯 이상이어도 모두 적고, 자격증명이 아닌 공개 설정 식별자는 따로 센다."""
    rules = ["AWS Access Key ID", "AWS Secret Access Key", "GitHub 토큰", "Slack 토큰", "Stripe"]
    root = write_tree(tmp_path / "jadx", {
        "resources/res/values/strings.xml": '<resources><string name="firebase_database_url">https://mango-fake-01.firebaseio.com</string></resources>\n',
        "resources/assets/k.properties": f"a={AWS_ID}\naws_secret_access_key = {AWS_KEY}\ng=ghp_{'aB3dE6gH9jK2mN5pQ8sT1vW4yZ7rX0cF2hLq'}\ns=xoxb-918273645546-Qm7Rk2Vt9Xw4Lp6Zs1Nd\n"
                                         f"p=sk_live_{'9aB3dE6gH9jK2mN5pQ8sT1vW'}\n"})
    res = run("secrets.scan", android(root))
    assert res.status == Status.FAIL and all(rule in res.summary for rule in rules), res.summary
    assert "공개 설정 식별자 1건 별도" in res.summary and sum(res.data["unique_counts"].values()) == res.data["credentials"] == res.data["unique"] - 1


def test_the_same_private_key_in_two_files_is_one_value_with_both_places(tmp_path):
    """본문이 다음 줄에 있는 PEM 도 같은 값이면 한 건이고 두 파일이 모두 남는다."""
    pem = "-----BEGIN PRIVATE KEY-----\nMIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAM3mQ8vR2kLp5tYx\n-----END PRIVATE KEY-----\n"
    res = run("secrets.scan", android(write_tree(tmp_path / "jadx", {"resources/assets/a.pem": pem, "resources/assets/b.pem": pem})))
    assert res.status == Status.FAIL and res.data["unique"] == 1 and "PEM 개인키 블록 1건" in res.summary, res.summary
    assert "a.pem:1" in res.evidence[0] and "b.pem:1" in res.evidence[0], res.evidence


# --- 10: DownloadManager 저장 위치 ----------------------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    'request.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, System.currentTimeMillis() + "_bill.txt");', "request.setDestinationInExternalFilesDir(ctx, null, name);",
    "request.setDestinationUri(Uri.fromFile(f));", 'File f = File.createTempFile("bill", ".txt", getExternalFilesDir(null));',
])
def test_external_destinations_are_listed(tmp_path, line):
    """내려받은 파일을 외부 저장소에 두는 DownloadManager 호출도 외부 저장소 사용."""
    res = grep_item(tmp_path, "STORAGE-03", method(line))
    assert res.status == Status.REVIEW and len(res.evidence) == 1, res.evidence


def test_internal_files_and_download_status_are_not_external_storage(tmp_path):
    """내부 저장소 파일과 저장 위치를 정하지 않는 요청 설정은 외부 저장소 사용이 아니다."""
    res = grep_item(tmp_path, "STORAGE-03", method('File f = new File(getFilesDir(), "bill.txt");', "request.setTitle(name);", "request.setNotificationVisibility(1);"))
    assert supports(res, "STORAGE-03"), res.evidence


# --- 공용: 줄 번호와 시간 -----------------------------------------------------------------------------------------

def test_line_numbers_stay_right_when_a_later_match_points_back(tmp_path):
    """호출 위치(use)가 전방탐색 안에 있으면 뒤의 일치가 앞줄을 가리킬 수 있다."""
    body = "\n".join(["class A {", "  a = far;", "  b = near;", "  use(b);", "  x();", "  use(a);", "}"]) + "\n"
    params = {"mode": "match_is_fail", "fail_summary": "사실 → 판단", "pass_summary": "없음 → 확인", "patterns": [{"regex": "nothing_here", "desc": "없음"}],
              "review_patterns": [{"regex": r"(?P<v>\b[ab]) = (?=[^}]*?(?P<use>use\((?P=v)\)))", "desc": "사용"}], "review_summary": "사용 존재 → 확인"}
    res = run("source.grep", android(write_tree(tmp_path / "jadx", {f"{APP}/A.java": body})), params)
    assert sorted(row.split(": ")[0].rsplit(":", 1)[1] for row in res.evidence if row.startswith("[사용]")) == ["4", "6"], res.evidence


@pytest.mark.parametrize("text", [
    "a" * 16384, "Log.d(" * 2700, 'Log.d(TAG, "abc " + value + other.getName());' * 360, 'Log.d(TAG, "x " + apiKey.length());' * 440, '"\\' * 8192, "(" * 16384, "INSERT INTO t (" * 1100,
    "INSERT INTO t (a, b, password) VALUES (1, 2, ?);" * 340, 'String m = "x" + password; ' * 600, "FileWriter fw = new FileWriter(f); " * 480, "putString(" * 1600, "x.putString(A.B.C_D, y);" * 680,
    "".join(f'        String m{i} = "x " + user.nick;\n        w{i}.write(m{i});\n' for i in range(3200)),
], ids=range(13))
def test_new_patterns_stay_fast_on_long_lines_and_files(text):
    """16 KB 한 줄과 200 KB 파일에서도 정규식이 멈추지 않는다 (느린 시험 환경을 고려한 여유 있는 상한)."""
    for iid, first in (("STORAGE-01", 8), ("STORAGE-03", 0), ("STORAGE-06", 13), ("STORAGE-07", 5)):
        params = next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")
        compiled = [rx for rx, _ in sg._compile(params["patterns"])[first:]] + [u.rx for u in sg._compile_usages(params.get("review_patterns", []))]
        for rx in compiled:
            start = time.perf_counter()
            sum(1 for _ in rx.finditer(text))
            assert time.perf_counter() - start < 2.0, (iid, rx.pattern[:80])
