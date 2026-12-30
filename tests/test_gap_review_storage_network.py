"""STORAGE·CRYPTO·NETWORK 행을 다시 검토해 찾은 오탐·미탐·처리 시간 회귀.

취약으로 보고하던 무해한 코드(문자열 안의 이름, 길이·비교, 마스킹, 이름표 상수, 주석, 화면 문구 테이블)와 그 옆의 실제 노출을 짝으로 시험한다.
제외한 코드가 근거 있는 미발견으로 바뀌지 않는지도 함께 본다. 코드·키·토큰·계정 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from scripts import validate_checklist as vc
from tests.test_api_families import ITEMS, app, grep_item, j, k
from tests.test_unproven_static import APP, PKG, android, is_proven, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target

COMMENTED = "취약 근거에서 제외 (주석"
LABEL_TABLE = "[SQL 초기 데이터의 비밀번호 컬럼 리터럴 (문구·항목 테이블)]"
PIN_ASK = "[SQL 초기 데이터의 PIN 컬럼 리터럴]"
NAMED_ONLY = "[변수 이름만 SecureRandom 이고 타입이 확인되지 않는 난수 사용]"
KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7mango00fake11"
KEY_BODY2 = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDXpeach22fake33"
PEM_HEAD = "-----BEGIN PRIVATE KEY-----"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def row(iid: str) -> dict:
    return next(c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep")


def java(*lines: str, imports: str = "") -> dict[str, str]:
    return j("    void save(View v) {\n" + "\n".join("        " + line for line in lines) + "\n    }", imports)


def swift(tmp_path: Path, line: str):
    root = write_tree(tmp_path / "src", {"App/Login.swift": f"import Foundation\nfunc save() {{\n    {line}\n}}\n"})
    return run("source.grep", Target(platform="ios", source_dir=str(root)), row("STORAGE-07"), item="STORAGE-07")


# --- STORAGE-07: 이름은 보이지만 값을 남기지 않는 로그 ----------------------------------------------------

NOT_VALUES = r'''
Log.d(TAG, "len " + password.length());
Log.d(TAG, "present " + (token != null));
Log.d(TAG, "present " + (this.token != null ? "y" : "n"));
Log.d(TAG, "empty " + TextUtils.isEmpty(token));
Log.d(TAG, "ok " + isValidToken);
Log.d(TAG, "ok " + hasToken);
Log.d(TAG, "saving under " + KEY_TOKEN);
Log.d(TAG, "saving under " + PREF_PASSWORD);
Log.d(TAG, "k " + mask(token));
Log.d(TAG, "k " + sha256(password));
Log.d(TAG, "k " + encryptedToken);
Log.d(TAG, getString(R.string.password));
Log.d(TAG, "type " + TokenType.TOKEN.name());
Log.d(TAG, "same " + password.equals(password2));
Log.d(TAG, "len " + user.getPassword().trim().length());
Log.d(TAG, "expires " + accessToken.getExpires());
Log.d(TAG, "x " + HttpHeaders.API_KEY);
Log.d(TAG, "x " + Table.Columns.API_KEY);
Log.d(TAG, "x " + KeyType.SECRET_KEY);
System.out.println("len " + token.length());
Timber.d("len %d", token.length());
Crashlytics.setCustomKey("has_token", token != null);
'''.strip().split("\n")


@pytest.mark.parametrize("line", NOT_VALUES)
def test_a_name_without_its_value_is_not_a_leak(tmp_path, line):
    """길이·존재·비교 결과, 가린 값, 이름표 상수는 비밀번호·토큰의 노출이 아니다. 남기는 값이 있으므로 근거 있는 미발견도 아니다."""
    result = grep_item(tmp_path, "STORAGE-07", java(line))
    assert result.status != Status.FAIL and not is_proven(result), (result.summary, result.evidence)


FIXED_TEXT = r'''
Log.d(TAG, "fields: user, token");
Log.d(TAG, "expected (user, password)");
Log.d(TAG, "Enter your PIN (pin)");
Log.d(TAG, "saved"); String token = read();
System.out.println("fields: user, token");
Timber.d("fields: user, token");
Log.e(TAG, "Unexpected token, expected '('", e);
Log.d(TAG, "usage: $token");
'''.strip().split("\n")


@pytest.mark.parametrize("line", FIXED_TEXT)
def test_names_inside_fixed_text_are_not_a_leak(tmp_path, line):
    result = grep_item(tmp_path, "STORAGE-07", java(line))
    assert result.status != Status.FAIL, (result.summary, result.evidence)


VALUES = r'''
Log.d(TAG, "x " + accessToken);
Log.d(TAG, "x " + ((Object) accessToken) + " y");
Log.d(TAG, "x " + accessToken.substring(0, 20));
Log.d(TAG, "x " + Base64.encodeToString(password.getBytes(), 0));
Log.d(TAG, "t " + (accessToken != null ? accessToken : "none"));
Log.d(TAG, "a; b " + accessToken);
Log.d(TAG, "len " + accessToken.length() + " val " + accessToken);
Log.d(TAG, "ok " + isValid(accessToken) + " " + accessToken);
Log.d(TAG, "x " + getSession().getToken());
Log.d(TAG, "x " + list.get(0).password);
Log.d(TAG, "s=" + sessionId + ", t=" + authToken);
Log.d(TAG, String.format("%s", accessToken));
Log.d(TAG, "input: " + etPassword.getText());
System.out.println(accessToken);
System.out.printf("%s", accessToken);
Timber.tag("a").d("x %s", accessToken);
logger.warn("x {}", accessToken);
Crashlytics.getInstance().log("user " + password);
'''.strip().split("\n")


@pytest.mark.parametrize("line", VALUES)
def test_logged_values_stay_a_finding(tmp_path, line):
    """같은 문장 모양에서 값이 그대로 나가면 취약이다. 위의 제외 조건과 한 줄에 섞여 있어도 마찬가지다."""
    result = grep_item(tmp_path, "STORAGE-07", java(line))
    assert result.status == Status.FAIL and sum(result.data["counts"].values()) == 1, (result.summary, result.evidence)


@pytest.mark.parametrize("line, leaked", [
    ('Log.d("a", "t $accessToken")', True), ('Log.d("a", "p ${user?.password ?: ""}")', True), ('Log.d("a", "len ${accessToken.length} v $accessToken")', True), ('println(otp)', True),
    ('Log.d("a", "ok $hasToken")', False), ('Log.d("a", "k $KEY_TOKEN")', False), ('Log.d("a", "k ${mask(accessToken)}")', False), (r'Log.d("a", "\$accessToken")', False),
    ('Log.d("a", "k ${HttpHeaders.API_KEY}")', False), ('Log.d("a", "k ${accessToken.isNullOrEmpty()}")', False),
])
def test_kotlin_templates(tmp_path, line, leaked):
    result = grep_item(tmp_path, "STORAGE-07", k(f"fun a() {{\n    {line}\n}}"))
    assert (result.status == Status.FAIL) is leaked, (result.summary, result.evidence)


@pytest.mark.parametrize("line, leaked", [
    (r'print("t \(accessToken)")', True), (r'print("a \(user) b \(user.password)")', True), ("print(password)", True), (r'print("http://x/\(accessToken)")', True),
    (r'print("n \(accessToken.count)")', False), (r'print("has \(accessToken != nil)")', False), (r'print("tag \(Keys.token)")', False),
])
def test_swift_interpolation(tmp_path, line, leaked):
    result = swift(tmp_path, line)
    assert (result.status == Status.FAIL) is leaked, (result.summary, result.evidence)


@pytest.mark.parametrize("line, leaked", [
    ("console.log(accessToken)", True), ('console.log("jwt",e.accessToken)', True), ("console.log(`t ${accessToken}`)", True), ('var r=/^https?:\\/\\//;console.log("t",t.accessToken)', True),
    ('console.log("a"),e.setToken(t.token)', False), ('console.log("t",!!accessToken.length)', False), ('console.log("jwt, accessToken")', False),
])
def test_script_lines(tmp_path, line, leaked):
    """한 줄에 모인 스크립트에서 로그 호출의 닫는 괄호 뒤는 인자가 아니다. 정규식 리터럴의 // 는 주석이 아니다."""
    result = grep_item(tmp_path, "STORAGE-07", {"assets/app.js": line + "\n"})
    assert (result.status == Status.FAIL) is leaked, (result.summary, result.evidence)


# --- STORAGE-07: 주석 처리된 로그 -----------------------------------------------------------------------

@pytest.mark.parametrize("files", [
    java('// Log.d(TAG, "t " + token);'), java("/*", ' * Log.d(TAG, "t " + token);', " */"), {"assets/app.js": '// console.log("t", token)\nvar a = 1;\n'},
], ids=["line", "block", "script"])
def test_a_commented_log_is_counted_but_is_not_a_finding(tmp_path, files):
    """주석뿐이면 취약도 양호도 아니다. 건수와 위치를 증적에 남기고 확인필요로 둔다."""
    result = grep_item(tmp_path, "STORAGE-07", files)
    assert result.status == Status.REVIEW, (result.status, result.summary)
    assert any(COMMENTED + " 1건" in line and "token" in line for line in result.evidence), result.evidence


def test_live_code_next_to_a_comment_is_still_a_finding(tmp_path):
    files = java('load("http://a.example"); Log.d(TAG, "t " + accessToken);', "// Log.d(TAG, password);")
    result = grep_item(tmp_path, "STORAGE-07", files)
    assert result.status == Status.FAIL and sum(result.data["counts"].values()) == 1, result.evidence
    assert any(COMMENTED + " 1건" in line for line in result.evidence), result.evidence


def test_the_instruction_dump_of_a_failed_method_is_code(tmp_path):
    """디컴파일러가 복원하지 못한 메서드는 명령이 주석으로만 남는다. 그 주석은 코드로 센다."""
    files = java("/*", "    Code decompiled incorrectly, please refer to instructions dump.", "    android.util.Log.d(r0, accessToken);", "*/")
    assert grep_item(tmp_path, "STORAGE-07", files).status == Status.FAIL


def test_a_secret_in_a_shipped_comment_is_still_exposed(tmp_path):
    """에셋의 주석은 앱에 원문으로 들어가므로 주석 안의 자격증명은 STORAGE-06 의 취약이다. 컴파일되는 소스의 주석은 앱에 남지 않는다."""
    line = '// var password = "Tr0ub4dor-fake";\nvar a = 1;\n'
    assert grep_item(tmp_path / "a", "STORAGE-06", {"assets/app.js": line}).status == Status.FAIL
    assert grep_item(tmp_path / "b", "STORAGE-06", java('// String password = "Tr0ub4dor-fake";')).status == Status.REVIEW


def test_validator_checks_shipped_comments():
    """shipped_comments 는 YAML 불리언이고, 취약 근거를 세는 match_is_fail 행에만 쓴다."""
    def errors(**params) -> list[str]:
        base = {"mode": "match_is_fail", "fail_summary": "발견 → 영향", "pass_summary": "없음 → 확인", "absent_summary": "없음 → 확인",
                "patterns": [{"regex": "abc", "desc": "표식"}], **params}
        item = {**ITEMS["STORAGE-07"], "checks": [{"name": "source.grep", "params": base}]}
        return [e for e in vc.validate({"items": [item]}, part=True) if "shipped_comments" in e]
    assert errors(shipped_comments=True) == []
    assert errors(shipped_comments="yes") and errors(shipped_comments=True, mode="match_is_pass")


# --- STORAGE-06: SQL 초기 데이터와 PEM 머리글 -------------------------------------------------------------

def seed(sql: str) -> dict[str, str]:
    return java(f'db.execSQL("{sql}");')


@pytest.mark.parametrize("sql, label", [
    ("INSERT INTO translations (key, password) VALUES ('ko', 'Passwort');", LABEL_TABLE),
    ("INSERT INTO form_labels (id, password) VALUES (1, 'Enter password');", LABEL_TABLE),
    ("INSERT INTO error_messages (code, password) VALUES (1, 'Wrong password');", LABEL_TABLE),
    ("INSERT INTO icons (name, password) VALUES ('lock', 'ic_lock.png');", LABEL_TABLE),
    ("INSERT INTO user_boards (name, pin) VALUES ('Board', 'blue');", PIN_ASK),
    ("INSERT INTO user_places (name, pin) VALUES ('Home', 'red_pin');", PIN_ASK),
    ("INSERT INTO addresses (user_id, city, pin) VALUES (1, 'Pune', '411001');", PIN_ASK),
])
def test_labels_and_map_pins_in_seed_rows_need_review(tmp_path, sql, label):
    """화면 문구 테이블의 비밀번호 컬럼과 지도 핀·우편번호 컬럼은 자격증명이라고 단정하지 않는다."""
    result = grep_item(tmp_path, "STORAGE-06", seed(sql))
    assert result.status == Status.REVIEW and any(e.startswith(label) for e in result.evidence), (result.summary, result.evidence)


@pytest.mark.parametrize("value", ["REPLACE_ME", "TODO", "placeholder"])
def test_placeholders_in_seed_rows_are_not_credentials(tmp_path, value):
    assert grep_item(tmp_path, "STORAGE-06", seed(f"INSERT INTO users (id, password) VALUES (1, '{value}');")).status != Status.FAIL


@pytest.mark.parametrize("sql", [
    "INSERT INTO users (id, password) VALUES (1, 'mango77');", "INSERT INTO accounts (a, b, c, d, e, f, g, password) VALUES (1, 2, 3, 4, 5, 6, 7, 'mango77');",
    "INSERT INTO users (name, password) VALUES ('O''Neil', 'mango77');", "INSERT INTO user_pins (username, pin) VALUES ('root', 'toor');", "INSERT INTO wifi (ssid, password) VALUES ('a', 'mango77');",
])
def test_seeded_credentials_stay_a_finding(tmp_path, sql):
    result = grep_item(tmp_path, "STORAGE-06", seed(sql))
    assert result.status == Status.FAIL, (result.summary, result.evidence)


MARKER_CODE = [f'return s.replace("{PEM_HEAD}", "");', f'return s.replace("{PEM_HEAD}\\n", "");', f'if (s.startsWith("{PEM_HEAD}")) {{ load(s); }}', f'sb.append("{PEM_HEAD}");']


@pytest.mark.parametrize("line", MARKER_CODE)
def test_code_that_strips_a_pem_header_holds_no_key(tmp_path, line):
    """머리글을 지우거나 비교하거나 앞에 붙이는 코드에는 개인키가 없다. secrets.scan 은 본문 없는 머리글로 남겨 확인필요로 보고한다."""
    assert grep_item(tmp_path / "g", "STORAGE-06", java(line)).status != Status.FAIL
    result = run("secrets.scan", android(write_tree(tmp_path / "s", app(java(line)))))
    assert result.status == Status.REVIEW and any("본문 없는 PEM 개인키 머리글" in e for e in result.evidence), (result.summary, result.evidence)


@pytest.mark.parametrize("line", [f'return "{PEM_HEAD}\\n{KEY_BODY}";', f'return "{PEM_HEAD}" + "{KEY_BODY}";', f'sb.append("{PEM_HEAD}").append("{KEY_BODY}");'])
def test_a_key_in_code_stays_a_finding(tmp_path, line):
    assert grep_item(tmp_path / "g", "STORAGE-06", java(line)).status == Status.FAIL
    assert run("secrets.scan", android(write_tree(tmp_path / "s", app(java(line))))).status == Status.FAIL


# --- secrets.scan: 본문이 다른 개인키 ----------------------------------------------------------------------

def test_two_keys_after_a_bare_header_are_two_values(tmp_path):
    """본문 없는 머리글이 앞 파일에 있어도 뒤의 개인키는 저마다 한 건이다. 다른 값을 같은 값의 다른 위치라고 적지 않는다."""
    root = write_tree(tmp_path / "jadx", {"resources/assets/a.pem": f"{PEM_HEAD}\n\n", "resources/assets/b.pem": f"{PEM_HEAD}\n{KEY_BODY}\n",
                                          "resources/assets/c.pem": f"{PEM_HEAD}\n{KEY_BODY2}\n", "resources/assets/d.pem": f"{PEM_HEAD}\n{KEY_BODY}\n"})
    result = run("secrets.scan", android(root))
    assert result.status == Status.FAIL and result.data["unique"] == 2, (result.summary, result.evidence)
    assert any("a.pem:1" in e and "본문 없는 PEM 개인키 머리글" in e for e in result.evidence), result.evidence
    first, second = (next(e for e in result.evidence if body in e) for body in (KEY_BODY, KEY_BODY2))
    assert "b.pem:1" in first and "d.pem:1" in first and "c.pem" not in first
    assert "c.pem:1" in second and "같은 값" not in second


# --- CRYPTO-08: 이름만 SecureRandom 인 난수 -----------------------------------------------------------------

@pytest.mark.parametrize("line", [
    'String a = RandomStringUtils.random(20, 0, 0, true, true, null, secureRandom);', "int a = Rng.secureRandom.nextInt(9999);", "int a = this.secureRandom.nextInt(9999);",
])
def test_a_secure_name_without_the_type_is_not_proof(tmp_path, line):
    """변수 이름은 근거가 아니다. 같은 파일에 SecureRandom 타입이 없으면 미발견을 근거로 쓰지 않는다."""
    result = grep_item(tmp_path, "CRYPTO-08", java(line))
    assert result.status == Status.REVIEW and any(e.startswith(NAMED_ONLY) for e in result.evidence), (result.summary, result.evidence)


@pytest.mark.parametrize("line", ["int a = this.insecureRandom.nextInt(9);", "String a = RandomStringUtils.random(20, 0, 0, true, true, null, insecureRandom);",
                                  "int a = nonSecureRandom.nextInt(9);"])
def test_an_insecure_random_is_not_read_as_a_secure_one(tmp_path, line):
    result = grep_item(tmp_path, "CRYPTO-08", java(line))
    assert result.status == Status.REVIEW and result.data["counts"], (result.summary, result.evidence)


def test_a_typed_secure_random_is_still_proof(tmp_path):
    files = j("    private final SecureRandom secureRandom = new SecureRandom();\n    String a() { return RandomStringUtils.random(20, 0, 0, true, true, null, this.secureRandom); }")
    assert is_proven(grep_item(tmp_path, "CRYPTO-08", files))


# --- NETWORK-06: 핀 없는 클라이언트의 위치 -------------------------------------------------------------------

def test_the_client_without_trustkit_is_the_one_reported(tmp_path):
    """TrustKit 소켓 팩터리를 받은 클라이언트가 아니라, 그 앞에서 만든 핀 없는 클라이언트의 줄을 가리킨다."""
    files = java("SSLSocketFactory f = TrustKit.getInstance().getSSLSocketFactory(host);", "OkHttpClient plain = new OkHttpClient.Builder().build();",
                 "OkHttpClient pinned = new OkHttpClient.Builder().sslSocketFactory(f, t).build();")
    rows = [e for e in grep_item(tmp_path, "NETWORK-06", files).evidence if e.startswith("[certificatePinner 지정이 보이지 않는")]
    assert len(rows) == 1 and "OkHttpClient plain" in rows[0], rows


# --- 처리 시간 -----------------------------------------------------------------------------------------

LINE = 16000
SLOW_LINE = {
    "STORAGE-01": ["KEY_KEY_KEY_", "aB", "Defaults.set(a, forKey: "],
    "STORAGE-07": ['Log.d(TAG, "\\"', "Log.d(a(b(", 'Log.d(TAG, "x" + a.b.', "console.log(`${a.", "a_a_a_a_"],
}
SLOW_FILE = [
    ("STORAGE-06", "assets/seed.sql", "INSERT INTO INSERT INTO a (a, b, c, "), ("CRYPTO-13", f"{APP}/Big.java", "v = 32783; canAuthenticate(w); x: Int = "),
    ("NETWORK-06", f"{APP}/Big.java", "OkHttpClient.Builder().a().TrustKit.getInstance()"),
]


def quickest(root: Path, iid: str) -> float:
    """세 번 가운데 가장 짧은 시간. 다른 시험과 함께 돌 때 밀린 시간을 규칙이 느린 것으로 보지 않는다."""
    spent = []
    for _ in range(3):
        sg.clear_file_cache()
        began = time.perf_counter()
        run("source.grep", android(root), row(iid), item=iid)
        spent.append(time.perf_counter() - began)
    return min(spent)


def timed(tmp_path: Path, iid: str, rel: str, text: str) -> float:
    return quickest(write_tree(tmp_path, app({rel: text})), iid)


@pytest.mark.parametrize("iid, unit", [(iid, unit) for iid, units in SLOW_LINE.items() for unit in units])
def test_repeated_code_on_one_line_stays_fast(tmp_path, iid, unit):
    """16 KB 한 줄의 반복 코드. 규칙 하나에 0.6초에서 8초가 걸리던 입력이며, 상한은 느린 시험 환경을 고려했다."""
    assert timed(tmp_path, iid, f"{APP}/Long.java", (unit * (LINE // len(unit) + 1))[:LINE]) < 0.6


@pytest.mark.parametrize("iid, rel, unit", SLOW_FILE, ids=[iid for iid, _, _ in SLOW_FILE])
def test_repeated_statements_in_a_large_file_stay_fast(tmp_path, iid, rel, unit):
    """240 KB 파일에 같은 문장이 줄마다 있는 입력. 문장마다 수천 자를 다시 읽어 2초 넘게 걸렸다."""
    line = unit + "\n        "
    assert timed(tmp_path, iid, rel, line * (240_000 // len(line))) < 1.6


def test_files_without_a_stream_skip_the_block_search(tmp_path):
    """requires 가 맞지 않는 파일에는 본 정규식을 실행하지 않는다. 파일 스트림이 없는 큰 파일에서 1초 넘게 걸렸다.
    정규식을 처음 컴파일하는 시간은 재지 않는다 (작은 앱으로 먼저 한 번 실행)."""
    small = write_tree(tmp_path / "small", app({f"{APP}/Small.java": f"package {PKG};\nclass Small {{}}\n"}))
    run("source.grep", android(small), row("STORAGE-01"), item="STORAGE-01")
    body = "".join(f"        this.password{i} = password{i};\n        File file{i} = new File(dir, name{i});\n" for i in range(4500))
    root = write_tree(tmp_path, app({f"{APP}/Big.java": f"package {PKG};\nclass Big {{\n    void a() {{\n{body}    }}\n}}\n"}))
    assert quickest(root, "STORAGE-01") < 0.9
