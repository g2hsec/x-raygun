"""값이 판정하는 코드 규칙의 회귀.

정규식이 맞은 자리의 값이 무엇인지, 그 값이 호출에 닿는지까지 보고 취약과 확인필요를 가른다: Cipher.getInstance 에 닿는 상수, 한 블록만 넣는 AES,
설정에 넣는 키의 바이트, 본문이 있는 개인키, 공개용이라고 적힌 토큰, SQL 에 결합한 값의 출처. 규칙마다 취약으로 남는 코드와 확인필요인 코드를
함께 시험한다. 코드·키·토큰은 모두 지어낸 값이다.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import APP, ITEMS, PKG, grep_item, j, k
from tests.test_unproven_static import android, run, write_tree
from xraygun.checks import source_grep as sg
from xraygun.checks.value_origin import Tracer
from xraygun.models import Status, Target

HEAD = "-----BEGIN " + "PRIVATE KEY-----"
BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "fixtureFixtureFixture0123456789"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def text_of(result) -> str:
    return "\n".join([result.summary, *result.evidence])


def expect(result, status: Status, *shown: str) -> None:
    assert result.status == status, text_of(result)
    for part in shown:
        assert part in text_of(result), text_of(result)


# --- Cipher.getInstance 에 닿는 상수 -----------------------------------------------------------------

ECB = '"AES/ECB/PKCS5Padding"'
CALL = "  Object a(byte[] d) throws Exception { Cipher c = Cipher.getInstance(ALG); return c; }\n"

REACHES = {
    "상수가 호출 뒤에 있음": j(CALL + f"  private static final String ALG = {ECB};"),
    "상수가 호출 앞에 있음": j(f"  private static final String ALG = {ECB};\n" + CALL),
    "먼 상수": j(f"  private static final String ALG = {ECB};\n" + "  void pad() { track(1); }\n" * 600 + CALL),
    "알고리즘 이름만": j(CALL + '  private static final String ALG = "DES";'),
    "모드 미지정": j(CALL + '  private static final String ALG = "AES";'),
    "지역 변수로 옮긴 필드": j(f"  static final String A = {ECB};\n  Object a() throws Exception {{ String t = A; return Cipher.getInstance(t); }}"),
    "도우미의 인자": j(f"  Object c(String t) throws Exception {{ return Cipher.getInstance(t); }}\n  Object a() throws Exception {{ return c({ECB}); }}"),
    "메서드의 반환값": j(f"  Object a() throws Exception {{ return Cipher.getInstance(name()); }}\n  String name() {{ return {ECB}; }}"),
    "조건식의 한 갈래": j('  Object a(boolean old) throws Exception { String t = old ? "DES/CBC/PKCS5Padding" : "AES/GCM/NoPadding"; return Cipher.getInstance(t); }'),
    "줄을 나눈 호출": k('fun a(d: ByteArray) = Cipher\n    .getInstance("DES")\n    .doFinal(d)'),
    "Kotlin 의 companion": k(f"class Box {{\n    fun a() = Cipher.getInstance(TRANSFORMATION)\n    companion object {{ private const val TRANSFORMATION = {ECB} }}\n}}"),
    "Kotlin 의 이름 붙은 인자": k(f"fun open(size: Int, name: String) = Cipher.getInstance(name)\nfun a() = open(name = {ECB}, size = 1)"),
}


@pytest.mark.parametrize("files", REACHES.values(), ids=REACHES)
def test_a_weak_cipher_name_that_reaches_the_call_fails(tmp_path, files):
    result = grep_item(tmp_path, "CRYPTO-01", files)
    expect(result, Status.FAIL, "Cipher.getInstance 에 넘기는")
    assert "사용이 드러나지 않는" not in text_of(result), text_of(result)          # 이미 센 상수를 확인할 코드로 다시 적지 않는다


STAYS_REVIEW = {
    "다른 변수": j(f"  static final String LABEL = {ECB};\n  Object a(String t) throws Exception {{ return Cipher.getInstance(t); }}"),
    "비교 대상": j(f"  Object a(String t) throws Exception {{ if (t.equals({ECB})) throw new IllegalStateException(); return Cipher.getInstance(t); }}"),
    "다른 메서드의 같은 이름": j(f"  Object a(String t) throws Exception {{ return Cipher.getInstance(t); }}\n  void b() {{ String t = {ECB}; log(t); }}"),
    "이어 붙인 이름": j('  static final String ALG = "DES";\n  Object a(String m) throws Exception { return Cipher.getInstance(ALG + m); }'),
    "다시 대입하는 필드": j(f"  String t = {ECB};\n  void set(String v) {{ t = v; }}\n  Object a() throws Exception {{ return Cipher.getInstance(t); }}"),
    "일부를 바꾼 이름": j(f'  static final String ALG = {ECB};\n  Object a() throws Exception {{ return Cipher.getInstance(ALG.replace("ECB", "GCM")); }}'),
    "안전한 상수": j(CALL + '  private static final String ALG = "AES/CBC/PKCS5Padding";'),
}


@pytest.mark.parametrize("files", STAYS_REVIEW.values(), ids=STAYS_REVIEW)
def test_a_cipher_name_that_is_not_seen_to_reach_the_call_is_reviewed(tmp_path, files):
    expect(grep_item(tmp_path, "CRYPTO-01", files), Status.REVIEW)


def constants(value: str, package: str = PKG, head: str = "class Const", field: str = "static final String") -> dict[str, str]:
    return {f"sources/{package.replace('.', '/')}/Const.java": f"package {package};\npublic {head} {{\n  public {field} T = {value};\n}}\n"}


@pytest.mark.parametrize("files, status", [
    ({**constants(ECB), **j("  Object a() throws Exception { return Cipher.getInstance(Const.T); }")}, Status.FAIL),
    ({**constants(ECB, f"{PKG}.util"), **j("  Object a() throws Exception { return Cipher.getInstance(Const.T); }", f"import {PKG}.util.Const;")}, Status.FAIL),
    ({**constants(ECB, f"{PKG}.util"), **j("  Object a() throws Exception { return Cipher.getInstance(T); }", f"import static {PKG}.util.Const.T;")}, Status.FAIL),
    ({**constants(ECB, f"{PKG}.util"), **j("  Object a() throws Exception { return Cipher.getInstance(Const.T); }", "import com.example.other.Const;")}, Status.REVIEW),
    ({**constants(ECB, f"{PKG}.util"), **j("  Object a() throws Exception { return Cipher.getInstance(Const.T); }")}, Status.REVIEW),
    ({**constants(ECB), **j("  Object a() throws Exception { return Cipher.getInstance(Const.OTHER); }")}, Status.REVIEW),
    ({**constants(ECB), **j("  Object a(Const x) throws Exception { log(Const.T); return Cipher.getInstance(x.t()); }")}, Status.REVIEW),
], ids=["같은 패키지", "import", "정적 import", "다른 클래스를 import", "보이지 않는 패키지", "다른 상수", "호출에 쓰지 않음"])
def test_a_constant_of_another_app_class_is_resolved_by_its_full_name(tmp_path, files, status):
    result = grep_item(tmp_path, "CRYPTO-01", files)
    expect(result, status)
    assert (f"(호출 위치: {APP}/Box.java:" in text_of(result)) == (status == Status.FAIL), text_of(result)


# --- 한 블록만 넣는 AES -------------------------------------------------------------------------------

def block(use: str, args: str = "byte[] d", more: str = "") -> dict[str, str]:
    return j(f'  Object a({args}) throws Exception {{ Cipher c = Cipher.getInstance("AES/ECB/NoPadding"); c.init(1, key); {use} }}\n{more}')


@pytest.mark.parametrize("files, status", [
    (block("return c.doFinal(d);"), Status.FAIL),
    (block("return c;"), Status.FAIL),
    (block("c.update(new byte[16]); return c.doFinal(d);"), Status.FAIL),
    (block("return c.doFinal(new byte[4096]);"), Status.FAIL),
    (block("byte[] x = new byte[16]; if (d != null) { x = d; } return c.doFinal(x);"), Status.FAIL),
    (block("return c.doFinal(new byte[16]);"), Status.REVIEW),
    (block("byte[] zero = new byte[BLOCK]; return c.doFinal(zero);", more="  static final int BLOCK = 16;"), Status.REVIEW),
    (block("return c.doFinal(Arrays.copyOf(d, 16));"), Status.REVIEW),
    (block("return c.doFinal(new byte[c.getBlockSize()]);"), Status.REVIEW),
    (block("return c.doFinal(d, 0, 16);"), Status.REVIEW),
], ids=["받은 자료", "입력이 보이지 않음", "두 입력", "큰 배열", "다시 대입", "16바이트", "상수 길이", "잘라 냄", "블록 크기", "길이 인자"])
def test_unpadded_ecb_fails_in_app_code_unless_one_block_is_visible(tmp_path, files, status):
    expect(grep_item(tmp_path, "CRYPTO-01", files), status, *(["한 블록만 넣는 AES"] if status == Status.REVIEW else []))


# --- 다른 언어의 이름과 앱 밖의 코드 -------------------------------------------------------------------

def test_cipher_words_inside_java_text_are_not_calls(tmp_path):
    files = j('  String a() { return "bcrypt uses Blowfish (1993), no RC4 (rfc7465), mode ECB()"; }\n  Object b() { return new Rabbit(1); }')
    result = grep_item(tmp_path, "CRYPTO-01", files)
    assert result.status == Status.PASS and "Blowfish (1993)" not in text_of(result), text_of(result)
    expect(grep_item(tmp_path / "own", "CRYPTO-01", j("  Object b(byte[] key) { return new RC4(key); }")), Status.REVIEW)


@pytest.mark.parametrize("name, code, status", [
    ("App/Box.swift", "let c = try AES(key: key, blockMode: ECB())", Status.FAIL),
    ("App/Box.swift", "let c = try Rabbit(key: key)", Status.FAIL),
    ("App/Box.m", "void f(void) { RC4(&k, n, in, out); }", Status.FAIL),
    ("App/box.cpp", "void f() { EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), 0, k, iv); }", Status.FAIL),
    ("App/Box.swift", 'let note = "no RC4 (rfc7465), Blowfish (1993)"', Status.PASS),
    ("App/box.cpp", 'const char *s = "RC4 (weak)";', Status.REVIEW),          # C++ 소스에 적힌 이름은 확인할 곳으로 남는다
])
def test_native_cipher_calls_fail_and_their_names_in_text_do_not(tmp_path, name, code, status):
    params = next(c["params"] for c in ITEMS["CRYPTO-01"]["checks"] if c["name"] == "source.grep")
    target = Target(platform="ios", source_dir=str(write_tree(tmp_path / "src", {name: code + "\n"})))
    expect(run("source.grep", target, params, item="CRYPTO-01"), status)


def outside(package: str) -> dict[str, str]:
    path = package.replace(".", "/")
    return {f"sources/{path}/Chip.java": f'package {package};\npublic class Chip {{\n  Object a() throws Exception {{ return Cipher.getInstance("DESede/CBC/NoPadding"); }}\n}}\n'}


def test_weak_cipher_outside_the_app_package_is_reviewed_only_when_the_app_code_is_known(tmp_path):
    expect(grep_item(tmp_path / "a", "CRYPTO-01", outside("org.passport.chip")), Status.REVIEW, "앱 패키지 밖의 코드 1건", "앱 코드인지")
    both = {**outside("org.passport.chip"), **j(f"  Object a() throws Exception {{ return Cipher.getInstance({ECB}); }}")}
    expect(grep_item(tmp_path / "b", "CRYPTO-01", both), Status.FAIL)
    # 앱 패키지의 코드가 없는 트리에서는 어느 코드가 앱의 것인지 모르므로 낮추지 않는다
    params = next(c["params"] for c in ITEMS["CRYPTO-01"]["checks"] if c["name"] == "source.grep")
    alone = android(write_tree(tmp_path / "c", outside("org.passport.chip")))
    expect(run("source.grep", alone, params, item="CRYPTO-01"), Status.FAIL)


# --- 설정에 넣는 키 ------------------------------------------------------------------------------------

def put(value: str, params: str = "SharedPreferences p, SecretKey k", pre: str = "", name: str = "aes_key") -> dict[str, str]:
    return j(f'  void a({params}) throws Exception {{ {pre} p.edit().putString("{name}", {value}).apply(); }}')


RAW = "Base64.encodeToString(k.getEncoded(), 0)"


@pytest.mark.parametrize("files", [
    put(RAW),
    put(RAW, name="x"),
    put("s", pre=f"byte[] raw = k.getEncoded(); String s = Base64.encodeToString(raw, 0);"),
    put("Base64.encodeToString(g.generateKey().getEncoded(), 0)", "SharedPreferences p, KeyGenerator g"),
    put("Base64.encodeToString(pair.getPrivate().getEncoded(), 0)", "SharedPreferences p, KeyPair pair"),
    j(f'  void a(SharedPreferences.Editor e, SecretKey k) {{ e.putString("aes_key", {RAW}); }}'),
    k('fun a(p: SharedPreferences, k: SecretKey) { p.edit { putString("aes_key", Base64.encodeToString(k.encoded, Base64.NO_WRAP)) } }'),
], ids=["바로 저장", "이름과 무관", "지역 변수", "만든 키", "개인키", "Editor 인자", "Kotlin"])
def test_raw_key_bytes_put_into_preferences_fail(tmp_path, files):
    expect(grep_item(tmp_path, "STORAGE-04", files), Status.FAIL, "암호 키의 바이트를 설정에 그대로 저장")


@pytest.mark.parametrize("files", [
    put("Base64.encodeToString(c.wrap(k), 0)", "SharedPreferences p, SecretKey k, Cipher c"),
    put("Base64.encodeToString(c.doFinal(k.getEncoded()), 0)", "SharedPreferences p, SecretKey k, Cipher c"),
    put("seal(k.getEncoded())"),
    put("Base64.encodeToString(pair.getPublic().getEncoded(), 0)", "SharedPreferences p, KeyPair pair"),
    put(RAW, "SharedPreferences p, Key k"),
    put(RAW, "Context x, KeySpec s", 'SharedPreferences p = x.getSharedPreferences("a", 0); SecretKey k = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(s);'),
    put(RAW, "Context x, SecretKey k", 'SharedPreferences p = EncryptedSharedPreferences.create(x, "a", m, A, B);'),
], ids=["감싼 키", "암호화한 키", "다른 함수", "공개키", "종류를 모르는 키", "비밀번호의 해시", "암호화 저장소"])
def test_wrapped_public_or_unknown_keys_are_reviewed(tmp_path, files):
    expect(grep_item(tmp_path, "STORAGE-04", files), Status.REVIEW)


def test_key_bytes_in_a_bundle_are_not_a_store(tmp_path):
    files = j(f'  void a(Bundle p, SecretKey k) {{ p.putString("x", {RAW}); }}')
    assert "설정에 그대로 저장" not in "\n".join(grep_item(tmp_path, "STORAGE-04", files).evidence)


# --- 개인키의 본문 -------------------------------------------------------------------------------------

def leaks(tmp_path: Path, files: dict[str, str]) -> list[Status]:
    """STORAGE-06 의 두 행(secrets.scan, source.grep)의 판정."""
    target = android(write_tree(tmp_path / "jadx", {**j("  void z() { track(1); }", cls="Other"), **files}))
    rows = [c for c in ITEMS["STORAGE-06"]["checks"] if c["name"] in ("secrets.scan", "source.grep")]
    return [run(c["name"], target, c["params"], item="STORAGE-06").status for c in rows]


WITH_BODY = {
    "같은 문자열": j(f'  String key = "{HEAD}\\n{BODY}\\n";'),
    "이어 붙인 문자열": j(f'  String key = "{HEAD}\\n" + "{BODY}";'),
    "다음 줄의 문자열": j(f'  String key = "{HEAD}\\n"\n      + "{BODY}\\n"\n      + "x";'),
    "append": j(f'  void a(StringBuilder sb) {{\n    sb.append("{HEAD}\\n");\n    sb.append("{BODY}\\n");\n  }}'),
    "파일": {"resources/assets/a.txt": f"{HEAD}\n{BODY}\n-----END PRIVATE KEY-----\n"},
    "암호화한 키의 설명 줄": {"resources/assets/b.txt": f"{HEAD}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n{BODY}\n"},
}


@pytest.mark.parametrize("files", WITH_BODY.values(), ids=WITH_BODY)
def test_a_private_key_with_a_body_fails(tmp_path, files):
    assert leaks(tmp_path, files) == [Status.FAIL, Status.FAIL]


HEAD_ONLY = {
    "상수": j(f'  static final String PEM_HEADER = "{HEAD}";'),
    "상수 다음 줄의 긴 이름": j(f'  static final String PEM_HEADER = "{HEAD}";\n  sharedPreferencesEditorFactory.open();'),
    "바이트를 붙이는 코드": j(f'  String a(byte[] d) {{ return "{HEAD}\\n" + encodeBase64StringChunked(d) + "\\n"; }}'),
    "StringBuilder": j(f'  void a(StringBuilder sb, String b) {{\n    sb.append("{HEAD}\\n");\n    sb.append(b);\n  }}'),
    "목록": k(f'val heads = listOf("{HEAD}", "-----BEGIN " + "CERTIFICATE-----")'),
    "지우는 코드": j(f'  String a(String s) {{ return s.replace("{HEAD}", "").trim(); }}'),
    "비교하는 코드": j(f'  boolean a(String s) {{ return s.startsWith("{HEAD}"); }}'),
    "번들": {"resources/assets/index.android.bundle": f'var a=function(e){{return"{HEAD}\\n"+e.match(/.{{1,64}}/g).join("\\n")}};\n'},
}


@pytest.mark.parametrize("files", HEAD_ONLY.values(), ids=HEAD_ONLY)
def test_a_private_key_header_without_a_body_is_reviewed(tmp_path, files):
    scan, grep = leaks(tmp_path, files)
    assert scan == Status.REVIEW and grep != Status.FAIL


def test_the_header_is_listed_apart_from_other_candidates(tmp_path):
    params = next(c["params"] for c in ITEMS["STORAGE-06"]["checks"] if c["name"] == "secrets.scan")
    result = run("secrets.scan", android(write_tree(tmp_path / "jadx", HEAD_ONLY["상수"])), params, item="STORAGE-06")
    expect(result, Status.REVIEW, "본문 없는 PEM 개인키 머리글 1건", "키 해석 코드의 상수인지", f"{APP}/Box.java:4")
    expect(grep_item(tmp_path / "s4", "STORAGE-04", HEAD_ONLY["상수"]), Status.REVIEW, "본문 없는 PEM 개인키 머리글")
    expect(grep_item(tmp_path / "s4b", "STORAGE-04", WITH_BODY["이어 붙인 문자열"]), Status.FAIL, "PEM 개인키 블록")


# --- 공개용이라고 적힌 토큰 -----------------------------------------------------------------------------

def encoded(claims: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode().rstrip("=")


def jwt(**claims) -> str:
    return f"{encoded({'alg': 'HS256', 'typ': 'JWT'})}.{encoded(claims)}.{'fixture0' * 5}"


def mapbox(kind: str) -> str:
    return f"{kind}.{encoded({'u': 'fixture', 'a': 'c0f1x2t3u4r5e6'})}.{'fixture0' * 3}"


@pytest.mark.parametrize("ref", ["a", "ab", "abc"])
def test_a_token_for_the_anonymous_role_is_a_public_key(tmp_path, ref):
    """role 앞의 길이에 따라 base64 모양이 세 가지다. 실행 파일의 행은 해석하지 않고 그 모양으로 가른다."""
    token = jwt(iss="fixture", ref=ref, role="anon", iat=1)
    assert leaks(tmp_path / "java", j(f'  static final String SUPABASE_KEY = "{token}";')) == [Status.REVIEW, Status.REVIEW]
    assert leaks(tmp_path / "js", {"resources/assets/index.android.bundle": f'var c=createClient("https://x.example","{token}");\n'}) == [Status.REVIEW, Status.REVIEW]
    row = next(c["params"] for c in ITEMS["STORAGE-06"]["checks"] if c["name"] == "ios.binary_strings")
    assert not any(re.search(p["regex"], token) for p in row["patterns"])
    assert any(re.search(p["regex"], token) for p in row["review_patterns"])


@pytest.mark.parametrize("ref", ["a", "ab", "abc"])
def test_other_roles_stay_secrets(tmp_path, ref):
    token = jwt(iss="fixture", ref=ref, role="service_role", iat=1)
    assert leaks(tmp_path, j(f'  static final String SUPABASE_KEY = "{token}";')) == [Status.FAIL, Status.FAIL]
    row = next(c["params"] for c in ITEMS["STORAGE-06"]["checks"] if c["name"] == "ios.binary_strings")
    assert any(re.search(p["regex"], token) for p in row["patterns"])


def test_the_mapbox_prefix_decides(tmp_path):
    for name in ("ACCESS_TOKEN", "MAP"):
        assert leaks(tmp_path / name / "pk", j(f'  static final String {name} = "{mapbox("pk")}";'))[0] == Status.REVIEW
    assert Status.FAIL not in leaks(tmp_path / "pk", j(f'  static final String ACCESS_TOKEN = "{mapbox("pk")}";'))
    assert leaks(tmp_path / "sk", j(f'  static final String ACCESS_TOKEN = "{mapbox("sk")}";')) == [Status.FAIL, Status.FAIL]
    assert not sg.public_token("pk." + "notjson0" * 3 + ".x") and not sg.public_token(jwt(role=["anon"]))


def test_a_public_token_does_not_hide_a_secret_beside_it(tmp_path):
    files = j(f'  static final String A = "{jwt(ref="a", role="anon")}", B = "{jwt(ref="a", role="service_role")}";')
    assert leaks(tmp_path, files) == [Status.FAIL, Status.FAIL]


# --- SQL 에 결합한 값의 출처 -----------------------------------------------------------------------------

def query(value: str, params: str = "", pre: str = "", more: str = "") -> dict[str, str]:
    return j(f"  void a(SQLiteDatabase db{params}) {{ {pre} db.rawQuery(\"SELECT * FROM t WHERE a = '\" + {value} + \"'\", null); }}\n{more}")


def kquery(value: str, params: str = "", pre: str = "") -> dict[str, str]:
    return k(f"fun a(db: SQLiteDatabase{params}) {{\n    {pre}\n    db.rawQuery(\"SELECT * FROM t WHERE a = '{value}'\", null)\n}}")


INNER = {
    "상수": query("tableType", more='  static final String tableType = "table";'),
    "열거형의 이름": query("st.name()", ", State st"),
    "식별자": query("item.getId()", ", Item item"),
    "날짜": query("day", pre="String day = fmt.format(new Date());"),
    "UUID": query("id", pre="String id = UUID.randomUUID().toString();"),
    "따옴표를 겹친 값": query("s", ", String n", "String s = n.replace(\"'\", \"''\");"),
    "이스케이프한 값": query("s", ", String n", "String s = DatabaseUtils.sqlEscapeString(n);"),
    "Kotlin 의 식별자": kquery("${item.id}", ", item: Item"),
    "Kotlin 의 상수": kquery("$kind", pre='val kind = "table"'),
    "String.format": j("  void a(SQLiteDatabase db, Item i) { db.execSQL(String.format(\"DELETE FROM t WHERE a = '%s'\", i.getId())); }"),
}
OUTSIDE = {
    "화면 입력": query("et.getText().toString()"),
    "화면 입력을 담은 변수": query("s", pre="String s = et.getText().toString().trim();"),
    "화면 입력을 담은 필드": query("s", more="  String s;\n  void b() { s = et.getText().toString(); }"),
    "인텐트": query('getIntent().getStringExtra("n")'),
    "주소의 인자": query('uri.getQueryParameter("n")', ", Uri uri"),
    "String 인자": query("n", ", String n"),
    "String 인자를 담은 변수": query("s", ", String n", "String s = n.toLowerCase();"),
    "Kotlin 의 인자": kquery("$n", ", n: String"),
    "Kotlin 의 인텐트": kquery('${intent.getStringExtra("n")}'),
    "Kotlin 의 입력 칸": kquery("${et.text}", ", et: EditText"),
    "String.format": j("  void a(SQLiteDatabase db, Item i, String n) { db.execSQL(String.format(Locale.US, \"DELETE FROM t WHERE i = '%s' AND a = '%s'\", i.getId(), n)); }"),
    "식별자와 함께": query("i.getId() + \"' AND b = '\" + n", ", Item i, String n"),
}


@pytest.mark.parametrize("files", INNER.values(), ids=INNER)
def test_a_joined_value_that_is_not_seen_to_come_from_outside_is_reviewed(tmp_path, files):
    expect(grep_item(tmp_path, "CODE-11", files), Status.REVIEW, "밖에서 온 문자열인지 드러나지 않는 값")


@pytest.mark.parametrize("files", OUTSIDE.values(), ids=OUTSIDE)
def test_a_joined_value_from_outside_fails(tmp_path, files):
    expect(grep_item(tmp_path, "CODE-11", files), Status.FAIL)


# --- 옵션과 시간 ----------------------------------------------------------------------------------------

def test_the_validator_knows_the_new_options(tmp_path):
    spec = importlib.util.spec_from_file_location("validate_checklist", ROOT / "scripts" / "validate_checklist.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert {"where"} <= set(module.GREP_LINE_FIELDS) and "unknown_review" in module.PLUGIN_PARAM_KEYS["source.grep"]
    with pytest.raises(KeyError, match="where 값 nowhere"):
        sg.grep_dir(str(write_tree(tmp_path / "s", {"a.java": "x"})), [{"regex": "x", "desc": "x", "multiline": True, "where": "nowhere"}])


def test_values_that_refer_to_each_other_end():
    code = "class A { String f(String a) { String b = a; a = b; return g(b); } String g(String c) { return f(c); } }"
    tracer = Tracer(code, False)
    call = re.compile(r"\bg\s*\(")
    assert tracer.passed_texts(call, set()) == {}


def test_long_files_are_traced_in_time(tmp_path):
    body = "".join(f'  Object m{n}(String t) throws Exception {{ String v = t; return Cipher.getInstance(v); }}\n  void c{n}() {{ m{n}("AES/ECB/PKCS5Padding"); }}\n'
                   for n in range(1500))
    started = time.perf_counter()
    result = grep_item(tmp_path, "CRYPTO-01", j(body))
    assert result.status == Status.FAIL and time.perf_counter() - started < 20
