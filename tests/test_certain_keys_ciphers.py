"""개인키의 본문과 AES 입력의 모양, 파일을 건너는 변환 이름의 회귀.

test_certain_code_values.py 의 규칙이 놓치던 모양을 다룬다: 한 줄에 적은 PEM, appendLine 과 상수로 이어 붙인 PEM, 깊게 겹친 토큰, 반복문에서 한 블록씩
넣는 AES, 상위 클래스의 상수와 다른 클래스의 메서드에 넘긴 변환 이름. 규칙마다 취약으로 남는 코드와 확인필요인 코드를 함께 시험한다.
코드·키·토큰은 모두 지어낸 값이다.
"""
from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import APP, ITEMS, PKG, grep_item, j, k
from tests.test_certain_code_values import BODY, HEAD, expect, leaks, outside, text_of
from tests.test_unproven_static import android, run, write_tree
from xraygun.checks import sca
from xraygun.checks import source_grep as sg
from xraygun.models import Status, Target

RSA_HEAD, EC_HEAD = ("-----BEGIN " + f"{kind} PRIVATE KEY-----" for kind in ("RSA", "EC"))
TAIL = "-----END " + "PRIVATE KEY-----"
LONG = BODY + "fixtureFixtureFixture0123456789" * 20


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def kt(name: str, body: str) -> dict[str, str]:
    return {f"{APP}/{name}.kt": f"package {PKG}\n\n{body}\n"}


# --- 한 줄에 적은 개인키 ---------------------------------------------------------------------------------

ONE_LINE = {
    "Java": j(f'  String key = "{HEAD}{LONG}{TAIL}";'),
    "머리글 뒤에만 줄바꿈": j(f'  String key = "{HEAD}\\n{LONG}{TAIL}";'),
    "RSA": j(f'  String key = "{RSA_HEAD}{LONG}{TAIL.replace("PRIVATE", "RSA PRIVATE")}";'),
    "EC": j(f'  String key = "{EC_HEAD}{BODY}{TAIL.replace("PRIVATE", "EC PRIVATE")}";'),
    "JSON": {"resources/assets/service.json": json.dumps({"private_key": HEAD + LONG + TAIL})},
    "strings.xml": {"resources/res/values/strings.xml": f'<resources>\n  <string name="k">{HEAD}{LONG}{TAIL}</string>\n</resources>\n'},
    "flutter 의 .env": {"resources/assets/flutter_assets/.env": f"KEY={HEAD}{LONG}{TAIL}\n"},
    "React Native 의 번들": {"resources/assets/index.android.bundle": f'var a=1,k="{HEAD}{LONG}{TAIL}";\n'},
}


@pytest.mark.parametrize("files", ONE_LINE.values(), ids=ONE_LINE)
def test_a_key_on_one_line_fails(tmp_path, files):
    assert leaks(tmp_path, files) == [Status.FAIL, Status.FAIL]


@pytest.mark.parametrize("name", ["Java", "머리글 뒤에만 줄바꿈", "JSON", "strings.xml"])
def test_a_key_on_one_line_is_key_material_for_the_storage_item(tmp_path, name):
    expect(grep_item(tmp_path, "STORAGE-04", ONE_LINE[name]), Status.FAIL, "PEM 개인키 블록")


def test_a_key_on_one_line_in_a_pem_file_or_an_ios_app_fails(tmp_path):
    assert leaks(tmp_path / "pem", {"resources/assets/a.pem": f"{HEAD}{LONG}{TAIL}\n"})[0] == Status.FAIL
    files = {"App/Key.swift": f'let key = "{HEAD}{LONG}{TAIL}"\n'}
    plist = {"App/Info.plist": f'<?xml version="1.0"?>\n<plist version="1.0"><dict><key>K</key><string>{HEAD}{LONG}{TAIL}</string></dict></plist>\n'}
    rows = [c for c in ITEMS["STORAGE-06"]["checks"] if c["name"] in ("secrets.scan", "source.grep")]
    for name, tree in (("swift", files), ("plist", plist)):
        target = Target(platform="ios", source_dir=str(write_tree(tmp_path / name, tree)))
        assert [run(c["name"], target, c["params"], item="STORAGE-06").status for c in rows] == [Status.FAIL, Status.FAIL]


def test_an_empty_or_marked_key_on_one_line_is_not_a_key(tmp_path):
    """머리글과 꼬리글 사이가 비었거나, 채워 넣을 자리의 표시이면 본문이 아니다."""
    for n, middle in enumerate(("", "...", "%s", "YOUR_PRIVATE_KEY_HERE")):
        scan, grep = leaks(tmp_path / str(n), j(f'  String key = "{HEAD}{middle}{TAIL}";'))
        assert scan == Status.REVIEW and grep != Status.FAIL, middle


# --- 이어 붙인 개인키 -----------------------------------------------------------------------------------

CHECKED = 'Intrinsics.checkNotNullExpressionValue(sb, "append(...)");'
JOINED = {
    "appendLine": k(f'fun a() = buildString {{\n    appendLine("{HEAD}")\n    appendLine("{BODY}")\n}}'),
    "대상이 있는 appendLine": k(f'fun a(sb: StringBuilder) {{\n    sb.appendLine("{HEAD}")\n    sb.appendLine("{BODY}")\n}}'),
    "디컴파일한 appendLine": j(f"  void a(StringBuilder sb) {{\n    sb.append(\"{HEAD}\");\n    {CHECKED}\n    sb.append('\\n');\n    {CHECKED}\n    sb.append(\"{BODY}\");\n  }}"),
    "상수": j(f'  static final String B = "{BODY}";\n  String a() {{ return "{HEAD}\\n" + B + "\\n{TAIL}"; }}'),
    "뒤에 적은 상수": j(f'  String a() {{ return "{HEAD}\\n" + B + "\\n{TAIL}"; }}\n  static final String B = "{BODY}" + "{BODY}";'),
    "줄바꿈을 따로 이어 붙임": j(f'  static final String B = "{BODY}";\n  String a() {{ return "{HEAD}" + "\\n" + B; }}'),
    "머리글도 상수": j(f'  static final String H = "{HEAD}";\n  static final String B = "{BODY}";\n  String a() {{ return H + "\\n" + B; }}'),
    "이어 부른 append": j(f'  static final String B = "{BODY}";\n  String a() {{ return new StringBuilder("").append("{HEAD}\\n").append(B).toString(); }}'),
    "지역 변수": j(f'  String a() {{ String b = "{BODY}"; return "{HEAD}\\n" + b.trim(); }}'),
    "Kotlin 의 문자열 틀": k(f'private const val B = "{BODY}"\nfun a() = "{HEAD}\\n$B\\n{TAIL}"'),
    "Kotlin 의 원시 문자열": k(f'private const val B = "{BODY}"\nfun a() = """\n    {HEAD}\n    ${{B}}\n    {TAIL}\n""".trimIndent()'),
}


@pytest.mark.parametrize("files", JOINED.values(), ids=JOINED)
def test_a_key_joined_from_parts_of_one_file_fails(tmp_path, files):
    assert leaks(tmp_path / "six", files) == [Status.FAIL, Status.FAIL]
    expect(grep_item(tmp_path / "four", "STORAGE-04", files), Status.FAIL, "PEM 개인키 블록")


APART = {
    "메서드의 인자": j(f'  String a(String b) {{ return "{HEAD}\\n" + b + "\\n{TAIL}"; }}'),
    "계산한 값": j(f'  static final String B = "{BODY}";\n  String a() {{ return "{HEAD}\\n" + wrap(B); }}'),
    "다른 대상의 append": j(f'  static final String B = "{BODY}";\n  void a(StringBuilder x, StringBuilder y) {{ x.append("{HEAD}"); y.append(B); }}'),
    "사이에 다른 문장": j(f'  static final String B = "{BODY}";\n  void a(StringBuilder x) {{ x.append("{HEAD}"); x.append(body()); x.append(B); }}'),
    "이어 붙이지 않은 상수": j(f'  static final String H = "{HEAD}";\n  static final String B = "{BODY}";\n  String a(String s) {{ return s.replace(H, "") + B; }}'),
    "짧은 상수": j(f'  static final String B = "KEY";\n  String a() {{ return "{HEAD}\\n" + B; }}'),
    "다른 객체의 상수": j(f'  static final String H = "{HEAD}";\n  static final String B = "{BODY}";\n  String a(Conf c) {{ return c.H + B; }}'),
    "다른 파일의 상수": {**j(f'  static final String B = "{BODY}";', cls="Const"), **j(f'  String a() {{ return "{HEAD}\\n" + Const.B; }}')},
}


@pytest.mark.parametrize("files", APART.values(), ids=APART)
def test_a_header_whose_body_is_not_seen_is_reviewed(tmp_path, files):
    scan, grep = leaks(tmp_path / "six", files)
    assert scan == Status.REVIEW and grep != Status.FAIL
    expect(grep_item(tmp_path / "four", "STORAGE-04", files), Status.REVIEW, "본문 없는 PEM 개인키 머리글")


def test_the_evidence_names_the_place_of_the_joined_body(tmp_path):
    expect(grep_item(tmp_path, "STORAGE-04", JOINED["상수"]), Status.FAIL, f"{APP}/Box.java:5", f"(이어 붙인 본문 {APP}/Box.java:4: {BODY[:60]})")


def test_a_joined_key_of_a_library_is_reviewed(tmp_path):
    code = "".join(JOINED["상수"].values()).replace(PKG, "org.jsoup.keys")
    files = {"sources/org/jsoup/keys/Box.java": code}
    assert Status.FAIL not in leaks(tmp_path, files) and leaks(tmp_path, files)[0] == Status.REVIEW


def test_many_headers_are_read_in_time(tmp_path):
    rows = "".join(f'  static final String H{n} = "{HEAD}";\n  String a{n}(String b) {{ return H{n} + b + H{n}; }}\n' for n in range(3000))
    started = time.perf_counter()
    assert Status.FAIL not in leaks(tmp_path, j(rows)) and time.perf_counter() - started < 20


# --- 깊게 겹친 값 --------------------------------------------------------------------------------------

def nested_token(depth: int = 3000) -> str:
    payload = base64.urlsafe_b64encode(('{"a":' + "[" * depth).encode()).decode().rstrip("=")
    return "eyJhbGciOiJIUzI1NiJ9." + payload + ".c2lnbmF0dXJl"


def test_a_deeply_nested_token_does_not_stop_the_row(tmp_path):
    """해석할 수 없는 토큰 하나 때문에 같은 파일의 비밀값을 놓치지 않는다."""
    assert sg.public_token(nested_token()) is False
    secret = "AKIA" + "Q7FIXTURE2TOKENX"
    params = [c for c in ITEMS["STORAGE-06"]["checks"] if c["name"] in ("secrets.scan", "source.grep")]
    target = android(write_tree(tmp_path / "jadx", j(f'  static final String T = "{nested_token()}";\n  static final String A = "{secret}";')))
    for check in params:
        expect(run(check["name"], target, check["params"], item="STORAGE-06"), Status.FAIL, secret)


def test_a_deeply_nested_package_list_is_unreadable_not_an_error():
    assert sca.parse_package_resolved('{"pins":' + "[" * 3000) == []


# --- 반복문에서 한 블록씩 넣는 AES -------------------------------------------------------------------------

def loop(use: str, args: str = "byte[] d") -> dict[str, str]:
    return j(f'  Object a({args}) throws Exception {{ Cipher c = Cipher.getInstance("AES/ECB/NoPadding"); c.init(1, key); byte[] out = new byte[d.length];\n    {use}\n    return out; }}')


def kloop(use: str) -> dict[str, str]:
    return k(f'fun a(d: ByteArray): ByteArray {{\n    val c = Cipher.getInstance("AES/ECB/NoPadding")\n    val out = ByteArray(d.size)\n    {use}\n    return out\n}}')


THROUGH = {
    "update": loop("for (int i = 0; i < d.length; i += 16) c.update(d, i, 16, out, i);"),
    "블록이 있는 반복문": loop("for (int i = 0; i < d.length / 16; i++) { if (i >= 0) { c.update(d, i * 16, 16, out, i * 16); } }"),
    "copyOfRange": loop("for (int i = 0; i < d.length; i += 16) { put(out, i, c.doFinal(Arrays.copyOfRange(d, i, i + 16))); }"),
    "잘라 담은 변수": loop("for (int i = 0; i < d.length; i += 16) { byte[] b = Arrays.copyOfRange(d, i, i + 16); put(out, i, c.doFinal(b)); }"),
    "while": loop("int at = 0; while (at < d.length) { c.update(d, at, 16, out, at); at += 16; }"),
    "do": loop("int at = 0; do { c.update(d, at, 16, out, at); at = at + 16; } while (at < d.length);"),
    "블록 크기": loop("for (int i = 0; i < d.length; i += c.getBlockSize()) c.update(d, i, c.getBlockSize(), d, i);"),
    "앞의 한 블록": loop("c.doFinal(new byte[16]); for (int i = 0; i < d.length; i += 16) c.update(d, i, 16, out, i);"),
    "Kotlin 의 for": kloop("for (i in d.indices step 16) c.doFinal(d.copyOfRange(i, i + 16)).copyInto(out, i)"),
    "Kotlin 의 forEach": kloop("(0 until d.size / 16).forEach { i -> c.update(d, i * 16, 16, out, i * 16) }"),
    "Kotlin 의 repeat": kloop("repeat(d.size / 16) { c.update(d, it * 16, 16, out, it * 16) }"),
}


@pytest.mark.parametrize("files", THROUGH.values(), ids=THROUGH)
def test_a_loop_that_feeds_the_data_block_by_block_fails(tmp_path, files):
    expect(grep_item(tmp_path, "CRYPTO-01", files), Status.FAIL)


MIXED = {
    "CMAC": loop("byte[] x = new byte[16]; for (int i = 0; i < d.length; i += 16) { for (int n = 0; n < 16; n++) x[n] ^= d[i + n]; x = c.doFinal(x); }"),
    "CTR": loop("byte[] n = new byte[16]; for (int i = 0; i < d.length; i += 16) { n[15]++; xor(out, d, c.doFinal(n), i); }"),
    "CBC 암호화": loop("for (int i = 0; i < d.length; i += 16) { xor(d, i, prev); c.update(d, i, 16, out, i); }"),
    "CBC 복호화": loop("for (int i = 0; i < d.length; i += 16) { c.update(d, i, 16, out, i); for (int n = 0; n < 16; n++) out[i + n] ^= d[i - 16 + n]; }"),
    "다시 자른 앞 블록": loop("for (int i = 0; i < d.length; i += 16) { xor(c.doFinal(Arrays.copyOfRange(d, i, i + 16)), prev); prev = Arrays.copyOfRange(d, i, i + 16); }"),
    "옮기지 않는 자리": loop("for (int i = 0; i < 1000; i++) c.update(d, 0, 16, out, 0);"),
    "Kotlin 의 CTR": kloop("val n = ByteArray(16)\n    for (i in d.indices step 16) {\n        n[15]++\n        mix(out, c.doFinal(n))\n    }"),
}


@pytest.mark.parametrize("files", MIXED.values(), ids=MIXED)
def test_a_loop_that_mixes_the_block_is_reviewed_and_says_so(tmp_path, files):
    result = grep_item(tmp_path, "CRYPTO-01", files)
    expect(result, Status.REVIEW, "반복문에서 한 블록씩 넣는 AES", "블록마다 앞 블록이나 카운터를 섞는지")
    assert "한 블록만 넣는 AES" not in text_of(result), text_of(result)


@pytest.mark.parametrize("files", [
    loop("for (int i = 0; i < 3; i++) track(i); c.doFinal(new byte[16]);"),
    loop("int n = 0; do { n++; } while (n < 3); c.doFinal(new byte[16]);"),
    kloop("var n = 0\n    while (n < 3) n++\n    c.doFinal(ByteArray(16))"),
    kloop("var n = 0\n    do { n++ } while (n < 3)\n    c.doFinal(ByteArray(16))"),
], ids=["for 뒤", "do 뒤", "Kotlin 의 while 뒤", "Kotlin 의 do 뒤"])
def test_a_block_after_a_loop_is_one_block(tmp_path, files):
    expect(grep_item(tmp_path, "CRYPTO-01", files), Status.REVIEW, "한 블록만 넣는 AES")


@pytest.mark.parametrize("row, head, tail, status", [
    ("    Cipher c@ = Cipher.getInstance({0}); c@.update(new byte[16]);\n", "", "", Status.REVIEW),
    ("    Cipher c@ = Cipher.getInstance({0}); c@.update(d, i, 16, out, i);\n", "    for (int i = 0; i < d.length; i += 16) {\n", "    }\n", Status.FAIL),
], ids=["한 블록", "반복문"])
def test_a_long_method_with_many_ciphers_is_read_in_time(tmp_path, row, head, tail, status):
    """암호 객체마다 본문을 다시 읽으면 크기의 제곱에 비례한다 (100 kB 에 14초)."""
    rows = "".join(row.replace("{0}", '"AES/ECB/NoPadding"').replace("@", str(n)) for n in range(5000))
    started = time.perf_counter()
    result = grep_item(tmp_path, "CRYPTO-01", j(f"  void a(byte[] d, byte[] out) throws Exception {{\n{head}{rows}{tail}  }}"))
    assert result.status == status and time.perf_counter() - started < 20


# --- 파일을 건너는 변환 이름 -------------------------------------------------------------------------------

DES = '"DES/ECB/PKCS5Padding"'
UNPADDED, GCM = '"AES/ECB/NoPadding"', '"AES/GCM/NoPadding"'
USE_T = "  Object a(byte[] d) throws Exception { return Cipher.getInstance(T).doFinal(d); }"
HELPER = j("  static byte[] enc(String t, byte[] d) throws Exception { return Cipher.getInstance(t).doFinal(d); }", cls="Aes")


def base(value: str = DES, cls: str = "Base", **kw) -> dict[str, str]:
    return j(f"  protected static final String T = {value};", cls=cls, **kw)


CROSSED = {
    "상위 클래스의 상수": {**base(), **j(USE_T, cls="Box extends Base")},
    "두 단계 위의 상수": {**base(), **j("", cls="Mid extends Base"), **j(USE_T, cls="Box extends Mid")},
    "인터페이스의 상수": {f"{APP}/Base.java": f"package {PKG};\npublic interface Base {{\n  String T = {DES};\n}}\n", **j(USE_T, cls="Box extends Other implements Runnable, Base")},
    "안전한 이름을 다시 정한 클래스 아래의 약한 이름": {**base('"AES/GCM/NoPadding"'), **j(f"  protected static final String T = {DES};", cls="Mid extends Base"), **j(USE_T, cls="Box extends Mid")},
    "안쪽 클래스에서 쓰는 상수": {**base(), **j(f"  static class In {{\n{USE_T}\n  }}", cls="Box extends Base")},
    "물려받은 이름으로 적은 상수": {**base(), **j("", cls="Mid extends Base"), **j(USE_T.replace("(T)", "(Mid.T)"))},
    "Kotlin 의 상위 클래스": {**kt("Base", f"open class Base(val n: Int) {{\n    companion object {{ const val T = {DES} }}\n}}"),
                        **kt("Box", "class Box(private val a: String) : Base(1), Runnable {\n    fun a(d: ByteArray) = Cipher.getInstance(T).doFinal(d)\n}")},
    "다른 클래스의 메서드": {**HELPER, **j(f"  Object a(byte[] d) throws Exception {{ return Aes.enc({DES}, d); }}")},
    "상수로 넘긴 이름": {**HELPER, **j(f"  static final String M = {DES};\n  Object a(byte[] d) throws Exception {{ return Aes.enc(M, d); }}")},
    "정적 import": {**HELPER, **j(f"  Object a(byte[] d) throws Exception {{ return enc({DES}, d); }}", f"import static {PKG}.Aes.enc;")},
    "물려받은 메서드": {**HELPER, **j(f"  Object a(byte[] d) throws Exception {{ return enc({DES}, d); }}", cls="Box extends Aes")},
    "Kotlin 의 object": {**kt("Aes", "object Aes {\n    fun enc(d: ByteArray, t: String) = Cipher.getInstance(t).doFinal(d)\n}"), **kt("Box", f"fun a(d: ByteArray) = Aes.enc(d, {DES})")},
    "자료 전체를 넣는 상위 클래스의 상수": {**base(UNPADDED), **j(USE_T, cls="Box extends Base")},
}


@pytest.mark.parametrize("files", CROSSED.values(), ids=CROSSED)
def test_a_cipher_name_that_crosses_files_fails_with_the_place_of_the_call(tmp_path, files):
    result = grep_item(tmp_path, "CRYPTO-01", files)
    expect(result, Status.FAIL, "Cipher.getInstance 에 넘기는", "(호출 위치: ")
    assert "사용이 드러나지 않는" not in text_of(result), text_of(result)


UNCROSSED = {
    # 가까운 클래스가 같은 이름을 다시 정하면 그 위의 값은 쓰이지 않는다
    "가운데 클래스가 다시 정한 상수": {**base(), **j(f"  protected static final String T = {GCM};", cls="Mid extends Base"), **j(USE_T, cls="Box extends Mid")},
    "Kotlin 의 가운데 클래스가 다시 정한 상수": {**kt("Base", f"open class Base {{\n    companion object {{ const val T = {DES} }}\n}}"),
                                   **kt("Mid", f"open class Mid : Base() {{\n    companion object {{ const val T = {GCM} }}\n}}"), **kt("Box", "class Box : Mid() {\n    fun a(d: ByteArray) = Cipher.getInstance(T).doFinal(d)\n}")},
    "안쪽 클래스가 물려받은 안전한 이름": {**base(GCM), **base(cls="Labels"), **j(f"  static class In extends Base {{\n{USE_T}\n  }}", cls="Box extends Labels")},
    "상속하지 않는 클래스": {**base(), **j(USE_T, cls="Box")},
    "다른 클래스의 같은 이름": {**base(cls="Labels"), **base('"AES/GCM/NoPadding"'), **j(USE_T, cls="Box extends Base")},
    "인자의 형식": {**base(), **j(USE_T.replace("byte[] d", "Base b, byte[] d"), cls="Box")},
    "다른 클래스의 같은 메서드": {**HELPER, **j(f"  Object a(byte[] d) throws Exception {{ return Log.enc({DES}, d); }}")},
    "호출에 닿지 않는 인자": {**j("  static byte[] enc(String t, String name) throws Exception { log(name); return Cipher.getInstance(t).doFinal(k); }", cls="Aes"),
                       **j(f"  Object a(String t) throws Exception {{ return Aes.enc(t, {DES}); }}")},
    "인자의 수가 다른 메서드": {**HELPER, **j(f"  Object a() throws Exception {{ return Aes.enc({DES}); }}")},
    "안전한 이름": {**HELPER, **j('  Object a(byte[] d) throws Exception { return Aes.enc("AES/GCM/NoPadding", d); }')},
    # 다른 파일에서 한 블록만 넣는 AES 는 같은 파일의 것과 같이 다룬다
    "한 블록만 넣는 상위 클래스의 상수": {**base(UNPADDED), **j(USE_T.replace("doFinal(d)", "doFinal(new byte[16])"), cls="Box extends Base")},
    # 따라가지 않는 것: 객체로 부르는 메서드, 생성자의 인자
    "객체로 부르는 메서드": {**HELPER, **j(f"  Object a(Aes aes, byte[] d) throws Exception {{ return aes.enc({DES}, d); }}")},
    "생성자의 인자": {**j("  final String t;\n  Aes(String t) { this.t = t; }\n  Object a() throws Exception { return Cipher.getInstance(t); }", cls="Aes"),
                **j(f"  Object a() {{ return new Aes({DES}); }}")},
}


@pytest.mark.parametrize("files", UNCROSSED.values(), ids=UNCROSSED)
def test_a_cipher_name_that_does_not_cross_to_the_call_is_reviewed(tmp_path, files):
    expect(grep_item(tmp_path, "CRYPTO-01", files), Status.REVIEW)


def test_many_calls_of_a_helper_are_read_in_time(tmp_path):
    rows = "".join(f"  Object a{n}(byte[] d) throws Exception {{ return Aes.enc({DES}, d); }}\n  Object b{n}() {{ return Cipher.getInstance(T{n}); }}\n" for n in range(3000))
    started = time.perf_counter()
    assert grep_item(tmp_path, "CRYPTO-01", {**HELPER, **j(rows)}).status == Status.FAIL and time.perf_counter() - started < 20


# --- 코드의 행과 후킹의 행 ---------------------------------------------------------------------------------

def test_both_rows_say_why_code_outside_the_app_package_is_judged_differently(tmp_path):
    """앱 패키지 밖의 같은 호출이 소스에서는 확인필요, 실행 중에는 취약이다. 다른 이유를 두 요약이 적는다."""
    expect(grep_item(tmp_path, "CRYPTO-01", outside("net.acme.x")), Status.REVIEW, "실행되는 코드인지 소스만으로는 알 수 없음", "앱 패키지 밖의 코드 1건")
    hook = next(c["params"] for c in ITEMS["CRYPTO-01"]["checks"] if c["name"] == "hook.observe")
    assert "실행 중에 관측한 호출이므로 앱 패키지 밖의 코드도 포함" in hook["summary_fail"]
    assert "AES/ECB/NoPadding 은 넣는 블록 수가 후킹에 보이지 않음" in hook["summary_review"]
