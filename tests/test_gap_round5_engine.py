"""source.grep 엔진의 다섯 번째 재검토 회귀.

- 증적의 위치: 여러 줄 패턴의 증적이 일치의 첫 줄·앞 200자에서 끊겨 약한 호출·값이 보이지 않던 경우 (그룹 use, 일치의 끝부분)
- 주석 판별: ${…}·\\(…) 식 안에 다시 쓴 문자열의 // 와 /* 를 주석으로 읽어 뒤의 코드를 지우던 경우
- 취약한 행의 나머지 호출: patterns 로 취약이 되면 usage_patterns 의 호출이 증적에서 사라지던 경우
- 시험 소스: 디컴파일 결과의 배포된 클래스를 패키지 이름(speedTests, labSpecs)만으로 시험 소스로 보던 경우

각 항목은 잘못되던 경우와 상태가 그대로여야 하는 이웃 경우를 함께 시험한다. 코드·이름·값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, app, grep_item, j, k
from tests.test_gap_round3_code import ios_item
from tests.test_unproven_static import APP, PKG, android, is_proven, run, write_tree
from xraygun.checks import code_scope
from xraygun.checks import source_grep as sg

FILLER = "".join(f"    int a{i} = {i};\n" for i in range(20))


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def grep(tmp_path: Path, files: dict[str, str], sub: str = "", **params):
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files)) / sub), params)


# --- 1. 증적의 위치 -------------------------------------------------------------------------------------

RSA = "RSA 키 길이 2048비트 미만 (KeyPairGenerator.initialize)"
PREFS = "SharedPreferences 민감 키 저장"
SQL = "SQL 초기 데이터의 비밀번호 리터럴"
STORE = 'fun save(prefs: SharedPreferences, id: String, t: String) {\n  prefs.edit {\n    putString("userId", id)\n    putString("lang", "ko")\n    %s\n  }\n}'
KEYSTORE = '  void open() throws Exception {\n    KeyStore ks = KeyStore.getInstance("BKS");\n' + FILLER + "    ks.load(in, %s);\n  }"
RSA_FAR = '  void make() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n' + FILLER + "    g.initialize(%s);\n  }"
RSA_FIELD = "class Box {\n  lateinit var g: KeyPairGenerator\n  fun make() {\n    prepare()\n    g.initialize(%s)\n  }\n}"
INSERT = '  static final String SEED = "INSERT INTO users (id, name, password) " +\n      "VALUES (1, \'kim\', %s)";'

FAR = [  # 항목, 약한 코드, 패턴 설명, 줄 번호, 그 줄, 같은 모양의 약하지 않은 코드
    ("CRYPTO-09", j(RSA_FAR % 1024), RSA, "java:26", "g.initialize(1024);", j(RSA_FAR % 3072)),
    ("CRYPTO-09", k(RSA_FIELD % 1024), RSA, "kt:8", "g.initialize(1024)", k(RSA_FIELD % 3072)),
    ("STORAGE-01", k(STORE % 'putString("refreshToken", t)'), PREFS, "kt:8", 'putString("refreshToken", t)', k(STORE % 'putString("theme", t)')),
    ("STORAGE-04", j(KEYSTORE % '"k3JfLq82".toCharArray()'), "비밀번호가 코드에 있는 파일 기반 키 저장소", "java:26",
     'ks.load(in, "k3JfLq82".toCharArray());', j(KEYSTORE % "secret")),
    ("CRYPTO-01", k('val c = Cipher.getInstance(\n  "AES/ECB/PKCS5Padding"\n)'), "다음 줄에 적은 ECB·깨진 알고리즘·패딩 없는 RSA 변환 문자열", "kt:5", '"AES/ECB/PKCS5Padding"',
     k('val c = Cipher.getInstance(\n  "AES/GCM/NoPadding"\n)')),
    ("STORAGE-06", j(INSERT % "'Winter2024Blue'"), SQL, "java:5", "\"VALUES (1, 'kim', 'Winter2024Blue')\";", j(INSERT % "?")),
]


@pytest.mark.parametrize("iid,files,desc,place,line,other", FAR, ids=[f"{f[0]}-{i}" for i, f in enumerate(FAR)])
def test_the_evidence_shows_the_weak_line_below_its_context(tmp_path, iid, files, desc, place, line, other):
    """약한 호출·값이 문맥보다 아래에 있으면 증적은 그 줄이고 한 건이다. 대조군: 값이 약하지 않은 같은 모양은 취약이 아니다."""
    result = grep_item(tmp_path / "a", iid, files)
    assert result.status == "fail" and result.data["counts"] == {desc: 1}, result.data
    assert [e for e in result.evidence if e.startswith(f"[{desc}]")] == [f"[{desc}] {APP}/Box.{place}: {line}"]
    assert grep_item(tmp_path / "b", iid, other).status != "fail"


def test_a_private_key_far_right_in_a_line_is_shown(tmp_path):
    """긴 줄의 뒤에 있는 PEM 머리글도 증적에 보인다. 대조군: 머리글만 비교하는 코드는 취약이 아니다."""
    key = "-----BEGIN RSA " + "PRIVATE KEY-----MIIEow" + "k3JfLq82mZx01vBn"
    result = grep_item(tmp_path / "a", "STORAGE-04", j(f'  static final String A = "{"x" * 190}{key}";'))
    line = next(e for e in result.evidence if e.startswith("[PEM 개인키 블록]"))
    assert result.status == "fail" and key in line and f"{APP}/Box.java:4: " in line, line
    assert grep_item(tmp_path / "b", "STORAGE-04", j('  boolean pem(String s) { return s.startsWith("-----BEGIN RSA ' + 'PRIVATE KEY-----"); }')).status != "fail"


def test_a_long_match_shows_its_end(tmp_path):
    """200자를 넘는 일치는 약한 부분이 있는 끝까지 증적에 보인다. 대조군: 짧은 일치와 끝이 이미 보이는 줄의 증적은 전과 같다."""
    columns = ", ".join(f"col{i} TEXT" for i in range(30))
    table = f'  static final String Q = "CREATE TABLE users (id INTEGER PRIMARY KEY, {columns}, password TEXT)";'
    result = grep_item(tmp_path / "a", "STORAGE-01", j(table))
    assert result.status == "fail" and result.data["counts"] == {"SQLite/Room 민감 컬럼 저장": 1}
    head, _, tail = result.evidence[0].partition(" … ")
    assert "CREATE TABLE users (id" in head and tail.endswith("password TEXT") and len(tail) == 80, result.evidence
    short = grep_item(tmp_path / "b", "STORAGE-01", j('  static final String Q = "CREATE TABLE users (id INTEGER, password TEXT)";'))
    assert short.evidence[0].endswith('java:4: static final String Q = "CREATE TABLE users (id INTEGER, password TEXT)";')


@pytest.mark.parametrize("text,shown", [
    ("open(" + "x" * 150 + ")", "open(" + "x" * 150 + ")"),                                              # 짧은 일치
    ("open(\n" + "x" * 150 + "\n)", "open( " + "x" * 150 + " )"),                                        # 여러 줄의 짧은 일치
    ("open(" + "x" * 300 + "weak)", "open(" + "x" * 195 + " … " + "x" * 75 + "weak)"),                   # 한 줄의 긴 일치
    ("open(\n" + "x" * 300 + "\nweak)", "open( " + "x" * 194 + " … " + "x" * 74 + " weak)"),             # 여러 줄의 긴 일치
    ("open(" + "x" * 192 + "weak)", "open(" + "x" * 192 + "weak)"),                                      # 앞 200자에 걸친 끝은 끊지 않는다
    ("open(" + "x" * 270 + "weak)", "open(" + "x" * 270 + "weak)"),                                      # 생략한 글이 없으면 줄임표도 없다
    ("open(" + "x" * 271 + "weak)", "open(" + "x" * 195 + " … " + "x" * 75 + "weak)"),
])
def test_the_end_of_a_match_is_always_shown(tmp_path, text, shown):
    """여러 줄 패턴의 증적은 앞 200자에 일치의 끝부분을 더한 것이다. 앞 200자에 끝까지 보이면 더하지 않는다."""
    result = grep(tmp_path, j(text), patterns=[{"regex": r"open\([^)]*\)", "desc": "o", "multiline": True}])
    assert result.evidence == [f"[o] {APP}/Box.java:4: {shown}"]


def test_a_key_name_across_the_first_200_characters_is_not_split(tmp_path):
    """앞 200자의 끝에 걸린 이름을 줄임표로 가르지 않는다. 대조군: 민감하지 않은 이름의 같은 문장은 취약이 아니다."""
    table = f'  static final String Q = "CREATE TABLE users (id INTEGER PRIMARY KEY, {"n" * 126} TEXT, %s TEXT)";'
    line = next(e for e in grep_item(tmp_path / "a", "STORAGE-01", j(table % "password")).evidence if "Box.java:4: " in e)
    assert "password TEXT" in line and "…" not in line, line
    assert grep_item(tmp_path / "b", "STORAGE-01", j(table % "nickname")).status != "fail"


def test_every_use_group_of_the_checklist_reads_fast():
    """그룹 use 가 있는 패턴은 겹치는 자리도 다시 찾는다: 어긋나는 글을 되풀이해도 파일 크기에 비례한다."""
    units = ['prefs.edit { putString("a", b)\n', '.putString("token",\n', 'KeyStore.getInstance("BKS")\nload(a, ', "KeyPairGenerator g = g.\n", "g: KeyPairGenerator g\n",
             "INSERT INTO users (a, password) VALUES (1,\n", "-----BEGIN RSA PRIVATE KEY-----"]
    found = 0
    for item in ITEMS.values():
        for check in item.get("checks") or []:
            for raw in (check.get("params") or {}).get("patterns") or [] if check["name"] == "source.grep" else []:
                if not isinstance(raw, dict) or "(?P<use>" not in raw["regex"]:
                    continue
                found += 1
                rx = re.compile(raw["regex"], re.M | (re.I if "i" in str(raw.get("flags", "")) else 0))
                for unit in units:
                    text = unit * (32768 // len(unit))
                    start = time.perf_counter()
                    sum(1 for _ in sg._matches(rx, text))
                    assert time.perf_counter() - start < 3, (raw["desc"], unit)
    assert found >= 13


# --- 2. 문자열 안의 식에 다시 쓴 문자열 -----------------------------------------------------------------

NESTED = [  # 파일, 앞의 코드: 모두 문법에 맞고 주석이 없다
    ("a.kt", 'fun mime(t: String?) = "${t ?: "*/*"}"'),
    ("a.kt", 'val u = "${if (debug) "http://dev" else "https://prod"}/v1"'),
    ("a.kt", 'val u = "${a("${b("//")}")} // 문구"'),
    ("a.kt", 'val u = """${a ?: """*/*"""} " /* """'),
    ("a.kt", 'val u = "${if (c == \'"\') "//" else "}"}"'),
    ("a.kt", 'val u = "${list.joinToString {\n  it ?: "/*"\n}} //"'),
    ("a.kts", 'val u = "${env("REPO") ?: "https://m.acme.com"}"'),
    ("a.gradle", 'url "${env("REPO") ?: "https://m.acme.com"}"'),
    ("a.dart", "var u = '${t ?? '*/*'}';"),
    ("a.dart", 'var u = "${t ?? \'//\'}";'),
    ("a.swift", 'let u = "\\(t ?? "*/*")"'),
    ("a.swift", 'let u = "\\(f(a, "x)") ?? "//") \\\\(/*"'),
]


@pytest.mark.parametrize("rel,code", NESTED)
def test_a_string_inside_a_template_does_not_start_a_comment(rel, code):
    """식 안의 문자열에 있는 // 와 /* 는 주석이 아니다. 대조군: 그 뒤의 실제 주석은 지워지고 줄 번호와 길이는 그대로다."""
    text = code + "; live()\nlive() // dead()\n/* dead() */ live()\n"
    for blank in (sg.blank_comments, sg.blank_dead_code):
        out = blank(text, rel)
        assert out == code + "; live()\nlive()" + " " * 10 + "\n" + " " * 13 + "live()\n", out
    code_only = sg._bare_code(text, rel)
    assert len(code_only) == len(text) and code_only.count("live()") == 3 and "dead" not in code_only


@pytest.mark.parametrize("rel,text,live", [
    ("a.kt", 'val u = "${x /* dead("a") */ ?: "//"}"; live()', 'val u = "${x ' + " " * len('/* dead("a") */') + ' ?: "//"}"; live()'),        # 식 안의 주석
    ("a.kt", '// "${t ?: "\ndead\n', " " * len('// "${t ?: "') + "\ndead\n"),                                                             # 주석 안의 여는 표기
    ("a.kt", 'val a = "\\${"; live() // dead()\n', 'val a = "\\${"; live()' + " " * 10 + "\n"),                            # 이스케이프한 표기
    ("a.kt", 'val a = "${"; live() // dead()\nval b = "}"; live()\n', 'val a = "${"; live()' + " " * 10 + '\nval b = "}"; live()\n'),   # 짝이 맞지 않는 글
    ("a.java", 'String a = "${"; live(); // "dead()"\n', 'String a = "${"; live(); ' + " " * 11 + "\n"),                  # 식을 넣지 않는 언어
    ("a.swift", 'let r = #"\\("#; live() // dead()\n', 'let r = #"\\("#; live()' + " " * 10 + "\n"),                       # 원시 문자열
])
def test_commented_code_stays_blank_next_to_templates(rel, text, live):
    """식의 짝을 세어도 주석 처리된 코드는 살아나지 않는다."""
    assert sg.blank_comments(text, rel) == live


MIME = 'fun mime(t: String?) = "${t ?: "*/*"}"\n'
AFTER = [
    ("CRYPTO-01", 'val c = Cipher.getInstance("AES/ECB/PKCS5Padding")'),
    ("CODE-11", 'fun find(db: SQLiteDatabase, q: String) { db.rawQuery("SELECT * FROM t WHERE a = " + q, null) }'),
    ("STORAGE-07", 'fun login(password: String) { Log.d("T", "pw=" + password) }'),
    ("STORAGE-01", 'fun save(p: SharedPreferences, v: String) { p.edit().putString("password", v).apply() }'),
]


@pytest.mark.parametrize("iid,code", AFTER)
def test_live_code_after_a_template_is_a_weakness(tmp_path, iid, code):
    """앞줄의 "${t ?: "*/*"}" 때문에 '주석에만 있는 일치' 로 빠지지 않는다. 대조군: 실제로 주석 처리한 같은 코드는 확인필요이다."""
    assert grep_item(tmp_path / "a", iid, k(MIME + code)).status == "fail"
    dead = grep_item(tmp_path / "b", iid, k(MIME + f"/* {code} */"))
    assert dead.status == "review" and "주석에만 있는 일치 1건" in dead.summary, dead.summary


def test_code_after_an_interpolation_is_a_weakness_in_swift(tmp_path):
    """Swift 의 \\(…) 도 같다. 대조군: 주석 처리한 같은 코드는 취약이 아니다."""
    mime, code = 'let m = "\\(t ?? "*/*")"\n', 'func login(password: String) { NSLog("pw=\\(password)") }'
    assert ios_item(tmp_path / "a", "STORAGE-07", {"App/Box.swift": mime + code + "\n"}).status == "fail"
    assert ios_item(tmp_path / "b", "STORAGE-07", {"App/Box.swift": mime + f"/* {code} */\n"}).status != "fail"


def test_the_secret_scan_reads_code_after_a_template(tmp_path):
    """secrets.scan 도 같은 규칙으로 읽는다. 대조군: 주석 처리한 줄의 키는 취약의 근거가 아니다."""
    line = 'val id = "AKIA' + 'Q7ZP3XK9MT2BW5RD"'

    def scan(name: str, text: str):
        return run("secrets.scan", android(write_tree(tmp_path / name, app(k(text)))))
    assert scan("a", MIME + line).status == scan("c", line).status == "fail"
    assert scan("b", MIME + f"/* {line} */").status == scan("d", f"/* {line} */").status != "fail"


@pytest.mark.parametrize("ext,before", [("java", 'String m = "*/*"; '), ("java", 'String m = "//cdn"; '), ("java", 'String m = "/*"; '), ("kt", 'val m = "${t ?: "*/*"}"; ')])
def test_a_secret_after_a_string_with_comment_marks_is_a_weakness(tmp_path, ext, before):
    """같은 줄의 앞 문자열에 있는 // 와 /* 는 뒤의 값을 주석으로 만들지 않는다. 대조군: 실제 주석 안의 같은 값은 후보로만 남는다."""
    wrap, value = (j, 'String dbPassword = "qwer1234";') if ext == "java" else (k, 'val dbPassword = "qwer1234"')

    def scan(name: str, text: str):
        return run("secrets.scan", android(write_tree(tmp_path / name, app(wrap(text)))))
    assert scan("a", before + value).status == "fail"
    dead = scan("b", f"{before}// {value}")
    assert dead.status == "review" and any(e.endswith("(주석)") for e in dead.evidence), dead.evidence


def test_a_call_target_is_traced_past_a_template(tmp_path):
    """식 안의 중괄호·따옴표가 있어도 저장 대상을 따라간다: 암호화 저장소는 확인필요, 평문 저장소는 취약."""
    body = ('fun save(c: Context, v: String) {\n  val label = "${v.map { if (it == \'{\') "{" else "}" }}"\n  val p = %s\n  p.edit().putString("password", v).apply()\n}')
    enc = grep_item(tmp_path / "a", "STORAGE-01", k(body % 'EncryptedSharedPreferences.create(c, "s", key, a, b)'))
    assert enc.status == "review" and enc.data["doubt_hits"] == 1, enc.summary
    assert grep_item(tmp_path / "b", "STORAGE-01", k(body % 'c.getSharedPreferences("s", 0)')).status == "fail"


@pytest.mark.parametrize("rel,unit", [("a.kt", u) for u in ('"${', '"${"', '"""${', '"${/*', '"${a}"', '"${{', '"${\'', '"${\n', '"${a}\n', '"${"}\n', '\\"${', '\\"')]
                         + [("a.swift", '"\\('), ("a.swift", '"\\("'), ("a.dart", "'${\""), ("a.gradle", '"""${"')])
def test_unclosed_templates_are_read_in_linear_time(rel, unit):
    """닫히지 않은 식이 이어져도 시간은 크기에 비례한다."""
    for tail in ("", '"', '}"\n'):
        text = unit * (262144 // len(unit)) + tail
        start = time.perf_counter()
        assert len(sg.blank_comments(text, rel)) == len(sg._bare_code(text, rel)) == len(text)
        assert time.perf_counter() - start < 4, (unit, tail)


# --- 3. 취약한 행의 나머지 호출 --------------------------------------------------------------------------

LOGS = '  void a(String password, Object x, Object y) {\n    Log.d("T", "pw=" + password);\n    Log.d("T", "v=" + x);\n    Log.i("T", "v=" + y);\n    Log.i("T", "start");\n  }'
OTHER = "그 밖의 확인 대상 호출 "


def test_a_failed_row_lists_the_other_calls(tmp_path):
    """취약으로 끝난 행도 나머지 관련 호출을 취약 줄 뒤에 남긴다. 판정·건수·요약은 그 호출이 없을 때와 같다."""
    result = grep_item(tmp_path / "a", "STORAGE-07", j(LOGS))
    at = next(i for i, e in enumerate(result.evidence) if e.startswith(OTHER))
    assert result.status == "fail" and result.evidence[at] == OTHER + "2건 (안전 여부가 코드에 드러나지 않음)"
    assert "Box.java:5: " in result.evidence[0] and [e.split(": ", 1)[1] for e in result.evidence[at + 1:at + 3]] == ['Log.d("T", "v=" + x);', 'Log.i("T", "v=" + y);']
    assert result.data["other_calls"] == 2 and "usage_hits" not in result.data and OTHER not in result.summary
    alone = grep_item(tmp_path / "b", "STORAGE-07", j(LOGS.replace("+ x", "").replace("+ y", "")))
    assert (alone.status, alone.summary, alone.data["counts"]) == (result.status, result.summary, result.data["counts"])
    assert alone.evidence == result.evidence[:at] and "other_calls" not in alone.data


USAGE = {"patterns": [{"regex": r"weak\(\)", "desc": "약함"}], "usage_patterns": [{"regex": r"\b(?:weak|call)\(\w*\)", "desc": "호출"}]}


def test_the_other_calls_stay_within_max_hits(tmp_path):
    """증적 상한 안에서만 적고 전체 건수를 알린다. 취약으로 센 줄은 상한 때문에 보이지 않아도 나머지 호출로 세지 않는다."""
    files = j("  void a() {\n    weak();\n    weak();\n    call(a);\n    call(b);\n    call(c);\n  }")
    rows = {n: grep(tmp_path / str(n), files, max_hits=n, **USAGE).evidence for n in (50, 4, 2, 1)}
    assert [e.rsplit(": ", 1)[1] for e in rows[50] if e.startswith("[")] == ["weak();", "weak();", "call(a);", "call(b);", "call(c);"]
    assert rows[4][2] == OTHER + "3건 (안전 여부가 코드에 드러나지 않음), 앞 2건 표시" and len(rows[4]) == 5
    assert rows[2][2:] == [OTHER + "3건 (안전 여부가 코드에 드러나지 않음), 증적 상한 2줄로 목록 생략"] and rows[1][1:] == [OTHER + "3건 (안전 여부가 코드에 드러나지 않음), 증적 상한 1줄로 목록 생략"]


def test_the_call_that_starts_a_weak_match_is_not_another_call(tmp_path):
    """약한 줄과 그 일치가 시작한 줄은 나머지 호출이 아니다. 대조군: 다른 키 생성은 나머지 호출이다."""
    one = grep_item(tmp_path / "a", "CRYPTO-09", j(RSA_FAR % 1024))
    assert one.status == "fail" and "other_calls" not in one.data, one.evidence
    two = grep_item(tmp_path / "b", "CRYPTO-09", j(RSA_FAR % 1024 + "\n  void b(int n) throws Exception {\n    KeyPairGenerator h = KeyPairGenerator.getInstance(\"RSA\");\n    h.initialize(n);\n  }"))
    assert two.status == "fail" and two.data["counts"] == one.data["counts"] and two.data["other_calls"] == 1, two.evidence


EC = '    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");\n    g.initialize(new ECGenParameterSpec("secp160r1"));'
SAME = [  # 약한 줄이 호출의 뒷줄이거나 만든 객체를 처음 쓰는 줄
    ("CRYPTO-01", k('fun a() = Cipher\n    .getInstance("AES/ECB/PKCS5Padding")')),
    ("CRYPTO-09", j(f"  void a() throws Exception {{\n{EC}\n  }}")),
    ("CRYPTO-09", j(f"  KeyPairGenerator g;\n  void a() throws Exception {{\n{EC.replace('KeyPairGenerator g =', 'this.g =').replace('    g.', '    this.g.')}\n  }}")),
    ("CRYPTO-09", j('  void a() throws Exception {\n    KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");\n    keyGenerator.init(64);\n  }')),
    ("CRYPTO-09", k('fun a() = KeyPairGenerator.getInstance("EC").apply {\n    initialize(ECGenParameterSpec("secp160r1"))\n}')),
]


@pytest.mark.parametrize("iid,files", SAME, ids=[f"{i}-{n}" for n, (i, _) in enumerate(SAME)])
def test_the_first_line_of_a_counted_call_is_not_another_call(tmp_path, iid, files):
    """취약으로 센 호출의 앞줄을 '안전 여부가 드러나지 않는' 다른 호출로 적지 않는다."""
    result = grep_item(tmp_path, iid, files)
    assert result.status == "fail" and "other_calls" not in result.data and not any(e.startswith(OTHER) for e in result.evidence), result.evidence


@pytest.mark.parametrize("iid,files,line", [
    ("CRYPTO-09", j(f"  void a(int n) throws Exception {{\n    KeyPairGenerator h = KeyPairGenerator.getInstance(\"RSA\");\n    h.initialize(n);\n{EC}\n  }}"), "java:5"),
    ("CRYPTO-01", j('  void a(String t) {\n    ex.submit(() -> { Cipher h = Cipher.getInstance(t);\n      Cipher g = Cipher.getInstance("AES/ECB/PKCS5Padding"); });\n  }'), "java:5"),
    ("CRYPTO-01", k('fun a(t: String) {\n  val h = Cipher.getInstance(t)\n  val g = Cipher.getInstance("AES/ECB/PKCS5Padding")\n}'), "kt:5"),
])
def test_a_different_call_next_to_a_counted_one_is_listed(tmp_path, iid, files, line):
    """대조군: 바로 앞이나 같은 블록에 있어도 다른 객체의 호출은 나머지 호출이다."""
    result = grep_item(tmp_path, iid, files)
    at = next(i for i, e in enumerate(result.evidence) if e.startswith(OTHER))
    assert result.status == "fail" and result.data["other_calls"] == 1 and f"Box.{line}: " in result.evidence[at + 1], result.evidence


def test_other_modes_keep_their_evidence(tmp_path):
    """확인필요로 끝나는 행과 주석·시험 소스의 호출에는 덧붙이지 않는다."""
    files = j("  void a() {\n    weak();\n    // call(a);\n  }") | {"app/src/test/java/com/acme/AppTest.java": "call(b);\n"}
    assert "other_calls" not in grep(tmp_path / "a", files, **USAGE).data
    review = grep(tmp_path / "b", j("  void a() {\n    weak();\n    call(a);\n  }"), mode="match_is_review", **USAGE)
    assert review.status == "review" and len(review.evidence) == 1


# --- 4. 디컴파일 결과의 시험 소스 -----------------------------------------------------------------------

@pytest.mark.parametrize("rel,test", [
    (f"{APP}/speedTests/Box.java", False), ("sources/com/acme/Tests/Box.kt", False), ("smali/com/acme/labSpecs/Box.smali", False),
    ("smali_classes2/com/acme/uiTests/Box.smali", False), ("sources/com/example/test/Box.java", False), ("sources/com/acme/src/test/Box.java", False),
    ("app.apk!assets/www/app.spec.js", False), ("resources/assets/www/__tests__/a.js", False), ("resources/assets/www/app.spec.js", False), ("assets/www/app.spec.js", False), ("app/src/main/assets/www/__mocks__/a.js", False),
    ("app/src/test/java/com/acme/BoxTest.java", True), ("sources/app/src/androidTest/java/com/acme/Box.java", True), ("app/src/test/resources/assets/a.js", True),
    ("app/src/androidTest/assets/a.js", True), ("uiTests/src/main/java/com/acme/Box.java", True), ("uiTests/src/main/assets/a.js", True),
    ("AppTests/Box.swift", True), ("src/__tests__/a.ts", True), ("src/app.spec.ts", True), ("sources/ui/__tests__/a.js", True), ("app/src/main/java/com/acme/Box.java", False),
])
def test_names_below_the_decompiled_root_are_shipped_code(rel, test):
    """디컴파일 결과의 클래스와 APK 의 에셋은 이름과 무관하게 배포본이다. 대조군: 프로젝트의 시험 소스 세트·시험 디렉터리는 시험 소스이다."""
    assert code_scope.is_test_source(rel) is test


ECB = 'Object a() throws Exception { return Cipher.getInstance("AES/ECB/PKCS5Padding"); }'


@pytest.mark.parametrize("sub", ["", "sources"])
@pytest.mark.parametrize("folder", ["speedTests", "labSpecs", "Tests"])
def test_a_shipped_package_named_like_tests_is_a_weakness(tmp_path, folder, sub):
    """jadx 출력의 com.acme….speedTests 패키지는 배포된 코드이다 (sources 만 지정해도 같다)."""
    files = app({f"{APP}/{folder}/Box.java": f"package {PKG}.{folder};\nclass Box {{ {ECB} }}\n"})
    params = ITEMS["CRYPTO-01"]["checks"][0]["params"]
    result = run("source.grep", android(write_tree(tmp_path / "jadx", files) / sub), params, item="CRYPTO-01")
    assert result.status == "fail" and f"/{folder}/Box.java:2: " in result.evidence[0], result.summary


@pytest.mark.parametrize("sub", ["", "sources"])
def test_the_secret_scan_reads_the_shipped_package_too(tmp_path, sub):
    """secrets.scan 도 같은 패키지를 배포된 코드로 읽는다. 대조군: Gradle 시험 소스의 같은 키는 후보로만 남는다."""
    code = 'class Box { String a = "AKIA' + 'Q7ZP3XK9MT2BW5RD"; }\n'
    shipped = app({f"{APP}/speedTests/Box.java": f"package {PKG}.speedTests;\n{code}"})
    assert run("secrets.scan", android(write_tree(tmp_path / "a", shipped) / sub)).status == "fail"
    tests = run("secrets.scan", android(write_tree(tmp_path / "b", app({"app/src/test/java/com/acme/BoxTest.java": code}))))
    assert tests.status == "review" and any(e.endswith("(시험 소스)") for e in tests.evidence), tests.evidence


def test_a_gradle_test_set_next_to_the_output_stays_test_source(tmp_path):
    """대조군: 같은 트리에 둔 Gradle 시험 소스의 일치는 취약의 근거가 아니다."""
    result = grep_item(tmp_path, "CRYPTO-01", {"app/src/test/java/com/acme/BoxTest.java": f"class BoxTest {{ {ECB} }}\n"})
    assert result.status == "review" and "시험 소스에만 있는 일치 1건" in result.summary, result.summary


def test_a_name_like_tests_is_no_proof_of_a_protection(tmp_path):
    """구현 흔적을 양호로 쓰는 행에서는 시험 코드 같은 이름의 클래스를 근거로 쓰지 않는다. 대조군: 보통 패키지의 같은 코드는 양호의 근거이다."""
    params = dict(patterns=[{"regex": r"checkRoot\(\)", "desc": "루팅 탐지"}], mode="match_is_pass")
    code = "class Guard { boolean a() { return checkRoot(); } }\n"
    named = grep(tmp_path / "a", {f"{APP}/speedTests/Guard.java": f"package {PKG}.speedTests;\n{code}"}, **params)
    assert named.status == "review" and any("시험 코드 같은 이름 1건" in e for e in named.evidence), named.evidence
    assert is_proven(grep(tmp_path / "b", {f"{APP}/guard/Guard.java": f"package {PKG}.guard;\n{code}"}, **params))
