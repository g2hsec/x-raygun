"""3차 점검에서 찾은 코드 품질 항목(CODE-01·02·04·05·08 부터 12)과 ZIP 읽기의 회귀.

- 속도: 삼중 따옴표 리터럴과 긴 공백에서 지수·다항 시간이 걸리던 정규식
- SQL 결합: 숫자·크기·상수일 수 있는 결합은 확인필요, 문자열임이 보이는 결합은 취약
- 근거 없는 양호: 결정적인 호출이 코드에 있는데 미발견으로 끝나던 행 (CODE-10·11·12)
- ZIP: bzip2·LZMA 엔트리를 읽을 때의 메모리

모든 이름·주소·값은 지어낸 값이다.
"""
from __future__ import annotations

import re
import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_api_families import ITEMS, grep_item, j, k
from tests.test_gap_code import apk, elf, native
from tests.test_gap_review_code import peak_of
from tests.test_ios_checks import make_ipa
from tests.test_unproven_static import PKG, is_proven, is_support, run, write_tree
from xraygun.checks import ios_static, native_libs
from xraygun.checks import source_grep as sg
from xraygun.models import Target

CODE_ITEMS = [f"CODE-{n:02}" for n in range(1, 13)]


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def ios_item(tmp_path: Path, iid: str, files: dict[str, str]):
    """항목의 source.grep 행을 iOS 소스 트리에 실행한다."""
    params = [c["params"] for c in ITEMS[iid]["checks"] if c["name"] == "source.grep"][0]
    root = write_tree(tmp_path / "ios", {"App/Info.plist": "<plist/>", **files})
    return run("source.grep", Target(platform="ios", package=PKG, source_dir=str(root)), params, item=iid)


def verdict(tmp_path: Path, iid: str, files: dict[str, str]):
    return (ios_item if any(f.endswith((".swift", ".m")) for f in files) else grep_item)(tmp_path, iid, files)


def db(body: str) -> dict[str, str]:
    return j("  " + body)


def swift(code: str) -> dict[str, str]:
    return {"App/Store.swift": code + "\n"}


def objc(code: str) -> dict[str, str]:
    return {"App/Store.m": code + "\n"}


# --- 속도 -----------------------------------------------------------------------------------------

def regexes(iid: str) -> list[tuple[str, re.Pattern[str], bool]]:
    """항목의 source.grep 행이 쓰는 정규식 전부: (위치, 정규식, safe 여부)."""
    out = []
    for check in ITEMS[iid]["checks"]:
        if check["name"] != "source.grep":
            continue
        for key in ("patterns", "usage_patterns", "review_patterns"):
            for n, e in enumerate(check["params"].get(key) or []):
                flags = re.MULTILINE | (re.IGNORECASE if e.get("flags") == "i" else 0)
                safe = e.get("safe") or []
                out.append((f"{key}[{n}]", re.compile(e["regex"], flags), False))
                out += [(f"{key}[{n}].safe[{m}]", re.compile(s, flags), True) for m, s in enumerate([safe] if isinstance(safe, str) else safe)]
    return out


def named(unit: str, size: int = 8000) -> str:
    """# 자리에 번호를 넣어 이름이 모두 다른 줄. 이름이 같으면 재선언에서 바로 멈춰 느린 자리가 드러나지 않는다."""
    return "".join(unit.replace("#", str(n)) for n in range(size // len(unit) + 1))[:size]


GAP = " " * 16000
BLANK = " " * 60
QUOTED = " + ".join(['"""a"""'] * 26)
HOSTILE = [
    # 리터럴 하나마다 두 배씩 걸리던 삼중 따옴표
    ("CODE-11", f"db.rawQuery({QUOTED} + x;"), ("CODE-11", f'db.query("t", null, {QUOTED} + x;'), ("CODE-11", f'db.delete("t", {QUOTED} + x;'),
    # 공백이 두 자리 이상에 들어갈 수 있던 호출
    ("CODE-11", "db.query(true," + " " * 1024), ("CODE-11", 'String s ="' + GAP), ("CODE-11", "[db executeStatements :" + GAP), ("CODE-11", 'db.delete("t",' + GAP),
    ("CODE-12", "Runtime.getRuntime().exec(" + GAP), ("CODE-12", "Runtime r = a; r.exec(" + GAP), ("CODE-12", "getRuntime()" + " " * 1024),
    ("CODE-12", "Runtime b = Runtime.getRuntime(); b.exec(" + GAP), ("CODE-12", "new ProcessBuilder(" + GAP), ("CODE-12", "new ProcessBuilder(a).command(" + GAP),
    ("CODE-12", "Shell.cmd(" + GAP), ("CODE-12", "Shell.SU.run(" + GAP), ("CODE-12", "new CommandCapture(a," + GAP), ("CODE-12", "fileURLWithPath:" + GAP),
    ("CODE-12", "SSZipArchive" + GAP), ("CODE-12", 'val a = Uri.parse("b")' + "\n" * 4000 + "x"), ("CODE-12", "headers.get" + GAP), ("CODE-12", "z.getNextEntry" + GAP),
    ("CODE-10", "Runtime.getRuntime()" + " " * 1024), ("CODE-10", 'x = listOf("a", "b"' + " " * 2000 + ";"), ("CODE-10", "x = listOf(" + " " * 1024 + "listOf(" + " " * 1024 + '"a"'),
    ("CODE-10", "Class.forName(" + GAP), ("CODE-10", "<script" + GAP), ("CODE-08", "Nonce:" + " " * 4000), ("CODE-08", "a1:" + " " * 4000),
    ("CODE-09", "maven {url" + GAP),
    # 같은 시작이 되풀이되는 줄
    ("CODE-11", "[db executeQuery:x" * 900), ("CODE-11", "String a) { b(c); " * 900), ("CODE-11", "a: String, " * 1400), ("CODE-11", "(NSString *)b1 filter(" * 700),
    ("CODE-12", "fileURLWithPath:" * 1000), ("CODE-12", "new File(a" * 1600), ("CODE-10", "<script " * 2000), ("CODE-08", "sessionKey: a b c d e f" * 700),
    # 매개변수마다 뒤 본문을 다시 읽는 줄: 이름이 모두 다르고 리터럴이 닫히지 않거나, 형식 문자열의 인자 사이에 공백이 길다
    ("CODE-11", named('String a#) execSQL(a+\\"')), ("CODE-11", named('a#: String, execSQL(a+\\"')), ("CODE-11", named('String a#, b c(d e f) ')),
    ("CODE-11", "(NSString *)" + BLANK * 3 + "a(b, NSPredicate(format:" + BLANK + 'stringWithFormat:@"b"' + (BLANK + ",b") * 4 + BLANK),
    ("CODE-11", ('String a,(dataString+execSQL(String.format(x,""' + " \t,b" * 6 + "\t" * 200 + ",") * 50), ("CODE-11", ".update(" + BLANK + "=a," + GAP),
    ("CODE-12", "_ =intent" + "\n" * 16000),
    ("CODE-01", "Build.VERSION.SDK_INT < Build.VERSION_CODES." + "A" * 16000), ("CODE-04", "FirebaseRemoteConfig" * 800), ("CODE-05", "sqlcipher:" * 1600), ("CODE-09", "maven {url " * 1400),
]


def quickest(action) -> float:
    """다른 작업이 끼어든 시간을 빼려고 세 번까지 재어 가장 짧은 시간을 고른다."""
    best = 9e9
    for _ in range(3):
        start = time.perf_counter()
        action()
        best = min(best, time.perf_counter() - start)
        if best < 0.05:
            break
    return best


@pytest.mark.parametrize("iid, text", HOSTILE, ids=[f"{i}-{n}" for n, (i, _) in enumerate(HOSTILE)])
def test_no_regex_needs_more_than_linear_time(iid, text):
    """16 KB 이하의 한 줄로 점검 시간을 늘릴 수 없다 (고치기 전에는 0.1초부터 끝나지 않는 것까지)."""
    for where, rx, safe in regexes(iid):
        spent = quickest(lambda: sg._spans(rx, text) if safe else sum(1 for _ in rx.finditer(text)))
        assert spent < 0.15, (iid, where, text[:60], spent)


def test_code_regexes_do_not_use_syntax_of_newer_python():
    """소유 수량자와 원자 그룹은 Python 3.11 부터 해석된다. 지원 하한은 3.10 이다."""
    for iid in CODE_ITEMS:
        for where, rx, _ in regexes(iid):
            assert "(?>" not in rx.pattern and not re.search(r"(?<!\\)[*+?}]\+(?!\?)", re.sub(r"\[(?:\\.|[^\]\\])+\]", "x", re.sub(r"\\.", "x", rx.pattern))), (iid, where)


def test_triple_quoted_statements_keep_their_verdict(tmp_path):
    """삼중 따옴표 리터럴만 넘기는 질의는 그대로 양호, 리터럴 사이에 변수를 끼운 질의는 확인필요 (예전 표기는 두 리터럴을 하나로 읽어 변수를 놓쳤다)."""
    whole = k('fun a(db: SQLiteDatabase) = db.rawQuery("""SELECT "a"\n  FROM t""" + """ WHERE b = 1""", null)')
    assert grep_item(tmp_path / "a", "CODE-11", whole).status == "pass"
    for n, code in enumerate(['db.rawQuery("""SELECT a FROM """ + table() + """ WHERE b = 1""", null)', 'db.query("t", null, """a = """ + b() + """ AND c""", null, null, null, null)']):
        r = grep_item(tmp_path / f"b{n}", "CODE-11", k(f"fun a(db: SQLiteDatabase) = {code}"))
        assert r.status == "review", (code, r.status, r.summary)


# --- SQL 결합: 확인필요와 취약의 경계 (CODE-11) ----------------------------------------------------------

UNKNOWN_KIND = [
    ("long 매개변수", db('void a(SQLiteDatabase db, long id) { db.execSQL("DELETE FROM t WHERE id = " + id); }')),
    ("int 지역 변수", db('void a(SQLiteDatabase db) { int n = 3; db.rawQuery("SELECT * FROM t LIMIT " + n, null); }')),
    ("LIMIT·OFFSET", db('void a(SQLiteDatabase db, int l, int o) { db.rawQuery("SELECT * FROM t LIMIT " + l + " OFFSET " + o, null); }')),
    ("목록 크기", db('void a(SQLiteDatabase db, List<String> l) { db.execSQL("DELETE FROM t WHERE n > " + l.size()); }')),
    ("상수 필드", db('private final String tableName = "notes";\n  void a(SQLiteDatabase db) { db.execSQL("DELETE FROM " + tableName); }')),
    ("열거형의 열 이름", db('void a(SQLiteDatabase db, Sort sort) { db.rawQuery("SELECT * FROM t ORDER BY " + sort.getColumn(), null); }')),
    ("문자열의 길이", db('void a(SQLiteDatabase db, String s) { db.execSQL("DELETE FROM t WHERE n > " + s.length()); }')),
    ("입력값의 길이", db('void a(SQLiteDatabase db, EditText e) { int n = e.getText().length(); db.execSQL("DELETE FROM t WHERE n = " + n); }')),
    ("입력값의 정수 변환", db('void a(SQLiteDatabase db, EditText e) { db.execSQL("DELETE FROM t WHERE n = " + Integer.parseInt(e.getText().toString())); }')),
    ("숫자인지 검사한 문자열", db('void a(SQLiteDatabase db, String s) { if (!TextUtils.isDigitsOnly(s)) return; db.execSQL("DELETE FROM t WHERE n = " + s); }')),
    ("허용 목록과 대조한 문자열", db('void a(SQLiteDatabase db, String s) { if (!COLUMNS.contains(s)) return; db.rawQuery("SELECT * FROM t ORDER BY " + s, null); }')),
    ("Kotlin 허용 목록", k('fun a(db: SQLiteDatabase, s: String) { require(s in COLUMNS); db.rawQuery("SELECT * FROM t ORDER BY $s", null) }')),
    ("상수 목록의 반복", db('void a(SQLiteDatabase db) { for (String table : TABLES) { db.execSQL("DELETE FROM " + table); } }')),
    ("상수로 다시 대입", db('void a(SQLiteDatabase db, String s) { s = "7"; db.execSQL("DELETE FROM t WHERE n = " + s); }')),
    ("다른 메서드의 같은 이름", db('void a(String id) { log(id); }\n  void b(SQLiteDatabase db, long id) { db.execSQL("DELETE FROM t WHERE id = " + id); }')),
    ("다른 메서드의 필드", db('Cursor a(String name) { return x(name); }\n  Cursor b() { return db.rawQuery("SELECT * FROM " + name, null); }')),
    ("따옴표를 겹쳐 쓴 값", db("void a(SQLiteDatabase db, String s) { db.execSQL(\"DELETE FROM t WHERE n = '\" + s.replace(\"'\", \"''\") + \"'\"); }")),
    ("닫힌 따옴표 뒤의 숫자", db("void a(SQLiteDatabase db, long id) { db.rawQuery(\"SELECT group_concat(n, ', ') FROM t WHERE id = \" + id, null); }")),
    ("String.format 의 숫자", db('void a(SQLiteDatabase db, long id) { db.execSQL(String.format("DELETE FROM t WHERE id = %s", id)); }')),
    ("Kotlin Long 템플릿", k('fun a(db: SQLiteDatabase, id: Long) { db.execSQL("DELETE FROM t WHERE id = $id") }')),
    ("Kotlin 크기 템플릿", k('fun a(db: SQLiteDatabase, l: List<String>) { db.execSQL("DELETE FROM t WHERE n > ${l.size}") }')),
    ("Kotlin 다른 함수의 같은 이름", k('fun a(id: String) = log(id)\nfun b(id: Int) = db.rawQuery("SELECT * FROM t WHERE id = $id", null)')),
    ("Swift Int", swift('func a(id: Int) { db.executeQuery("SELECT * FROM t WHERE id = \\(id)", values: nil) }')),
    ("Swift 술어의 Int", swift('func a(id: Int) { let p = NSPredicate(format: "id == \\(id)") }')),
    ("Objective-C 정수", objc('- (void)a:(NSInteger)i { [db executeQuery:[NSString stringWithFormat:@"SELECT * FROM t WHERE id = %ld", (long)i]]; }')),
]


@pytest.mark.parametrize("label, files", UNKNOWN_KIND, ids=[c[0] for c in UNKNOWN_KIND])
def test_joined_value_of_unknown_kind_is_not_an_injection_yet(tmp_path, label, files):
    """숫자·크기·상수 필드일 수 있는 결합은 취약이 아니라 확인필요이고, 해당 줄이 증적에 남는다."""
    r = verdict(tmp_path, "CODE-11", files)
    assert r.status == "review" and (r.data.get("review_hits") or r.data.get("usage_hits")), (label, r.status, r.summary)
    assert any("Box." in e or "Store." in e for e in r.evidence), r.evidence


TEXT_VALUES = [
    ("열린 따옴표", db("void a(SQLiteDatabase db, String s) { db.rawQuery(\"SELECT * FROM t WHERE n = '\" + s + \"'\", null); }")),
    ("LIKE 의 열린 따옴표", db("void a(SQLiteDatabase db, String s) { db.rawQuery(\"SELECT * FROM t WHERE n LIKE '%\" + s + \"%'\", null); }")),
    ("둘째 따옴표 값", db("void a(SQLiteDatabase db, String s) { db.rawQuery(\"SELECT * FROM t WHERE k = '\" + K + \"' AND n = '\" + s + \"'\", null); }")),
    ("String 매개변수", db('void a(SQLiteDatabase db, String s) { db.rawQuery("SELECT * FROM t WHERE id = " + s, null); }')),
    ("닫힌 따옴표 뒤의 String", db("void a(SQLiteDatabase db, String s) { db.rawQuery(\"SELECT * FROM t WHERE k = 'x' AND id = \" + s, null); }")),
    ("여러 줄 메서드의 String 정렬", db('Cursor a(SQLiteDatabase db, final String order, int n) {\n    log("x", n);\n    return db.rawQuery("SELECT * FROM t ORDER BY " + order + " LIMIT 5", null);\n  }')),
    ("jadx 결과의 str", db('public final Cursor a(String str, long j) {\n        SQLiteDatabase readableDatabase = getReadableDatabase();\n'
                         '        return readableDatabase.rawQuery("SELECT * FROM t WHERE _id = " + str, null);\n  }')),
    ("String.format 의 String", db('void a(SQLiteDatabase db, String s) { db.execSQL(String.format("DELETE FROM t WHERE id = %s", s)); }')),
    ("String.format 의 따옴표", db("void a(SQLiteDatabase db, String s) { db.execSQL(String.format(\"DELETE FROM t WHERE n = '%s'\", s)); }")),
    ("화면 입력", db('void a(SQLiteDatabase db, EditText e) { db.execSQL("DELETE FROM t WHERE id = " + e.getText().toString()); }')),
    ("인텐트 값을 담은 변수", db('void a(SQLiteDatabase db) { String id = getIntent().getStringExtra("id"); db.execSQL("DELETE FROM t WHERE id = " + id); }')),
    ("Room", db('void a(String s) { q(new SimpleSQLiteQuery("SELECT * FROM t WHERE id = " + s)); }')),
    ("Kotlin 따옴표 템플릿", k("fun a(db: SQLiteDatabase, s: String) { db.rawQuery(\"SELECT * FROM t WHERE n = '$s'\", null) }")),
    ("Kotlin String 템플릿", k('fun a(db: SQLiteDatabase, s: String?) { db.rawQuery("SELECT * FROM t WHERE id = ${s}", null) }')),
    ("Kotlin 인텐트 변수", k('fun a(db: SQLiteDatabase) { val s = intent.getStringExtra("x"); db.rawQuery("SELECT * FROM t WHERE id = $s", null) }')),
    ("Swift 따옴표", swift("func a(s: Any) { db.executeQuery(\"SELECT * FROM t WHERE n = '\\(s)'\", values: nil) }")),
    ("Swift String", swift('func a(s: String) { db.executeQuery("SELECT * FROM t WHERE id = \\(s)", values: nil) }')),
    ("Swift 술어", swift("func a(s: String) { let p = NSPredicate(format: \"name == '\\(s)'\") }")),
    ("Objective-C NSString", objc('- (void)a:(NSString *)s { [db executeQuery:[NSString stringWithFormat:@"SELECT * FROM t WHERE id = %@", s]]; }')),
    ("GreenDAO 의 열린 따옴표", db("void a(NoteDao dao, String s) { dao.queryRaw(\"WHERE T.NAME = '\" + s + \"'\"); }")),
]


@pytest.mark.parametrize("label, files", TEXT_VALUES, ids=[c[0] for c in TEXT_VALUES])
def test_joined_text_stays_a_weakness_and_is_counted_once(tmp_path, label, files):
    """문자열임이 보이는 결합은 그대로 취약 1건이고, 같은 호출을 확인필요 줄로 다시 적지 않는다."""
    r = verdict(tmp_path, "CODE-11", files)
    assert r.status == "fail" and sum(r.data["counts"].values()) == 1 and "review_hits" not in r.data, (label, r.status, r.summary, r.evidence)


BOUND = [
    ("배열 인자의 결합", swift('func a(q: String) { db.executeQuery("SELECT * FROM t WHERE n LIKE ?", values: ["%" + q + "%"]) }')),
    ("배열 인자의 보간", swift('func a(q: String) { db.executeQuery("SELECT * FROM t WHERE n LIKE ?", values: ["%\\(q)%"]) }')),
    ("withArgumentsIn", swift('func a(q: String) { db.executeUpdate("DELETE FROM t WHERE n = ?", withArgumentsIn: ["\\(q)"]) }')),
    ("술어의 인자", swift('func a(q: String) { let p = NSPredicate(format: "title LIKE %@", "*" + q + "*") }')),
    ("Realm 필터의 인자", swift('func a(q: String) { let r = realm.objects(Note.self).filter("title == %@", "\\(q)") }')),
    ("Swift 배열의 filter", swift('func a(p: String, q: String) { let r = items.filter({ $0.title == p + q }) }')),
    ("Objective-C 가변 인자", objc('- (void)a:(NSString *)q { [db executeQuery:@"SELECT * FROM t WHERE n LIKE ?", [NSString stringWithFormat:@"%%%@%%", q]]; }')),
    ("Objective-C 술어의 인자", objc('- (void)a:(NSString *)q { p = [NSPredicate predicateWithFormat:@"title LIKE %@", [NSString stringWithFormat:@"*%@*", q]]; }')),
]


@pytest.mark.parametrize("label, files", BOUND, ids=[c[0] for c in BOUND])
def test_text_joined_into_a_bound_argument_is_not_an_injection(tmp_path, label, files):
    """문장이 리터럴이고 바인딩 인자만 결합한 iOS 호출은 취약으로 세지 않는다. 결합한 자리가 문장인지 인자인지로 가른다."""
    r = verdict(tmp_path, "CODE-11", files)
    assert r.status == "pass" and not r.data.get("review_hits"), (label, r.status, r.summary, r.evidence)


STATEMENT_VALUES = [
    ("따옴표 값과 바인딩 인자", swift("func a(q: String, x: String) { db.executeQuery(\"SELECT * FROM t WHERE n = '\\(q)' AND k LIKE ?\", values: [\"%\" + x + \"%\"]) }")),
    ("보간한 문장과 바인딩 인자", swift('func a(q: String, x: String) { db.executeQuery("SELECT * FROM t WHERE n = \\(q) AND k = ?", values: [x]) }')),
    ("Realm 필터 문장", swift('func a(q: String) { let r = realm.objects(Note.self).filter("title == \\(q)") }')),
    ("술어 문장의 결합", swift('func a(q: String) { let p = NSPredicate(format: "title == " + q) }')),
    ("Objective-C 술어 문장", objc('- (void)a:(NSString *)q { p = [NSPredicate predicateWithFormat:[NSString stringWithFormat:@"title == %@", q]]; }')),
    ("소문자로 바꾼 값", swift('func a(q: String) { db.executeQuery("SELECT * FROM t WHERE n = \\(q.lowercased())", values: nil) }')),
    ("따옴표 안의 정수와 문자열", objc("- (void)a:(NSString *)q n:(int)n { [db executeQuery:[NSString stringWithFormat:@\"SELECT * FROM t WHERE k = '%ld' AND n = %@\", (long)n, q]]; }")),
    ("필드에 먼저 대입", db('void a(SQLiteDatabase db, String str) { this.last = str; this.str = str; db.execSQL("DELETE FROM t WHERE id = " + str); }')),
    ("필드에 먼저 대입 Kotlin", k('fun a(db: SQLiteDatabase, q: String) { this.q = q; db.execSQL("DELETE FROM t WHERE id = $q") }')),
    ("이름을 붙인 인자", k('fun a(db: SQLiteDatabase, q: String) { track(q = q); track(n = 1, q = q); db.execSQL("DELETE FROM t WHERE id = $q") }')),
    ("기본값이 있는 매개변수", k('fun a(db: SQLiteDatabase, order: String = "id") { db.rawQuery("SELECT * FROM t ORDER BY $order", null) }')),
    ("공백을 뺀 값", db('void a(SQLiteDatabase db, String str) { str = str.trim(); db.execSQL("DELETE FROM t WHERE id = " + str); }')),
    ("String.format 의 둘째 값", db('void a(SQLiteDatabase db, int i, String str) { db.execSQL(String.format(Locale.US, "DELETE FROM t WHERE k = %s AND id = %s", Integer.valueOf(i), str)); }')),
    ("String.format 의 배열", db('void a(SQLiteDatabase db, int i, String str) { db.execSQL(String.format("DELETE FROM t WHERE k = %d AND id = %s", new Object[]{Integer.valueOf(i), str})); }')),
    ("String.format 의 인텐트 값", db('void a(SQLiteDatabase db) { db.execSQL(String.format("DELETE FROM t WHERE id = %s", getIntent().getStringExtra("id"))); }')),
    ("반복문 뒤의 질의", db('void a(SQLiteDatabase db, String str) { for (int i = 0; i < 3; i++) { log(i); } db.execSQL("DELETE FROM t WHERE id = " + str); }')),
    ("숫자 뒤에 놓인 문자열", db('void a(SQLiteDatabase db, int i, String str) { db.execSQL("DELETE FROM t WHERE a = " + i + " AND b = " + i + " AND c = " + i + " AND d = " + i + " AND e = " + i + " AND f = " + i + " AND id = " + str); }')),
]


@pytest.mark.parametrize("label, files", STATEMENT_VALUES, ids=[c[0] for c in STATEMENT_VALUES])
def test_text_joined_into_the_statement_stays_a_weakness(tmp_path, label, files):
    """문장 자체에 문자열을 넣은 호출은 앞에 대입·반복·숫자 결합·바인딩 인자가 있어도 취약이다."""
    r = verdict(tmp_path, "CODE-11", files)
    assert r.status == "fail", (label, r.status, r.summary, r.evidence)


def test_number_with_the_name_of_an_earlier_text_is_not_a_weakness(tmp_path):
    """앞 메서드의 NSString 매개변수와 이름이 같은 정수를 넣은 Objective-C 문장은 확인필요이다."""
    r = verdict(tmp_path, "CODE-11", objc('- (void)a:(NSString *)i { [self log:i]; }\n- (void)b:(NSInteger)i {\n  [db executeQuery:[NSString stringWithFormat:@"SELECT * FROM t WHERE id = %ld", i]];\n}'))
    assert r.status == "review", (r.status, r.summary, r.evidence)


def test_every_unsafe_call_of_a_method_has_its_own_line(tmp_path):
    """매개변수에서 시작하는 일치는 첫 호출만 가리킨다. 둘째 호출과, 선언에서 멀리 떨어진 호출의 줄도 증적에 남는다."""
    body = "".join(f"    log({n});\n" for n in range(40))
    r = verdict(tmp_path, "CODE-11", db('void a(SQLiteDatabase db, String str, String str2) {\n' + body + '    db.execSQL("DELETE FROM t WHERE a = " + str);\n    db.execSQL("DELETE FROM u WHERE b = " + str2);\n  }'))
    assert r.status == "fail" and all(any(f"FROM {name} WHERE" in e for e in r.evidence) for name in "tu"), (r.status, r.evidence)


def test_joined_statement_in_library_code_is_still_reported(tmp_path):
    """앱 코드가 아닌 라이브러리의 결합도 예전처럼 보고한다. 형식이 보이지 않으면 취약이 아니라 확인필요이다."""
    code = 'package com.airbnb.store;\nclass A { void a(SQLiteDatabase db, long id) { db.execSQL("DELETE FROM t WHERE id = " + id); } }\n'
    r = grep_item(tmp_path, "CODE-11", {"sources/com/airbnb/store/A.java": code})
    assert r.status == "review" and any("store/A.java:2" in e for e in r.evidence), (r.status, r.summary)


# --- 미발견이 양호의 근거가 되지 않는 호출 ------------------------------------------------------------------

def page(body: str) -> dict[str, str]:
    return {"resources/assets/www/index.html": f"<html><head>{body}</head></html>\n"}


def script(code: str) -> dict[str, str]:
    return {"resources/assets/www/js/db.js": code + "\n"}


UNSEEN = [
    ("CODE-11", "GreenDAO 변수", db("void a(NoteDao dao, String where) { dao.queryRawCreate(where, null); }")),
    ("CODE-11", "GreenDAO 메서드", db("void a(NoteDao dao, String s) { dao.queryRaw(build(s)); }")),
    ("CODE-11", "ORMLite", db("void a(Dao<Note, Integer> dao, String sql) { dao.executeRaw(sql); }")),
    ("CODE-11", "ORMLite 수정", db("void a(Dao<Note, Integer> dao, String sql) { dao.updateRaw(sql); }")),
    ("CODE-11", "Web SQL 결합", script("tx.executeSql('SELECT * FROM t WHERE id = ' + id, []);")),
    ("CODE-11", "Web SQL 템플릿", script("tx.executeSql(`SELECT * FROM t WHERE id = ${id}`, []);")),
    ("CODE-12", "SnakeYAML", db("Object a(String s) { return new Yaml().load(s); }")),
    ("CODE-12", "SnakeYAML 변수", db("Object a(String s) { Yaml y = new Yaml(); return y.load(s); }")),
    ("CODE-12", "SnakeYAML Kotlin", k("fun a(s: String) = Yaml().load<Any>(s)")),
    ("CODE-12", "Bundle.getSerializable", db('Object a(Bundle b) { return b.getSerializable("x"); }')),
    ("CODE-12", "FST", db("FSTConfiguration conf;\n  Object a(byte[] b) { return conf.asObject(b); }")),
    ("CODE-12", "푸시 데이터", db('public void onMessageReceived(RemoteMessage m) { open(m.getData().get("url")); }')),
    ("CODE-12", "푸시 데이터 변수", db('public void onMessageReceived(RemoteMessage m) { Map<String, String> d = m.getData(); open(d.get("path")); }')),
    ("CODE-12", "푸시 데이터 Kotlin", k('class S : FirebaseMessagingService() {\n  override fun onMessageReceived(m: RemoteMessage) { open(m.data["path"]) }\n}')),
    ("CODE-12", "응답 헤더의 파일 이름", db('String a(HttpURLConnection c) { return c.getHeaderField("Content-Disposition"); }')),
    ("CODE-12", "응답 헤더 Kotlin", k('fun a(r: Response) = r.headers["content-disposition"]')),
    ("CODE-12", "filename= 해석", db('String a(String h) { return h.substring(h.indexOf("filename=") + 9); }')),
    ("CODE-12", "_display_name", db('String a(Cursor c) { return c.getString(c.getColumnIndex("_display_name")); }')),
    ("CODE-12", "OpenableColumns", k("fun a(c: Cursor) = c.getString(c.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME))")),
    ("CODE-12", "TAR 해제", db("void a(TarArchiveInputStream t) { ArchiveEntry e = t.getNextTarEntry(); write(e.getName()); }")),
    ("CODE-12", "매개변수로 받은 ZipFile", db("void a(ZipFile z) { Enumeration<? extends ZipEntry> e = z.entries(); }")),
    ("CODE-12", "매개변수로 받은 ZipInputStream", k("fun a(z: ZipInputStream) { val e = z.nextEntry; write(e) }")),
    ("CODE-10", "Class.forName 변수", db("Object a(String n) { return Class.forName(n).newInstance(); }")),
    ("CODE-10", "Class.forName 결합", db('Object a(String n) { return Class.forName("com.example.fake." + n); }')),
    ("CODE-10", "Class.forName 템플릿", k('fun a(n: String) = Class.forName("com.example.fake.$n")')),
    ("CODE-10", "원격 스크립트", page('<script src="https://cdn.example.invalid/a.js"></script>')),
    ("CODE-10", "프로토콜 생략", page("<script type='text/javascript' src='//cdn.example.invalid/a.js'></script>")),
    ("CODE-10", "localhost 로 시작하는 도메인", page('<script src="http://localhost.example.invalid/a.js"></script>')),
    ("CODE-10", "사용자 정보 자리의 localhost", page('<script src="https://localhost:80@cdn.example.invalid/a.js"></script>')),
]


@pytest.mark.parametrize("iid, label, files", UNSEEN, ids=[f"{c[0]} {c[1]}" for c in UNSEEN])
def test_decisive_call_is_not_passed_over(tmp_path, iid, label, files):
    r = verdict(tmp_path, iid, files)
    assert r.status == "review" and (r.data.get("usage_hits") or r.data.get("review_hits")), (label, r.status, r.summary)


HARMLESS = [
    ("CODE-11", "바인딩 인자", db('void a(SQLiteDatabase db, String s) { db.rawQuery("SELECT * FROM t WHERE n LIKE ?", new String[]{"%" + s + "%"}); }')),
    ("CODE-11", "PRAGMA 버전", db('void a(SQLiteDatabase db, int v) { db.execSQL("PRAGMA user_version = " + v); }')),
    ("CODE-11", "ORMLite 리터럴", db('void a(Dao<Note, Integer> dao) { dao.executeRaw("DELETE FROM note WHERE done = 1"); }')),
    ("CODE-11", "Web SQL 바인딩", script("tx.executeSql('SELECT * FROM t WHERE id = ?', [id]);")),
    ("CODE-12", "SafeConstructor", db("Object a(String s) { return new Yaml(new SafeConstructor(new LoaderOptions())).load(s); }")),
    ("CODE-12", "YAML 쓰기", db("String a(Object s) { return new Yaml().dump(s); }")),
    ("CODE-12", "저장한 화면 상태", k('fun a(savedInstanceState: Bundle?) { x = savedInstanceState?.getSerializable("x") }')),
    ("CODE-12", "FST 쓰기", db("FSTConfiguration conf;\n  byte[] a(Object b) { return conf.asByteArray(b); }")),
    ("CODE-12", "알림 문구만 쓰는 푸시", db("public void onMessageReceived(RemoteMessage m) { show(m.getNotification().getBody()); }")),
    ("CODE-12", "요청 헤더", db('void a(Request.Builder b) { b.addHeader("Content-Disposition", "form-data; name=x"); }')),
    ("CODE-12", "파일 이름 저장", db('void a(ContentValues v) { v.put("_display_name", "a.pdf"); }')),
    ("CODE-12", "연락처 이름", db('String a(Cursor c) { return c.getString(c.getColumnIndex("display_name")); }')),
    ("CODE-12", "열거형 entries", k("fun a() = Color.entries.size")),
    ("CODE-10", "Class.forName 리터럴", db('Object a() { return Class.forName("android.os.SystemProperties"); }')),
    ("CODE-10", "Class.forName 상수", db("Object a() { return Class.forName(Names.HELPER); }")),
    ("CODE-10", "기기 안의 서버", page('<script src="http://localhost:8080/a.js"></script>')),
    ("CODE-10", "패키지 안의 스크립트", page('<script src="js/a.js"></script>')),
    ("CODE-10", "integrity 가 있는 스크립트", page('<script src="https://cdn.example.invalid/a.js" integrity="sha384-AAAA"></script>')),
    ("CODE-10", "링크", page('<a href="https://www.example.invalid/">x</a><script>var a = 1;</script>')),
]


@pytest.mark.parametrize("iid, label, files", HARMLESS, ids=[f"{c[0]} {c[1]}" for c in HARMLESS])
def test_harmless_neighbours_keep_their_pass(tmp_path, iid, label, files):
    r = verdict(tmp_path, iid, files)
    assert is_proven(r), (label, r.status, r.summary, r.evidence)


# --- ZIP 엔트리의 압축 방식 -----------------------------------------------------------------------------

def packed(path: Path, method: int, entries: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data, compress_type=method if name != "AndroidManifest.xml" else zipfile.ZIP_STORED)
    return path


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["bzip2", "lzma"])
def test_asset_in_an_unbounded_compression_is_not_unpacked(tmp_path, method):
    """네 바이트만 읽어도 압축 블록 전체가 풀리는 방식의 에셋은 열지 않고 확인하지 못한 에셋으로 센다."""
    path = packed(tmp_path / "a.apk", method, {"AndroidManifest.xml": b"\x03\x00", "assets/x.bin": b"\0" * (32 << 20), "lib/arm64-v8a/libpay.so": b"\0"})
    notes: list[str] = []
    seen: list = []
    assert peak_of(lambda: seen.extend(native_libs._apk_libraries(path, native_libs._Budget(), notes))) < 4 << 20
    assert [lib.name for lib in seen] == ["libpay.so"] and any("확인하지 못한 에셋 1개" in n for n in notes), notes


def test_unexamined_asset_is_not_reported_as_absence(tmp_path, monkeypatch):
    """확인하지 못한 에셋이 있으면 라이브러리가 없다고 적지 않는다. 모두 확인한 APK 는 그대로 보조 근거이다."""
    assets = {f"assets/{n}.txt": b"text" for n in range(4)}
    assert is_support(native(tmp_path / "a", assets))
    monkeypatch.setattr(native_libs, "MAX_MAGIC_ENTRIES", 3)
    r = native(tmp_path / "b", assets)
    assert r.status == "review" and "확인하지 못한 에셋 1개" in r.summary


def test_deflated_asset_library_is_still_found(tmp_path):
    path = packed(tmp_path / "a.apk", zipfile.ZIP_DEFLATED, {"AndroidManifest.xml": b"\x03\x00", "assets/x.bin": elf()})
    assert [lib.name for lib in native_libs._apk_libraries(path, native_libs._Budget(), [])] == ["x.bin"]
    assert Path(apk(tmp_path / "b.apk")).is_file()


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["bzip2", "lzma"])
def test_ipa_in_an_unbounded_compression_is_refused_before_unpacking(tmp_path, method):
    """총량 한도가 듣지 않는 압축 방식의 IPA 는 풀지 않고 오류로 끝낸다. 일부만 풀어 미발견을 양호로 만들지도 않는다."""
    path = packed(tmp_path / "a.ipa", method, {"Payload/A.app/Info.plist": b"<plist/>", "Payload/A.app/x.bin": b"\0" * (32 << 20)})

    def extract() -> None:
        with zipfile.ZipFile(path) as zf, pytest.raises(ios_static.BundleError, match="압축 방식"):
            ios_static._safe_extract(zf, tmp_path / "out")

    assert peak_of(extract) < 4 << 20 and not (tmp_path / "out").exists()
    r = run("ios.plist_ats", Target(platform="ios", package=PKG, ipa=str(path), evidence_dir=str(tmp_path / "evidence")))
    assert r.status == "error" and "압축 방식" in r.summary


def test_ordinary_ipa_is_still_extracted(tmp_path):
    with zipfile.ZipFile(make_ipa(tmp_path)) as zf:
        assert ios_static._safe_extract(zf, tmp_path / "out") == sum(not i.is_dir() for i in zf.infolist())
