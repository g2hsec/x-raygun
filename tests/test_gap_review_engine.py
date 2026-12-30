"""source.grep 엔진 재검토 회귀: 딸린 확장자, 선언을 걸친 여러 줄 일치, 배포되지 않는 일치(주석·시험 소스), 제외 증적의 줄, 큰 파일의 검색 시간.

- 패턴 원소의 exts 는 행의 exts 와 같이 딸린 확장자(.js 의 .bundle·.mjs, .m 의 .mm)를 포함한다.
- 취약 패턴이 주석 처리된 코드나 시험 소스에만 있으면 확인필요이고 그 줄을 증적에 남긴다. 양호로 만들지 않는다.
- 디컴파일러가 명령을 주석으로 남긴 파일과, 주석이 앱에 그대로 들어가는 파일(에셋·HTML·설정)의 주석은 그대로 취약이다.
키·토큰 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import random
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from scripts import validate_checklist as vc
from tests.test_api_families import app, grep_item, j
from tests.test_unproven_static import APP, PKG, android, is_proven, run, write_tree
from xraygun.checks import code_scope
from xraygun.checks import source_grep as sg

WEAK = {"patterns": [{"regex": r"weakCall\(", "desc": "약한 호출"}], "fail_summary": "약한 호출 발견 → 영향 확인", "pass_summary": "약한 호출 없음 → 위험 낮음"}
GUARD = {"patterns": [{"regex": r"guardCall\(", "desc": "보호 호출"}], "mode": "match_is_pass", "pass_summary": "보호 호출 발견", "absent_summary": "보호 호출 없음 → 미보호 가능성"}
BOX = f"{APP}/Box.java"


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def grep(tmp_path: Path, files: dict[str, str], **params):
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files))), params)


def scan(content: str, patterns: list, *, combined: bool) -> dict[int, str]:
    """합친 정규식으로 고른 결과 또는 줄마다 검사한 결과 (줄 번호 → 증적 줄)."""
    lines, joined, _ = sg._Rules(patterns).select("a.java")
    assert joined is not None
    seen: dict[int, str] = {}
    sg._scan_content(content, "a.java", lines, joined if combined else None, [], {}, 0, seen)
    return seen


# --- 패턴 원소의 exts: 딸린 확장자 ---------------------------------------------------------------

@pytest.mark.parametrize("rel", ["resources/assets/index.android.bundle", "src/log.mjs", "src/log.cjs", "src/log.jsx", "src/log.js"])
def test_js_pattern_elements_read_bundles_and_module_files(tmp_path, rel):
    """.js 를 적은 원소가 배포본의 JS 번들과 .mjs 를 건너뛰어 API 키 로그를 놓치던 경우."""
    result = grep_item(tmp_path, "STORAGE-07", {rel: "function f(e){console.log(`k ${e.apiKey}`)}\n"})
    assert result.status == "fail" and rel in result.evidence[0], result.summary


def test_companion_suffixes_apply_to_every_pattern_list(tmp_path):
    rules = sg._Rules([{"regex": "a", "exts": [".m"]}, {"regex": "b", "exts": [".ts"]}, {"regex": "c", "exts": [".kt"]}])
    assert [d for _, d in rules.select("x/A.mm")[0]] == ["a"] and [d for _, d in rules.select("x/a.tsx")[0]] == ["b"]
    assert rules.select("x/A.java") == ([], None, [])
    ask = {"review_patterns": [{"regex": r"openField\(", "desc": "열린 필드", "exts": [".js"]}], "review_summary": "열린 필드 존재 → 확인"}
    found = grep(tmp_path, {"resources/assets/index.android.bundle": "openField(pin)"}, **WEAK, **ask, script_patterns=True)
    assert found.status == "review" and found.data["review_hits"] == 1


# --- 여러 줄 일치와 import 문 ---------------------------------------------------------------------

def test_a_multiline_match_that_starts_in_an_import_is_kept(tmp_path):
    """import 문을 비운 본문과 import 문만 남긴 본문 어느 쪽에도 없는 일치가 사라져 양호가 되던 경우."""
    params = {**WEAK, "patterns": [{"regex": r"import a\.b\.WeakApi;(?s:.{0,200}?)WeakApi \w+;", "desc": "약한 API", "multiline": True}]}
    result = grep(tmp_path, {BOX: f"package {PKG};\nimport a.b.WeakApi;\npublic class Box {{\n  WeakApi api;\n}}\n"}, **params)
    assert result.status == "fail" and result.data["counts"] == {"약한 API": 1} and "Box.java:2:" in result.evidence[0]


# --- 취약 패턴이 주석에만 있는 경우 -----------------------------------------------------------------

COMMENTED = [
    (BOX, f"package {PKG};\nclass Box {{\n  // weakCall(token);\n}}\n", 3),
    (BOX, f"package {PKG};\nclass Box {{\n  int a = 1; // 이전 구현: weakCall(token)\n}}\n", 3),
    (BOX, f"package {PKG};\nclass Box {{\n  /*\n   * weakCall(token);\n   */\n  int a;\n}}\n", 4),
    (BOX, f"package {PKG};\nclass Box {{\n  /* renamed from: weakCall(, reason: not valid java name */\n  void m1a() {{ }}\n}}\n", 3),
    (f"{APP}/Box.kt", f"package {PKG}\nclass Box {{\n  val u = \"https://a.example/\" // weakCall(token)\n}}\n", 3),
    ("resources/res/layout/a.xml", "<View>\n  <!-- <Old a=\"weakCall(1)\"/> -->\n</View>\n", 2),
    (f"smali/{APP[8:]}/Box.smali", ".class public LBox;\n# weakCall(token)\n", 2),
    ("app/build.gradle.kts", "android {\n    // weakCall(21)\n}\n", 2),
    ("src/Login.tsx", "export const a = 1;\n  // weakCall(token);\n", 2),
]


@pytest.mark.parametrize("rel, code, line", COMMENTED)
def test_commented_out_code_alone_is_review_and_names_the_line(tmp_path, rel, code, line):
    result = grep(tmp_path, {rel: code}, **WEAK, exts=[*sg.DEFAULT_EXTS, ".kts"], script_patterns=True)
    assert result.status == "review" and "주석에만 있는 일치 1건" in result.summary, result.summary
    assert result.data["aside_hits"] == 1 and result.data["counts"] == {}
    assert any(e.startswith("취약 근거에서 제외 (주석 1건): [약한 호출] ") and f"{rel}:{line}: " in e and "weakCall(" in e for e in result.evidence), result.evidence


@pytest.mark.parametrize("rel, code", [
    ("resources/assets/www/app.js", "// weakCall(token);\nvar a = 1;\n"),
    ("resources/assets/help.html", "<html><!-- weakCall(token) --></html>\n"),
    ("resources/res/raw/config.xml", "<c><!-- weakCall(token) --></c>\n"),
    ("resources/service.properties", "# weakCall(token)\n"),
    (BOX, f"package {PKG};\nclass Box {{ String u = \"https://a.example/?q=weakCall(1)\"; }}\n"),
    ("src/a.js", "const a = \"/*\"; weakCall(token);\nconst r = /[/*]/; weakCall(b); // weakCall(c)\n"),
])
def test_comments_that_ship_with_the_app_and_strings_stay_findings(tmp_path, rel, code):
    """에셋·HTML·설정 파일의 주석은 APK 에 그대로 들어가므로 값의 노출을 보는 행(shipped_comments)에서는 근거이다. 문자열과 JS 정규식
    리터럴 안의 표식은 주석의 시작이 아니다."""
    result = grep(tmp_path, {rel: code}, **WEAK, script_patterns=True, shipped_comments=True)
    assert result.status == "fail" and "aside_hits" not in result.data, result.summary


@pytest.mark.parametrize("rel, code", [("resources/assets/www/app.js", "// weakCall(token);\nvar a = 1;\n"), ("resources/res/raw/config.xml", "<c><!-- weakCall(token) --></c>\n")])
def test_commented_calls_in_assets_are_not_behaviour(tmp_path, rel, code):
    """동작을 보는 행에서는 에셋의 주석도 실행되지 않는 코드이다. 취약으로 세지 않고 그 줄을 남겨 확인필요로 둔다."""
    result = grep(tmp_path, {rel: code}, **WEAK, script_patterns=True)
    assert result.status == "review" and result.data["aside_hits"] == 1 and any(rel in e for e in result.evidence), result.summary


DUMPS = ["JADX WARN: Code restructure failed: missing block: B:5:0x000a, code lost:", "JADX WARNING: Code restructure failed: missing block: B:5:0x000a, code lost:",
         "Code decompiled incorrectly, please refer to instructions dump.", "JADX ERROR: JadxRuntimeException in pass: RegionMakerVisitor",
         "Method not decompiled: com.example.fake.Box.a():void", "$FF: Couldn't be decompiled"]


@pytest.mark.parametrize("mark", DUMPS)
def test_instructions_that_a_decompiler_left_in_comments_still_count(tmp_path, mark):
    """본문을 복원하지 못한 메서드의 명령은 주석이 유일한 흔적이다. 취약 패턴과 관련 호출 모두 주석까지 찾는다."""
    code = {BOX: f"package {PKG};\nclass Box {{\n  /* {mark}\n\n      r0 = weakCall(r1);\n   */\n  void a() {{ }}\n}}\n"}
    result = grep(tmp_path, code, **WEAK)
    assert result.status == "fail" and "Box.java:5:" in result.evidence[0], result.summary
    asked = grep(tmp_path / "u", code, **{**WEAK, "patterns": ["nothingHere"]}, usage_patterns=[{"regex": r"weakCall\(\w", "desc": "관련 호출"}])
    assert asked.status == "review" and asked.data["usage_hits"] == 1, asked.summary


def test_a_real_call_next_to_a_comment_is_counted_alone(tmp_path):
    result = grep(tmp_path, j("  // weakCall(a);\n  void a() { weakCall(b); }\n  /* weakCall(c); */"), **WEAK)
    assert result.status == "fail" and result.data["counts"] == {"약한 호출": 1} and result.data["aside_hits"] == 2
    assert "weakCall(b)" in result.evidence[0] and "취약 근거에서 제외 (주석 2건): [약한 호출]" in result.evidence[1] and "weakCall(a)" in result.evidence[1]


def test_a_commented_match_does_not_reach_an_absence_verdict(tmp_path):
    """미발견을 취약으로 두는 행에서도 주석뿐이면 확인필요. 확인필요 모드는 주석의 일치도 그대로 센다."""
    commented = j("  // weakCall(a);")
    assert grep(tmp_path, commented, **WEAK, absent_status="fail").status == "review"
    review = grep(tmp_path / "r", commented, **WEAK, mode="match_is_review")
    assert review.status == "review" and review.data["counts"] == {"약한 호출": 1}


@pytest.mark.parametrize("iid, body", [
    ("STORAGE-07", '  void a(String authToken) {\n    // Log.d("Auth", "token=" + authToken);\n    Log.d("Auth", "refreshed");\n  }'),
    ("CRYPTO-01", '  /* 이전 구현\n     Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");\n   */\n  void a() { }'),
])
def test_checklist_rows_do_not_call_commented_code_a_weakness(tmp_path, iid, body):
    result = grep_item(tmp_path, iid, j(body))
    assert result.status == "review" and "주석에만 있는 일치 1건" in result.summary, result.summary
    live = re.sub(r"//|/\*[^\n]*\n|\*/", "", body)
    assert grep_item(tmp_path / "live", iid, j(live if iid == "STORAGE-07" else f"  void b() throws Exception {{\n{live}  }}")).status == "fail"


def test_test_sources_alone_are_review(tmp_path):
    """시험 소스는 배포되지 않는다. 시험용 비밀번호만으로 취약이 되지 않고, 앱 코드의 같은 값은 취약이다."""
    code = 'package a\n\nclass LoginTest {\n    val password = "Vx9mKq27"\n}\n'
    result = grep_item(tmp_path, "STORAGE-06", {"app/src/test/java/com/example/fake/LoginTest.kt": code})
    assert result.status == "review" and "시험 소스에만 있는 일치 1건" in result.summary, result.summary
    assert any("LoginTest.kt:4:" in e for e in result.evidence)
    assert grep_item(tmp_path / "app", "STORAGE-06", {"app/src/main/java/com/example/fake/Login.kt": code}).status == "fail"


# --- 구현 근거에서 제외한 줄의 증적 ------------------------------------------------------------------

def test_excluded_evidence_points_to_the_comment_and_not_to_the_code(tmp_path):
    """제외 증적에 실제 호출 줄을 주석으로 적던 경우 (라이브러리 파일의 호출과 주석)."""
    lib = {"sources/androidx/core/Helper.java": "package androidx.core;\nclass Helper {\n  void a() { guardCall(1); }\n  // guardCall(2)\n}\n"}
    result = grep(tmp_path, lib, **GUARD)
    assert result.status == "review"
    excluded = [e for e in result.evidence if e.startswith("구현 근거에서 제외")]
    assert excluded == ["구현 근거에서 제외 (주석·import 문 1건): [보호 호출] sources/androidx/core/Helper.java:4: // guardCall(2)"]


def test_excluded_evidence_shows_the_match_of_a_long_line(tmp_path):
    """긴 줄에서 제외한 일치도 줄의 앞부분이 아니라 일치한 부분을 보인다."""
    long = "int pad = 0; " * 40
    lib = {"sources/androidx/core/Helper.java": f"package androidx.core;\n// {long}guardCall(2)\nclass Helper {{ }}\n"}
    assert any("구현 근거에서 제외" in e and "guardCall(2)" in e for e in grep(tmp_path, lib, **GUARD).evidence)
    app_code = {BOX: f"package {PKG};\n// {long}weakCall(2)\nclass Box {{ }}\n"}
    result = grep(tmp_path / "w", app_code, **WEAK)
    assert result.status == "review" and any("취약 근거에서 제외" in e and "weakCall(2)" in e for e in result.evidence), result.evidence


# --- 줄 번호와 검색 시간 --------------------------------------------------------------------------

def test_line_numbers_do_not_depend_on_the_pattern_form(tmp_path):
    """줄바꿈은 \\n 뿐이다. 후방탐색이 있는 행은 폼 피드·U+2028 에서도 줄을 나누어 줄 번호가 어긋났다."""
    code = {BOX: f"package {PKG};\n/* a\x0cb\u2028c */\nclass Box {{ void a() {{ weakCall(x); }} }}\n"}
    for regex in (r"weakCall\(", r"(?<!un)weakCall\("):
        result = grep(tmp_path, code, **{**WEAK, "patterns": [{"regex": regex, "desc": "약한 호출"}]})
        assert "Box.java:3:" in result.evidence[0], result.evidence


@pytest.mark.parametrize("seed", range(4))
def test_chunked_scan_finds_the_same_lines_as_a_scan_line_by_line(seed):
    """합친 정규식을 줄 묶음 단위로 적용해도 묶음 경계의 줄과 긴 줄이 빠지지 않는다."""
    rnd = random.Random(seed)
    words = ["weakCall(", ")", "x" * 40, "open(", "safe", '"', " = ", "y" * 700, "", "z" * (sg.SCAN_CHUNK - 3)]
    content = "\n".join("".join(rnd.choices(words, weights=[3, 3, 8, 3, 3, 3, 8, 1, 4, 0.2], k=rnd.randint(0, 5))) for _ in range(3000))
    patterns = [{"regex": r"weakCall\([^)]*safe", "desc": "a"}, {"regex": r'open\([^"]*"', "desc": "b"}, {"regex": r"^y+$", "desc": "c"}]
    expected = scan(content, patterns, combined=False)
    assert scan(content, patterns, combined=True) == expected and len(expected) > 100


def test_scan_time_grows_with_the_size_and_not_with_its_square(tmp_path):
    """줄을 넘는 부정 문자 집합, 일치가 많은 파일의 줄 번호, multiline 원소의 줄 번호가 크기의 제곱에 비례하던 경우."""
    crossing = [{"regex": r"openUrl\([^)]*deepLink", "desc": "a"}]
    near = "\n".join(["view.openUrl(\"http://a.b/\" + " * 3] * 6000)
    many = "weakCall(1);\n" * 80_000
    tags = "<a\n  x='1'/>\n" * 60_000
    start = time.perf_counter()
    assert scan(near, crossing, combined=True) == {}
    assert len(scan(many, WEAK["patterns"], combined=True)) == 80_000
    seen: dict[int, str] = {}
    sg._scan_whole(tags, "a.xml", [(re.compile(r"<a\s+x='1'/>"), "t")], seen, [], {}, 0)
    assert len(seen) == 60_000
    assert time.perf_counter() - start < 6, "이전 구현은 세 입력에 2.4초·8.5초·5.2초"


def test_many_safe_calls_do_not_slow_the_usage_search(tmp_path):
    """안전한 호출마다 모든 안전 구간을 비교하던 경우 (호출 2만 개에 7초). 구간 밖의 호출은 그대로 남는다."""
    code = {BOX: f"package {PKG};\nclass Box {{\n" + '  openThing("safe");\n' * 20_000 + "  openThing(name);\n}\n"}
    ask = {"usage_patterns": [{"regex": r"openThing\(", "desc": "열기", "safe": r'openThing\("safe"\)'}]}
    start = time.perf_counter()
    result = grep(tmp_path, code, **WEAK, **ask)
    assert time.perf_counter() - start < 3
    assert result.status == "review" and result.data["usage_hits"] == 1 and any("Box.java:20003:" in e for e in result.evidence)


@pytest.mark.parametrize("seed", range(3))
def test_span_lookup_equals_a_comparison_with_every_span(seed):
    rnd = random.Random(seed)
    for _ in range(300):
        spans = [(a, a + rnd.randint(0, 9)) for a in (rnd.randint(0, 30) for _ in range(rnd.randint(0, 7)))]
        cover = sg._Cover(spans)
        assert [p in cover for p in range(-1, 42)] == [any(a <= p < b for a, b in spans) for p in range(-1, 42)], spans


# --- 검증기 --------------------------------------------------------------------------------------

@pytest.mark.parametrize("row, own, ok", [
    ([".java"], [".xml"], False), ([".java", ".kt"], [".swift", ".m"], False), ([".java", ".kt"], [".kt", ".swift"], True),
    ([".js"], [".bundle"], True), ([".gradle", ".kts"], [".gradle.kts"], True), (None, [".xml"], True), (None, [".dart"], False),
])
def test_validator_rejects_an_element_that_no_file_of_the_row_can_match(row, own, ok):
    errors: list[str] = []
    params = {**WEAK, "patterns": ["a", {"regex": "b", "desc": "d", "exts": own}], **({"exts": row} if row else {})}
    vc.check_grep_params("X: ", "source.grep", params, errors)
    assert (errors == []) is ok and all("적용되지 않음" in e for e in errors), errors


def test_dead_code_is_blanked_without_moving_lines():
    text = "a();\n  // b();\nc(); /* d();\n e(); */ f();\n"
    blank = sg.blank_dead_code(text, "x/A.java")
    assert len(blank) == len(text) and blank.count("\n") == text.count("\n") and blank.split() == ["a();", "c();", "f();"]
    assert sg.blank_dead_code(text, "assets/A.java", shipped=True) == text and sg.blank_dead_code(text, "assets/A.java") == blank and sg.blank_dead_code("/* " + code_scope._DUMP_MARKS[0] + " */", "x/A.java").startswith("/*")
