"""source.grep 의 범위 구분 회귀: 라이브러리 일치, 확인할 코드(review_patterns), 확장자별 패턴, 여러 줄 태그, 이름만 적힌 선언.

- app_code_only: 라이브러리에만 있는 일치는 앱의 사용이 아니다. 다만 앱이 그 라이브러리를 쓰는지 모르므로 미발견 pass 는 보조 근거까지만이다.
- review_patterns: 다른 일치가 있어도 항상 찾는다. 보호가 빠진 곳이 하나라도 보이면 구현 흔적만으로 pass 가 되지 않는다.
- 구현 근거에서 import 문과 Kotlin @Metadata 는 제외한다 (이름만 적힌 선언).
키·토큰 값은 모두 지어낸 값이다.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from scripts import validate_checklist as vc
from tests.test_api_families import app, j
from tests.test_unproven_static import APP, android, is_proven, is_support, run, write_tree
from xraygun.checks import source_grep as sg

LIB = "sources/androidx/core/Helper.java"
LIB_CALL = "package androidx.core;\nclass Helper { void a() { weakCall(); weakCall2(); } }\n"
BASE = {"patterns": [{"regex": r"weakCall\d?\(", "desc": "약한 호출"}], "fail_summary": "약한 호출 발견 → 영향 확인", "pass_summary": "약한 호출 없음 → 위험 낮음"}
ASK = {"review_patterns": [{"regex": r"openField\((?P<use>\w+)\)", "desc": "보호 없는 필드", "safe": r"openField\(sealed\)"}],
       "review_summary": "보호 여부가 드러나지 않는 필드 존재 → 입력값 노출 확인"}


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def grep(tmp_path: Path, files: dict[str, str], **params):
    return run("source.grep", android(write_tree(tmp_path / "jadx", app(files))), params)


# --- app_code_only ---------------------------------------------------------------------------

@pytest.mark.parametrize("mode", ["match_is_fail", "match_is_review"])
def test_library_only_matches_are_not_findings_but_never_prove_absence(tmp_path, mode):
    result = grep(tmp_path, {LIB: LIB_CALL}, **BASE, mode=mode, app_code_only=True)
    assert result.status == "pass" and is_support(result), result.summary
    assert result.data["library_hits"] == 1 and result.data["counts"] == {}
    assert any("라이브러리 코드의 일치 1건" in e and LIB in e for e in result.evidence), result.evidence
    plain = grep(tmp_path, {LIB: LIB_CALL}, **BASE, mode=mode)
    assert plain.status == ("fail" if mode == "match_is_fail" else "review"), "옵션이 없는 행은 라이브러리 일치도 센다"


def test_app_and_unknown_matches_still_count_with_app_code_only(tmp_path):
    files = {LIB: LIB_CALL, **j("  void a() { weakCall(); }"), "sources/com/vendor/kit/K.java": "package com.vendor.kit;\nclass K { void a() { weakCall(); } }\n"}
    result = grep(tmp_path, files, **BASE, mode="match_is_fail", app_code_only=True)
    assert result.status == "fail" and result.data["counts"] == {"약한 호출": 2} and "(2건, 라이브러리 코드 1건 제외: 약한 호출: 2)" in result.summary
    rows = [e for e in result.evidence if e.startswith("[약한 호출]")]
    assert len(rows) == 2 and f"{APP}/Box.java" in rows[0] and "com/vendor/kit" in rows[1], result.evidence
    only_unknown = grep(tmp_path / "u", {"sources/com/vendor/kit/K.java": files["sources/com/vendor/kit/K.java"]}, **BASE, app_code_only=True)
    assert only_unknown.status == "fail"


def test_absent_status_fail_is_not_reached_when_only_a_library_matches(tmp_path):
    result = grep(tmp_path, {LIB: LIB_CALL}, **BASE, app_code_only=True, absent_status="fail")
    assert result.status == "review", result.summary
    assert grep(tmp_path / "n", {}, **BASE, app_code_only=True, absent_status="fail").status == "fail"


def test_max_hits_does_not_mix_library_lines_into_the_app_evidence(tmp_path):
    result = grep(tmp_path, {LIB: LIB_CALL, **j("  void a() { weakCall();\n weakCall();\n weakCall(); }")}, **BASE, app_code_only=True, max_hits=2)
    assert result.data["counts"] == {"약한 호출": 3}
    assert [e for e in result.evidence if e.startswith("[약한 호출]") and "androidx" in e] == []


# --- match_is_pass 의 증적 --------------------------------------------------------------------

GUARD = {"patterns": [{"regex": "guardCall", "desc": "보호 호출"}], "mode": "match_is_pass", "pass_summary": "보호 호출 발견", "absent_summary": "보호 호출 없음 → 미보호 가능성"}


def test_pass_evidence_shows_only_app_lines(tmp_path):
    lib = {LIB: "package androidx.core;\nclass Helper { void a() { guardCall(); } }\n"}
    result = grep(tmp_path, {**lib, **j("  void a() { guardCall(); }")}, **GUARD)
    assert is_proven(result) and "(1건, 라이브러리 1건 제외)" in result.summary
    assert all("androidx" not in e for e in result.evidence), result.evidence
    alone = grep(tmp_path / "lib", lib, **GUARD)
    assert alone.status == "review" and any("androidx" in e for e in alone.evidence)


@pytest.mark.parametrize("line", [
    "import com.x.guardCall;",
    "import static com.x.Y.guardCall;",
    '@Metadata(d1 = {"\\u0000 (guardCall)"}, d2 = {"guardCall", "x"}, k = 1, mv = {1, 5, 1}, xi = 48)',
])
def test_names_in_imports_and_metadata_are_not_an_implementation(tmp_path, line):
    rel = f"{APP}/Box.java"
    result = grep(tmp_path, {rel: f"package a;\n{line}\npublic class Box {{ }}\n"}, **GUARD)
    assert result.status == "review" and any("import 문" in e and rel in e for e in result.evidence), result.evidence
    both = grep(tmp_path / "both", {rel: f"package a;\n{line}\npublic class Box {{ void a() {{ guardCall(); }} }}\n"}, **GUARD)
    assert is_proven(both) and both.data["counts"] == {"보호 호출": 1}
    as_weakness = grep(tmp_path / "weak", {rel: f"package a;\n{line}\npublic class Box {{ }}\n"}, patterns=["guardCall"])
    assert as_weakness.status == "fail", "취약 패턴은 import 만 있어도 센다"


def test_declarations_do_not_inflate_a_finding_but_stay_when_they_are_the_only_trace(tmp_path):
    body = "package a;\nimport a.b.WeakApi;\n@Metadata(d1 = {{\"WeakApi\"}}, k = 1)\npublic class Box {{ {} }}\n"
    params = {"patterns": [{"regex": "WeakApi", "desc": "약한 API"}, {"regex": "OldApi", "desc": "옛 API"}], "mode": "match_is_review"}
    used = grep(tmp_path / "used", {f"{APP}/Box.java": body.format("WeakApi w;")}, **params)
    assert used.data["counts"] == {"약한 API": 1} and ":4:" in used.evidence[0], used.evidence
    named = grep(tmp_path / "named", {f"{APP}/Box.java": body.format("")}, **params)
    assert named.status == "review" and named.data["counts"] == {"약한 API": 2} and ":2:" in named.evidence[0], named.evidence
    mixed = grep(tmp_path / "mixed", {f"{APP}/Box.java": body.format("OldApi o;")}, **params)
    assert mixed.data["counts"] == {"약한 API": 2, "옛 API": 1} and len(mixed.evidence) == 3, mixed.evidence


# --- review_patterns -------------------------------------------------------------------------

def test_an_open_place_keeps_a_protected_app_out_of_pass(tmp_path):
    guarded = j("  void a() { guardCall(); }", cls="Guarded")
    assert is_proven(grep(tmp_path / "ok", guarded, **GUARD, **ASK))
    result = grep(tmp_path, {**guarded, **j("  void a() { openField(pin); }")}, **GUARD, **ASK)
    assert result.status == "review" and result.data["review_hits"] == 1
    assert result.summary == "보호 호출 발견 (1건); 보호 여부가 드러나지 않는 필드 존재 (1건: 보호 없는 필드: 1) → 입력값 노출 확인"
    assert result.evidence[0].startswith(f"[보호 없는 필드] {APP}/Box.java:"), result.evidence


def test_an_open_place_without_any_protection_is_named_in_the_summary(tmp_path):
    result = grep(tmp_path, j("  void a() { openField(pin); }"), **GUARD, **ASK)
    assert result.status == "review" and result.summary.startswith("보호 호출 없음; 보호 여부가 드러나지 않는 필드 존재 (1건")


@pytest.mark.parametrize("body", ["openField(sealed);", 'log("a");'])
def test_safe_forms_are_not_open_places(tmp_path, body):
    result = grep(tmp_path, j(f"  void a() {{ {body} }}"), **BASE, **ASK)
    assert is_proven(result), result.summary


def test_a_commented_open_place_is_not_counted_but_stays_visible(tmp_path):
    result = grep(tmp_path, j("  void a() {\n// openField(pin)\n }"), **BASE, **ASK)
    assert result.status == "review" and "review_hits" not in result.data and result.data["aside_hits"] == 1, result.summary
    assert "취약 근거에서 제외 (주석 1건)" in "\n".join(result.evidence)


def test_review_patterns_raise_absence_to_review_and_lead_the_summary(tmp_path):
    result = grep(tmp_path, j("  void a() { openField(pin); }"), **BASE, **ASK)
    assert result.status == "review" and "약한 호출 없음" not in result.summary
    assert result.summary == "보호 여부가 드러나지 않는 필드 존재 (1건: 보호 없는 필드: 1) → 입력값 노출 확인"


@pytest.mark.parametrize("mode, status", [("match_is_fail", "fail"), ("match_is_review", "review")])
def test_review_patterns_add_evidence_to_a_finding_without_changing_it(tmp_path, mode, status):
    result = grep(tmp_path, j("  void a() { weakCall();\n openField(pin); }"), **BASE, **ASK, mode=mode)
    assert result.status == status and result.data["counts"] == {"약한 호출": 1}
    assert "보호 여부가 드러나지 않는 필드 존재" in result.summary and any(e.startswith("[보호 없는 필드]") for e in result.evidence)
    assert result.summary.count("→") == 1


def test_review_patterns_skip_library_code_and_library_resources(tmp_path):
    tag = '<EditText android:id="@+id/pin" />\n'
    params = {**GUARD, "review_patterns": [{"regex": r"<EditText\b[^>]*", "desc": "입력 필드", "exts": [".xml"]}], "review_summary": "입력 필드 존재 → 확인"}
    guarded = j("  void a() { guardCall(); }")
    library = {"resources/res/layout/abc_search_view.xml": tag, "resources/res/layout/mtrl_picker.xml": tag}
    assert is_proven(grep(tmp_path, {**guarded, **library}, **params))
    assert grep(tmp_path / "app", {**guarded, "resources/res/layout/design_login.xml": tag}, **params).status == "review"


def test_review_patterns_on_top_of_an_unproven_absence_keep_both_reasons(tmp_path):
    result = grep(tmp_path, j("  void a() { openField(pin);\n other(x); }"), **BASE, **ASK, usage_patterns=[{"regex": r"other\(\w", "desc": "관련 호출"}])
    assert result.status == "review" and "보호 여부가 드러나지 않는 필드 존재" in result.summary and "관련 호출 1건" in result.summary
    assert [e.split("]")[0] for e in result.evidence] == ["[보호 없는 필드", "[관련 호출"], result.evidence


# --- 패턴 원소의 exts·multiline ------------------------------------------------------------------

def test_a_pattern_with_exts_is_applied_only_to_those_files(tmp_path):
    params = {"patterns": [{"regex": r"\bdump\(", "desc": "iOS 출력", "exts": [".swift"]}, {"regex": "weakCall", "desc": "약한 호출"}]}
    result = grep(tmp_path, {**j("  void a() { cache.dump(x); }"), "ios/A.swift": "func a() { dump(user) }\n"}, **params, exts=[".java", ".swift"])
    assert result.data["counts"] == {"iOS 출력": 1} and "A.swift" in result.evidence[0]


TAG = '<meta-data\n    android:name="collect_enabled"\n    android:value="{}"/>\n<other\n    android:value="false"/>\n'


@pytest.mark.parametrize("text, found", [
    (TAG.format("false"), 1),
    ('<meta-data android:name="collect_enabled" android:value="false"/>\n', 1),
    (TAG.format("true"), 0),
])
def test_multiline_patterns_read_a_tag_split_over_lines(tmp_path, text, found):
    """jadx 는 속성마다 줄을 바꾸고 apktool 은 한 줄로 쓴다. 값은 같은 요소의 것만 본다."""
    params = {"patterns": [{"regex": r'<meta-data\b(?=[^>]*"collect_enabled")(?=[^>]*:value\s*=\s*"false")[^>]*>', "desc": "수집 비활성", "multiline": True},
                           {"regex": "collect_enabled.*false", "desc": "한 줄"}], "mode": "match_is_review", "exts": [".xml"]}
    result = grep(tmp_path, {"resources/res/xml/a.xml": "<r>\n" + text + "</r>\n"}, **params)
    assert sum(result.data["counts"].values()) == found, result.evidence
    if found:
        assert "resources/res/xml/a.xml:2:" in result.evidence[0]


def test_multiline_patterns_ignore_comments_in_pass_mode(tmp_path):
    params = {**GUARD, "patterns": [{"regex": r"<guard\b[^>]*on\s*=\s*\"1\"", "desc": "보호", "multiline": True}], "exts": [".xml"]}
    tag = '<guard\n  on="1"/>'
    assert grep(tmp_path, {"resources/res/xml/a.xml": f"<r><!-- {tag} --></r>"}, **params).status == "review"
    assert grep(tmp_path / "real", {"resources/res/xml/a.xml": f"<r>{tag}</r>"}, **params).status == "pass"


# --- 검증기 ----------------------------------------------------------------------------------

def grep_errors(**params) -> list[str]:
    errors: list[str] = []
    vc.check_grep_params("X: ", "source.grep", {**BASE, **params}, errors)
    return errors


@pytest.mark.parametrize("params, word", [
    ({"review_patterns": ["a"]}, "review_summary"),
    ({"review_summary": "사실 → 판단"}, "함께 지정"),
    ({"review_patterns": ["a"], "review_summary": "판단 절 없음"}, "판단 절"),
    ({"review_patterns": [{"regex": "a", "multiline": True}], "review_summary": "사실 → 판단"}, "multiline"),
    ({"patterns": [{"regex": "a", "exts": "swift"}]}, "exts"),
    ({"patterns": [{"regex": "a", "exts": ["swift"]}]}, "exts"),
    ({"patterns": [{"regex": "a", "multiline": "yes"}]}, "multiline"),
    ({"native_patterns": [{"regex": "a", "exts": [".so"]}]}, "exts"),
    ({**GUARD, "app_code_only": True}, "app_code_only"),
])
def test_validator_rejects_wrong_scope_params(params, word):
    assert any(word in e for e in grep_errors(**params)), grep_errors(**params)


def test_validator_accepts_the_scope_params():
    assert grep_errors(**ASK, app_code_only=True, patterns=[{"regex": "a", "desc": "d", "exts": [".swift", ".m"], "multiline": True}]) == []
