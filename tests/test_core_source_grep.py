"""source.grep / source.obfuscation / checks.base 회귀 테스트 (GREP-01/GREP-02, REQ-06, AND-05): 파일 수 상한의 관측 가능성,
합성 정규식 스캔의 의미 보존, 파일 목록·내용 캐시 무효화, 재배치(-repackageclasses) 빌드의 난독화 판정, 요약의 판단 절 보장,
exclude_prefixes 경로 접두사 제외, match_is_fail/review 의 absent_status, 짧은 비밀값 마스킹, 증적 발췌문의 시크릿 값 마스킹."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import os
import random
import re

import pytest

from xraygun.checks import CheckContext, get_check
from xraygun.checks import source_grep as sg
from xraygun.checks.base import ensure_judgement, mask
from xraygun.config import demo_project
from xraygun.models import CheckItem, Target

EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")


@pytest.fixture(autouse=True)
def _clear_cache():
    sg.clear_file_cache()
    yield
    sg.clear_file_cache()


def make_ctx(root: Path, package: str = "com.bank.app", manifest: str | None = None) -> CheckContext:
    return CheckContext(target=Target(platform="android", package=package, source_dir=str(root), manifest=manifest),
                        item=CheckItem(id="T-01", group="T", title="t"), state={})


def assert_wording(result) -> None:
    text = result.summary + "\n" + "\n".join(result.evidence)
    assert not EMOJI.search(text) and "!" not in result.summary and not re.search(r"(합니다|습니다|세요)", text), text
    if result.status in ("pass", "fail", "review"):
        assert "→" in result.summary, result.summary


# ---------------------------------------------------------------------------- GREP-01

def write_capped_tree(root: Path, benign: int = 60) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for i in range(benign):
        (root / f"a{i:03d}.java").write_text("package com.bank.app; class A { int x = 1; }\n", encoding="utf-8")
    (root / "zz").mkdir()
    (root / "zz" / "Vuln.java").write_text('String pw = "password=hunter22";\nString k = "AKIAIOSFODNN7EXAMPLE";\n', encoding="utf-8")


def whole_app_ctx(tmp_path: Path) -> CheckContext:
    """앱 전체로 대조되는 트리: 앱 패키지의 클래스와, 그 클래스를 컴포넌트로 선언한 매니페스트(트리 밖)."""
    write_capped_tree(tmp_path / "src", benign=2)
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.bank.app">'
                        '<application><activity android:name=".a000"/></application></manifest>', encoding="utf-8")
    return make_ctx(tmp_path / "src", manifest=str(manifest))


PATTERNS = [{"regex": r"password\s*=", "desc": "비밀번호 상수", "flags": "i"}, {"regex": "AKIA[0-9A-Z]{16}", "desc": "AWS 키"}]


def test_iter_files_reports_truncation_instead_of_silently_stopping(tmp_path):
    write_capped_tree(tmp_path / "src")
    stats = sg.WalkStats()
    files = list(sg.iter_files(str(tmp_path / "src"), (".java",), stats=stats, max_files=10))
    assert len(files) == 10 and stats.count == 10 and stats.truncated is True
    stats2 = sg.WalkStats()
    assert len(list(sg.iter_files(str(tmp_path / "src"), (".java",), stats=stats2))) == 61 and stats2.truncated is False
    files, truncated = sg.list_files(str(tmp_path / "src"), (".java",), max_files=10)
    assert len(files) == 10 and truncated is True


def test_source_grep_capped_tree_is_review_not_pass(tmp_path):
    write_capped_tree(tmp_path / "src")
    ctx = make_ctx(tmp_path / "src")
    res = get_check("source.grep").fn(ctx, {"mode": "match_is_fail", "patterns": PATTERNS, "max_files": 20})
    assert res.status == "review", res.summary
    assert_wording(res)
    assert res.data["truncated"] is True and res.data["scanned"] == 20 and "전체 점검 미완료" in res.summary
    res = get_check("source.grep").fn(ctx, {"mode": "match_is_pass", "patterns": PATTERNS, "max_files": 20})
    assert res.status == "review" and res.data["truncated"] is True
    full = get_check("source.grep").fn(ctx, {"mode": "match_is_fail", "patterns": PATTERNS})
    assert full.status == "fail" and full.data["truncated"] is False and full.data["counts"] == {"비밀번호 상수": 1, "AWS 키": 1}
    # 증적 발췌문은 원문 그대로 남는다
    assert full.evidence[0] == '[비밀번호 상수] zz/Vuln.java:1: String pw = "password=hunter22";'
    assert full.evidence[1] == '[AWS 키] zz/Vuln.java:2: String k = "AKIAIOSFODNN7EXAMPLE";'
    assert not any("←" in ev for ev in full.evidence)   # 증적 구분자는 "[설명] 위치: 발췌" (ios.binary_strings 와 동일 형식)
    # 상한 도달 + 탐지 있음: 판정은 유지하되 일부 점검임을 요약·증적에 남긴다
    partial = get_check("source.grep").fn(ctx, {"mode": "match_is_fail", "patterns": ["class A"], "max_files": 5})
    assert partial.status == "fail" and "일부" in partial.summary and partial.evidence[-1].startswith("점검 파일 5개")


def test_hit_paths_use_forward_slashes_on_every_platform(tmp_path):
    """실기기 회귀(Windows): 증적 줄의 경로가 역슬래시로 남아 리포트·무시 목록의 경로 표기와 어긋났다."""
    nested = tmp_path / "com" / "example"
    nested.mkdir(parents=True)
    (nested / "Key.java").write_text('String k = "needle-1234";\n', encoding="utf-8")
    hits, _counts = sg.grep_dir(str(tmp_path), ["needle-[0-9]+"], [".java"])
    assert hits and all("com/example/Key.java" in str(h) and "\\" not in str(h) for h in hits)


def test_source_grep_rejects_bad_regex_as_error(tmp_path):
    write_capped_tree(tmp_path / "src", benign=2)
    res = get_check("source.grep").fn(make_ctx(tmp_path / "src"), {"patterns": ["("]})
    assert res.status == "error" and "정규식 오류" in res.summary


# ---------------------------------------------------------------------------- GREP-02 (합성 정규식 + 캐시)

def _legacy_scan(content: str, compiled):
    hits, counts = [], {}
    for lineno, line in enumerate(content.splitlines(), 1):
        for rx, desc in compiled:
            if rx.search(line):
                counts[desc] = counts.get(desc, 0) + 1
                hits.append(f"{lineno}:{desc}")
                break
    return hits, counts


def test_combined_scan_matches_line_by_line_semantics():
    rng = random.Random(11)
    alphabet = "ab \n;=\"xyz01"
    pats = [r"ab\s+x", r"^a", r"z$", r"(?i)X=\"", r"\bab\b", r"[^;]*;", r"a.b", r"\s+z", r"(?<![a-z])y", r"(?i:AB)1"]
    for _ in range(300):
        content = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
        chosen = rng.sample(pats, rng.randint(1, 4))
        compiled = sg._compile(chosen)
        combined = sg._combine(compiled)
        hits: list[str] = []
        counts: dict[str, int] = {}
        sg._scan_content(content, "f", compiled, combined, hits, counts, 10 ** 6)
        got = []
        for h in hits:                                   # "[설명] f:줄번호: 내용" → "줄번호:설명"
            m = re.match(r"^\[(.*)\] f:(\d+): ", h)
            assert m, h
            got.append(f"{m.group(2)}:{m.group(1)}")
        assert (got, counts) == _legacy_scan(content, compiled), (content, chosen)


def test_combine_falls_back_for_uncombinable_patterns():
    assert sg._combine(sg._compile([r"\Afoo", "bar"])) is None            # 문자열 경계
    assert sg._combine(sg._compile([r"(a)\1"])) is None                   # 역참조
    assert sg._combine(sg._compile([r"(?<!x)y"])) is None                 # 후방탐색
    combined = sg._combine(sg._compile([{"regex": "(?i)abc", "desc": "d"}, "^x$"]))
    assert combined is not None and combined.search("ABC") and combined.search("q\nx\nz")


def test_file_list_and_content_cache_invalidate_on_change(tmp_path):
    src = tmp_path / "src"
    (src / "com" / "x").mkdir(parents=True)
    (src / "com" / "x" / "A.java").write_text("class A {}\n", encoding="utf-8")
    pats = [{"regex": r'putString\("pin', "desc": "핀 저장"}]
    assert sg.grep_dir(str(src), pats) == ([], {})
    assert sg.grep_dir(str(src), pats) == ([], {})                        # 캐시 적중 경로
    (src / "com" / "x" / "B.java").write_text('putString("pin_hash", v);\n', encoding="utf-8")   # 깊은 디렉터리에 파일 추가
    hits, counts = sg.grep_dir(str(src), pats)
    assert hits == ['[핀 저장] com/x/B.java:1: putString("pin_hash", v);'] and counts == {"핀 저장": 1}
    (src / "com" / "x" / "A.java").write_text('putString("pin_plain", v);\n', encoding="utf-8")  # 내용만 변경
    hits, _ = sg.grep_dir(str(src), pats)
    assert len(hits) == 2
    (src / "com" / "x" / "B.java").unlink()
    hits, _ = sg.grep_dir(str(src), pats)
    assert hits == ['[핀 저장] com/x/A.java:1: putString("pin_plain", v);']
    sg.clear_file_cache()
    assert sg._CONTENT_BYTES == 0 and not sg._CONTENT_CACHE


# ---------------------------------------------------------------------------- REQ-06 (난독화 추정)

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.bank.app">
  <application android:name=".BankApplication">
    <activity android:name=".MainActivity"/>
    <activity android:name="com.bank.app.LoginActivity"/>
    <activity-alias android:name=".Alias" android:targetActivity=".MainActivity"/>
    <activity android:name=".DeepLinkActivity"/>
    <service android:name=".SyncService"/>
    <receiver android:name=".PushReceiver"/>
  </application>
</manifest>
"""
COMPONENTS = ["MainActivity", "LoginActivity", "SyncService", "PushReceiver", "BankApplication", "DeepLinkActivity"]


def write_repackaged_tree(root: Path, kept_extra: int = 0, with_manifest: bool = True) -> None:
    src = root / "sources" / "com" / "bank" / "app"
    src.mkdir(parents=True)
    for n in COMPONENTS:
        (src / f"{n}.java").write_text("class X {}\n", encoding="utf-8")
    for i in range(kept_extra):
        (src / f"KeptHelper{i}.java").write_text("class X {}\n", encoding="utf-8")
    (src / "R.java").write_text("final class R {}\n", encoding="utf-8")
    for p in "abc":
        (root / "sources" / p).mkdir()
        for i in range(35):
            (root / "sources" / p / f"{chr(97 + i % 26)}{i // 26 if i >= 26 else ''}.java").write_text("class Y {}\n", encoding="utf-8")
    if with_manifest:
        (root / "resources").mkdir()
        (root / "resources" / "AndroidManifest.xml").write_text(MANIFEST, encoding="utf-8")


def obf(root: Path, **kw):
    return get_check("source.obfuscation").fn(make_ctx(root, **kw), {"threshold": 0.3})


def test_manifest_component_classes_are_resolved(tmp_path):
    p = tmp_path / "AndroidManifest.xml"
    p.write_text(MANIFEST, encoding="utf-8")
    assert sg.manifest_component_classes(p, "com.bank.app") == {f"com/bank/app/{n}" for n in COMPONENTS}   # alias 이름은 제외
    assert sg.manifest_component_classes(tmp_path / "nope.xml") == set()
    (tmp_path / "broken.xml").write_text("<manifest><application android:name='.X'/>", encoding="utf-8")  # 네임스페이스 미선언
    assert sg.manifest_component_classes(tmp_path / "broken.xml", "com.bank.app") == set()


def test_repackaged_build_is_not_reported_as_unobfuscated(tmp_path):
    write_repackaged_tree(tmp_path / "jadx")
    res = obf(tmp_path / "jadx")
    assert res.status == "pass", (res.summary, res.evidence)
    assert_wording(res)
    assert "재배치 추정" in res.summary and any("매니페스트 컴포넌트 6개 제외" in e for e in res.evidence)
    assert res.data["scope"] == "tree" and res.data["ratio"] >= 0.9


def test_repackaged_build_without_manifest_still_detected(tmp_path):
    write_repackaged_tree(tmp_path / "jadx", with_manifest=False)
    res = obf(tmp_path / "jadx")
    assert res.status == "pass" and "재배치 추정" in res.summary
    # 매니페스트 없이 keep 된 앱 클래스가 많으면 단정하지 않고 review (keep 규칙 또는 재배치)
    write_repackaged_tree(tmp_path / "jadx2", kept_extra=19, with_manifest=False)
    res = obf(tmp_path / "jadx2")
    assert res.status == "review", res.summary
    assert_wording(res)
    assert res.data["scope"] == "mixed" and "keep 규칙" in res.summary


def test_in_package_renaming_and_unobfuscated_trees(tmp_path):
    src = tmp_path / "ren" / "sources" / "com" / "bank" / "app"
    src.mkdir(parents=True)
    for i in range(100):
        (src / f"{chr(97 + i % 26)}{i // 26}.java").write_text("x", encoding="utf-8")
    for n in COMPONENTS[:3]:
        (src / f"{n}.java").write_text("x", encoding="utf-8")
    res = obf(tmp_path / "ren")
    assert res.status == "pass" and res.data["scope"] == "package" and "(앱 패키지 경로 기준)" not in res.summary
    assert_wording(res)
    plain = tmp_path / "plain" / "sources" / "com" / "bank" / "app"
    plain.mkdir(parents=True)
    for i in range(60):
        (plain / f"LongNameClass{i}.java").write_text("x", encoding="utf-8")
    res = obf(tmp_path / "plain")
    assert res.status == "fail" and "난독화 미적용 추정" in res.summary and "R8/ProGuard" in res.summary
    assert_wording(res)
    tiny = tmp_path / "tiny" / "sources" / "com" / "bank" / "app"
    tiny.mkdir(parents=True)
    for i in range(4):
        (tiny / f"LongNameClass{i}.java").write_text("x", encoding="utf-8")
    res = obf(tmp_path / "tiny")
    assert res.status == "review" and "판단 불가" in res.summary
    assert obf(tmp_path / "empty").status == "skip"


def test_demo_project_remains_unobfuscated_fail():
    cfg = demo_project("android")
    ctx = CheckContext(target=cfg.target, item=CheckItem(id="RESILIENCE-11", group="RESILIENCE", title="난독화"), state={})
    res = get_check("source.obfuscation").fn(ctx, {"threshold": 0.3})
    assert res.status == "fail" and "매니페스트 컴포넌트 9개 제외" in res.evidence[0]
    assert_wording(res)


# ---------------------------------------------------------------------------- 요약의 판단 절 (ensure_judgement)

def test_ensure_judgement_appends_default_clause_once():
    assert ensure_judgement("취약 패턴 발견 (2건)", "영향 확인") == "취약 패턴 발견 (2건) → 영향 확인"
    assert ensure_judgement("A → B", "C") == "A → B" and ensure_judgement("A → B", "C").count("→") == 1
    assert ensure_judgement("  A  ", "C") == "A → C"
    assert ensure_judgement("", "C") == "C"


def grep(ctx, params):
    return get_check("source.grep").fn(ctx, params)


def test_source_grep_summaries_always_carry_a_judgement_clause(tmp_path):
    ctx = whole_app_ctx(tmp_path)
    absent = ["NOPE_[0-9]{9}"]
    hit = grep(ctx, {"mode": "match_is_fail", "patterns": PATTERNS, "fail_summary": "민감 키 저장 패턴"})
    assert hit.status == "fail" and hit.summary == f"민감 키 저장 패턴 (2건: 비밀번호 상수: 1, AWS 키: 1) → {sg.FAIL_JUDGEMENT}"
    default_fail = grep(ctx, {"mode": "match_is_fail", "patterns": PATTERNS})
    assert default_fail.summary.startswith("취약 패턴 발견 (2건: ") and default_fail.summary.endswith(f"→ {sg.FAIL_JUDGEMENT}")
    rev = grep(ctx, {"mode": "match_is_review", "patterns": PATTERNS, "fail_summary": "로깅 API 사용"})
    assert rev.status == "review" and rev.summary.endswith(f"→ {sg.REVIEW_JUDGEMENT}") and rev.summary.count("→") == 1
    kept = grep(ctx, {"mode": "match_is_fail", "patterns": PATTERNS, "fail_summary": "탐지 → 노출"})
    assert kept.summary.startswith("탐지 → 노출 (2건:") and kept.summary.count("→") == 1       # 기존 화살표 중복 없음
    none = grep(ctx, {"mode": "match_is_fail", "patterns": absent, "pass_summary": "민감 키 저장 패턴 없음"})
    assert none.status == "pass" and none.summary == f"민감 키 저장 패턴 없음 → {sg.ABSENT_JUDGEMENT}"
    assert grep(ctx, {"mode": "match_is_fail", "patterns": absent}).summary == f"취약 패턴 없음 → {sg.ABSENT_JUDGEMENT}"
    assert grep(ctx, {"mode": "match_is_review", "patterns": absent, "pass_summary": "없음 → 양호"}).summary == "없음 → 양호"
    present = grep(ctx, {"mode": "match_is_pass", "patterns": ["class A"], "pass_summary": "구현 흔적"})
    assert present.status == "pass" and present.summary == f"구현 흔적 (2건) → {sg.PRESENT_JUDGEMENT}"
    assert grep(ctx, {"mode": "match_is_pass", "patterns": ["class A"], "pass_summary": "구현 → 확인"}).summary == "구현 → 확인 (2건)"
    missing = grep(ctx, {"mode": "match_is_pass", "patterns": absent, "absent_summary": "흔적 없음"})
    assert missing.status == "review" and missing.summary == f"흔적 없음 → {sg.MISSING_JUDGEMENT}"
    assert grep(ctx, {"mode": "match_is_pass", "patterns": absent}).summary == f"관련 구현 흔적을 찾지 못함 → {sg.MISSING_JUDGEMENT}"
    for r in (hit, default_fail, rev, kept, none, present, missing):
        assert_wording(r)
    # 파일 수 상한 초과 안내는 판단 절 뒤에 붙는다
    partial = grep(ctx, {"mode": "match_is_fail", "patterns": ["class A"], "max_files": 1, "fail_summary": "표본"})
    assert partial.status == "fail"
    assert partial.summary == f"표본 (1건: class A: 1) → {sg.FAIL_JUDGEMENT} (파일 수 상한 1개 초과, 1개 파일만 일부 점검)"


def test_source_grep_absent_status_for_fail_and_review_modes(tmp_path):
    ctx = whole_app_ctx(tmp_path)
    base = {"mode": "match_is_fail", "patterns": ["NOPE_[0-9]{9}"], "pass_summary": "패턴 없음"}
    assert grep(ctx, base).status == "pass"                                                   # 기본값(pass) 유지
    r = grep(ctx, {**base, "absent_status": "review", "absent_summary": "보호 구현 흔적 없음"})
    assert r.status == "review" and r.summary == f"보호 구현 흔적 없음 → {sg.ABSENT_JUDGEMENT}" and r.evidence == ["점검 파일 3개"]
    f = grep(ctx, {**base, "mode": "match_is_review", "absent_status": "fail", "absent_summary": "루팅 탐지 코드 없음 → 탐지 미구현"})
    assert f.status == "fail" and f.summary == "루팅 탐지 코드 없음 → 탐지 미구현" and f.data["scanned"] == 3
    no_summary = grep(ctx, {**base, "absent_status": "review"})
    assert no_summary.status == "review" and no_summary.summary == f"패턴 없음 → {sg.ABSENT_JUDGEMENT}"   # absent_summary 없으면 pass_summary
    assert grep(ctx, {**base, "absent_status": "pass", "absent_summary": "없음"}).status == "pass"
    bad = grep(ctx, {**base, "absent_status": "reveiw"})
    assert bad.status == "error" and "absent_status" in bad.summary and "→" in bad.summary
    # 일치가 있으면 absent_status 는 영향 없음; 상한 초과·미발견은 absent_status 와 무관하게 review
    assert grep(ctx, {"mode": "match_is_fail", "patterns": PATTERNS, "absent_status": "fail"}).status == "fail"
    capped = grep(ctx, {**base, "absent_status": "fail", "max_files": 1})
    assert capped.status == "review" and "전체 점검 미완료" in capped.summary
    # match_is_pass 의 기존 의미 유지 (기본 review, fail 지정 가능)
    assert grep(ctx, {"mode": "match_is_pass", "patterns": ["NOPE_[0-9]{9}"], "absent_status": "fail"}).status == "fail"
    assert grep(ctx, {"mode": "match_is_pass", "patterns": ["NOPE_[0-9]{9}"]}).status == "review"
    for res in (r, f, no_summary, capped):
        assert_wording(res)


# ---------------------------------------------------------------------------- exclude_prefixes

ALL_EXTS = (".kt", ".java", ".xml", ".txt")


def write_prefix_tree(src: Path) -> None:
    for rel in ("sources/kotlin/a/A.kt", "sources/kotlinx/B.kt", "sources/java/C.java", "kotlin/D.kt", "sources/kotlin.txt",
                "res/values/strings.xml"):
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("secret = 1\n", encoding="utf-8")


def rel_paths(src: Path, files) -> list[str]:
    return sorted(os.path.relpath(f, src).replace(os.sep, "/") for f in files)


def test_exclude_prefixes_prune_root_relative_paths_by_path_component(tmp_path):
    src = tmp_path / "src"
    write_prefix_tree(src)
    assert len(sg.list_files(str(src), ALL_EXTS)[0]) == 6
    pruned, _ = sg.list_files(str(src), ALL_EXTS, exclude_prefixes=["sources/kotlin"])
    assert rel_paths(src, pruned) == ["kotlin/D.kt", "res/values/strings.xml", "sources/java/C.java", "sources/kotlin.txt",
                                      "sources/kotlinx/B.kt"]                       # kotlinx·kotlin.txt·최상위 kotlin 은 유지
    only, _ = sg.list_files(str(src), ALL_EXTS, exclude_prefixes=["./sources/", "kotlin\\D.kt"])   # 파일 접두사·표기 정규화
    assert rel_paths(src, only) == ["res/values/strings.xml"]
    stats = sg.WalkStats()
    walked = list(sg.iter_files(str(src), ALL_EXTS, stats=stats, exclude_prefixes=("sources",)))
    assert rel_paths(src, walked) == ["kotlin/D.kt", "res/values/strings.xml"] and stats.count == 2
    assert sg.normalize_prefixes(["./sources/", "kotlin\\D.kt", "", ".", "/x/", " y "]) == ("kotlin/D.kt", "sources", "x", "y")
    assert sg.normalize_prefixes("sources") == ("sources",) and sg.normalize_prefixes(None) == ()


def test_exclude_prefixes_are_part_of_the_list_cache_key(tmp_path):
    src = tmp_path / "src"
    write_prefix_tree(src)
    assert len(sg.list_files(str(src), ALL_EXTS)[0]) == 6
    assert len(sg.list_files(str(src), ALL_EXTS, exclude_prefixes=["sources"])[0]) == 2
    assert len(sg.list_files(str(src), ALL_EXTS)[0]) == 6                            # 접두사 없는 요청이 캐시를 공유하지 않음
    assert len(sg.list_files(str(src), ALL_EXTS, exclude_prefixes=["sources/", "./sources"])[0]) == 2   # 정규화 후 같은 키
    keys = [k for k in sg._LIST_CACHE if k[0] == os.path.abspath(str(src))]
    assert len(keys) == 2 and {k[-1] for k in keys} == {(), ("sources",)}


def test_source_grep_param_exclude_prefixes_works_with_exclude_dirs(tmp_path):
    src = tmp_path / "src"
    write_prefix_tree(src)
    ctx = make_ctx(src)
    res = grep(ctx, {"patterns": ["secret"], "exclude_prefixes": ["sources/kotlin", "res"], "exclude_dirs": ["kotlin"]})
    assert res.status == "fail" and res.data["scanned"] == 3
    assert sorted(h.split("] ", 1)[1].split(":")[0] for h in res.evidence) == ["sources/java/C.java", "sources/kotlin.txt", "sources/kotlinx/B.kt"]
    single = grep(ctx, {"patterns": ["secret"], "exclude_prefixes": "sources"})          # 문자열 하나도 허용
    assert single.data["scanned"] == 2
    assert grep(ctx, {"patterns": ["secret"]}).data["scanned"] == 6


# ---------------------------------------------------------------------------- AND-05 (checks.base.mask)

def test_source_grep_evidence_shows_the_source_line(tmp_path):
    """증적 발췌문(소스 한 줄)은 시크릿 형태 값(API 키·토큰, 시크릿 변수에 할당된 리터럴)까지 원문으로 싣는다."""
    root = tmp_path / "src"
    root.mkdir()
    (root / "KeychainStore.swift").write_text(
        'static let apiSecret = "sk_live_51H8xQ2eZvKYlo2C9DEMO0000000000000000"\n'
        'let token = KeychainStore.load("session_token")\n', encoding="utf-8")
    (root / "LegacyCryptoHelper.java").write_text(
        'private static final String DES_KEY = "12345678";\n'
        'Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");\n'
        'prefs.edit().putString("auth_token", token).apply();\n'
        'private static final String PREF_KEY_TOKEN = "auth_token";\n'
        'Log.d(TAG, "user=" + user + " password=" + password);\n', encoding="utf-8")
    patterns = [{"regex": r"sk_live_|KeychainStore\.load|DES_KEY|Cipher\.getInstance|putString|PREF_KEY_TOKEN|Log\.d",
                 "desc": "대상 구문"}]
    res = get_check("source.grep").fn(make_ctx(root), {"mode": "match_is_fail", "patterns": patterns,
                                                     "exts": [".java", ".swift"]})
    assert res.status == "fail" and res.data["counts"] == {"대상 구문": 7}
    assert_wording(res)
    joined = "\n".join(res.evidence)
    assert 'apiSecret = "sk_live_51H8xQ2eZvKYlo2C9DEMO0000000000000000"' in joined and 'DES_KEY = "12345678"' in joined
    assert 'Log.d(TAG, "user=" + user + " password=" + password);' in joined and 'Cipher.getInstance("DES/ECB/PKCS5Padding")' in joined
    assert 'putString("auth_token", token)' in joined and 'PREF_KEY_TOKEN = "auth_token"' in joined
    assert 'KeychainStore.load("session_token")' in joined
    assert all(ev.startswith("[대상 구문] ") for ev in res.evidence) and len(res.evidence) == 7


def test_app_lines_come_before_library_lines_in_every_mode(tmp_path):
    """라이브러리의 일치가 많아도 증적 상한(max_hits) 안에 앱 코드가 먼저 남고, 요약이 라이브러리 건수를 구분해 적는다."""
    lib = tmp_path / "androidx" / "core"
    lib.mkdir(parents=True)
    (lib / "Util.java").write_text("package androidx.core;\nclass Util {\n" + "  void f() { Log.d(TAG, msg); }\n" * 9 + "}\n", encoding="utf-8")
    app = tmp_path / "com" / "bank" / "app"
    app.mkdir(parents=True)
    (app / "Login.java").write_text('package com.bank.app;\nclass Login { void f() { Log.d("t", password); } }\n', encoding="utf-8")
    params = {"patterns": [{"regex": r"Log\.d\(", "desc": "로그"}], "max_hits": 3}
    for mode, status in (("match_is_review", "review"), ("match_is_fail", "fail")):
        r = grep(make_ctx(tmp_path), {**params, "mode": mode})
        assert r.status == status and "com/bank/app/Login.java:2" in r.evidence[0], r.evidence
        assert "(10건, 라이브러리 코드 9건 포함: 로그: 10)" in r.summary and r.data["library_hits"] == 9, r.summary
        assert_wording(r)
    (app / "Login.java").write_text("package com.bank.app;\nclass Login { }\n", encoding="utf-8")
    sg.clear_file_cache()
    r = grep(make_ctx(tmp_path), {**params, "mode": "match_is_review"})
    assert r.status == "review" and "(9건, 모두 라이브러리 코드: 로그: 9)" in r.summary, r.summary       # 라이브러리에만 있어도 양호로 바꾸지 않는다


def test_mask_hides_most_of_short_secrets_and_keeps_long_value_behaviour():
    assert mask("") == "*" and mask("a") == "*" and mask("ab") == "**" and mask("123456") == "******"
    assert mask("hunter2") == "h*****2" and mask("hunter22") == "h******2"
    assert mask("P@ssw0rd!") == "P@*****d!" and mask("abcdefghijkl") == "ab********kl"
    assert mask("INTERNAL-123456") == "INT*********456"
    assert mask("AKIAIOSFODNN7EXAMPLE") == "AKIA************MPLE"                      # 16자 이상: 종전과 동일 (앞뒤 4자)
    for n in range(1, 64):
        v = "".join(chr(97 + i % 26) for i in range(n))
        m = mask(v)
        visible = sum(1 for a, b in zip(v, m) if a == b)
        assert len(m) == n and "*" in m and visible * 2 <= n, (n, m)
        if n <= 12:
            assert visible * 2 < n, (n, m)                                               # 짧은 값은 절반 미만만 노출
        if n >= 16:
            assert m == v[:4] + "*" * (n - 8) + v[-4:]
    # keep 인자는 상한으로만 작동: 호출자가 더 적게 노출하도록 요청하면 그대로 따른다
    assert mask("P@ssw0rd!", 1) == "P*******!" and mask("abcdefghij", 2) == "ab******ij" and mask("abcdefgh", 2) == "a******h"
    assert mask("1234-5678-9012-3456", 2) == "12***************56"
    assert mask("abcdefghijklmnop", 10) == "abcd********mnop"                             # keep 은 len // 4 를 넘지 않음
