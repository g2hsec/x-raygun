"""후킹 스크립트 카탈로그·머리말·lint·템플릿 테스트 (DESIGN §9.2 tests/test_hooks_scripts.py).

실제 frida 가 import 되면 구문 검사(frida.attach(0).compile_script)까지 수행하고, 없으면 머리말·정규식 규칙만 검사한다.
내장 스크립트는 다른 작업자가 병렬로 추가하므로 '존재하는 파일 전부' 를 대상으로 한다 (0개여도 통과).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import os
import re
import time

import pytest

from xraygun.checklist import load_checklist
from xraygun.hooks import bridges as B
from xraygun.hooks import scripts as S
from xraygun.hooks.driver import FridaUnavailable

FIXTURES = ROOT / "tests" / "fixtures" / "hooks"
EMOJI = re.compile("[\U0001F300-\U0001FAFF☀-➿⭐⭕‼⁉™ℹ↔-↪⌚-⏿▪-◾]")
POLITE = re.compile(r"[가-힣](합니다|습니다|입니다|세요|십시오)")
FORBIDDEN_ARROWS = re.compile("[←↔⇒]")


def _real_compile():
    try:
        from xraygun.hooks.driver import RealFridaDriver
        drv = RealFridaDriver()
        drv.compile_check_sync("send(1);", "probe.js")
        return drv.compile_check_sync
    except Exception:  # noqa: BLE001 - frida 미설치 또는 attach(0) 불가
        return None


COMPILE = _real_compile()
FULL_HEADER = """// @xraygun name: full_script
// @xraygun platforms: android, ios
// @xraygun mode: probe
// @xraygun items: STORAGE-01, crypto-02
// @xraygun tests: MASTG-TEST-0232, MASTG-TEST-0287
// @xraygun autorun: true
// @xraygun run_last: false
// @xraygun priority: 7
// @xraygun bridges: java, objc
// @xraygun params: {"keys": ["token"], "limit": 3}
// @xraygun frida: >=17.26
// @xraygun description: 전체 키 머리말 예제
// @xraygun version: 2
// @xraygun author: tester
// @xraygun timeout: 45
send(1);
"""


def assert_wording(text: str) -> None:
    assert not EMOJI.search(text) and not POLITE.search(text) and not FORBIDDEN_ARROWS.search(text), text


# ---------------------------------------------------------------------------- 머리말

def test_header_every_key_parses():
    meta, issues = S.parse_header(FULL_HEADER, stem="full_script", origin="project", script_timeout=30)
    assert not [i for i in issues if i.level == "error"], [i.message for i in issues]
    assert (meta.name, meta.platforms, meta.mode, meta.items, meta.tests) == (
        "full_script", ["android", "ios"], "probe", ["STORAGE-01", "CRYPTO-02"], ["MASTG-TEST-0232", "MASTG-TEST-0287"])
    assert (meta.autorun, meta.run_last, meta.priority, meta.bridges) == (True, False, 7, ["java", "objc"])
    assert meta.params == {"keys": ["token"], "limit": 3} and meta.frida == ">=17.26" and meta.description == "전체 키 머리말 예제"
    assert (meta.version, meta.author, meta.timeout, meta.is_bundle) == ("2", "tester", 45, False)
    assert meta.sha256 == S.script_sha256(FULL_HEADER) and meta.lint == {"errors": 0, "warnings": 0}
    d = meta.to_dict()
    assert set(d) >= {"name", "path", "origin", "platforms", "mode", "items", "tests", "autorun", "run_last", "priority", "bridges", "params",
                      "frida", "description", "version", "author", "timeout", "is_bundle", "sha256", "lint"} and "source" not in d


def test_header_defaults_by_origin_mode_and_suffix():
    project, _ = S.parse_header("// @xraygun items: STORAGE-01\nsend(1);\n", stem="x_android")
    assert (project.mode, project.autorun, project.run_last, project.platforms, project.bridges) == ("custom", True, False, ["android"], "auto")
    builtin, _ = S.parse_header("// @xraygun items: STORAGE-01\nsend(1);\n", stem="x_ios", origin="builtin")
    assert (builtin.mode, builtin.autorun, builtin.platforms) == ("observe", True, ["ios"])
    probe, _ = S.parse_header("// @xraygun mode: probe\n", stem="p")
    assert (probe.autorun, probe.run_last, probe.platforms) == (False, True, ["android", "ios"])
    technique, _ = S.parse_header("// @xraygun mode: technique\n// @xraygun run_last: false\n", stem="t")
    assert (technique.autorun, technique.run_last) == (False, False)
    assert S.platforms_from_stem("storage_writes_android") == ["android"] and S.platforms_from_stem("keychain_access_ios") == ["ios"]
    assert S.platforms_from_stem("plain") == ["android", "ios"]
    timeout_default, _ = S.parse_header("// @xraygun mode: custom\n", stem="t", script_timeout=42)
    assert timeout_default.timeout == 42


def test_duplicate_unknown_keys_and_hashbang():
    src = "#!/usr/bin/env frida\n// @xraygun name: dup_script\n// @xraygun name: dup_script\n// @xraygun colour: red\nsend(1);\n"
    meta, issues = S.parse_header(src, stem="dup_script")
    messages = [i.message for i in issues]
    assert "머리말 키 중복: name (마지막 값 적용)" in messages and "머리말 키 알 수 없음: colour" in messages
    directives, present = S.extract_directives(src)
    assert present and directives[0][0] == 2 and meta.name == "dup_script"
    assert all(i.level == "warning" for i in issues)


def test_no_header_is_custom_with_sanitized_name():
    meta, issues = S.parse_header((FIXTURES / "noheader.js").read_text(encoding="utf-8"), stem="frida-multiple-unpinning")
    assert (meta.name, meta.mode, meta.autorun, meta.items, meta.bridges) == ("frida_multiple_unpinning", "custom", True, [], "auto")
    messages = [i.message for i in issues]
    assert "머리말 없음 → 기본값 적용 (mode=custom, bridges=auto)" in messages
    assert "스크립트 이름 정규화: frida-multiple-unpinning → frida_multiple_unpinning" in messages
    plain, plain_issues = S.parse_header("send(1);\n", stem="plain")
    assert plain.name == "plain" and not any("정규화" in i.message for i in plain_issues)


@pytest.mark.parametrize("stem, expected", [
    ("frida-multiple-unpinning", "frida_multiple_unpinning"), ("9lives", "s_9lives"), ("__Weird  Name__", "weird_name"),
    ("", "script"), ("A" * 80, "a" * 64), ("한글이름", "script"), ("ok_name", "ok_name"),
])
def test_sanitize_name(stem, expected):
    assert S.sanitize_name(stem) == expected and S.NAME_RX.match(S.sanitize_name(stem))


@pytest.mark.parametrize("line, level, fragment", [
    ("// @xraygun name: Bad-Name", "error", "name 형식 오류: Bad-Name"),
    ("// @xraygun items: STORAGE-1", "error", "items 형식 오류: STORAGE-1"),
    ("// @xraygun platforms: windows", "error", "platforms 형식 오류: windows"),
    ("// @xraygun mode: bypass", "error", "mode 형식 오류: bypass"),
    ("// @xraygun priority: 150", "error", "priority 형식 오류: 150"),
    ("// @xraygun timeout: 3", "error", "timeout 형식 오류: 3"),
    ("// @xraygun bridges: dotnet", "error", "bridges 형식 오류: dotnet"),
    ("// @xraygun params: {broken", "error", "params 형식 오류"),
    ("// @xraygun autorun: maybe", "error", "autorun 형식 오류: maybe"),
    ("// @xraygun frida: ~17", "warning", "frida 형식 오류: ~17"),
    ("// @xraygun tests: MASTG-TEST-12", "warning", "tests 형식 오류"),
    ("// @xraygun description: " + "가" * 201, "warning", "description 200자 초과 → 절단"),
])
def test_header_value_errors(line, level, fragment):
    meta, issues = S.parse_header(line + "\nsend(1);\n", stem="x")
    assert any(i.level == level and fragment in i.message for i in issues), [i.message for i in issues]
    if "description" in line:
        assert len(meta.description) == 200
    for i in issues:
        assert_wording(i.message)


def test_bridge_platform_consistency():
    _, issues = S.parse_header("// @xraygun platforms: ios\n// @xraygun bridges: java\n", stem="x")
    assert any(i.level == "error" and i.message == "bridges=java 는 Android 전용" for i in issues)
    _, issues = S.parse_header("// @xraygun platforms: android\n// @xraygun bridges: objc\n", stem="x")
    assert any(i.level == "warning" and "iOS 전용" in i.message for i in issues)
    meta, issues = S.parse_header("// @xraygun platforms: android\n// @xraygun bridges: none\n", stem="x")
    assert meta.bridges == "none" and not issues


def test_params_forms_and_frida_requirement():
    assert S.parse_params_value('{"a": 1}') == {"a": 1}
    assert S.parse_params_value("a=1;b=x;c=[1,2];d=true") == {"a": 1, "b": "x", "c": [1, 2], "d": True}
    assert S.parse_params_value("") == {} and S.parse_params_value("novalue") is None and S.parse_params_value("[1]") is None
    assert S.frida_requirement_ok(">=17", "17.26.2") and S.frida_requirement_ok(">=17.26", "17.26.2")
    assert not S.frida_requirement_ok(">=17.27", "17.26.2") and not S.frida_requirement_ok(">=18", "17.26.2")
    assert S.frida_requirement_ok(">=17.26", None) and S.frida_requirement_ok("garbage", "16.0.0")


# ---------------------------------------------------------------------------- 스캔·캐시·참조

def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_scan_scripts_ordering_disabled_size_bom_sidecar_and_cache(tmp_path):
    hooks = tmp_path / "hooks"
    _write(hooks / "b.js", "// @xraygun name: b_script\nsend(1);\n")
    _write(hooks / "a.js", "// @xraygun name: a_script\n// @xraygun priority: 5\nsend(1);\n")
    _write(hooks / "custom" / "c.js", "// @xraygun name: c_script\nsend(1);\n")
    _write(hooks / "_hidden.js", "send(1);\n")
    _write(hooks / "old.js.disabled", "// @xraygun name: old_script\nsend(1);\n")
    (hooks / "big.js").write_bytes(b"//" + b"x" * (S.MAX_SCRIPT_BYTES + 1))
    (hooks / "bom.js").write_bytes("﻿// @xraygun name: bom_script\nsend(1);\n".encode("utf-8"))
    (hooks / "bundle.js").write_bytes((FIXTURES / "esm.js").read_bytes())
    (hooks / "bundle.js.json").write_text((FIXTURES / "esm.js.json").read_text(encoding="utf-8"), encoding="utf-8")
    (hooks / "notes.txt").write_text("ignored", encoding="utf-8")
    cache: dict = {}
    issues: dict = {}
    metas = S.scan_scripts(hooks, cache=cache, issues_out=issues)
    by_name = {m.name: m for m in metas}
    assert [m.name for m in metas] == sorted(m.name for m in metas)
    assert set(by_name) == {"a_script", "b_script", "c_script", "hidden", "old_script", "big", "bom_script", "esm_bundle"}
    assert by_name["hidden"].disabled and by_name["hidden"].disabled_reason == "이름이 _ 또는 . 으로 시작"
    assert by_name["old_script"].disabled and by_name["old_script"].disabled_reason == ".disabled 확장자"
    assert by_name["big"].disabled and by_name["big"].lint["errors"] == 1
    assert any(i.message == "스크립트 크기 초과(2 MiB) → 번들 분할" for i in issues[str(hooks / "big.js")])
    assert by_name["bom_script"].name == "bom_script" and not by_name["bom_script"].source.startswith("﻿")
    bundle = by_name["esm_bundle"]
    assert bundle.is_bundle and bundle.mode == "custom" and bundle.items == ["STORAGE-01"] and bundle.autorun and bundle.platforms == ["android"]
    assert by_name["c_script"].path.endswith(os.path.join("custom", "c.js"))
    # 캐시: 바뀌지 않은 파일은 같은 객체, 바뀐 파일만 재해석
    again = {m.name: m for m in S.scan_scripts(hooks, cache=cache)}
    assert again["a_script"] is by_name["a_script"] and again["b_script"] is by_name["b_script"]
    path_a = hooks / "a.js"
    path_a.write_text("// @xraygun name: a_script\n// @xraygun priority: 9\nsend(2);\n", encoding="utf-8")
    st = path_a.stat()
    os.utime(path_a, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    third = {m.name: m for m in S.scan_scripts(hooks, cache=cache)}
    assert third["a_script"] is not by_name["a_script"] and third["a_script"].priority == 9 and third["a_script"].sha256 != by_name["a_script"].sha256
    assert S.scan_scripts(None) == [] and S.scan_scripts(tmp_path / "missing") == []


def test_scan_duplicate_names_keeps_later_file_with_warning(tmp_path):
    hooks = tmp_path / "hooks"
    _write(hooks / "one.js", "// @xraygun name: same_name\nsend(1);\n")
    _write(hooks / "two.js", "// @xraygun name: same_name\nsend(2);\n")
    issues: dict = {}
    metas = S.scan_scripts(hooks, issues_out=issues)
    assert len(metas) == 1 and metas[0].path.endswith("two.js")
    assert any("스크립트 이름 중복: same_name" in i.message for i in issues[str(hooks / "two.js")])


def test_resolve_ref_forms_and_errors(tmp_path):
    hooks = tmp_path / "hooks"
    project = _write(hooks / "custom" / "my.js", "// @xraygun name: my_script\nsend(1);\n")
    catalogue = S.scan_scripts(hooks) + [
        S.ScriptMeta(name="crypto_params_android", path="/pkg/crypto_params_android.js", origin="builtin", platforms=["android"], mode="observe"),
        S.ScriptMeta(name="my_script", path="/pkg/my_script.js", origin="builtin", platforms=["android", "ios"], mode="observe"),
    ]
    assert S.resolve_ref("my_script", tmp_path, catalogue=catalogue).origin == "project"          # 프로젝트 우선
    assert S.resolve_ref("builtin:my_script", tmp_path, catalogue=catalogue).origin == "builtin"
    assert S.resolve_ref("custom/my.js", tmp_path, catalogue=catalogue).path == str(project)
    assert S.resolve_ref(str(project), tmp_path, catalogue=catalogue).name == "my_script"
    assert S.resolve_ref("crypto_params", tmp_path, catalogue=catalogue, platform="android").name == "crypto_params_android"
    assert S.resolve_ref("builtin:crypto_params", tmp_path, catalogue=catalogue, platform="android").name == "crypto_params_android"
    with pytest.raises(KeyError) as ei:
        S.resolve_ref("crypto_params", tmp_path, catalogue=catalogue, platform="ios")
    assert "후킹 스크립트 없음: crypto_params → xraygun hooks list 로 확인" in str(ei.value)
    with pytest.raises(KeyError):
        S.resolve_ref("custom/missing.js", tmp_path, catalogue=catalogue)
    with pytest.raises(KeyError):
        S.resolve_ref("", tmp_path, catalogue=catalogue)
    assert S.complete_platform_suffix("x", "android", {"x_android"}) == "x_android"
    assert S.complete_platform_suffix("x_ios", "android", {"x_ios"}) is None and S.complete_platform_suffix("y", "ios", {"y"}) == "y"


# ---------------------------------------------------------------------------- 내장 카탈로그·자동 선택

def test_builtin_catalog_lists_every_shipped_file_and_each_lints_clean():
    names = S.builtin_names()
    catalogue = S.builtin_catalog()
    assert [m.name for m in catalogue] == sorted(names) and all(m.origin == "builtin" for m in catalogue)
    directory = S.builtin_dir()
    if directory is not None:
        shipped = {p.name[:-3] for p in directory.glob("*.js") if not p.name.startswith("_")}
        assert shipped == names
    for meta in catalogue:
        issues = S.lint_script(meta.path, compile_check=COMPILE, origin="builtin")
        errors = [i.message for i in issues if i.level == "error"]
        assert not errors, (meta.name, errors)
        assert meta.applies_to("android") or meta.applies_to("ios")
        assert meta.mode in S.HOOK_MODES and S.NAME_RX.match(meta.name)
        assert_wording(meta.description)


def test_auto_builtin_set_with_injected_catalogue():
    known = {"crypto_params_android", "crypto_params_ios", "storage_writes_android", "keychain_access_ios", "hook_detection_probe_android",
             "hook_detection_probe_ios", "logging_android"}
    items = [
        {"id": "CRYPTO-01", "platform": ["android", "ios"], "checks": [{"name": "hook.observe", "params": {"scripts": ["crypto_params"]}}]},
        {"id": "STORAGE-01", "platform": ["android", "ios"], "checks": [{"name": "hook.observe", "params": {"scripts": ["storage_writes_android", "keychain_access_ios", "builtin:logging_android", "custom/x.js"]}}]},
        {"id": "RESILIENCE-10", "platform": ["android", "ios"], "checks": [{"name": "hook.probe", "params": {}}]},
        {"id": "IOS-ONLY", "platform": ["ios"], "checks": [{"name": "hook.observe", "params": {"script": "logging_android"}}]},
        {"id": "NO-HOOK", "platform": ["android"], "checks": [{"name": "adb.logcat", "params": {"scripts": ["crypto_params_android"]}}]},
    ]
    assert S.auto_builtin_set(items, "android", builtin_names_set=known) == [
        "crypto_params_android", "hook_detection_probe_android", "logging_android", "storage_writes_android"]
    assert S.auto_builtin_set(items, "ios", builtin_names_set=known) == ["crypto_params_ios", "hook_detection_probe_ios", "keychain_access_ios"]
    assert S.auto_builtin_set([], "android", builtin_names_set=known) == []


@pytest.mark.parametrize("platform", ["android", "ios"])
def test_auto_builtin_set_over_merged_checklist(platform):
    checklist = load_checklist("mobile_masvs_ko")
    chosen = S.auto_builtin_set(checklist.items, platform)
    assert chosen == sorted(set(chosen)) and set(chosen) <= S.builtin_names()
    for name in chosen:
        assert not name.endswith("_ios" if platform == "android" else "_android")


# ---------------------------------------------------------------------------- 템플릿·lint

CODE_PLACEHOLDERS = {"basic": set(), "java-method": {"__CLASS__", "__METHOD__", "__TAG__"}, "objc-method": {"__CLASS__", "__SELECTOR__", "__TAG__"},
                     "native-export": {"__EXPORT__", "__TAG__"}}


def fill_placeholders(text: str) -> str:
    return (text.replace("__CLASS__", "com.example.Prefs").replace("__METHOD__", "putString").replace("__SELECTOR__", "setObject:forKey:")
            .replace("__EXPORT__", "open").replace("__MODULE__", "libc.so").replace("__TAG__", "prefs-write"))


@pytest.mark.parametrize("template", S.TEMPLATES)
def test_templates_render_and_lint_clean(template):
    """E2E-05: 렌더링은 머리말 자리표시자만 치환한다. 코드 자리표시자(__CLASS__ 등)가 남은 새 템플릿은 구문은 맞아도 아무것도 관측하지
    못하므로 lint 오류(자리표시자마다 1건)이고, 실제 값으로 바꾸면 깨끗하다."""
    text = S.render_template(template, name="my_hook", platforms=["android"], items=["STORAGE-01", "CRYPTO-01"], mode="custom")
    for placeholder in S.TEMPLATE_PLACEHOLDERS:
        assert placeholder not in text
    meta, header_issues = S.parse_header(text, stem="my_hook")
    assert (meta.name, meta.items, meta.mode) == ("my_hook", ["STORAGE-01", "CRYPTO-01"], "custom")
    assert not [i for i in header_issues if i.level == "error"]
    issues = S.lint_script(text, "my_hook", compile_check=COMPILE)
    errors = [i for i in issues if i.level == "error"]
    expected = CODE_PLACEHOLDERS[template]
    assert {i.message for i in errors} == {S.PLACEHOLDER_ISSUE.format(token=t) for t in expected}, [i.message for i in issues]
    assert all(i.line is not None and not text.splitlines()[i.line - 1].lstrip().startswith("//") for i in errors)   # 주석 줄의 안내는 세지 않는다
    filled = fill_placeholders(text)
    assert not [i.message for i in S.lint_script(filled, "my_hook", compile_check=COMPILE) if i.level == "error"]
    assert 'xr.progress("hooked"' in text
    assert_wording(text)
    assert not any("!" in line for line in text.splitlines() if line.lstrip().startswith("//"))     # 한국어 안내 줄에 느낌표 없음


def test_lint_placeholder_rule_ignores_comments_runtime_globals_and_lower_case():
    """E2E-05: 주석(전용 줄·줄 끝)의 자리표시자와 프리루드 상수(__XRAYGUN__)·브리지 전역은 오류가 아니다; 같은 토큰은 한 번만 보고한다."""
    src = ("// @xraygun name: ph\n// @xraygun mode: custom\n// __CLASS__ 를 바꾼다\n/* __METHOD__ */\n"
           "const C = xr.javaUse(\"__CLASS__\");   // __TAG__ 설명\n"
           "xr.hookAll(C, \"__METHOD__\", function () { xr.evidence(\"__CLASS__.__METHOD__\", [], { tags: [\"__TAG__\"] }); });\n"
           "const url = \"http://example.test/__CLASS__\";\nconst ok = __XRAYGUN__.stage + __BRIDGE_GLOBALS__;\nconst p = obj.__proto__;\n")
    issues = S.lint_placeholders(src)
    assert [(i.level, i.line, i.message) for i in issues] == [
        ("error", 5, S.PLACEHOLDER_ISSUE.format(token="__CLASS__")), ("error", 6, S.PLACEHOLDER_ISSUE.format(token="__METHOD__")),
        ("error", 6, S.PLACEHOLDER_ISSUE.format(token="__TAG__"))]
    assert S.lint_placeholders("const a = __XRAYGUN__.params; // __X__\n") == [] and S.LINT_RULES_VERSION >= 3
    full = S.lint_script(src, "ph", compile_check=None)
    assert [i.message for i in full if i.level == "error"] == [S.PLACEHOLDER_ISSUE.format(token=t) for t in ("__CLASS__", "__METHOD__", "__TAG__")]


def test_render_template_validation():
    with pytest.raises(ValueError):
        S.render_template("basic", name="Bad-Name")
    with pytest.raises(ValueError):
        S.render_template("basic", name="ok", mode="bypass")
    with pytest.raises(ValueError):
        S.render_template("basic", name="ok", platforms=["windows"])
    with pytest.raises(KeyError):
        S.render_template("nope", name="ok")
    both = S.render_template("basic", name="ok", platforms="both")
    assert "// @xraygun platforms: android, ios" in both
    ios_only = S.render_template("objc-method", name="ok", platforms=["ios"], items=[], mode="observe")
    assert "// @xraygun platforms: ios" in ios_only and "// @xraygun mode: observe" in ios_only


def test_esm_marker_is_built_at_runtime_only():
    assert S.ESM_MARKER == chr(0x1F4E6) + "\n" and B.ESM_MARKER == S.ESM_MARKER
    for path in (ROOT / "xraygun" / "hooks").rglob("*.py"):
        assert chr(0x1F4E6) not in path.read_text(encoding="utf-8"), path
    assert S.is_esm_bundle((FIXTURES / "esm.js").read_text(encoding="utf-8"))
    assert not S.is_esm_bundle("send(1);")
    meta, issues = S.parse_header((FIXTURES / "esm.js").read_text(encoding="utf-8"), stem="esm")
    assert meta.is_bundle and meta.autorun is False and meta.mode == "custom"
    assert any(i.message == "ESM 번들 → 프리루드 미적용, 메시지 스키마 직접 준수 필요" for i in issues)
    lint = S.lint_script(FIXTURES / "esm.js", compile_check=COMPILE)
    assert not [i for i in lint if i.level == "error"]


def test_frida16_hints_and_recv_wait_warning():
    issues = S.lint_script(FIXTURES / "module16.js", compile_check=None)
    messages = [i.message for i in issues]
    for fragment in ("Module.findExportByName", "Module.findBaseAddress", "Memory.readUtf8String", "enumerateModulesSync", "TextDecoder"):
        assert any(fragment in m and m.startswith(("Frida 16 전용 API 사용", "GumJS 미지원 전역")) for m in messages), (fragment, messages)
    assert any(m.startswith("Frida 16 전용 API 사용 (Module.findExportByName) → Process.getModuleByName(...).findExportByName") for m in messages)
    assert "recv().wait() 사용 → JS 스레드 차단, 브리지 로더 외 사용 비권장" in messages
    assert any(m.startswith("구문 검사 생략 (frida.attach(0) 불가: frida 패키지 미설치)") for m in messages)
    ok_issues = S.lint_script(FIXTURES / "ok.js", compile_check=COMPILE)
    assert not [i for i in ok_issues if i.level == "error"] and not any("Frida 16" in i.message for i in ok_issues)
    assert all(i.line is not None for i in issues if i.message.startswith("Frida 16"))


def test_observe_mode_finding_is_a_lint_error():
    issues = S.lint_script(FIXTURES / "observe_finding.js", compile_check=COMPILE)
    assert any(i.level == "error" and i.message == "관측 스크립트는 finding/verdict 송신 불가 → mode: custom 또는 probe 지정" for i in issues)
    custom = (FIXTURES / "observe_finding.js").read_text(encoding="utf-8").replace("mode: observe", "mode: custom")
    assert not [i for i in S.lint_script(custom, "observe_finding", compile_check=COMPILE) if i.level == "error"]


@pytest.mark.skipif(COMPILE is None, reason="frida 미설치 또는 attach(0) 불가")
def test_lint_reports_compile_errors_with_user_line():
    bad = S.lint_script(FIXTURES / "bad.js", compile_check=COMPILE)
    errors = [i for i in bad if i.level == "error"]
    assert errors and errors[0].message.startswith("훅 스크립트 구문 오류 bad.js:3 → SyntaxError") and errors[0].line == 3
    tla = [i for i in S.lint_script(FIXTURES / "tla.js", compile_check=COMPILE) if i.level == "error"]
    assert tla and "expecting" in tla[0].message
    assert COMPILE("function ( {", "bad.js") == "script(line 1): SyntaxError: function name expected"


def test_lint_without_frida_falls_back_to_regex_rules():
    issues = S.lint_script("send(1);\n", "plain", compile_check=None)
    assert "구문 검사 생략 (frida.attach(0) 불가: frida 패키지 미설치) → 정규식 검사만 수행" in [i.message for i in issues]

    def unavailable(source: str, name: str) -> str | None:
        raise FridaUnavailable("attach(0) unsupported on this host")
    issues = S.lint_script("send(1);\n", "plain", compile_check=unavailable)
    assert any(i.message == "구문 검사 생략 (frida.attach(0) 불가: attach(0) unsupported on this host) → 정규식 검사만 수행" for i in issues)
    with_error = S.lint_script("send(1);\n", "plain", compile_check=lambda s, n: "script(line 1): SyntaxError: bad")
    assert any(i.level == "error" and i.message == "훅 스크립트 구문 오류 plain.js:1 → SyntaxError: bad" and i.line == 1 for i in with_error)


def test_lint_known_items_and_version_requirement():
    src = "// @xraygun items: CRYPTO-99\n// @xraygun frida: >=17.30\nsend(1);\n"
    issues = S.lint_script(src, "x", compile_check=lambda s, n: None, known_items={"STORAGE-01"}, host_version="17.26.2")
    messages = [i.message for i in issues]
    assert "알 수 없는 항목 ID: CRYPTO-99 (x) → 머리말 items 확인" in messages
    assert "Frida 버전 요구 미충족 (>=17.30) → 스크립트 건너뜀" in messages


def test_lint_result_and_cache_roundtrip(tmp_path):
    meta, header = S.parse_header("// @xraygun name: Bad-Name\nsend(1);\n", stem="x")
    result = S.lint_result(meta, header)
    assert not result.ok and result.name == "x" and result.sha256 == meta.sha256 and result.to_dict()["issues"][0]["level"] == "error"
    cache = S.LintCache(tmp_path / "lint-cache.json")
    assert cache.get(meta.sha256) is None
    cache.put(meta.sha256, header)
    cache.save()
    reloaded = S.LintCache(tmp_path / "lint-cache.json")
    got = reloaded.get(meta.sha256)
    assert got and got[0].message == header[0].message and got[0].level == "error"
    assert S.LintCache(None).get("x") is None
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert S.LintCache(broken).data == {}


def test_readme_and_example_follow_writing_rules():
    for text in (S.HOOKS_README, S.EXAMPLE_SCRIPT_DISABLED):
        assert_wording(text)
        assert "~" not in text
        assert not any("!" in line for line in text.splitlines() if not line.lstrip().startswith(("if", "const", "xr.", "Java", "}", "//")) or line.lstrip().startswith("//"))
    meta, issues = S.parse_header(S.EXAMPLE_SCRIPT_DISABLED, stem="example_observe")
    assert (meta.name, meta.items, meta.mode, meta.autorun, meta.bridges) == ("example_observe", ["STORAGE-01"], "custom", False, ["java"])
    assert meta.params == {"keys": ["token", "password"]} and meta.tests == ["MASTG-TEST-0287"] and not issues
    assert not [i for i in S.lint_script(S.EXAMPLE_SCRIPT_DISABLED, "example_observe", compile_check=COMPILE) if i.level == "error"]
    assert "// @xraygun name:" in S.HOOKS_README and "xraygun hooks lint" in S.HOOKS_README


def test_load_script_file_handles_missing_and_disabled(tmp_path):
    meta, issues = S.load_script_file(tmp_path / "missing.js")
    assert meta.disabled and issues[0].level == "error" and "스크립트 읽기 실패" in issues[0].message
    path = _write(tmp_path / "_prelude_like.js", "send(1);\n")
    meta, _ = S.load_script_file(path)
    assert meta.disabled and meta.name == "prelude_like"


# ---------------------------------------------------------------------------- 수정 회귀 (FIX-hooks: L2·L7)

def test_frida16_heuristics_do_not_flag_frida17_member_calls():
    """L2: 왼쪽 경계 (?<![\\w$.]) — 전역 Module·Memory·fetch 만 경고, 식별자 안·속성 접근(올바른 Frida 17 코드)은 제외."""
    source = ("// @xraygun mode: custom\n"
              "const libcModule = Process.getModuleByName(\"libc.so\");\n"
              "libcModule.getExportByName(\"open\");\n"
              "myMemory.readU32(ptr(1));\n"
              "obj.fetch(1);\n"
              "my_enumerateModules({ a: 1 });\n"
              "Module.getExportByName(null, \"open\");\n"
              "Memory.readU32(ptr(1));\n"
              "fetch(2);\n"
              "Process.enumerateModules({ onMatch: function () {} });\n")
    flagged = {(i.line, i.message.split(" →")[0]) for i in S.lint_script(source, "x", compile_check=COMPILE) if "Frida 16" in i.message
               or "GumJS" in i.message}
    assert flagged == {(7, "Frida 16 전용 API 사용 (Module.getExportByName)"), (8, "Frida 16 전용 API 사용 (Memory.readU32)"),
                       (9, "GumJS 미지원 전역 (fetch)"), (10, "Frida 16 전용 API 사용 (콜백형 enumerateModules)")}


def test_hooks_readme_uses_noun_ending_sentences():
    """L7: hooks/README 문장은 명사형 종결 (…된다/…한다 등 서술형 종결 없음)."""
    verbs = re.findall(r"[가-힣]+(?:된다|한다|않는다|받아들인다|있다|없다)(?=[\s.,)]|$)", S.HOOKS_README)
    assert verbs == []
    assert "자동 적용." in S.HOOKS_README and "머리말 없는 파일도 수용" in S.HOOKS_README and "재마스킹" in S.HOOKS_README


# ---------------------------------------------------------------------------- gap-hunt r1: SEM-16 머리말 tests 검증, PK-07 상수

def test_lint_flags_other_platform_and_placeholder_only_mastg_tests():
    from xraygun.hooks.scripts import LINT_RULES_VERSION, SKIPPED_SYNTAX_PREFIX, lint_script, lint_test_refs, parse_header
    assert LINT_RULES_VERSION >= 2 and SKIPPED_SYNTAX_PREFIX == "구문 검사 생략"
    src = ("// @xraygun name: t_android\n// @xraygun platforms: android\n// @xraygun mode: observe\n// @xraygun items: NETWORK-04\n"
           "// @xraygun tests: MASTG-TEST-0282, MASTG-TEST-0396, MASTG-TEST-9999\nconsole.log(1);\n")
    meta, _issues = parse_header(src, stem="t_android")
    messages = [i.message for i in lint_test_refs(meta)]
    assert messages == ["MASTG 테스트 플랫폼 불일치: MASTG-TEST-0396 (ios 전용, 스크립트 android) → 머리말 tests 확인",
                        "알 수 없는 MASTG 테스트 ID: MASTG-TEST-9999 → 머리말 tests 확인"]
    placeholder = ("// @xraygun name: p_android\n// @xraygun platforms: android\n// @xraygun mode: observe\n// @xraygun items: PRIVACY-01\n"
                   "// @xraygun tests: MASTG-TEST-0255, MASTG-TEST-0256\nconsole.log(1);\n")
    meta, _issues = parse_header(placeholder, stem="p_android")
    assert [i.message for i in lint_test_refs(meta)] == ["플레이스홀더 MASTG 테스트만 인용 (MASTG-TEST-0255, MASTG-TEST-0256) → 실제 테스트 ID 추가"]
    both = ("// @xraygun name: b_both\n// @xraygun platforms: android, ios\n// @xraygun mode: observe\n// @xraygun items: NETWORK-04\n"
            "// @xraygun tests: MASTG-TEST-0282, MASTG-TEST-0396\nconsole.log(1);\n")
    meta, _issues = parse_header(both, stem="b_both")
    assert lint_test_refs(meta) == []                                      # 양 플랫폼 스크립트는 어느 플랫폼 테스트든 인용 가능
    issues = lint_script(src, "t_android", compile_check=None)
    assert any(i.level == "warning" and "플랫폼 불일치" in i.message for i in issues)


def test_builtin_catalogue_passes_the_test_reference_rule():
    from xraygun.hooks.scripts import builtin_catalog, lint_test_refs
    bad = {m.name: [i.message for i in lint_test_refs(m)] for m in builtin_catalog() if lint_test_refs(m)}
    assert bad == {}
