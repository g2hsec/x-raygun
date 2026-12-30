"""PLATFORM 항목의 판정 경계 — OWASP MASVS·MASTG·Mobile Top 10 대조에서 좁힌 규칙.

취약은 직접 증거가 있을 때만 쓴다. 규칙마다 '이제 취약이 아닌 경우' 바로 옆에 '그대로 취약인 경우' 를 함께 고정한다. 스크립트가 붙이는 태그의 경계는
tests/test_fp_hooks.py(클립보드·알림·입력 필드), tests/test_phone_recheck_scripts_b.py(접근성·입력 필드), tests/test_builtin_scripts_android.py(WebView) 에 있다."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest

from tests.test_android_checks import PKG, FakeAdb, _fileprovider, android_target, make_ctx, run, write_manifest, write_res_xml
from tests.test_checklist_b_patterns import grep, item

PART = "05_platform.yaml"
ANDROID_LIB = "com/tencent/smtt/sdk/Settings.java"


# ---------------------------------------------------------------------------- 수동 점검표로 넘긴 항목과 표준 매핑

@pytest.mark.parametrize("iid", ["PLATFORM-01", "PLATFORM-02", "PLATFORM-04", "PLATFORM-07", "PLATFORM-08", "PLATFORM-10", "PLATFORM-14", "PLATFORM-16"])
def test_an_item_handed_to_the_manual_list_ends_with_one_verdict_rule(iid):
    it = item(PART, iid)
    lines = it["howto"].strip().splitlines()
    assert it["manual_list"] is True and [n for n, line in enumerate(lines) if line.startswith("[판정]")] == [len(lines) - 1]
    assert "취약" in lines[-1] and "양호" in lines[-1]


@pytest.mark.parametrize("iid, risks", [
    ("PLATFORM-03", {"M6", "M9"}), ("PLATFORM-05", {"M3", "M4", "M8"}), ("PLATFORM-06", {"M4", "M8"}), ("PLATFORM-10", {"M4", "M5", "M8"}),
])
def test_top_ten_mapping_names_the_risk_of_the_weakness(iid, risks):
    """M4: 외부 입력과 파일 이름, M5: 가로챈 통신으로 끼워 넣은 스크립트, M6: 클립보드의 개인정보, M3: 인증 없이 열리는 화면."""
    assert risks <= set(item(PART, iid)["mtop10"])


# ---------------------------------------------------------------------------- PLATFORM-09: WebView 파일 접근

def java(line: str, package: str = "com.acme.app") -> str:
    return "package %s;\nclass Page {\n  void open(WebSettings s, boolean on) {\n    %s\n  }\n}\n" % (package, line)


APP = {"com/acme/app/App.java": java("open();")}


@pytest.mark.parametrize("line, expected", [
    ("s.setAllowFileAccess(true);", "review"), ("s.setAllowFileAccessFromFileURLs(on);", "review"),
    ("s.setAllowFileAccessFromFileURLs(true);", "fail"), ("s.setAllowFileAccess(true); s.setAllowUniversalAccessFromFileURLs(true);", "fail"),
])
def test_file_access_alone_is_a_question_and_a_lifted_file_origin_is_a_weakness(tmp_path, line, expected):
    """setAllowFileAccess(true) 만으로는 로컬 페이지의 스크립트가 다른 파일을 읽지 못한다 (MASTG-TEST-0252)."""
    assert grep(tmp_path, PART, "PLATFORM-09", {"com/acme/app/Page.java": java(line)}).status == expected


def test_a_lifted_file_origin_inside_a_library_is_a_question(tmp_path):
    lifted = java("s.setAllowUniversalAccessFromFileURLs(true);", "com.tencent.smtt.sdk")
    assert grep(tmp_path, PART, "PLATFORM-09", {**APP, ANDROID_LIB: lifted}).status == "review"
    own = java("s.setAllowUniversalAccessFromFileURLs(true);")
    assert grep(tmp_path, PART, "PLATFORM-09", {"com/acme/app/Page.java": own, ANDROID_LIB: lifted}).status == "fail"


@pytest.mark.parametrize("line, expected", [
    ('config.preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")', False), ('[p setValue:@NO forKey:@"allowUniversalAccessFromFileURLs"];', False),
    ('config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")', True), ('[p setValue:@YES forKey:@"allowUniversalAccessFromFileURLs"];', True),
])
def test_turning_the_ios_file_origin_switch_off_is_not_a_weakness(tmp_path, line, expected):
    name = "Web.m" if line.startswith("[") else "Web.swift"
    assert (grep(tmp_path, PART, "PLATFORM-09", {name: line + "\n"}, platform="ios").status == "fail") is expected


# ---------------------------------------------------------------------------- PLATFORM-11: Compose 비밀번호 필드

LOGIN = "package com.acme.app\n@Composable fun Login() {\n    %s\n}\n"
SHOWN = "입력한 글자를 그대로 보이는 Compose 비밀번호 필드"


def test_a_secure_text_field_counts_as_protection(tmp_path):
    field = "SecureTextField(state = pw)"
    assert grep(tmp_path, PART, "PLATFORM-11", {"com/acme/app/Login.kt": LOGIN % field}).status == "pass"
    declared = grep(tmp_path, PART, "PLATFORM-11", {"com/acme/app/Login.kt": "package com.acme.app\nfun SecureTextField(state: State) {}\n"})
    assert declared.status != "pass"                                                     # 같은 이름의 함수 선언은 보호가 아니다


@pytest.mark.parametrize("field, asked", [
    ("SecureTextField(state = pw, textObfuscationMode = TextObfuscationMode.Visible)", True),
    ("SecureTextField(state = pw, textObfuscationMode = if (show) TextObfuscationMode.Visible else TextObfuscationMode.RevealLastTyped)", False),
    ("SecureTextField(state = pw, textObfuscationMode = TextObfuscationMode.Hidden)", False),
])
def test_a_password_field_that_always_shows_its_text_is_asked_about(tmp_path, field, asked):
    """항상 보이는 설정만 묻는다. 표시 전환 단추는 정상 기능이다."""
    result = grep(tmp_path, PART, "PLATFORM-11", {"com/acme/app/Login.kt": LOGIN % field})
    assert result.status == ("review" if asked else "pass") and (SHOWN in result.summary + "\n".join(result.evidence)) is asked, result.summary


# ---------------------------------------------------------------------------- PLATFORM-06: FileProvider

@pytest.mark.parametrize("path, expected", [
    ("/", "fail"), (".", "fail"), ("", "fail"), ("sdcard/../", "fail"), ("data/data/com.example.demoapp/", "fail"), ("data/user/0/com.example.demoapp", "fail"),
    ("data/data/com.example.demoapp/files/share/", "review"), ("storage/emulated/0/Pictures/", "review"),
])
def test_a_root_path_fails_only_when_it_shares_everything(tmp_path, path, expected):
    """root-path 라도 좁은 폴더만 가리키면 files-path 로 공유하는 것과 범위가 같다: 폴더의 내용을 확인한다."""
    target = write_manifest(tmp_path, body=_fileprovider())
    write_res_xml(target, "file_paths", f'<paths><root-path name="r" path="{path}"/></paths>')
    result = run("manifest.fileprovider", make_ctx(target))
    assert result.status == expected and any("<root-path" in line for line in result.evidence), (result.summary, result.evidence)


@pytest.mark.parametrize("level, expected", [("signature", "review"), ("normal", "fail"), ("dangerous", "fail"), (None, "review")])
def test_an_exported_provider_fails_unless_a_permission_keeps_others_out(tmp_path, level, expected):
    """앱이 선언하지 않은 권한(None)의 수준은 다른 앱이 정하므로 매니페스트만으로 취약이라고 쓰지 않는다."""
    name = "com.example.demoapp.READ_FILES"
    declared = f'<permission android:name="{name}" android:protectionLevel="{level}"/>' if level else ""
    provider = _fileprovider(exported="true").replace("<provider ", f'<provider android:permission="{name}" ')
    target = write_manifest(tmp_path, body=provider, permissions=declared)
    write_res_xml(target, "file_paths", '<paths><files-path name="reports" path="reports/"/></paths>')
    result = run("manifest.fileprovider", make_ctx(target))
    assert result.status == expected, (result.summary, result.evidence)


# ---------------------------------------------------------------------------- PLATFORM-03: 기기의 클립보드

CARD = "4111-1111-1111-1111"


def clipboard(text: str, owner: str | None, label: str = "label", state: dict | None = None):
    out = f'Clipboard for user 0:\n  mPrimaryClip=ClipData {{ text/plain "{label}" {{T:{text}}} }}\n' + (f"  mPrimaryClipPackage={owner}\n" if owner else "")
    return run("adb.clipboard", make_ctx(android_target(), adb=FakeAdb(shell={"dumpsys clipboard": out}), state=state))


@pytest.mark.parametrize("owner, expected, words", [
    (PKG, "fail", "다른 앱의 클립보드 읽기로 유출 가능"), ("com.example.notes", "review", "다른 앱(com.example.notes)이 복사한"), (None, "review", "복사한 앱 미확인"),
])
def test_only_a_value_the_target_copied_is_its_weakness(owner, expected, words):
    result = clipboard(CARD, owner)
    assert result.status == expected and words in result.summary and any(CARD in line for line in result.evidence), (result.summary, result.evidence)


@pytest.mark.parametrize("text, label, expected", [
    ("010-1234-5678", "label", "review"), ("고객센터 010-1234-5678", "label", "review"),
    ("010-1234-5678 password=qwer1234", "label", "fail"), ("Summer2026!", "password", "fail"),
])
def test_a_phone_number_alone_is_a_question(text, label, expected):
    """고객센터 번호를 복사하는 단추와 구별되지 않는다. 비밀값과 함께 있으면 그대로 취약이다."""
    assert clipboard(text, PKG, label).status == expected


def test_a_copy_of_another_app_is_not_counted_later(tmp_path):
    state: dict = {}
    assert clipboard(CARD, "com.example.notes", state=state).data["total"] == 0
    assert clipboard("hello", PKG, state=state).status == "pass"
    assert clipboard(CARD, PKG, state=state).data["total"] == 1
