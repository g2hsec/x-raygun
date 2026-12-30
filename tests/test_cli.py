"""CLI(xraygun.cli) 테스트. 오프라인 명령은 main([...]) 직접 호출, 온라인 명령은 백그라운드 스레드의 실제 서버에 대해 실행."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 패키지를 설치하지 않은 환경에서도 pytest 직접 실행 가능
    sys.path.insert(0, str(ROOT))

import hashlib
import json
import os
import re
import shutil
import socket
import threading
import time

import httpx
import pytest
import yaml

from xraygun import report as report_mod
from xraygun import savefile
from xraygun.checklist import builtin_checklists, load_checklist
from xraygun.cli import DEFAULT_SERVER, describe_standard, format_event, main
from xraygun.engine import Engine
from xraygun.models import RAW_VALUES_WARNING, STATUS_KO, Target
from xraygun.server import create_app, make_uvicorn_server
from xraygun.standards import lookup

FIXTURE = ROOT / "tests" / "fixtures" / "cli_checklist.yaml"
PKG = "com.example.demoapp"


@pytest.fixture(autouse=True)
def _wide_console(monkeypatch):
    # 비 TTY 출력 폭을 넓혀 표 셀이 접히지 않게 한다 (cli._console 은 COLUMNS 를 따른다)
    monkeypatch.setenv("COLUMNS", "240")


def _write_project(tmp_path: Path, **target_overrides) -> Path:
    target = {"platform": "android", "package": PKG, "device": "demo"}
    target.update(target_overrides)
    target = {k: v for k, v in target.items() if v is not None}
    tmp_path.mkdir(parents=True, exist_ok=True)
    data = {"name": "CLI 테스트 프로젝트", "checklist": str(FIXTURE), "state_file": None, "run_on_start": False,
            "server": {"host": "127.0.0.1", "port": 8765}, "target": target}
    p = tmp_path / "xraygun.yaml"
    p.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return p


def _ipv6_available() -> bool:
    """이 환경에서 IPv6 루프백 바인드 가능 여부 (일부 샌드박스·컨테이너는 AF_INET6 미지원)."""
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
    except OSError:
        return False
    return True


# --------------------------------------------------------------------------- 픽스처 자체 검증

def test_fixture_checklist_standards_resolve():
    cl = load_checklist(str(FIXTURE))
    assert 6 <= len(cl.items) <= 8
    allowed = {"manifest.debuggable", "source.grep", "adb.root_detection"}
    for it in cl.items:
        assert it.masvs and lookup(it.masvs), it.id
        assert it.maswe and all(lookup(w) for w in it.maswe), it.id
        assert all(lookup(t) for t in it.mastg), it.id
        assert it.mtop10 and all(lookup(m) for m in it.mtop10), it.id
        assert {c.name for c in it.checks} <= allowed, it.id
        if it.method in ("hybrid", "manual"):
            assert len(it.howto) >= 40, it.id
    assert any(not it.checks for it in cl.items)  # 수동 항목 포함


# --------------------------------------------------------------------------- 오프라인 명령

def test_no_command_prints_help(capsys):
    assert main([]) == 1
    assert "init" in capsys.readouterr().out


def test_help_and_version(capsys):
    assert main(["--help"]) == 0
    assert "status" in capsys.readouterr().out
    assert main(["--version"]) == 0
    assert "xraygun" in capsys.readouterr().out


def test_usage_error_exit_code_1(capsys):
    assert main(["set"]) == 1
    err = capsys.readouterr().err
    assert "오류" in err and "ITEM" in err


def test_init_creates_template_and_refuses_overwrite(tmp_path, capsys):
    out = tmp_path / "xraygun.yaml"
    assert main(["init", "-o", str(out), "--name", "테스트 프로젝트"]) == 0
    text = out.read_text(encoding="utf-8")
    assert 'name: "테스트 프로젝트"' in text and "target:" in text
    assert str(out) in capsys.readouterr().out
    assert main(["init", "-o", str(out)]) == 1
    assert "이미 존재" in capsys.readouterr().err


def test_items_with_project_file(tmp_path, capsys):
    proj = _write_project(tmp_path)
    assert main(["items", "-p", str(proj)]) == 0
    out = capsys.readouterr().out
    for token in ("RESILIENCE-02", "MASVS-RESILIENCE-4", "MASWE-0063", "MASTG-TEST-0226", "M7", "MASVS", "MASWE", "MASTG", "Top10"):
        assert token in out
    assert "항목 8개" in out


def test_items_filters_and_json(tmp_path, capsys):
    proj = _write_project(tmp_path)
    assert main(["items", "-p", str(proj), "--group", "RESILIENCE"]) == 0
    out = capsys.readouterr().out
    assert "RESILIENCE-01" in out and "STORAGE-01" not in out

    assert main(["items", "-p", str(proj), "--platform", "ios"]) == 0
    out = capsys.readouterr().out
    assert "RESILIENCE-03" in out and "RESILIENCE-02" not in out and "PLATFORM-01" not in out

    assert main(["items", "-p", str(proj), "--json", "--group", "storage,privacy"]) == 0
    data = json.loads(capsys.readouterr().out)
    ids = [it["id"] for it in data["items"]]
    assert ids == ["STORAGE-01", "STORAGE-02", "STORAGE-03", "PRIVACY-01"]
    assert data["items"][0]["masvs"] == "MASVS-STORAGE-1"
    assert data["items"][0]["group_title"].startswith("저장소")
    assert data["checklist"]["version"] == "0.1"


def test_items_with_checklist_override(capsys):
    assert main(["items", "--checklist", str(FIXTURE), "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["items"]) == 8


def test_items_missing_project_file_is_error(tmp_path, capsys):
    assert main(["items", "-p", str(tmp_path / "none.yaml")]) == 1
    err = capsys.readouterr().err
    assert "프로젝트 설정 파일 없음" in err and "none.yaml" in err


@pytest.mark.skipif("mobile_masvs_ko" not in builtin_checklists(), reason="내장 체크리스트(mobile_masvs_ko) 미생성")
def test_items_demo(capsys):
    assert main(["items", "--demo", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["items"] and all(it["masvs"] for it in data["items"])


def test_checks_lists_plugins(capsys):
    assert main(["checks"]) == 0
    out = capsys.readouterr().out
    for name in ("manifest.debuggable", "source.grep", "adb.root_detection"):
        assert name in out
    assert main(["checks", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert {"name", "description", "platforms"} <= set(data[0])


def test_checklists_command(capsys):
    assert main(["checklists"]) == 0
    out = capsys.readouterr().out
    assert ("내장 체크리스트" in out) or ("mobile_masvs_ko" in out)
    assert main(["checklists", "--json"]) == 0
    assert isinstance(json.loads(capsys.readouterr().out), list)


def test_standards_lookup(capsys):
    assert main(["standards", "MASWE-0063", "MASTG-TEST-0226", "MASVS-RESILIENCE-4", "M7"]) == 0
    out = capsys.readouterr().out
    assert "Debug Mechanisms Not Disabled" in out
    assert "Debuggable Flag Enabled" in out
    assert "Insufficient Binary Protections" in out
    assert "MASVS-RESILIENCE-4" in out and "mas.owasp.org" in out


def test_standards_unknown_id(capsys):
    assert main(["standards", "MASWE-0006", "MASWE-9999"]) == 1
    captured = capsys.readouterr()
    assert "알 수 없는 표준 ID" in captured.err and "MASWE-0006" in captured.out
    assert main(["standards", "--json", "MASWE-0006"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["masvs"] == ["MASVS-STORAGE-2"] and rows[0]["kind"] == "MASWE"


def test_describe_standard_mastg_derives_masvs():
    row = describe_standard("mastg-test-0226")
    assert row and row["id"] == "MASTG-TEST-0226" and "MASVS-RESILIENCE-4" in row["masvs"]
    assert describe_standard("M99") is None


def test_doctor_without_project(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)  # 기본 xraygun.yaml 이 없는 디렉터리
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    for tool in ("adb", "idevice_id", "apktool", "jadx", "androguard"):
        assert tool in out
    assert "설치" in out and "연결된 기기 0대 (자세히: xraygun devices)" in out and "후킹 상태는 프로젝트 설정(-p FILE 또는 --demo)이 있을 때 점검" in out


def test_doctor_with_demo_project(tmp_path, capsys):
    proj = _write_project(tmp_path)
    assert main(["doctor", "-p", str(proj)]) == 0
    out = capsys.readouterr().out
    assert "Android 기기" in out and "연결됨" in out and "시뮬레이션" in out
    assert "기기 사용자" in out and "기기 모니터" in out and "macOS/Linux 또는 WSL2" in out  # iOS 기기 점검 환경 안내
    assert main(["doctor", "--demo", "ios", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    ios_row = next(r for r in data["rows"] if r["component"] == "iOS 기기")
    assert ios_row["installed"] is True


def test_doctor_device_user_and_monitor_rows(tmp_path, capsys):
    """doctor: 기기 사용자 프로필(pm list users)과 대상 사용자, 기기 모니터(engine.device_poll) 행. Windows 설치 안내 포함."""
    from xraygun.cli import DOCTOR_TOOLS, IOS_TOOLS_PLATFORM_NOTE, LIBIMOBILEDEVICE_HINT, doctor_rows
    from xraygun.config import load_project

    rows = doctor_rows(load_project(str(_write_project(tmp_path))))
    user_row = next(r for r in rows if r["component"] == "기기 사용자")
    assert user_row["installed"] is True and user_row["status"] == "사용자 2개"
    assert "0(Owner), 10(Work profile)" in user_row["detail"] and "자동 탐지" in user_row["detail"]
    monitor = next(r for r in rows if r["component"] == "기기 모니터")
    assert monitor["status"] == "5초 주기" and "max_parallel=4" in monitor["detail"] and "watch_inputs=on" in monitor["detail"]
    rows = doctor_rows(load_project(str(_write_project(tmp_path / "w", extra={"user": 10}))))
    assert "대상 사용자 10 (target.extra.user)" in next(r for r in rows if r["component"] == "기기 사용자")["detail"]
    rows = doctor_rows(load_project(str(_write_project(tmp_path / "x", extra={"user": 150}))))
    bad = next(r for r in rows if r["component"] == "기기 사용자")
    assert bad["installed"] is False and "150" in bad["hint"]
    rows = doctor_rows(load_project(str(_write_project(tmp_path / "off", device="no-such-serial-0000"))))
    assert not any(r["component"] == "기기 사용자" for r in rows) and any(r["component"] == "기기 모니터" for r in rows)
    # Windows 설치 안내: Android 도구 힌트마다 Windows 줄, libimobiledevice 는 WSL2 안내
    for name, _purpose, platform, hint in DOCTOR_TOOLS:
        if platform == "android":
            assert "Windows:" in hint, name
    assert "WSL2" in LIBIMOBILEDEVICE_HINT and "WSL2" in IOS_TOOLS_PLATFORM_NOTE and "!" not in IOS_TOOLS_PLATFORM_NOTE
    assert any(name == "apksigner" for name, *_ in DOCTOR_TOOLS)


def test_pull_demo_and_update(tmp_path, capsys):
    proj = _write_project(tmp_path)
    out_dir = tmp_path / "apk"
    assert main(["pull", "-p", str(proj), "--out", str(out_dir), "--decompile"]) == 0
    out = capsys.readouterr().out
    assert (out_dir / "base.apk").is_file()
    assert "apk: apk/base.apk" in out and "권장 값" in out and "base APK" in out
    assert yaml.safe_load(proj.read_text(encoding="utf-8"))["target"].get("apk") is None  # --update 없이는 미변경
    # 산출물 정보: <evidence_dir>/artifact.json (sha256, 크기, 버전, SDK, debuggable, 수집 시각) 저장 후 출력
    artifact_path = tmp_path / ".xraygun" / "evidence" / "artifact.json"
    assert artifact_path.is_file() and "산출물 정보 저장" in out and "version: 1.4.2 (versionCode 142)" in out
    art = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert art["package"] == PKG and art["sha256"] == hashlib.sha256((out_dir / "base.apk").read_bytes()).hexdigest()
    assert art["size"] == (out_dir / "base.apk").stat().st_size and art["version"] == "1.4.2" and art["version_code"] == 142
    assert art["min_sdk"] == 21 and art["target_sdk"] == 28 and art["debuggable"] is True and art["collected_at"]
    assert art["path"] == str(out_dir / "base.apk") and art["splits"] == []

    assert main(["pull", "-p", str(proj), "--out", str(out_dir), "--update"]) == 0
    data = yaml.safe_load(proj.read_text(encoding="utf-8"))
    assert data["target"]["apk"] == "apk/base.apk"
    assert data["target"]["package"] == PKG and data["name"] == "CLI 테스트 프로젝트"
    assert "설정 파일 갱신" in capsys.readouterr().out
    assert main(["pull", "-p", str(proj), "--out", str(out_dir), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["base"].endswith("base.apk") and payload["artifact"]["sha256"] == art["sha256"] and payload["suggest"]["apk"] == "apk/base.apk"


def test_pull_update_keeps_the_comments_of_the_settings_file(tmp_path, monkeypatch, capsys):
    """빠른 시작(init → pull --update)대로 하면 설정 파일의 설명이 모두 지워지던 문제."""
    from xraygun.config import load_project, render_project_template

    proj = tmp_path / "xraygun.yaml"
    before = render_project_template().replace("package: com.example.app  ", f"package: {PKG}").replace("  device:    ", "  device: demo")
    proj.write_text(before, encoding="utf-8")
    assert main(["pull", "-p", str(proj), "--out", str(tmp_path / "apk"), "--update"]) == 0
    after = proj.read_text(encoding="utf-8")
    changed = [(a, b) for a, b in zip(before.splitlines(), after.splitlines(), strict=True) if a != b]
    assert len(changed) == 1 and changed[0][1].startswith("  apk: ") and changed[0][0].split("#")[1] == changed[0][1].split("#")[1]
    assert Path(load_project(str(proj)).target.apk) == (tmp_path / "apk" / "base.apk").resolve() and "주석은 유지되지" not in capsys.readouterr().out
    assert main(["pull", "--demo", "--update", "--out", str(tmp_path / "other")]) == 1 and not (tmp_path / "other").exists()


def test_unknown_group_is_an_error_not_an_empty_list(capsys):
    assert main(["items", "--group", "CRYPT"]) == 1
    assert "없는 분류: CRYPT" in capsys.readouterr().err


def test_pull_list_shows_third_party_packages(tmp_path, capsys):
    """pull --list: 설치된 서드파티 패키지(pm list packages -3 -f)와 versionName 을 보여 target.package 선택을 돕는다 (package 미설정도 가능)."""
    proj = _write_project(tmp_path, package=None)
    assert main(["pull", "-p", str(proj), "--list"]) == 0
    out = capsys.readouterr().out
    assert "설치된 서드파티 패키지" in out and PKG in out and "com.example.other" in out and "1.4.2" in out and "3.0.1" in out
    assert "/data/app/" in out and "com.android.settings" not in out and "target.package" in out
    assert main(["pull", "-p", str(proj), "--list", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    rows = {r["package"]: r for r in data["packages"]}
    assert rows[PKG]["version"] == "1.4.2" and rows[PKG]["path"].endswith("base.apk") and data["user"] is None
    # --list 없이 package 미설정이면 안내와 함께 오류
    assert main(["pull", "-p", str(proj)]) == 1
    assert "pull --list" in capsys.readouterr().err
    # 업무 프로필 사용자 지정: pm list packages --user 10
    proj10 = _write_project(tmp_path / "w", package=None, extra={"user": 10})
    assert main(["pull", "-p", str(proj10), "--list", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["user"] == 10 and [r["package"] for r in data["packages"]] == ["com.example.workapp"]
    bad = _write_project(tmp_path / "bad", extra={"user": "work"})
    assert main(["pull", "-p", str(bad), "--list"]) == 1
    assert "target.extra.user" in capsys.readouterr().err


def _fake_decompile_tools(bin_dir: Path) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    apktool = bin_dir / "apktool"
    apktool.write_text('#!/bin/sh\n# apktool d -f -o OUT APK\nout="$4"\nmkdir -p "$out/res/xml"\n'
                       'name=$(basename "$5" .apk)\n'
                       'if [ "$name" = base ]; then echo "<manifest package=\\"com.x\\"><application/></manifest>"\n'
                       'else echo "<manifest split=\\"$name\\"/>"; fi > "$out/AndroidManifest.xml"\n', encoding="utf-8")
    jadx = bin_dir / "jadx"
    jadx.write_text('#!/bin/sh\n# jadx -d OUT APK\nout="$2"\nmkdir -p "$out/sources/com" "$out/resources"\n'
                    'echo "class A {}" > "$out/sources/com/A.java"\n', encoding="utf-8")
    for tool in (apktool, jadx):
        tool.chmod(0o755)


@pytest.mark.parametrize("columns", ["60", "160"])
def test_pull_table_names_files_relative_to_the_output_directory(tmp_path, monkeypatch, capsys, columns):
    """P14: 추출 파일 표의 파일 열은 추출 디렉터리 기준 이름 (디렉터리 전체 경로는 바로 위 'APK 추출: … → <디렉터리>' 줄 한 곳).
    수정 전에는 절대 경로를 표 열 폭에서 접어 약 100자 TMPDIR 에서 'split_config.arm64_v8a.apk' 가 접힘 경계에서 두 줄로 갈라짐
    → test_pull_decompiles_feature_splits_and_merges_extra_manifests 가 TMPDIR 길이에 따라 실패 (Python 3.10·3.13 공통)."""
    import xraygun.checks.adb as adb_mod

    names = ("split_config.arm64_v8a.apk", "base.apk", "split_feature_pay.apk")

    def fake_pull(adb, pkg, dest_dir, user=None):
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        for name in names:
            (dest / name).write_bytes(b"PK\x05\x06" + b"\x00" * 18)
        return [str(dest / name) for name in names]

    monkeypatch.setattr(adb_mod, "pull_apk", fake_pull)
    monkeypatch.setenv("COLUMNS", columns)
    proj = _write_project(tmp_path)
    out_dir = tmp_path / ("long_directory_name_" * 6) / "apk"                     # 콘솔 폭보다 긴 추출 경로
    assert main(["pull", "-p", str(proj), "--out", str(out_dir)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert any(line.startswith(f"APK 추출: {PKG} (") and line.endswith(f" → {out_dir}") for line in lines), lines
    rows = {line.split()[0]: line for line in lines if line.split() and line.split()[0] in names}
    assert set(rows) == set(names), lines                                       # 파일 이름이 한 줄·한 단어로 남음
    head = lines.index(next(line for line in lines if line.startswith("추출 파일 3개")))
    table = lines[head:lines.index(next(line for line in lines if line.startswith("산출물 정보 저장: ")))]
    assert not any("long_directory_name_" in line for line in table), table      # 표에는 디렉터리 경로 조각 없음
    if columns == "160":
        assert "디컴파일 제외" in rows["split_config.arm64_v8a.apk"] and "base APK" in rows["base.apk"]
        assert "feature split" in rows["split_feature_pay.apk"]


@pytest.mark.skipif(not shutil.which("sh"), reason="호스트 sh 없음")
def test_pull_decompiles_feature_splits_and_merges_extra_manifests(tmp_path, monkeypatch, capsys):
    """feature split 은 base.apk 와 함께 <out>/decompiled/{apktool,jadx}_<이름> 으로 디컴파일하고 source_dir 은 부모 디렉터리,
    split_config.* 는 '디컴파일 제외' 로 표기, feature split 매니페스트는 target.extra.manifests 로 제안·갱신한다."""
    import xraygun.checks.adb as adb_mod

    def fake_pull(adb, pkg, dest_dir, user=None):
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        paths = []
        for name in ("split_config.arm64_v8a.apk", "base.apk", "split_feature_pay.apk"):  # pm path 순서가 base 먼저가 아니어도 됨
            (dest / name).write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            paths.append(str(dest / name))
        return paths

    monkeypatch.setattr(adb_mod, "pull_apk", fake_pull)
    _fake_decompile_tools(tmp_path / "bin")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}")
    proj = _write_project(tmp_path, extra={"user": 0})
    out_dir = tmp_path / "apk"
    assert main(["pull", "-p", str(proj), "--out", str(out_dir), "--decompile", "--update"]) == 0
    out = capsys.readouterr().out
    assert "split_config.arm64_v8a.apk" in out and "디컴파일 제외" in out and "feature split" in out
    dec = out_dir / "decompiled"
    assert (dec / "apktool_base" / "AndroidManifest.xml").is_file() and (dec / "jadx_base" / "sources" / "com" / "A.java").is_file()
    assert (dec / "apktool_split_feature_pay" / "AndroidManifest.xml").is_file() and (dec / "jadx_split_feature_pay" / "sources").is_dir()
    assert not (dec / "apktool_split_config.arm64_v8a").exists() and not (dec / "jadx_split_config.arm64_v8a").exists()
    assert "apk: apk/base.apk" in out and "manifest: apk/decompiled/apktool_base/AndroidManifest.xml" in out
    assert "source_dir: apk/decompiled" in out and "- apk/decompiled/apktool_split_feature_pay/AndroidManifest.xml" in out
    data = yaml.safe_load(proj.read_text(encoding="utf-8"))["target"]
    assert data["apk"] == "apk/base.apk" and data["source_dir"] == "apk/decompiled"
    assert data["manifest"] == "apk/decompiled/apktool_base/AndroidManifest.xml"
    assert data["extra"] == {"user": 0, "manifests": ["apk/decompiled/apktool_split_feature_pay/AndroidManifest.xml"]}  # 기존 extra 보존
    # 갱신된 설정으로 manifest.* 가 split 매니페스트를 병합 로드한다
    from xraygun.checks import get_check
    from xraygun.checks.android_manifest import load_manifest
    from xraygun.config import load_project
    from xraygun.models import CheckItem
    from xraygun.checks import CheckContext

    cfg = load_project(str(proj))
    info, r = load_manifest(CheckContext(target=cfg.target, item=CheckItem(id="X", group="X", title="x"), state={}))
    assert r is None and len(info.extra_sources) == 1 and "(+split manifest 1개)" in info.source
    assert get_check("manifest.debuggable").fn(CheckContext(target=cfg.target, item=CheckItem(id="X", group="X", title="x"), state={}), {}).status == "pass"


def test_pull_rejects_ios_target(tmp_path, capsys):
    proj = _write_project(tmp_path, platform="ios")
    assert main(["pull", "-p", str(proj)]) == 1
    assert "Android" in capsys.readouterr().err


def test_offline_server_commands_fail_cleanly(capsys):
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    assert main(["status", "--server", url]) == 1
    assert "서버 연결 실패" in capsys.readouterr().err
    assert main(["watch", "--server", url, "--timeout", "2"]) == 1
    assert "서버 연결 실패" in capsys.readouterr().err
    assert DEFAULT_SERVER == "http://127.0.0.1:8765"


def test_serve_warns_when_bound_to_non_loopback(tmp_path, monkeypatch, capsys):
    """루프백이 아닌 바인드: 서버 기동 전에 실제 수신 주소와 노출 주의 한 줄(stderr)을 출력하고, 루프백 바인드에는 stderr 출력이 없다."""
    import uvicorn

    monkeypatch.setattr(uvicorn.Server, "run", lambda self: None)
    proj = _write_project(tmp_path)
    port = _free_port()
    assert main(["serve", "-p", str(proj), "--host", "0.0.0.0", "--port", str(port)]) == 0
    captured = capsys.readouterr()
    assert f"대시보드: http://127.0.0.1:{port} (수신 주소 0.0.0.0:{port})" in captured.out
    err_lines = captured.err.strip().splitlines()
    assert err_lines == [f"주의: 0.0.0.0:{port} 바인딩 → 인증 없는 대시보드와 증적 원문이 네트워크에 노출됨, 신뢰할 수 있는 망에서만 사용", RAW_VALUES_WARNING]

    loopbacks = ["127.0.0.1", "localhost"]
    if _ipv6_available():
        loopbacks.append("::1")  # 이 환경에서 IPv6 바인드가 가능할 때만 (일부 샌드박스는 Address family 미지원)
    for host in loopbacks:
        assert main(["serve", "-p", str(proj), "--host", host, "--port", str(port)]) == 0
        captured = capsys.readouterr()
        assert "대시보드: http://" in captured.out and "수신 주소" not in captured.out
        assert captured.err.strip() == RAW_VALUES_WARNING, host
    from xraygun.server import is_loopback_host
    assert all(is_loopback_host(h) for h in ("127.0.0.1", "localhost", "::1", "[::1]")) and not is_loopback_host("0.0.0.0")

    assert main(["serve", "--help"]) == 0
    assert "인증 없이 노출" in capsys.readouterr().out


def test_start_warns_when_bound_to_non_loopback(tmp_path, monkeypatch, capsys):
    """start 도 TUI 를 띄우기 전에 같은 주의 한 줄을 낸다 (TUI 는 실행하지 않도록 대체)."""
    from xraygun import cli

    class FakeApp:
        def __init__(self, *args, **kwargs):
            pass

        def run(self):
            return None

    monkeypatch.setattr(cli, "_import_tui", lambda: FakeApp)
    proj = _write_project(tmp_path)
    port = _free_port()
    assert main(["start", "-p", str(proj), "--host", "0.0.0.0", "--port", str(port)]) == 0
    captured = capsys.readouterr()
    assert captured.err.strip().splitlines() == [
        f"주의: 0.0.0.0:{port} 바인딩 → 인증 없는 대시보드와 증적 원문이 네트워크에 노출됨, 신뢰할 수 있는 망에서만 사용", RAW_VALUES_WARNING]
    assert main(["start", "-p", str(proj), "--host", "127.0.0.1", "--port", str(port)]) == 0
    assert capsys.readouterr().err.strip() == RAW_VALUES_WARNING


@pytest.mark.parametrize("spelling", ["[::1]", "::1"])
def test_serve_binds_the_ipv6_loopback_written_with_or_without_brackets(spelling, tmp_path, monkeypatch, capsys):
    """P14-1(b): '--host [::1]'·'--host ::1' 모두 바인드 검사·uvicorn 설정은 대괄호 없는 '::1', 대시보드 안내·표식 .server.json·중복 서버 확인은
    http://[::1]:PORT. 이 검증 환경은 IPv6 소켓을 열 수 없어(EAFNOSUPPORT) 바인드 검사와 uvicorn 실행은 기록만 한다."""
    import uvicorn
    from xraygun import cli

    seen: dict = {"probed": []}
    monkeypatch.setattr(cli, "_check_bind", lambda host, port: seen.setdefault("check", (host, port)))
    monkeypatch.setattr(uvicorn.Server, "run", lambda self: seen.setdefault("uvicorn", (self.config.host, self.config.port)))
    monkeypatch.setattr(cli, "_probe_project_server", lambda url, local: seen["probed"].append(url) or False)
    real_write = cli._write_server_marker

    def record_marker(cfg, url):
        path = real_write(cfg, url)
        seen["marker"] = json.loads(path.read_text(encoding="utf-8"))["url"] if path else None
        return path

    monkeypatch.setattr(cli, "_write_server_marker", record_marker)
    proj = _write_project(tmp_path)
    port = _free_port()
    assert main(["serve", "-p", str(proj), "--host", spelling, "--port", str(port)]) == 0
    captured = capsys.readouterr()
    assert seen["check"] == ("::1", port) and seen["uvicorn"] == ("::1", port)
    assert f"대시보드: http://[::1]:{port}" in captured.out and "수신 주소" not in captured.out and captured.err.strip() == RAW_VALUES_WARNING
    assert seen["marker"] == f"http://[::1]:{port}" and seen["probed"] == [f"http://[::1]:{port}"]
    assert not (tmp_path / ".xraygun" / ".server.json").exists()                 # 종료 시 표식 삭제


def test_check_bind_strips_ipv6_brackets_and_names_the_bracketed_address(monkeypatch):
    """P14-1(b): 바인드 검사는 getaddrinfo·bind 에 대괄호 없는 주소를 넘기고 (대괄호 표기는 '호스트 해석 실패'였음), 오류 문구의 주소는 [주소]:포트."""
    import errno as errno_mod

    from xraygun import cli

    calls: dict = {"gai": [], "bind": []}
    failure: dict = {"errno": None}

    def fake_getaddrinfo(host, port, *args, **kwargs):
        calls["gai"].append(host)
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (host, port, 0, 0))]

    class FakeSock:
        def __init__(self, *a):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def setsockopt(self, *a):
            pass

        def bind(self, addr):
            calls["bind"].append(addr)
            if failure["errno"]:
                raise OSError(failure["errno"], os.strerror(failure["errno"]))

    monkeypatch.setattr(cli.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(cli.socket, "socket", FakeSock)
    for spelling in ("[::1]", "::1", " [::1] "):
        cli._check_bind(spelling, 8925)
    assert calls["gai"] == ["::1"] * 3 and calls["bind"] == [("::1", 8925, 0, 0)] * 3
    failure["errno"] = errno_mod.EADDRINUSE
    with pytest.raises(cli.CliError) as e:
        cli._check_bind("[::1]", 8925)
    assert str(e.value) == "포트 사용 중: [::1]:8925 → --port 로 다른 포트 지정 또는 기존 x-raygun 프로세스 종료"
    failure["errno"] = errno_mod.EADDRNOTAVAIL
    with pytest.raises(cli.CliError) as e:
        cli._check_bind("[2001:db8::5]", 8925)
    assert str(e.value) == "바인드 불가 주소: 2001:db8::5 → 이 장비의 인터페이스 주소 또는 0.0.0.0 지정"


@pytest.mark.skipif(not _ipv6_available(), reason="IPv6 소켓 미지원 환경 (AF_INET6 바인드 불가) → 실제 [::1] 바인드 시험 생략")
def test_real_server_binds_the_ipv6_loopback_from_the_bracketed_spelling():
    """P14-1(b) 실제 소켓: make_uvicorn_server(app, '[::1]', port) 가 [::1] 에서 응답하고, 같은 포트의 바인드 검사는 '포트 사용 중: [::1]:PORT'."""
    from xraygun import cli

    engine = Engine(load_checklist(str(FIXTURE)), Target(platform="android", package=PKG, device="demo"), run_on_start=False)
    with socket.socket(socket.AF_INET6) as s:
        s.bind(("::1", 0))
        port = s.getsockname()[1]
    server = make_uvicorn_server(create_app(engine), "[::1]", port)
    thread = threading.Thread(target=server.run, name="xraygun-ipv6-server", daemon=True)
    thread.start()
    try:
        deadline = time.time() + 20
        while not server.started:
            assert thread.is_alive() and time.time() < deadline, "IPv6 서버 시작 실패"
            time.sleep(0.05)
        assert httpx.get(f"http://[::1]:{port}/api/summary", timeout=10, trust_env=False).status_code == 200
        with pytest.raises(cli.CliError) as e:
            cli._check_bind("[::1]", port)
        assert str(e.value).startswith(f"포트 사용 중: [::1]:{port} → ")
    finally:
        server.should_exit = True
        thread.join(timeout=15)


def test_serve_banner_brackets_ipv6_listen_addresses_and_warns_for_the_ipv6_wildcard(tmp_path, monkeypatch, capsys):
    """P14-1(a): IPv6 전체 바인드(::)의 접속 주소는 [::1] (V6ONLY 소켓이라 127.0.0.1 로는 닿지 않음), 수신 주소·노출 주의는 [주소]:포트 표기.
    루프백이 아닌 IPv6 주소는 접속 주소와 수신 주소가 같아 '(수신 주소 …)' 를 붙이지 않는다."""
    import uvicorn
    from xraygun import cli

    probed: list[str] = []
    monkeypatch.setattr(cli, "_check_bind", lambda host, port: None)
    monkeypatch.setattr(uvicorn.Server, "run", lambda self: None)
    monkeypatch.setattr(cli, "_probe_project_server", lambda url, local: probed.append(url) or False)
    proj = _write_project(tmp_path)
    port = _free_port()
    assert main(["serve", "-p", str(proj), "--host", "::", "--port", str(port)]) == 0
    captured = capsys.readouterr()
    assert f"대시보드: http://[::1]:{port} (수신 주소 [::]:{port})" in captured.out
    assert captured.err.strip().splitlines() == [f"주의: [::]:{port} 바인딩 → 인증 없는 대시보드와 증적 원문이 네트워크에 노출됨, 신뢰할 수 있는 망에서만 사용", RAW_VALUES_WARNING]
    assert main(["serve", "-p", str(proj), "--host", "[2001:db8::5]", "--port", str(port)]) == 0
    captured = capsys.readouterr()
    assert f"대시보드: http://[2001:db8::5]:{port}\n" in captured.out and "수신 주소" not in captured.out
    assert captured.err.strip().splitlines() == [
        f"주의: [2001:db8::5]:{port} 바인딩 → 인증 없는 대시보드와 증적 원문이 네트워크에 노출됨, 신뢰할 수 있는 망에서만 사용", RAW_VALUES_WARNING]
    assert probed == [f"http://[::1]:{port}", f"http://[2001:db8::5]:{port}"]
    assert not any(url.startswith("http://::") or url.startswith("http://2001") for url in probed)


def test_serve_and_start_fail_fast_when_port_busy(server_url, tmp_path, capsys):
    """포트가 사용 중이면 엔진·TUI 를 만들기 전에 한국어 오류와 종료 코드 1 로 끝난다 (uvicorn 의 영문 오류·종료 코드 3 대신)."""
    proj = _write_project(tmp_path)
    port = server_url.rsplit(":", 1)[1]
    assert main(["serve", "-p", str(proj), "--port", port]) == 1
    err = capsys.readouterr().err
    assert "포트 사용 중" in err and f"127.0.0.1:{port}" in err and "--port" in err
    assert main(["start", "-p", str(proj), "--port", port]) == 1
    assert "포트 사용 중" in capsys.readouterr().err


def test_doctor_labels_unconnected_device_as_unconnected(tmp_path):
    """doctor: 기기 미연결 상태 라벨은 '미연결' (이전 '연결 안 됨' 표기 제거)."""
    from xraygun.cli import doctor_rows
    from xraygun.config import load_project

    android = doctor_rows(load_project(str(_write_project(tmp_path, device="no-such-serial-0000"))))
    row = next(r for r in android if r["component"] == "Android 기기")
    assert row["installed"] is False and row["status"] == "미연결" and row["hint"]
    ios_proj = tmp_path / "ios.yaml"
    ios_proj.write_text(_write_project(tmp_path, platform="ios", device="00000000-0000000000000000").read_text(encoding="utf-8"),
                        encoding="utf-8")
    ios = doctor_rows(load_project(str(ios_proj)))
    row = next(r for r in ios if r["component"] == "iOS 기기")
    assert row["installed"] is False and row["status"] == "미연결"
    assert all("연결 안 됨" not in r["status"] for r in android + ios)


def test_run_409_prints_detail_with_include_locked_hint(monkeypatch, capsys):
    """run ITEM: 잠금 항목의 409 거부는 --include-locked 안내를 출력하고 종료 코드 1. --include-locked 는 unlock=true 전달."""
    from xraygun import cli

    calls: list[tuple[str, str, dict | None]] = []

    def fake_request(server, method, path, **kwargs):
        calls.append((method, path, kwargs.get("params")))
        if "LOCKED" in path:
            raise cli.CliError("서버 응답 오류 409: 수동 판정 고정 항목 → 잠금 유지 (자동 결과로 교체하려면 unlock=true 지정)",
                               status=409, detail="수동 판정 고정 항목 → 잠금 유지 (자동 결과로 교체하려면 unlock=true 지정)")
        if "MISSING" in path:
            raise cli.CliError("서버 응답 오류 404: 알 수 없는 항목: MISSING-01", status=404, detail="알 수 없는 항목: MISSING-01")

    monkeypatch.setattr(cli, "_request", fake_request)
    assert main(["run", "LOCKED-01", "MISSING-01", "OK-01"]) == 1
    captured = capsys.readouterr()
    locked_line = next(line for line in captured.err.splitlines() if "LOCKED-01" in line)
    assert locked_line == "오류: LOCKED-01: 직접 정한 판정이 고정되어 있어 실행하지 않음 → 고정을 풀고 다시 점검하려면 --include-locked 추가"
    missing_line = next(line for line in captured.err.splitlines() if "MISSING-01" in line)
    assert "서버 응답 오류 404" in missing_line and "--include-locked" not in missing_line
    assert "OK-01: 자동 점검 실행 요청 완료" in captured.out and "잠금 해제" not in captured.out
    assert calls == [("POST", "/api/items/LOCKED-01/run", None), ("POST", "/api/items/MISSING-01/run", None),
                     ("POST", "/api/items/OK-01/run", None)]

    assert main(["run", "OK-01", "LOCKED-01", "--include-locked"]) == 1  # 가짜 서버는 LOCKED 를 계속 거부
    captured = capsys.readouterr()
    assert calls[-2:] == [("POST", "/api/items/OK-01/run", {"unlock": "true"}),
                          ("POST", "/api/items/LOCKED-01/run", {"unlock": "true"})]
    assert "OK-01: 자동 점검 실행 요청 완료 (수동 판정 고정 항목이면 잠금 해제, 자동 결과 없으면 수동 판정 유지)" in captured.out

    assert main(["run", "--help"]) == 0
    assert "--include-locked" in capsys.readouterr().out


def test_doctor_groups_hints_once(tmp_path, monkeypatch, capsys):
    """doctor: 같은 조치(libimobiledevice 계열)는 표 아래에 한 번만, 120열에서도 표가 접히지 않는다."""
    monkeypatch.setenv("COLUMNS", "120")
    monkeypatch.chdir(tmp_path)
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "조치" not in out.splitlines()[2]  # 표 머리글에는 조치 열이 없음
    hint_count = out.count("libimobiledevice 설치 후")
    if shutil.which("idevice_id") is None:
        assert hint_count == 1 and "idevice_id, ideviceinfo, idevicesyslog, idevicescreenshot:" in out
    else:
        assert hint_count == 0
    for row_tool in ("adb", "idevice_id", "apktool", "jadx", "androguard"):
        assert any(line.startswith(f" {row_tool} ") for line in out.splitlines()), row_tool


# --------------------------------------------------------------------------- 리포트 모듈

def _engine_snapshot() -> dict:
    engine = Engine(load_checklist(str(FIXTURE)), Target(platform="android", package=PKG, device="demo"), run_on_start=False)
    engine._apply_platform_na()
    return engine.snapshot()


def test_render_markdown_has_standard_columns():
    md = report_mod.render_markdown(_engine_snapshot())
    assert "| ID | 항목 | 심각도 | 방식 | 상태 | MASVS | MASWE | MASTG | Top10 | 비고 |" in md
    assert "MASWE-0063" in md and "MASTG-TEST-0226" in md
    assert "⚠" not in md  # 경고 픽토그램 미사용


def test_render_json_structure():
    snap = _engine_snapshot()
    data = json.loads(report_mod.render_json(snap))
    assert data["format"] == "xraygun-report" and data["summary"]["total"] == 8
    by_id = {it["id"]: it for it in data["items"]}
    item = by_id["RESILIENCE-02"]
    assert item["standards"]["masvs"]["id"] == "MASVS-RESILIENCE-4"
    assert item["standards"]["maswe"][0] == {"id": "MASWE-0063", "title": "Debug Mechanisms Not Disabled",
                                            "url": "https://mas.owasp.org/MASWE/MASVS-RESILIENCE/MASWE-0063/"}
    assert item["standards"]["mtop10"][0]["title"] == "Insufficient Binary Protections"
    assert item["status_ko"] == STATUS_KO[item["status"]]
    assert by_id["RESILIENCE-03"]["status"] == "na"  # iOS 전용 항목은 Android 대상에서 해당없음


def test_format_event_levels():
    log_ev = {"type": "log", "log": {"ts": "2026-01-01T00:00:00+09:00", "level": "warn", "msg": "확인 필요", "item": "STORAGE-01"}}
    assert format_event(log_ev, "info") and "WARN" in format_event(log_ev, "info")
    assert format_event(log_ev, "fail") is None
    item_ev = {"type": "item", "item": {"id": "STORAGE-01", "state": {"status": "fail", "note": "비고", "updated_at": "2026-01-01T00:00:00+09:00"}}}
    line = format_event(item_ev, "fail")
    assert line and "STORAGE-01" in line and "취약" in line and "FAIL" in line
    assert line.startswith("2026-01-01T00:00:00+09:00 FAIL ")
    # running 전환은 updated_at 을 갱신하지 않으며 엔진 항목 이벤트에 ts 가 없을 수 있다 → 빈 시각 대신 현재 시각
    running_ev = {"type": "item", "item": {"id": "STORAGE-04", "state": {"status": "running", "note": "", "updated_at": None}}}
    line = format_event(running_ev, "info")
    assert line and re.match(r"^\d{4}-\d{2}-\d{2}T\S+ INFO  STORAGE-04", line) and "점검중" in line
    # 이벤트 시각이 있으면 우선 사용 (running 은 이전 실행의 updated_at 을 쓰지 않음)
    stale = {"type": "item", "ts": "2026-02-02T00:00:00+09:00",
             "item": {"id": "STORAGE-04", "state": {"status": "running", "note": "", "updated_at": "2026-01-01T00:00:00+09:00"}}}
    assert format_event(stale, "info").startswith("2026-02-02T00:00:00+09:00 INFO ")
    assert format_event({"type": "snapshot", "ts": "t", "project": "p", "summary": {"total": 1, "progress": 0.5, "counts": {}}}, "ok") is None


# --------------------------------------------------------------------------- 온라인 명령 (실제 서버)

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_check_bind_uses_exclusiveaddruse_on_windows(monkeypatch):
    """Windows 의 SO_REUSEADDR 는 사용 중 포트에도 bind 를 허용하므로 win32 에서는 SO_EXCLUSIVEADDRUSE 로 검사한다."""
    from xraygun import cli

    recorded: list[tuple[str, int]] = []

    class FakeSock:
        def __init__(self, *a):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def setsockopt(self, level, opt, value):
            recorded.append((sys.platform, opt))

        def bind(self, addr):
            pass

    monkeypatch.setattr(cli.socket, "socket", FakeSock)
    monkeypatch.setattr(cli.socket, "SO_EXCLUSIVEADDRUSE", 0x7777, raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    cli._check_bind("127.0.0.1", 8801)
    assert recorded and all(opt == 0x7777 for _, opt in recorded)
    recorded.clear()
    monkeypatch.setattr(sys, "platform", "linux")
    cli._check_bind("127.0.0.1", 8801)
    assert recorded and all(opt == socket.SO_REUSEADDR for _, opt in recorded)


def test_main_reconfigures_non_utf8_streams(monkeypatch, capsys):
    """stdout/stderr 가 cp949 등 비 UTF-8 이면 main 이 UTF-8(errors=replace) 로 재설정한다 (Windows 파이프 출력 UnicodeEncodeError 방지)."""
    import io

    class Stream:
        """encoding 속성과 reconfigure 를 가진 최소 텍스트 스트림 (io.StringIO 의 encoding 은 읽기 전용)."""

        def __init__(self, encoding):
            self.buf = io.StringIO()
            self.encoding = encoding
            self.calls: list[dict] = []

        def write(self, text):
            return self.buf.write(text)

        def flush(self):
            pass

        def isatty(self):
            return False

        def getvalue(self):
            return self.buf.getvalue()

        def reconfigure(self, **kwargs):
            self.calls.append(kwargs)
            self.encoding = kwargs["encoding"]

    out, err = Stream("cp949"), Stream("utf-8")
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    assert main(["--version"]) == 0
    assert out.calls == [{"encoding": "utf-8", "errors": "replace"}] and out.encoding == "utf-8"
    assert err.calls == []  # 이미 UTF-8 인 스트림은 그대로
    assert "xraygun" in out.getvalue()


def test_build_engine_passes_engine_options(monkeypatch, tmp_path):
    """_build_engine 은 xraygun.yaml 의 engine(max_parallel, device_poll, watch_inputs) 을 Engine 이 받는 인자만 골라 전달한다."""
    import xraygun.engine as engine_mod
    from xraygun import cli
    from xraygun.config import ProjectConfig, load_project

    captured: dict = {}

    class NewEngine:
        def __init__(self, checklist, target, *, project_name="", state_path=None, run_on_start=True, adb=None, ios=None,
                     max_parallel=4, device_poll=5, watch_inputs=True):
            captured.update(max_parallel=max_parallel, device_poll=device_poll, watch_inputs=watch_inputs, run_on_start=run_on_start)

    class OldEngine:
        def __init__(self, checklist, target, *, project_name="", state_path=None, run_on_start=True, max_parallel=4):
            captured.clear()
            captured.update(max_parallel=max_parallel)

    cfg = load_project(str(_write_project(tmp_path)))
    cfg.engine = {"max_parallel": 2, "device_poll": 9, "watch_inputs": False}
    monkeypatch.setattr(engine_mod, "Engine", NewEngine)
    cli._build_engine(cfg, run_on_start=False)
    assert captured == {"max_parallel": 2, "device_poll": 9, "watch_inputs": False, "run_on_start": False}
    monkeypatch.setattr(engine_mod, "Engine", OldEngine)
    cli._build_engine(cfg, run_on_start=True)
    assert captured == {"max_parallel": 2}
    assert cli._engine_options(ProjectConfig()) == {"max_parallel": 4, "device_poll": 5, "watch_inputs": True}

    class EngineCfg:
        max_parallel = 3
        device_poll = None
        watch_inputs = False

    cfg.engine = EngineCfg()
    assert cli._engine_options(cfg) == {"max_parallel": 3, "device_poll": 5, "watch_inputs": False}


@pytest.fixture(scope="module")
def server_url():
    engine = Engine(load_checklist(str(FIXTURE)), Target(platform="android", package=PKG, device="demo"), run_on_start=False)
    app = create_app(engine)
    port = _free_port()
    server = make_uvicorn_server(app, "127.0.0.1", port)
    thread = threading.Thread(target=server.run, name="xraygun-test-server", daemon=True)
    thread.start()
    deadline = time.time() + 20
    while not server.started and time.time() < deadline:
        if not thread.is_alive():
            raise RuntimeError("테스트 서버 스레드 종료")
        time.sleep(0.05)
    assert server.started, "테스트 서버 시작 실패"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=15)


def _snapshot(url: str) -> dict:
    return httpx.get(url + "/api/snapshot", timeout=10).json()


def _item(url: str, item_id: str) -> dict:
    return next(it for it in _snapshot(url)["items"] if it["id"] == item_id)


def test_status_table_and_json(server_url, capsys):
    assert main(["status", "--server", server_url]) == 0
    out = capsys.readouterr().out
    assert "취약 0건" in out and "8개 항목 중 7개 적용" in out and "해당없음" in out       # RESILIENCE-03 (iOS 전용)
    assert "xraygun run --all" in out                                                  # 아직 점검하지 않은 서버의 다음 할 일

    assert main(["status", "--server", server_url, "--wide"]) == 0                     # 항목 표
    out = capsys.readouterr().out
    assert "진행률" in out and "STORAGE-01" in out and "RESILIENCE-02" in out and "비고" in out

    assert main(["status", "--server", server_url, "--json"]) == 0
    snap = json.loads(capsys.readouterr().out)
    assert snap["type"] == "snapshot" and len(snap["items"]) == 8
    assert main(["status", "--server", server_url, "--json", "--group", "privacy", "--status", "pending"]) == 0
    assert {it["group"] for it in json.loads(capsys.readouterr().out)["items"]} == {"PRIVACY"}
    for wrong in ("NOPE", ""):
        assert main(["status", "--server", server_url, "--json", "--group", wrong]) == 1 and main(["status", "--server", server_url, "--group", wrong]) == 1
        assert "없는 분류" in capsys.readouterr().err

    assert main(["status", "--server", server_url, "--group", "PRIVACY"]) == 0
    out = capsys.readouterr().out
    assert "PRIVACY-01" in out and "STORAGE-01" not in out

    assert main(["status", "--server", server_url, "--status", "해당없음"]) == 0
    out = capsys.readouterr().out
    assert "RESILIENCE-03" in out and "STORAGE-01" not in out
    assert main(["status", "--server", server_url, "--status", "없는상태"]) == 1


def test_set_manual_verdict(server_url, capsys):
    assert main(["set", "STORAGE-01", "취약", "--note", "BuildConfig 에 API 키 상수 존재", "--server", server_url]) == 0
    out = capsys.readouterr().out
    assert "STORAGE-01" in out and "취약" in out and "고정" in out
    st = _item(server_url, "STORAGE-01")["state"]
    assert st["status"] == "fail" and st["locked"] is True and st["note"] == "BuildConfig 에 API 키 상수 존재"
    assert st["updated_by"] == "cli"

    assert main(["set", "STORAGE-01", "pending", "--server", server_url]) == 0
    st = _item(server_url, "STORAGE-01")["state"]
    assert st["status"] == "pending" and st["locked"] is False

    assert main(["set", "STORAGE-01", "running", "--server", server_url]) == 1
    assert "알 수 없는 상태 값" in capsys.readouterr().err
    assert main(["set", "NOPE-01", "pass", "--server", server_url]) == 1
    assert "404" in capsys.readouterr().err


def test_note_only(server_url, capsys):
    assert main(["note", "STORAGE-02", "로그 호출 12건, 민감 인자 없음", "--server", server_url]) == 0
    assert "로그 호출 12건" in capsys.readouterr().out
    st = _item(server_url, "STORAGE-02")["state"]
    assert st["note"] == "로그 호출 12건, 민감 인자 없음" and st["status"] == "pending" and st["locked"] is False


def test_status_note_single_line_and_wide(server_url, monkeypatch, capsys):
    """120열: 비고는 한 줄로 말줄임해 행이 접히지 않고, --wide 에서만 전체 비고를 표시한다."""
    note = " ".join(f"비고 길이 확인 문장 {i}" for i in range(1, 9)) + " 끝표식"
    assert main(["note", "STORAGE-02", note, "--server", server_url]) == 0
    capsys.readouterr()
    monkeypatch.setenv("COLUMNS", "120")
    assert main(["status", "--server", server_url, "--group", "STORAGE"]) == 0
    out = capsys.readouterr().out
    row = next(line for line in out.splitlines() if line.lstrip().startswith("STORAGE-02 "))
    assert "…" in row and "끝표식" not in out
    assert all(len(line) <= 120 for line in out.splitlines())
    assert main(["status", "--server", server_url, "--group", "STORAGE", "--wide"]) == 0
    out = capsys.readouterr().out
    assert "끝표식" in out


def test_run_item_and_run_all(server_url, capsys):
    assert main(["run", "RESILIENCE-01", "--server", server_url]) == 0
    assert "실행 요청 완료" in capsys.readouterr().out
    deadline = time.time() + 20
    while time.time() < deadline:
        state = _item(server_url, "RESILIENCE-01")["state"]
        if state["status"] not in ("pending", "running"):
            break
        time.sleep(0.1)
    assert state["status"] == "review"  # DemoAdb: 루팅 흔적 + 앱 실행 중 (대응 여부는 점검자가 확인)
    assert "adb.root_detection" in state["results"]

    assert main(["run", "STORAGE-03", "--server", server_url]) == 1  # 수동 항목
    assert "수동 점검 항목" in capsys.readouterr().err
    assert main(["run", "--server", server_url]) == 1
    assert "--all" in capsys.readouterr().err

    before = _item(server_url, "RESILIENCE-02")["state"].get("evaluated_at")
    assert main(["run", "--all", "--server", server_url]) == 0
    assert "전체 자동 점검" in capsys.readouterr().out
    deadline = time.time() + 20
    while time.time() < deadline:
        snap = _snapshot(server_url)
        evaluated = next(it for it in snap["items"] if it["id"] == "RESILIENCE-02")["state"].get("evaluated_at")
        # 조건 미충족(pending)으로 남는 항목은 updated_at 이 바뀌지 않으므로(판정 근거 변화 시에만 갱신, D14) 실행 시각 evaluated_at 과
        # 실행·대기 0건으로 완료를 판정 (updated_at 을 기다리면 매번 제한 시간 20초를 모두 소모)
        if snap["summary"]["running"] == 0 and snap["summary"].get("queued", 0) == 0 and evaluated not in (None, "", before):
            break
        time.sleep(0.1)
    assert time.time() < deadline, "run --all 완료 대기 시간 초과"
    # manifest 경로가 없는 대상이므로 조건 미충족(pending) 으로 남고 비고에 사유가 기록된다
    st = _item(server_url, "RESILIENCE-02")["state"]
    assert st["status"] == "pending" and "자동 점검 조건 미충족" in st["note"]


def test_run_locked_item_requires_include_locked(server_url, capsys):
    """실제 서버: 수동 판정 고정 항목은 run 이 409 로 거부되고(안내 출력), --include-locked 로 잠금을 풀고 자동 결과로 교체한다.
    실행한 스펙이 전부 skip 이라 교체할 자동 결과가 없으면(PLATFORM-01: source_dir 없음) 수동 판정·잠금을 유지한다 (GAP E2E-02)."""
    assert main(["set", "PLATFORM-01", "양호", "--note", "WebView 미사용 확인", "--server", server_url]) == 0
    capsys.readouterr()
    before = _item(server_url, "PLATFORM-01")["state"]
    assert before["status"] == "pass" and before["locked"] is True

    assert main(["run", "PLATFORM-01", "--server", server_url]) == 1
    err = capsys.readouterr().err
    assert "PLATFORM-01: 직접 정한 판정이 고정되어 있어 실행하지 않음 → 고정을 풀고 다시 점검하려면 --include-locked 추가" in err
    assert "unlock=true" not in err and "서버 응답 오류 409" not in err
    time.sleep(0.3)
    st = _item(server_url, "PLATFORM-01")["state"]
    # 거부: 판정·잠금·결과·갱신 시각 모두 그대로 (앞선 run --all 의 결과가 있을 수 있으므로 변화 없음만 확인)
    assert st["status"] == "pass" and st["locked"] is True
    assert st["results"] == before["results"] and st["updated_at"] == before["updated_at"] and st["updated_by"] == "cli"

    assert main(["run", "PLATFORM-01", "--include-locked", "--server", server_url]) == 0
    assert "PLATFORM-01: 자동 점검 실행 요청 완료 (수동 판정 고정 항목이면 잠금 해제, 자동 결과 없으면 수동 판정 유지)" in capsys.readouterr().out
    deadline = time.time() + 20
    kept_line = "PLATFORM-01 "
    while time.time() < deadline:
        snap = _snapshot(server_url)
        if any(l["msg"].startswith(kept_line) and "자동 점검 조건 미충족 → 수동 판정 유지" in l["msg"] for l in snap["logs"]):
            break
        time.sleep(0.1)
    st = next(it for it in snap["items"] if it["id"] == "PLATFORM-01")["state"]
    # source.grep 은 source_dir 이 없어 skip → 교체할 자동 결과가 없으므로 수동 판정·잠금·갱신 시각·주체 유지, 미수행 사유는 auto_summary 에만
    assert st["locked"] is True and st["status"] == "pass" and st["results"]["source.grep"]["status"] == "skip"
    assert st["updated_by"] == "cli" and st["updated_at"] == before["updated_at"]
    assert st["auto_summary"].startswith("자동 점검 조건 미충족: [source.grep]")
    assert st["note"] == "WebView 미사용 확인"  # 점검자 비고는 자동 집계가 덮어쓰지 않음
    assert st["history"][-1]["kind"] in ("manual", "confirm")      # 잠금 유지 경로는 auto 이력을 남기지 않음

    # 자동 결과가 있는 항목(RESILIENCE-01: demo 기기의 adb.root_detection)은 잠금 해제 후 자동 결과로 교체된다 (비고는 유지)
    assert main(["set", "RESILIENCE-01", "양호", "--note", "루팅 탐지 수동 확인", "--server", server_url]) == 0
    capsys.readouterr()
    assert _item(server_url, "RESILIENCE-01")["state"]["locked"] is True
    assert main(["run", "RESILIENCE-01", "--include-locked", "--server", server_url]) == 0
    capsys.readouterr()
    deadline = time.time() + 20
    while time.time() < deadline:
        st = _item(server_url, "RESILIENCE-01")["state"]
        if not st["locked"] and st["status"] not in ("running", "pass"):
            break
        time.sleep(0.1)
    assert st["locked"] is False and st["status"] in ("fail", "review") and "adb.root_detection" in st["results"]
    assert st["updated_by"].startswith("auto(") and st["note"] == "루팅 탐지 수동 확인"


def test_report_markdown_and_json(server_url, tmp_path, capsys):
    md_path = tmp_path / "report.md"
    assert main(["report", "-o", str(md_path), "--server", server_url]) == 0
    md = md_path.read_text(encoding="utf-8")
    assert md.startswith("# ") and "| MASVS | MASWE | MASTG | Top10 |" in md and "RESILIENCE-01" in md
    assert "보고서 저장" in capsys.readouterr().out

    json_path = tmp_path / "report.json"
    assert main(["report", "--format", "json", "-o", str(json_path), "--server", server_url]) == 0
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["format"] == "xraygun-report" and len(data["items"]) == 8
    assert data["items"][0]["standards"]["maswe"][0]["title"]
    capsys.readouterr()

    assert main(["report", "--server", server_url]) == 0
    assert "## 요약" in capsys.readouterr().out
    assert main(["report", "--format", "json", "--server", server_url]) == 0
    assert json.loads(capsys.readouterr().out)["project"]


def test_watch_streams_events(server_url, capsys):
    result: dict = {}

    def runner() -> None:
        result["rc"] = main(["watch", "--server", server_url, "--timeout", "3", "--level", "info"])

    thread = threading.Thread(target=runner, name="xraygun-test-watch")
    thread.start()
    time.sleep(1.0)
    assert main(["set", "STORAGE-03", "fail", "--note", "백업 제외 규칙 없음", "--server", server_url]) == 0
    thread.join(timeout=20)
    assert not thread.is_alive() and result["rc"] == 0
    lines = capsys.readouterr().out.splitlines()
    assert any("스냅샷 수신" in line for line in lines)
    assert any("FAIL" in line and "STORAGE-03" in line and "취약" in line for line in lines)
    assert any("STORAGE-03" in line and "수동 판정" in line for line in lines)  # 로그 이벤트
    # 모든 이벤트 줄은 ISO 시각으로 시작 (빈 시각 필드 없음)
    event_lines = [line for line in lines if re.match(r"^\S* (INFO|OK|WARN|FAIL|ERROR) ", line)]
    assert event_lines and all(re.match(r"^\d{4}-\d{2}-\d{2}T", line) for line in event_lines)


def test_watch_level_filter(server_url, capsys):
    result: dict = {}

    def runner() -> None:
        result["rc"] = main(["watch", "--server", server_url, "--timeout", "2", "--level", "error"])

    thread = threading.Thread(target=runner)
    thread.start()
    time.sleep(0.8)
    assert main(["set", "PRIVACY-01", "review", "--server", server_url]) == 0
    thread.join(timeout=20)
    assert result["rc"] == 0
    lines = [l for l in capsys.readouterr().out.splitlines() if l.startswith("20")]  # ISO 시각으로 시작하는 watch 줄
    assert all("PRIVACY-01" not in l for l in lines) and all("스냅샷" not in l for l in lines)


# --------------------------------------------------------------------------- 후킹·트래픽 확장 (P12, 상세는 tests/test_p12_cli.py)

def test_help_lists_hooks_flows_proxy_ca(capsys):
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    for name in ("hooks", "flows", "proxy", "ca"):
        assert name in out, name
    assert set(("hooks", "flows", "proxy", "ca")) <= set(__import__("xraygun.cli", fromlist=["HANDLERS"]).HANDLERS)


def test_format_event_handles_hook_flow_and_log_category():
    ts = "2026-01-01T00:00:00+09:00"
    log_ev = {"type": "log", "log": {"ts": ts, "level": "info", "msg": "스크립트 적용", "item": None, "category": "hook"}}
    line = format_event(log_ev, "info")
    assert line == f"{ts} INFO  -              [hook] 스크립트 적용"
    plain = {"type": "log", "log": {"ts": ts, "level": "warn", "msg": "경고", "item": "STORAGE-01", "category": None}}
    assert format_event(plain, "info") == f"{ts} WARN  STORAGE-01     경고"           # category 없음 → 기존 형식 그대로
    hook_ev = {"type": "hook", "ts": ts, "hook": {"state": "attached", "state_ko": "부착됨", "detail": "pid 4242", "pid": 4242,
                                                  "device": {"id": "R3CN", "os": "Android 14"}, "frida": {"host": "17.26.2", "server": "17.26.2",
                                                  "version_match": True}, "scripts": [{"state": "loaded"}], "counts": {"evidence": 3},
                                                  "bypass_active": []}}
    line = format_event(hook_ev, "info")
    assert line.startswith(f"{ts} INFO  -              [hook] 상태 부착됨 (pid 4242) / 기기 R3CN Android 14 / frida 호스트 17.26.2 기기 17.26.2 (일치)")
    assert "스크립트 1 (로드됨 1) / 관찰 3건 / 우회 없음" in line and format_event(hook_ev, "warn") is None
    events = {"type": "hook_events", "ts": ts, "events": [
        {"seq": 1, "ts": 1_700_000_000_000, "script": "crypto_params_android", "kind": "evidence", "api": "javax.crypto.Cipher.getInstance",
         "args": ["AES"], "tags": ["cipher", "ecb-default"], "items": ["CRYPTO-01"], "count": 2},
        {"seq": 2, "ts": 1_700_000_000_000, "script": "custom_demo", "kind": "verdict", "status": "review", "summary": "확인 필요", "item": "STORAGE-01"},
        {"seq": 3, "ts": 1_700_000_000_000, "script": "custom_demo", "kind": "log", "level": "warn", "msg": "주의"},
        {"seq": 4, "ts": 1_700_000_000_000, "script": "custom_demo", "kind": "file", "name": "dump.txt", "mime": "text/plain", "path": "hooks/s/custom_demo/000004_dump.txt"},
        {"seq": 5, "ts": 1_700_000_000_000, "script": "custom_demo", "kind": "progress", "extra": {"phase": "hooked"}},
        {"kind": "summary", "script": "custom_demo", "dropped": 7}]}
    lines = format_event(events, "info").splitlines()
    assert len(lines) == 6 and all(l.startswith(f"{ts} INFO  -              [hook] [") for l in lines)
    assert "crypto_params_android 증적 javax.crypto.Cipher.getInstance(AES) [cipher, ecb-default] → CRYPTO-01 x2" in lines[0]
    assert "custom_demo 판정(항목) review 확인 필요 → STORAGE-01" in lines[1] and "custom_demo 로그 warn: 주의" in lines[2]
    assert "custom_demo 파일 dump.txt (text/plain) → hooks/s/custom_demo/000004_dump.txt" in lines[3]
    assert "custom_demo 진행 hooked" in lines[4] and "custom_demo 요약 누락 7건" in lines[5]
    assert format_event({"type": "hook_events", "ts": ts, "events": []}, "info") is None
    flows_ev = {"type": "flows", "ts": ts, "added": [
        {"id": "f-1", "ts": 1_700_000_000, "kind": "http", "method": "GET", "scheme": "https", "host": "api.demo.test", "port": 443,
         "path": "/v1/profile", "status": 200, "attr": "strong", "tags": ["decrypted"]},
        {"id": "f-2", "ts": 1_700_000_000, "kind": "tls_failed", "host": "pinned.demo.test", "port": 443, "tls_failed": True, "attr": "weak"}],
        "stats": {"flows": 2, "hosts": 2, "tls_failed": 1, "cleartext": 0, "sensitive": 0, "active_session": {"id": "cap-demo"},
                  "unsessioned": 0, "warning": None}}
    lines = format_event(flows_ev, "info").splitlines()
    assert lines[0] == f"{ts} INFO  -              [flow] 트래픽 수신 2건 / 누적 2 / 호스트 2 / TLS 실패 1 / 평문 0 / 민감 0 / 세션 cap-demo"
    assert "HTTP GET https://api.demo.test/v1/profile → 200 (귀속=높음) [decrypted]" in lines[1]
    assert "TLS 실패 - pinned.demo.test:443 → 실패 (귀속=낮음)" in lines[2]
    flows_ev["stats"]["warning"] = "캡처 세션 없음 → xraygun flows session start"
    flows_ev["stats"]["active_session"] = None
    lines = format_event(flows_ev, "info").splitlines()
    assert lines[0].endswith("세션 -") and lines[-1] == f"{ts} WARN  -              [flow] 캡처 세션 없음 → xraygun flows session start"
    assert format_event(flows_ev, "fail") is None


def test_build_engine_wires_services_and_warnings(monkeypatch, tmp_path):
    """_build_engine 은 make_hooks/make_traffic 로 만든 서비스와 cfg.warnings 를 Engine 이 받는 인자만 골라 전달하고, 서비스가 없거나
    비활성이면 None 을 준다 (옛 Engine 서명에는 전달하지 않음)."""
    import xraygun.engine as engine_mod
    from xraygun import cli
    from xraygun.config import load_project

    captured: dict = {}

    class NewEngine:
        def __init__(self, checklist, target, *, project_name="", state_path=None, run_on_start=True, adb=None, ios=None,
                     max_parallel=4, device_poll=5, watch_inputs=True, hooks=None, traffic=None, warnings=None):
            captured.update(hooks=hooks, traffic=traffic, warnings=warnings)

    class OldEngine:
        def __init__(self, checklist, target, *, project_name="", state_path=None, run_on_start=True, max_parallel=4):
            captured.clear()
            captured.update(old=True)

    class Hooks:
        enabled = True
        built = 0

        def build_catalogue(self):
            self.built += 1

    hooks_svc, traffic_svc = Hooks(), object()
    monkeypatch.setattr(engine_mod, "Engine", NewEngine)
    monkeypatch.setattr(cli, "_make_hooks_service", lambda cfg: hooks_svc)
    monkeypatch.setattr(cli, "_make_traffic_service", lambda cfg: traffic_svc)
    cfg = load_project(str(_write_project(tmp_path)))
    cfg.warnings = ["후킹 스크립트 디렉터리 없음: x → xraygun hooks init 으로 생성"]
    cli._build_engine(cfg, run_on_start=False)
    assert captured == {"hooks": hooks_svc, "traffic": traffic_svc, "warnings": cfg.warnings} and hooks_svc.built == 1
    monkeypatch.setattr(engine_mod, "Engine", OldEngine)
    cli._build_engine(cfg, run_on_start=False)
    assert captured == {"old": True}
    # 비활성 설정·패키지 없음 → None
    monkeypatch.undo()
    assert cli._make_hooks_service(cfg) is None and cli._make_traffic_service(cfg) is None
    monkeypatch.setattr(cli, "_service_factory", lambda name: None)
    cfg.hooks.enabled = True
    cfg.traffic.enabled = True
    assert cli._make_hooks_service(cfg) is None and cli._make_traffic_service(cfg) is None
    with pytest.raises(cli.CliError) as ei:
        cli._require_hooks_service(cfg)
    assert "xraygun.hooks" in str(ei.value)


def test_serve_prints_config_warnings_and_service_lines(tmp_path, monkeypatch, capsys):
    import uvicorn

    monkeypatch.setattr(uvicorn.Server, "run", lambda self: None)
    proj = _write_project(tmp_path)
    data = yaml.safe_load(proj.read_text(encoding="utf-8"))
    data["hooks"] = {"enabled": True, "scripts_dir": "missing-hooks"}
    data["traffic"] = {"enabled": True}
    proj.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    port = _free_port()
    assert main(["serve", "-p", str(proj), "--port", str(port)]) == 0
    captured = capsys.readouterr()
    from xraygun.config import load_project

    # E2E-11 / CLOSEOUT-FIX-1: stderr 진단은 경로가 길어도 줄바꿈 문자 없이 한 줄 → 긴 TMPDIR 에서도 줄 전체 비교
    missing = load_project(str(proj)).hooks.scripts_dir
    assert f"설정 경고: 후킹 스크립트 디렉터리 없음: {missing} → xraygun hooks init 으로 생성" in captured.err.splitlines()
    assert "후킹 서비스: 미부착 (" in captured.out and "트래픽 분석: 수신 대기 (POST /api/flows, 토큰 미설정, 세션 " in captured.out
    assert "후킹 서비스: 대기" not in captured.out                                # E2E-12/GAP F2: idle 은 서비스 라벨 미부착


def _write_project_with_state(tmp_path: Path, content: str) -> tuple[Path, Path]:
    proj = _write_project(tmp_path)
    data = dict(yaml.safe_load(proj.read_text(encoding="utf-8")), state_file="saved.json")
    proj.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    state = tmp_path / "saved.json"
    state.write_text(content, encoding="utf-8")
    return proj, state


@pytest.mark.parametrize("command", ["serve", "start"])
def test_unreadable_state_file_stops_the_start_with_one_line(tmp_path, monkeypatch, capsys, command):
    """상태 파일을 읽지 못하면 서버와 TUI 를 띄우기 전에 한 줄 오류와 종료 코드 1 로 끝난다: 빈 상태로 시작하면 저장된 판정을 덮어쓴다."""
    import uvicorn

    launched: list[str] = []
    monkeypatch.setattr(uvicorn.Server, "run", lambda self: launched.append("server"))
    monkeypatch.setattr("xraygun.tui.app.XraygunApp.run", lambda self, *a, **kw: launched.append("tui"))
    monkeypatch.setattr(savefile, "RETRY_DELAYS", (0,))
    proj, state = _write_project_with_state(tmp_path, '{"items": {}}')
    original = Path.read_bytes

    def busy(self):
        if self == state:
            raise PermissionError(13, "Permission denied", str(self))
        return original(self)

    monkeypatch.setattr(Path, "read_bytes", busy)
    assert main([command, "-p", str(proj), "--port", str(_free_port())]) == 1
    captured = capsys.readouterr()
    refused = [line for line in captured.err.splitlines() if "상태 파일" in line]
    assert len(refused) == 1 and refused[0].startswith(f"오류: 상태 파일을 읽지 못함: {state} (") and "다시 시작" in refused[0]
    assert "Traceback" not in captured.err and "대시보드" not in captured.out and launched == []
    assert state.read_text(encoding="utf-8") == '{"items": {}}'


@pytest.mark.parametrize("command", ["serve", "start"])
def test_unreadable_session_list_stops_the_start_with_one_line(tmp_path, monkeypatch, capsys, command):
    """캡처 세션 목록을 읽지 못한 채 시작하면 다음 저장이 목록을 지운다 → 상태 파일과 같이 시작을 중단한다."""
    import builtins

    import uvicorn

    launched: list[str] = []
    monkeypatch.setattr(uvicorn.Server, "run", lambda self: launched.append("server"))
    monkeypatch.setattr("xraygun.tui.app.XraygunApp.run", lambda self, *a, **kw: launched.append("tui"))
    monkeypatch.setattr(savefile, "RETRY_DELAYS", (0,))
    proj = _write_project(tmp_path)
    data = dict(yaml.safe_load(proj.read_text(encoding="utf-8")), traffic={"enabled": True})
    data["target"] = dict(data["target"], evidence_dir="ev")
    proj.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    saved = tmp_path / "ev" / "flows" / "sessions.json"
    saved.parent.mkdir(parents=True)
    saved.write_text('{"sessions": []}', encoding="utf-8")
    original = builtins.open

    def busy(path, *args, **kw):
        if str(path) == str(saved):
            raise PermissionError(13, "Permission denied", str(path))
        return original(path, *args, **kw)

    monkeypatch.setattr(builtins, "open", busy)
    assert main([command, "-p", str(proj), "--port", str(_free_port())]) == 1
    captured = capsys.readouterr()
    refused = [line for line in captured.err.splitlines() if "sessions.json" in line]
    assert len(refused) == 1 and refused[0].startswith(f"오류: 트래픽 기록 파일을 읽지 못함: {saved} (") and "다시 시작" in refused[0]
    assert "Traceback" not in captured.err and "대시보드" not in captured.out and launched == []


@pytest.mark.parametrize("command", ["serve", "start"])
def test_damaged_state_file_is_announced_on_the_terminal(tmp_path, monkeypatch, capsys, command):
    """손상된 상태 파일 안내는 로그뿐 아니라 시작 출력에도 나온다 (사본 경로 포함)."""
    import uvicorn

    monkeypatch.setattr(uvicorn.Server, "run", lambda self: None)
    monkeypatch.setattr("xraygun.tui.app.XraygunApp.run", lambda self, *a, **kw: None)
    proj, state = _write_project_with_state(tmp_path, "{not json")
    assert main([command, "-p", str(proj), "--port", str(_free_port())]) == 0
    noted = [line for line in capsys.readouterr().err.splitlines() if "해석 실패" in line]
    copies = list(state.parent.glob(f"{state.name}.*.bak"))
    assert len(copies) == 1 and copies[0].read_text(encoding="utf-8") == "{not json"
    assert len(noted) == 1 and noted[0].startswith("경고: 상태 파일 해석 실패 (") and str(copies[0]) in noted[0]


def test_init_creates_hooks_directory_next_to_project(tmp_path, capsys):
    out = tmp_path / "proj" / "xraygun.yaml"
    out.parent.mkdir()
    assert main(["init", "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "후킹 스크립트 디렉터리 생성" in text and (out.parent / "hooks" / "README.md").is_file()
    assert (out.parent / "hooks" / "example_observe.js.disabled").is_file()
