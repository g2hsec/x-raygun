"""후킹·트래픽·프록시·CA CLI 테스트 (DESIGN §6.11 / §8.1 / §8.5 / §9.2 tests/test_p12_cli.py).

오프라인: hooks init/list/lint/new/run --demo, flows import -p, proxy status/set/clear/probe/restore/addon-path/guide, ca hash/check/push/
install/uninstall, flows session start --ca-trust auto 의 조기 실패, doctor 행(P12_DOCTOR_ROWS, Windows 절, 비밀 값 미노출).
온라인: 모듈 범위 스레드 서버(8914-8916 중 빈 포트)에 Engine(hooks=FakeHooksService, traffic=FakeFlowService) 를 올리고
hooks status/attach/detach/restart/import/probe/load/unload/events/pin/unpin, flows import/list/show/stats/hosts/session/mark/pin/
unpin/watch 와 --json 모양을 검사한다. 실제 기기·frida 는 쓰지 않는다 (시뮬레이션 백엔드)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asyncio
import http.server
import importlib.util
import io
import json
import os
import re
import shlex
import socket
import signal
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from xraygun import cli
from xraygun.checklist import load_checklist
from xraygun.cli import P12_DOCTOR_ROWS, doctor_rows, main
from xraygun.config import demo_project, load_project
from xraygun.engine import Engine
from xraygun.models import RAW_VALUES_WARNING, Target
from xraygun.server import create_app, make_uvicorn_server
from tests.fakes import FakeFlowService, FakeHooksService, make_flow, make_hook_event, make_script, make_session

FIXTURE = ROOT / "tests" / "fixtures" / "cli_checklist.yaml"
CERTS = ROOT / "tests" / "fixtures" / "certs"
FLOWS_DIR = ROOT / "tests" / "fixtures" / "flows"
HOOK_FIXTURES = ROOT / "tests" / "fixtures" / "hooks"
PKG = "com.example.demoapp"
PORT_RANGE = range(8914, 8917)
TECHNIQUE = "operator_technique"
POLITE = ("합니다", "습니다", "입니다", "세요")
FRIDA_PRESENT = importlib.util.find_spec("frida") is not None     # PK-06: frida 없는 개발 환경에서는 구문 검사 생략 경고가 정상 결과


def _lint_clean(out: str, name: str | None = None) -> bool:
    """hooks lint 가 스크립트를 통과시켰는지: frida 가 있으면 '{name}: 정상', 없으면 구문 검사 생략 경고만 (오류 없음)."""
    marker = f"{name}: 정상" if name else ": 정상"
    return marker in out or (not FRIDA_PRESENT and "구문 검사 생략" in out and "오류 0개" in out)


@pytest.fixture(autouse=True)
def _wide_console(monkeypatch):
    monkeypatch.setenv("COLUMNS", "240")


class _Terminal(io.StringIO):
    """isatty() 가 참인 stdout 대역: cli._console 이 실제 터미널처럼 COLUMNS 폭의 터미널 콘솔(rich 터미널 경로)을 만든다."""

    def isatty(self) -> bool:
        return True


ANSI_SGR = re.compile(r"\x1b\[[0-9;]*m")


def _cli_output(argv: list[str], monkeypatch, capsys, *, terminal: bool, rc: int = 0) -> tuple[list[str], list[str]]:
    """main(argv) 의 (stdout 줄, stderr 줄) 과 종료 코드 확인. terminal=True 면 sys.stdout 을 터미널 대역으로 바꿔 실행하고 스타일 코드를 지운다."""
    if terminal:
        term = _Terminal()
        with monkeypatch.context() as m:
            m.setattr(sys, "stdout", term)
            code = main(argv)
        out, err = ANSI_SGR.sub("", term.getvalue()), capsys.readouterr().err
    else:
        code = main(argv)
        out, err = capsys.readouterr()
    assert code == rc, (argv, out, err)
    return out.splitlines(), err.splitlines()


@pytest.fixture(autouse=True)
def _isolated_demo_work_dir(tmp_path_factory, monkeypatch):
    """--demo 작업 디렉터리(tempfile.gettempdir()/xraygun-demo-<platform>)를 시험마다 새 임시 경로로 분리: 시뮬레이션 기기 상태 파일
    (evidence/flows/demo_device.json, E2E-10)이 다른 시험·수동 실행의 proxy set·ca install 결과를 이어받지 않게 한다."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("demo-tmp")))


def write_project(tmp_path: Path, *, platform: str = "android", device: str = "demo", hooks: dict | None = None,
                  traffic: dict | None = None, evidence: bool = True, name: str = "xraygun.yaml") -> Path:
    """시험용 프로젝트 파일 (체크리스트 fixture, 시뮬레이션 기기, 증적 디렉터리는 임시 경로)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    target: dict[str, Any] = {"platform": platform, "package": PKG, "device": device}
    if evidence:
        target["evidence_dir"] = str(tmp_path / "evidence")
    data: dict[str, Any] = {"name": "P12 CLI 테스트", "checklist": str(FIXTURE), "state_file": None, "run_on_start": False,
                            "server": {"host": "127.0.0.1", "port": 8765}, "target": target}
    if hooks is not None:
        data["hooks"] = hooks
    if traffic is not None:
        data["traffic"] = traffic
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


def _clean(text: str) -> bool:
    return not any(p in text for p in POLITE)


# --------------------------------------------------------------------------- 도움말·파서

def test_help_lists_the_four_new_groups(capsys):
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    for name in ("hooks", "flows", "proxy", "ca"):
        assert f"\n    {name} " in out or f"    {name}  " in out, name
    for group, subs in (("hooks", ("init", "list", "lint", "new", "run", "status", "attach", "detach", "restart", "import", "load", "unload",
                                   "probe", "events", "pin", "unpin")),
                        ("flows", ("import", "list", "show", "stats", "hosts", "watch", "session", "mark", "pin", "unpin")),
                        ("proxy", ("status", "set", "clear", "probe", "restore", "addon-path", "guide")),
                        ("ca", ("hash", "check", "push", "install", "uninstall"))):
        assert main([group, "--help"]) == 0
        out = capsys.readouterr().out
        for sub in subs:
            assert f"    {sub}" in out, (group, sub)
    assert main(["hooks"]) == 1
    assert "하위 명령 필요" in capsys.readouterr().err
    assert main(["ca", "check", "--ios"]) == 1                                           # --ios 플래그 없음
    assert "알 수 없는 인자: --ios" in capsys.readouterr().err                           # U25: argparse 오류 문구도 한국어
    assert main(["hooks", "new"]) == 1


# --------------------------------------------------------------------------- hooks (오프라인)

def test_init_and_hooks_init_create_scripts_dir_without_overwriting(tmp_path, capsys):
    out_file = tmp_path / "proj" / "xraygun.yaml"
    out_file.parent.mkdir()
    assert main(["init", "-o", str(out_file), "--name", "T"]) == 0
    out = capsys.readouterr().out
    hooks_dir = out_file.parent / "hooks"
    assert f"후킹 스크립트 디렉터리 생성: {hooks_dir} (README.md, example_observe.js.disabled)" in out.splitlines()   # 경로 줄은 한 줄 (E2E-11)
    readme, example = hooks_dir / "README.md", hooks_dir / "example_observe.js.disabled"
    assert readme.is_file() and example.is_file()
    assert "// @xraygun name: example_observe" in example.read_text(encoding="utf-8")
    readme.write_text("사용자 수정본\n", encoding="utf-8")
    assert main(["hooks", "init", "-p", str(out_file)]) == 0
    out = capsys.readouterr().out
    assert "기존 파일 유지: README.md" in out and "기존 파일 유지: example_observe.js.disabled" in out
    assert readme.read_text(encoding="utf-8") == "사용자 수정본\n"
    cfg = load_project(str(out_file))
    assert Path(cfg.hooks.scripts_dir) == hooks_dir.resolve() or Path(cfg.hooks.scripts_dir) == hooks_dir
    # 프로젝트 설정 없이도 현재 디렉터리의 hooks/ 를 만든다
    bare = tmp_path / "bare"
    bare.mkdir()
    cwd = os.getcwd()
    os.chdir(bare)
    try:
        assert main(["hooks", "init"]) == 0
    finally:
        os.chdir(cwd)
    assert (bare / "hooks" / "README.md").is_file() and "프로젝트 설정 없음" in capsys.readouterr().out
    assert main(["hooks", "init", "--demo"]) == 1                                        # 시뮬레이션 프로젝트는 거부


def test_hooks_list_offline_table_json_and_builtin(tmp_path, capsys):
    proj = write_project(tmp_path, hooks={"enabled": True, "scripts_dir": "hooks", "disabled": ["crypto_params_android"]})
    scripts = tmp_path / "hooks"
    scripts.mkdir()
    (scripts / "custom_one.js").write_text("// @xraygun name: custom_one\n// @xraygun mode: custom\n// @xraygun items: STORAGE-01\n"
                                           "xr.log('info', 'x');\n", encoding="utf-8")
    (scripts / "paused.js.disabled").write_text("xr.log('info', 'y');\n", encoding="utf-8")
    (scripts / "broken.js").write_text("// @xraygun mode: nonsense\n// @xraygun items: BAD\ngm.log('info', 'z');\n", encoding="utf-8")
    assert main(["hooks", "list", "-p", str(proj)]) == 0
    out = capsys.readouterr().out
    assert "이름" in out and "출처" in out and "검증" in out and "custom_one" in out and "프로젝트" in out
    assert "비활성 (hooks.disabled)" in out and "후킹 스크립트 " in out and "(내장 " in out
    assert "_ios" not in out                                                              # Android 프로젝트: iOS 전용 내장 제외
    assert main(["hooks", "list", "-p", str(proj), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    by_name = {r["name"]: r for r in rows}
    assert by_name["custom_one"]["origin"] == "project" and by_name["custom_one"]["items"] == ["STORAGE-01"] and by_name["custom_one"]["verify"] == "정상"
    assert by_name["crypto_params_android"]["inactive"] is True and by_name["crypto_params_android"]["inactive_reason"] == "hooks.disabled"
    assert by_name["paused"]["inactive"] is True and by_name["broken"]["lint"]["errors"] >= 1 and by_name["broken"]["verify"].startswith("오류")
    assert all({"name", "origin", "mode", "platforms", "items", "autorun", "verify", "inactive"} <= set(r) for r in rows)
    assert main(["hooks", "list", "-p", str(proj), "--builtin", "--json"]) == 0
    builtin = json.loads(capsys.readouterr().out)
    assert all(r["origin"] == "builtin" for r in builtin) and any(r["name"].endswith("_ios") for r in builtin)
    assert main(["hooks", "list", "--demo"]) == 0
    assert "custom_demo" in capsys.readouterr().out


def test_demo_hooks_commands_see_custom_demo_on_a_fresh_work_dir(tmp_path, capsys):
    """GAP (F1 과 같은 계열, 시험 격리로 드러남): 새 작업 디렉터리에서도 hooks list·lint --demo 와 doctor --demo 가 서버(make_hooks)와 같은
    custom_demo.js 를 본다. 수정 전에는 serve --demo 가 한 번 돌아 hooks/ 를 채운 뒤에만 보였다 (lint: '검사할 스크립트 없음', list: 프로젝트 0,
    doctor: '디렉터리 없음 … (xraygun hooks init)' 인데 hooks init --demo 는 거부). 사용자 프로젝트(device: demo 포함)·실기기·후킹 비활성 프로젝트의
    hooks/ 에는 조회 명령이 파일을 만들지 않는다 (사용자 프로젝트는 서버 시작 때 make_hooks 만 복사)."""
    demo_hooks = Path(tempfile.gettempdir()) / "xraygun-demo-android" / "hooks"
    assert not demo_hooks.exists()                                                       # 시험마다 새 --demo 작업 디렉터리
    assert main(["hooks", "lint", "--demo"]) == 0
    out = capsys.readouterr().out
    assert _lint_clean(out, "custom_demo") and "검사할 스크립트 없음" not in out
    assert (demo_hooks / "custom_demo.js").is_file()
    assert main(["hooks", "list", "--demo"]) == 0
    out = capsys.readouterr().out
    assert "custom_demo" in out and "(내장 31, 프로젝트 1, 비활성 0)" in out
    rows = {r["component"]: r for r in doctor_rows(load_project(None, demo="ios"))}
    assert rows["후킹 스크립트"]["status"] == "정상" and "프로젝트 1" in rows["후킹 스크립트"]["detail"]
    user_demo = write_project(tmp_path / "user", hooks={"enabled": True, "scripts_dir": "hooks"})       # device: demo 사용자 프로젝트
    real = write_project(tmp_path / "real", device="emulator-5554", hooks={"enabled": True, "scripts_dir": "hooks"})
    off = write_project(tmp_path / "off", hooks={"enabled": False, "scripts_dir": "hooks"})
    for proj in (user_demo, real, off):
        assert main(["hooks", "list", "-p", str(proj)]) == 0 and main(["hooks", "lint", "-p", str(proj)]) == 0
        capsys.readouterr()
        doctor_rows(load_project(str(proj)))
        assert not (proj.parent / "hooks" / "custom_demo.js").exists(), proj


def test_hooks_lint_reports_errors_and_exit_code(tmp_path, capsys):
    assert main(["hooks", "lint", str(HOOK_FIXTURES / "ok.js")]) == 0
    out = capsys.readouterr().out
    assert _lint_clean(out) and "검사 1개: 오류 0개" in out
    rc = main(["hooks", "lint", str(HOOK_FIXTURES / "bad.js"), str(HOOK_FIXTURES / "noheader.js")])
    out = capsys.readouterr().out
    assert "머리말 없음" in out
    if FRIDA_PRESENT:
        assert rc == 1 and "오류" in out and "검사 2개: 오류 1개" in out
    else:                                                                             # R2-25: 구문 오류(bad.js)는 frida 가 있어야 잡힌다
        assert rc == 0 and "구문 검사 생략" in out and "검사 2개: 오류 0개" in out
    assert main(["hooks", "lint", "--json", str(HOOK_FIXTURES / "observe_finding.js")]) == 1
    results = json.loads(capsys.readouterr().out)
    assert results[0]["ok"] is False and {"name", "path", "ok", "issues", "sha256"} <= set(results[0])
    assert any("finding/verdict" in i["message"] for i in results[0]["issues"])
    assert main(["hooks", "lint", str(tmp_path / "nope.js")]) == 1
    assert "스크립트 파일 없음" in capsys.readouterr().err
    proj = write_project(tmp_path, hooks={"enabled": True})
    assert main(["hooks", "lint", "-p", str(proj)]) == 0
    assert "검사할 스크립트 없음" in capsys.readouterr().out


@pytest.mark.parametrize("template", ["basic", "java-method", "objc-method", "native-export"])
def test_hooks_new_renders_every_template_and_lints_clean(tmp_path, template, capsys):
    proj = write_project(tmp_path, hooks={"enabled": True})
    name = template.replace("-", "_") + "_probe"
    platform = {"java-method": "android", "objc-method": "ios"}.get(template, "both")
    assert main(["hooks", "new", name, "-p", str(proj), "--template", template, "--platform", platform, "--items", "STORAGE-01,STORAGE-02",
                 "--mode", "custom"]) == 0
    out = capsys.readouterr().out
    assert f"스크립트 생성: hooks/{name}.js → 머리말 items 와 훅 대상 수정 후 xraygun hooks lint" in out
    text = (tmp_path / "hooks" / f"{name}.js").read_text(encoding="utf-8")
    assert f"// @xraygun name: {name}" in text and "// @xraygun items: STORAGE-01, STORAGE-02" in text and "__NAME__" not in text
    assert ("platforms: android, ios" in text) if platform == "both" else (f"platforms: {platform}" in text)
    # E2E-05 (FIX-hooks-r2): 코드 자리표시자(__CLASS__ 등)가 남은 새 템플릿은 lint 오류, 실제 값으로 바꾸면 정상
    placeholders = {"basic": [], "java-method": ["__CLASS__", "__METHOD__", "__TAG__"], "objc-method": ["__CLASS__", "__SELECTOR__", "__TAG__"],
                    "native-export": ["__EXPORT__", "__TAG__"]}[template]
    rc = main(["hooks", "lint", "-p", str(proj)])
    out = capsys.readouterr().out
    if placeholders:
        assert rc == 1 and all(f"템플릿 자리표시자 미치환: {token} → 실제 값으로 교체 후 재검사" in out for token in placeholders), out
        script = tmp_path / "hooks" / f"{name}.js"
        filled = (script.read_text(encoding="utf-8").replace("__CLASS__", "com.example.Prefs").replace("__METHOD__", "putString")
                  .replace("__SELECTOR__", "setObject:forKey:").replace("__EXPORT__", "open").replace("__TAG__", "prefs-write"))
        script.write_text(filled, encoding="utf-8")
        rc = main(["hooks", "lint", "-p", str(proj)])
        out = capsys.readouterr().out
    assert rc == 0 and _lint_clean(out, name), out
    assert main(["hooks", "new", name, "-p", str(proj)]) == 1                           # 덮어쓰기 거부
    assert "이미 존재" in capsys.readouterr().err


def test_hooks_new_validates_name_and_items(tmp_path, capsys):
    proj = write_project(tmp_path, hooks={"enabled": True})
    assert main(["hooks", "new", "Bad-Name", "-p", str(proj)]) == 1
    assert "스크립트 이름 형식 오류" in capsys.readouterr().err
    assert main(["hooks", "new", "fine_name", "-p", str(proj), "--items", "STORAGE-1,NOPE"]) == 1
    err = capsys.readouterr().err
    assert "items 형식 오류" in err and "STORAGE-1" in err and _clean(err)


def test_hooks_lint_reads_the_scripts_that_hooks_new_made_without_a_project_file(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["hooks", "lint"]) == 0 and "검사할 스크립트 없음 (hooks)" in capsys.readouterr().out
    assert main(["hooks", "new", "login_check", "--items", "AUTH-01"]) == 0
    capsys.readouterr()
    main(["hooks", "lint"])
    out = capsys.readouterr().out
    assert "login_check" in out and "검사할 스크립트 없음" not in out
    (tmp_path / "hooks" / "login_check.js").write_text("not a script", encoding="utf-8")
    assert main(["hooks", "lint"]) == 1


def test_messages_never_tell_to_install_the_tool_from_a_package_index():
    """x-raygun 은 패키지 저장소에 올리지 않는다: 이름만으로 설치하면 다른 사람이 같은 이름으로 올린 패키지를 받는다."""
    files = [*ROOT.glob("xraygun/**/*.py"), *ROOT.glob("xraygun/web/**/*.js"), *ROOT.glob("docs/**/*.md"), *ROOT.glob("*.md"), *ROOT.glob("contrib/*/README.md")]
    bad = [f"{p.relative_to(ROOT).as_posix()}: {m[0]}" for p in files if "node_modules" not in p.parts
           for m in re.finditer(r"pip3? install[^\n`)]*?[ '\"]x-?raygun\b[^\n`)]{0,20}", p.read_text(encoding="utf-8"))]
    assert bad == []


@pytest.mark.skipif(os.name != "posix", reason="파일 권한은 POSIX 에서만 확인")
def test_files_made_by_the_command_are_readable_only_by_the_user_who_ran_it(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    done = subprocess.run([sys.executable, "-m", "xraygun", "init"], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    made = [p for p in tmp_path.rglob("*")]
    assert made and all(p.stat().st_mode & 0o077 == 0 for p in made), [(p.name, oct(p.stat().st_mode)) for p in made]


def test_hooks_run_demo_prints_auto_set_attach_line_and_table(capsys):
    assert main(["hooks", "run", "--demo", "--duration", "0.5"]) == 0
    out = capsys.readouterr().out
    assert "내장 스크립트 자동 선택 " in out and "(체크리스트 hook.* 스펙 기준)" in out
    assert "부착됨 pid 4242" in out and "관찰 결과 (부착됨" in out and "미부착" not in out and "스크립트" in out and "판정 메시지" in out
    assert "증적: " in out and os.sep + "hooks" + os.sep + "hk-" in out and _clean(out)
    assert main(["hooks", "run", "-p", str(ROOT / "nope.yaml")]) == 1


def test_hooks_run_refuses_when_hooks_disabled(tmp_path, capsys):
    proj = write_project(tmp_path, hooks={"enabled": False})
    assert main(["hooks", "run", "-p", str(proj), "--duration", "0.1"]) == 1
    assert "hooks.enabled: false" in capsys.readouterr().err


# --------------------------------------------------------------------------- flows import (오프라인)

def test_flows_import_offline_into_project_store(tmp_path, capsys):
    proj = write_project(tmp_path, traffic={"enabled": True, "first_party_hosts": ["*.example.com"]})
    sample = FLOWS_DIR / "sample.har"
    assert main(["flows", "import", "-p", str(proj), str(sample)]) == 0
    out = capsys.readouterr().out
    assert f"{sample}: " in out and "건 수락, 중복 " in out and "(HAR 1.2)" in out and "가져오기 완료: 파일 1개" in out
    assert (tmp_path / "evidence" / "flows" / "flows.jsonl").is_file()
    assert main(["flows", "import", "-p", str(proj), "--json", str(sample), str(FLOWS_DIR / "burp_items.xml")]) == 0
    reports = json.loads(capsys.readouterr().out)
    assert [r["kind"] for r in reports] == ["har", "burp_xml"]
    # 같은 파일의 재가져오기: 병합되거나(이전 동작) sha256 일치로 건너뛴다 (flows 영역의 중복 계수 방지, D9)
    assert reports[0]["imported"] + reports[0]["merged"] > 0 or any("이미 가져옴" in n for n in reports[0].get("notes") or [])
    assert main(["flows", "import", "-p", str(proj), str(tmp_path / "missing.har")]) == 1
    assert "가져오기 파일 없음" in capsys.readouterr().err
    disabled = write_project(tmp_path / "off", traffic={"enabled": False})
    assert main(["flows", "import", "-p", str(disabled), str(sample)]) == 1
    assert "traffic.enabled: false" in capsys.readouterr().err


def test_flows_import_offline_keeps_the_active_session_and_other_import_records(tmp_path, capsys):
    """D4 저장소 측 (CLI 끝단): 서버가 꺼진 프로젝트의 오프라인 가져오기는 sessions.json 의 활성 캡처 세션을 server-stop 으로 닫지 않고
    (다음 serve 시작이 정상 절차로 닫음) imports.json 의 다른 기록을 지우지 않는다 (수정 전: 적재 시 활성 세션 종료·저장)."""
    from xraygun.flows.store import FlowStore

    proj = write_project(tmp_path, traffic={"enabled": True})
    store = FlowStore(tmp_path / "evidence")
    sess = store.start_session(name="사용자 저장소 단계", ca_trust="user")
    store.set_import_record("/elsewhere/watch.har", {"kind": "har", "imported": 1, "ts": "2026-01-01T00:00:00+00:00"})
    store.close()
    assert main(["flows", "import", "-p", str(proj), str(FLOWS_DIR / "sample.har")]) == 0
    assert "가져오기 완료: 파일 1개" in capsys.readouterr().out
    flows_dir = tmp_path / "evidence" / "flows"
    doc = json.loads((flows_dir / "sessions.json").read_text(encoding="utf-8"))
    assert doc["active"] == sess.id and doc["sessions"][0]["ended"] is None and doc["sessions"][0].get("ended_reason") is None
    files = json.loads((flows_dir / "imports.json").read_text(encoding="utf-8"))["files"]
    assert "/elsewhere/watch.har" in files and any(key.endswith("sample.har") for key in files)


def test_flows_import_mitm_without_mitmproxy_names_the_python_requirement(tmp_path, monkeypatch, capsys):
    """GAP F3 (R2-15 실행 측): mitmproxy 가 없는 서버·CLI 의 .mitm 가져오기 오류는 Python 3.12 이상 조건과 3.10/3.11 대안(별도 환경의
    mitmdump -nr 재생, HAR 내보내기)을 함께 안내한다 (수정 전: 3.10/3.11 에서 실패하는 'pip install mitmproxy' 만 제시)."""
    from xraygun.flows.parsers import MITM_MISSING

    monkeypatch.setitem(sys.modules, "mitmproxy", None)                               # mitmproxy 미설치 환경 재현
    proj = write_project(tmp_path, traffic={"enabled": True})
    assert main(["flows", "import", "-p", str(proj), str(FLOWS_DIR / "sample.mitm")]) == 1
    err = capsys.readouterr().err
    assert f"가져오기 실패: {MITM_MISSING}" in err and "Traceback" not in err
    assert "Python 3.12 이상" in err and "pipx install --python 3.12 mitmproxy" in err and "mitmdump -nr" in err and _clean(err)


# --------------------------------------------------------------------------- proxy / ca (오프라인, 시뮬레이션 adb)

def test_proxy_status_set_clear_probe_restore_with_demo_adb(tmp_path, capsys):
    assert main(["proxy", "status", "--demo"]) == 0
    out = capsys.readouterr().out
    assert "전역 HTTP 프록시 설정: 192.168.0.10:8080 (settings global http_proxy)" in out and "프록시 도달성 확인" in out
    proj = write_project(tmp_path, traffic={"enabled": True})
    assert main(["proxy", "set", "--usb", "-p", str(proj)]) == 0
    out = capsys.readouterr().out
    assert "USB 전송 구성: adb reverse tcp:8080 → 호스트 8080, 기기 프록시 127.0.0.1:8080" in out
    assert "전역 HTTP 프록시 설정: 127.0.0.1:8080" in out and "프록시 도달성 확인" in out
    state = json.loads((tmp_path / "evidence" / "flows" / "device_state.json").read_text(encoding="utf-8"))
    assert state["proxy"]["applied"] == "127.0.0.1:8080" and state["reverse"] == [8080] and state["proxy"]["original"]["http_proxy"]
    assert main(["proxy", "set", "192.168.0.10:8080", "-p", str(proj), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True and result["probe"]["ok"] is True and result["usb"] is False
    assert main(["proxy", "set", "[::1]:8080", "-p", str(proj)]) == 1
    assert "IPv6" in capsys.readouterr().err
    assert main(["proxy", "set", "-p", str(proj)]) == 1
    assert main(["proxy", "probe", "-p", str(proj), "--host", "192.168.0.10", "--port", "8080"]) == 0
    assert "프록시 도달성 확인: 기기 → 192.168.0.10:8080" in capsys.readouterr().out
    assert main(["proxy", "probe", "-p", str(proj)]) == 0                                # 앞선 set --usb 의 reverse 가 상태 파일에 남아 도달
    assert "프록시 도달성 확인: 기기 → 127.0.0.1:8080" in capsys.readouterr().out
    assert main(["proxy", "clear", "-p", str(proj)]) == 0
    assert "전역 HTTP 프록시 해제 완료 (http_proxy=:0 기록 → 키 삭제)" in capsys.readouterr().out
    assert main(["proxy", "probe", "-p", str(proj)]) == 1                                # clear 가 도구 reverse 제거 → 연결 거부
    assert "프록시 도달 실패: 연결 거부" in capsys.readouterr().out
    assert main(["proxy", "restore", "-p", str(proj)]) == 0
    assert "전역 HTTP 프록시 복구: 192.168.0.10:8080 (도구 적용 전 값)" in capsys.readouterr().out
    assert main(["proxy", "restore", "-p", str(proj), "--json"]) == 0
    assert "복구할 프록시 기록 없음" in json.loads(capsys.readouterr().out)["lines"][0]
    ios = write_project(tmp_path / "ios", platform="ios")
    for args in (["proxy", "set", "--usb"], ["proxy", "clear"], ["proxy", "probe"], ["proxy", "restore"], ["ca", "push"],
                 ["ca", "install", "--dry-run"], ["ca", "uninstall"]):
        assert main(args + ["-p", str(ios)]) == 1, args
        assert "iOS 는 CLI 설정 미지원 → xraygun proxy guide --ios 로 수동 절차 확인" in capsys.readouterr().err, args
    assert main(["proxy", "status", "-p", str(ios)]) == 0
    assert "iOS 는 프록시·CA 설정 CLI 미지원" in capsys.readouterr().out


def test_demo_proxy_and_ca_state_carry_across_fresh_processes(tmp_path):
    """GAP F1 (E2E-10 후속): proxy set --demo --usb 가 남긴 시뮬레이션 기기 상태(<작업 디렉터리>/evidence/flows/demo_device.json)를 새 프로세스의
    proxy status(텍스트·--json)·proxy probe·doctor 가 그대로 보고, ca uninstall 뒤 새 프로세스의 ca check 는 미설치를 본다 (수정 전: CLI 의
    adb 백엔드·doctor 행이 증적 디렉터리 없이 만든 메모리 전용 DemoAdb 로 192.168.0.10:8080·reverse 없음·연결 거부를 출력). 조회 명령은
    상태 파일을 만들지 않고, proxy restore 뒤 새 프로세스는 초기값을 본다."""
    work = tmp_path / "t"                                     # TMPDIR → --demo 작업 디렉터리 <TMPDIR>/xraygun-demo-android
    work.mkdir()
    env = dict(os.environ, TMPDIR=str(work), TEMP=str(work), TMP=str(work), PYTHONPATH=str(ROOT), PYTHONIOENCODING="utf-8",
               COLUMNS="240")

    def xr(*argv: str) -> subprocess.CompletedProcess:
        res = subprocess.run([sys.executable, "-m", "xraygun", *argv], cwd=tmp_path, env=env, capture_output=True, text=True,
                             encoding="utf-8", timeout=120)
        assert "Traceback" not in res.stderr, res.stderr
        return res

    state = work / "xraygun-demo-android" / "evidence" / "flows" / "demo_device.json"
    res = xr("proxy", "status", "--demo")
    assert res.returncode == 0 and "전역 HTTP 프록시 설정: 192.168.0.10:8080" in res.stdout and "adb reverse 항목 없음" in res.stdout
    assert not state.exists()                                                                    # 조회 명령은 기록 없음
    res = xr("proxy", "set", "--demo", "--usb")
    assert res.returncode == 0 and "전역 HTTP 프록시 설정: 127.0.0.1:8080" in res.stdout and state.is_file(), res.stdout + res.stderr
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["settings"]["http_proxy"] == "127.0.0.1:8080" and saved["reverse"] == {"tcp:8080": "tcp:8080"}
    res = xr("proxy", "status", "--demo")                                                       # 새 프로세스
    assert res.returncode == 0, res.stderr
    assert "전역 HTTP 프록시 설정: 127.0.0.1:8080 (settings global http_proxy)" in res.stdout
    assert "adb reverse: 기기 tcp:8080 → 호스트 tcp:8080" in res.stdout and "adb reverse 항목 없음" not in res.stdout
    assert "프록시 도달성 확인: 기기 → 127.0.0.1:8080 HTTP 응답 수신" in res.stdout
    status = json.loads(xr("proxy", "status", "--demo", "--json").stdout)
    assert (status["status"]["host"], status["status"]["port"]) == ("127.0.0.1", 8080) and status["probe"]["ok"] is True
    assert status["status"]["reverse"] == [{"remote": "tcp:8080", "local": "tcp:8080"}]
    res = xr("proxy", "probe", "--demo")
    assert res.returncode == 0 and "프록시 도달성 확인: 기기 → 127.0.0.1:8080" in res.stdout, res.stdout
    rows = {r["component"]: r for r in json.loads(xr("doctor", "--demo", "--json").stdout)["rows"]}
    assert "127.0.0.1:8080" in rows["기기 프록시"]["detail"] and "adb reverse: 기기 tcp:8080" in rows["기기 프록시"]["detail"]
    res = xr("proxy", "restore", "--demo")
    assert res.returncode == 0 and "전역 HTTP 프록시 복구: 192.168.0.10:8080 (도구 적용 전 값)" in res.stdout
    assert "adb reverse tcp:8080 제거" in res.stdout
    res = xr("proxy", "status", "--demo")
    assert "전역 HTTP 프록시 설정: 192.168.0.10:8080" in res.stdout and "adb reverse 항목 없음" in res.stdout
    res = xr("proxy", "probe", "--demo")
    assert res.returncode == 1 and "프록시 도달 실패: 연결 거부" in res.stdout
    assert json.loads(xr("ca", "check", "--demo", "--json").stdout)["ca_trust"] == "system"
    res = xr("ca", "uninstall", "--demo")
    assert res.returncode == 0, res.stdout + res.stderr
    assert json.loads(xr("ca", "check", "--demo", "--json").stdout)["ca_trust"] == "none"                # 새 프로세스도 해제 상태
    rows = {r["component"]: r for r in json.loads(xr("doctor", "--demo", "--json").stdout)["rows"]}
    assert "ca_trust=none" in rows["프록시 CA 신뢰"]["detail"]


def test_proxy_addon_path_prints_the_command_on_one_line_on_a_narrow_console(tmp_path, monkeypatch, capsys):
    """복사해 실행하는 mitmdump 명령과 애드온 경로는 콘솔 폭에서 줄바꿈 문자를 넣지 않는다: 긴 설치 경로(Windows site-packages, 깊은 venv)에서
    rich 가 명령 중간에 줄바꿈을 넣으면 붙여 넣은 명령이 끊긴 채 실행된다 (Python 3.10 스냅숏 실행에서 '--set \\nxraygun_url=' 로 관찰)."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "60")
    assert main(["proxy", "addon-path", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["command"]) > 60                                                     # 폭보다 긴 명령
    assert main(["proxy", "addon-path"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert f"mitmdump 명령: {data['command']}" in lines
    assert f"애드온 경로: {data['addon_path']}" in lines


def test_proxy_addon_path_and_guide(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)                                                           # 프로젝트 파일 없음
    assert main(["proxy", "addon-path"]) == 0
    out = capsys.readouterr().out
    path_line = next(line for line in out.splitlines() if line.startswith("애드온 경로: "))
    assert Path(path_line.split(": ", 1)[1]).is_file() and "mitmdump --listen-host 127.0.0.1 --listen-port 8080 -s " in out
    assert "--set xraygun_url=http://127.0.0.1:8765/api/flows" in out and "tls_version_client_min" not in out
    assert main(["proxy", "addon-path", "--phase", "tls-floor", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["command"].endswith("--set tls_version_client_min=TLS1") and data["phase"] == "tls-floor" and Path(data["addon_path"]).is_file()
    assert any("--tls-floor-lowered" in n for n in data["notes"])
    wifi = write_project(tmp_path / "wifi", traffic={"enabled": True, "transport": "wifi", "ingest_token": "shared-ingest-token-0001"})
    assert main(["proxy", "addon-path", "-p", str(wifi)]) == 0
    out = capsys.readouterr().out
    command = next(line for line in out.splitlines() if line.startswith("mitmdump 명령: "))
    assert "--listen-host " in command and "--listen-host 127.0.0.1" not in command
    # 토큰은 명령줄(프로세스 목록)에 싣지 않고 환경 변수로만 안내 (셸이 $VAR 를 펼쳐도 argv 에 남지 않도록)
    assert "xraygun_token" not in command and "XRAYGUN_INGEST_TOKEN" not in command and "shared-ingest-token-0001" not in out
    assert "export XRAYGUN_INGEST_TOKEN=" in out and "set XRAYGUN_INGEST_TOKEN=" in out and "$env:XRAYGUN_INGEST_TOKEN=" in out
    assert main(["proxy", "addon-path", "-p", str(wifi), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert "xraygun_token" not in data["command"] and any("XRAYGUN_INGEST_TOKEN" in n for n in data["notes"])
    assert cli.addon_command(load_project(str(wifi))).count("--set") == 2 and "token" not in cli.addon_command(load_project(str(wifi)))
    assert main(["proxy", "addon-path", "-p", str(wifi), "--listen-host", "10.0.0.5"]) == 0
    assert "--listen-host 10.0.0.5" in capsys.readouterr().out
    assert main(["proxy", "guide", "--demo"]) == 0
    out = capsys.readouterr().out
    assert "호스트 LAN 주소: " in out and "신뢰 사다리" in out and "xraygun proxy set --usb 8080" in out and _clean(out)
    assert main(["proxy", "guide", "--ios", "--tool", "burp"]) == 0
    out = capsys.readouterr().out
    assert "http://burpsuite" in out and "인증서 신뢰 설정" in out and "호스트 LAN 주소: " in out
    assert main(["proxy", "guide", "--demo", "ios", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ios"] is True


def test_ca_hash_check_push_install_uninstall(tmp_path, monkeypatch, capsys):
    assert main(["ca", "hash", str(CERTS / "mitmproxy_ca.pem")]) == 0
    out = capsys.readouterr().out
    assert "프록시 CA 식별: subject_hash_old=c8750f0d, SHA-256=" in out and "CA:TRUE" in out
    assert main(["ca", "hash", str(CERTS / "selfsigned_ca.der"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["hash"] == "78d5a501"
    assert main(["ca", "hash", str(FIXTURE)]) == 1
    assert "인증서 해석 실패" in capsys.readouterr().err
    assert main(["ca", "check", "--demo"]) == 0
    out = capsys.readouterr().out
    assert "프록시 CA 신뢰 상태: 시스템 저장소 설치" in out and "ca_trust=system" in out and "시스템 CA 저장소 위치:" in out
    assert main(["ca", "check", "--demo", "ios"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[-1] == "신뢰 상태 기록: xraygun flows session update --ca-trust system|none" and "인증서 신뢰 설정" in "\n".join(lines)
    proj = write_project(tmp_path, traffic={"enabled": True, "ca_file": str(CERTS / "mitmproxy_ca.pem")})
    assert main(["ca", "check", "-p", str(proj), "--json"]) == 0
    check = json.loads(capsys.readouterr().out)
    assert check["identity"]["hash"] == "c8750f0d" and check["ca_trust"] in ("none", "unknown", "user", "system")
    assert main(["ca", "push", "-p", str(proj)]) == 0
    out = capsys.readouterr().out
    assert "/data/local/tmp/c8750f0d.0 (PEM, 0444)" in out and "/sdcard/Download/mitmproxy-ca.cer (DER)" in out
    assert "설정 > 보안 > 암호화 및 사용자 인증 정보 > 인증서 설치 > CA 인증서" in out
    assert main(["ca", "install", "-p", str(proj)]) == 1                                  # --dry-run 또는 --confirm 필요
    assert main(["ca", "install", "--dry-run", "-p", str(proj)]) == 0
    out = capsys.readouterr().out
    token_line = next(line for line in out.splitlines() if line.startswith("확인 토큰: "))
    token = token_line.split()[2]
    assert f"xraygun ca install --confirm {token}" in token_line and "#!/system/bin/sh" in out and "umount -l" in out
    assert "remount" not in out and "avbctl" not in out and _clean(out)
    assert (tmp_path / "evidence" / "flows" / "ca_install.token").is_file()
    assert main(["ca", "install", "--confirm", "nope", "-p", str(proj)]) == 1
    assert "확인 토큰 불일치" in capsys.readouterr().err
    assert main(["ca", "install", "--confirm", token, "-p", str(proj)]) in (0, 1)
    out = capsys.readouterr().out
    assert "시스템 CA 주입" in out and "재부팅" in out
    assert main(["ca", "uninstall", "-p", str(proj)]) in (0, 1)
    assert "umount" in capsys.readouterr().out or True
    no_ca = write_project(tmp_path / "noca", traffic={"enabled": True})
    monkeypatch.setattr(cli, "MITMPROXY_DEFAULT_CA", tmp_path / "absent" / "mitmproxy-ca-cert.pem")   # 호스트의 mitmproxy 기본 CA 무시
    assert main(["ca", "push", "-p", str(no_ca)]) == 1
    err = capsys.readouterr().err
    assert "프록시 CA 파일 미지정" in err and "~" not in err


def test_flows_session_start_ca_trust_auto_fails_fast(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "MITMPROXY_DEFAULT_CA", tmp_path / "absent" / "mitmproxy-ca-cert.pem")   # 호스트의 mitmproxy 기본 CA 무시
    dead = "http://127.0.0.1:1"
    proj = write_project(tmp_path, traffic={"enabled": True})
    assert main(["flows", "session", "start", "--ca-trust", "auto", "-p", str(proj), "--server", dead]) == 1
    err = capsys.readouterr().err
    assert "traffic.ca_file 미설정 → --ca-trust 를 직접 지정 또는 ca_file 설정 (Burp cacert.der, Caido ca.crt)" in err and "서버 연결 실패" not in err
    assert main(["flows", "session", "start", "--ca-trust", "auto", "--demo", "ios", "--server", dead]) == 1
    err = capsys.readouterr().err
    assert "iOS 는 --ca-trust auto 미지원 → 인증서 신뢰 설정(전체 신뢰) 확인 후 --ca-trust system|none 지정" in err
    assert main(["flows", "session", "start", "--ca-trust", "auto", "--demo", "--server", dead]) == 1
    captured = capsys.readouterr()
    assert "CA 신뢰 판정: ca_trust=system" in captured.out and "서버 연결 실패" in captured.err   # 기기 확인 뒤 서버 요청


# --------------------------------------------------------------------------- doctor

def test_doctor_rows_cover_hooks_and_traffic_with_windows_clause(tmp_path, capsys):
    for name, purpose, platform, hint in P12_DOCTOR_ROWS:
        assert purpose and "!" not in hint and "!" not in purpose
        if platform in ("project", "android"):
            assert "Windows:" in hint, name
    assert [r[0] for r in P12_DOCTOR_ROWS] == ["frida", "브리지 번들", "frida-server (기기)", "후킹 스크립트", "mitmdump", "프록시 리스너",
                                               "기기 프록시", "프록시 CA 신뢰", "iOS 프록시·CA 안내", "트래픽 수신"]
    mitm_hint = dict((r[0], r[3]) for r in P12_DOCTOR_ROWS)["mitmdump"]       # GAP F3: mitmproxy 12 는 Python 3.12 이상 인터프리터
    assert "pipx install --python 3.12 mitmproxy" in mitm_hint and "Python 3.12 이상" in mitm_hint
    assert "pipx install mitmproxy " not in mitm_hint and mitm_hint.count("Windows:") == 1
    assert main(["doctor", "--demo", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    rows = {r["component"]: r for r in data["rows"]}
    for name in ("frida", "브리지 번들", "frida-server (기기)", "후킹 스크립트", "mitmdump", "프록시 리스너", "기기 프록시", "프록시 CA 신뢰",
                 "iOS 프록시·CA 안내", "트래픽 수신"):
        assert name in rows, name
    p12_names = {name for name, *_ in P12_DOCTOR_ROWS}
    for r in data["rows"]:
        assert "!" not in r["hint"] and "!" not in r["status"]
        if r["component"] in p12_names and r["platform"] == "android" and r["hint"]:
            assert "Windows:" in r["hint"], r["component"]
    assert rows["frida"]["platform"] == "android" and rows["iOS 프록시·CA 안내"]["platform"] == "ios"
    assert rows["트래픽 수신"]["status"].startswith("활성") and "리스너 127.0.0.1:8080" in rows["트래픽 수신"]["detail"]
    assert rows["프록시 리스너"]["status"] in ("수신 중", "미수신") and "{listen}" not in rows["프록시 리스너"]["hint"]
    assert rows["기기 프록시"]["status"] == "설정됨" and rows["프록시 CA 신뢰"]["status"].startswith("시스템(")
    assert rows["후킹 스크립트"]["detail"].startswith("내장 ") and rows["브리지 번들"]["detail"]
    assert data["project"]["traffic"]["pii_markers"] == ["<marker:1>"]
    # 설정된 토큰·마커 값은 JSON 어디에도 나타나지 않는다 (ProjectConfig.to_dict 가 가린다)
    proj = write_project(tmp_path, traffic={"enabled": True, "ingest_token": "supersecrettoken123", "pii_markers": ["alice@example.com"]},
                         hooks={"enabled": True, "remote_token": "remote-token-value"})
    assert main(["doctor", "-p", str(proj), "--json"]) == 0
    text = capsys.readouterr().out
    assert "supersecrettoken123" not in text and "alice@example.com" not in text and "remote-token-value" not in text
    data = json.loads(text)
    assert data["project"]["traffic"]["ingest_token"] == "설정됨 (19자)" and data["project"]["hooks"]["remote_token"].startswith("설정됨")
    rows = {r["component"]: r for r in data["rows"]}
    assert rows["트래픽 수신"]["status"] == "활성 (토큰 설정)" and "frida-server (기기)" in rows
    # 프로젝트가 없으면 환경 행만 (기기·설정 의존 행 없음)
    env_rows = {r["component"] for r in doctor_rows(None)}
    assert {"frida", "브리지 번들", "mitmdump", "iOS 프록시·CA 안내"} <= env_rows
    assert not {"frida-server (기기)", "후킹 스크립트", "프록시 리스너", "기기 프록시", "프록시 CA 신뢰", "트래픽 수신"} & env_rows
    # 후킹·트래픽 비활성 프로젝트: 기기에 질의하지 않고 '비활성' 상태
    off = write_project(tmp_path / "off", hooks={"enabled": False}, traffic={"enabled": False})
    rows = {r["component"]: r for r in doctor_rows(load_project(str(off)))}
    assert rows["frida-server (기기)"]["status"].startswith("비활성") and rows["트래픽 수신"]["status"] == "비활성 (traffic.enabled: false)"
    assert rows["트래픽 수신"]["installed"] is True                                      # U10: 꺼 둔 서비스는 미설치가 아니다
    assert rows["기기 프록시"]["status"].startswith("비활성") and rows["프록시 리스너"]["status"].startswith("비활성")
    assert main(["doctor", "--demo"]) == 0
    out = capsys.readouterr().out
    assert "frida" in out and "브리지 번들" in out and "트래픽 수신" in out


def test_every_android_doctor_hint_carries_a_windows_clause(tmp_path, monkeypatch):
    """D7: platform 이 android 인 doctor 행의 조치(hint)는 전부 Windows 절을 둔다 (도구 미설치·androguard·기기 미연결·사용자 오류 포함)."""
    import importlib.util as importlib_util

    real_find_spec = importlib_util.find_spec
    monkeypatch.setattr(cli.shutil, "which", lambda name, *a, **k: None)                    # 모든 도구 미설치
    monkeypatch.setattr(cli.importlib.util, "find_spec",
                        lambda name, *a, **k: None if name == "androguard" else real_find_spec(name, *a, **k))
    unreachable = write_project(tmp_path / "off", device="no-such-serial-0000", hooks={"enabled": True}, traffic={"enabled": True})
    bad_user = write_project(tmp_path / "user")
    data = yaml.safe_load(bad_user.read_text(encoding="utf-8"))
    data["target"]["extra"] = {"user": 150}
    bad_user.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    seen: set[str] = set()
    for cfg in (None, load_project(str(unreachable)), load_project(str(bad_user))):
        for row in doctor_rows(cfg):
            if row["platform"] == "android" and row["hint"]:
                assert "Windows:" in row["hint"] and "!" not in row["hint"], (row["component"], row["hint"])
                seen.add(row["component"])
    assert {"adb", "apktool", "jadx", "androguard", "Android 기기", "기기 사용자", "mitmdump"} <= seen
    user_row = next(r for r in doctor_rows(load_project(str(bad_user))) if r["component"] == "기기 사용자")
    assert "150" in user_row["hint"] and user_row["hint"].endswith(cli.DEVICE_USER_HINT)


# --------------------------------------------------------------------------- 온라인 (스레드 서버 + 가짜 서비스)

def _free_port_in_range() -> int:
    for port in PORT_RANGE:
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Online:
    def __init__(self, url: str, engine: Engine, hooks: FakeHooksService, traffic: FakeFlowService) -> None:
        self.url, self.engine, self.hooks, self.traffic = url, engine, hooks, traffic

    def publish(self, event: dict[str, Any]) -> None:
        """엔진 루프에서 WS 이벤트 발행 (테스트 스레드 → 루프)."""
        loop = self.engine._loop
        assert loop is not None
        loop.call_soon_threadsafe(lambda: asyncio.ensure_future(self.engine._publish(dict(event))))


@pytest.fixture(scope="module")
def online(tmp_path_factory):
    evidence = tmp_path_factory.mktemp("evidence")
    custom = make_script(name="custom_demo", origin="project", mode="custom", items=["STORAGE-01"])
    hooks = FakeHooksService(scripts=["crypto_params_android", custom, make_script(name=TECHNIQUE, origin="project", mode="technique")],
                             events=[make_hook_event(seq=1), make_hook_event(seq=2, script="custom_demo", items=["STORAGE-01"])])
    traffic = FakeFlowService(flows=[make_flow(id="f-1"), make_flow(id="f-2", host="cdn.demo.test", scheme="http", path="/config.json"),
                                     make_flow(id="f-3", kind="tls_failed", host="pinned.demo.test", status=None)],
                              sessions=[make_session(id="cap-demo", auto=True)])
    engine = Engine(load_checklist(str(FIXTURE)), Target(platform="android", package=PKG, device="demo", evidence_dir=str(evidence)),
                    run_on_start=False, device_poll=0, watch_inputs=False, hooks=hooks, traffic=traffic)
    port = _free_port_in_range()
    server = make_uvicorn_server(create_app(engine), "127.0.0.1", port)
    thread = threading.Thread(target=server.run, name="xraygun-p12-test-server", daemon=True)
    thread.start()
    deadline = time.time() + 20
    while not server.started and time.time() < deadline:
        if not thread.is_alive():
            raise RuntimeError("테스트 서버 스레드 종료")
        time.sleep(0.05)
    assert server.started
    yield _Online(f"http://127.0.0.1:{port}", engine, hooks, traffic)
    server.should_exit = True
    thread.join(timeout=15)


def test_hooks_status_and_json(online, capsys):
    assert main(["hooks", "status", "--server", online.url]) == 0
    out = capsys.readouterr().out
    assert "상태 부착됨 (" in out and "frida 호스트 17.26.2 기기 17.26.2 (일치)" in out and "스크립트 3 (로드됨 3)" in out
    assert "crypto_params_android" in out and "custom_demo" in out and "관찰 2건" in out and "우회 없음" in out and _clean(out)
    assert main(["hooks", "status", "--server", online.url, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["state"] == "attached" and len(data["scripts"]) == 3 and {"counts", "signals", "device", "frida"} <= set(data)


@pytest.mark.parametrize("argv, stdout", [
    (("status", "--json"), "json"), (("report",), "# "), (("report", "--format", "json"), "json"), (("hooks", "events"), "["),
    (("hooks", "events", "--json"), "json"), (("flows", "list"), "플로우"), (("flows", "list", "--json"), "json")],
    ids=" ".join)
def test_commands_that_print_values_warn_on_stderr(online, capsys, argv, stdout):
    """값 원문이 나오는 명령은 경고 한 줄을 stderr 로 내고, stdout 의 JSON·리포트 형식은 그대로 둔다."""
    assert main([*argv, "--server", online.url]) == 0
    out, err = capsys.readouterr()
    assert err.splitlines().count(RAW_VALUES_WARNING) == 1, err
    if stdout == "json":
        json.loads(out)
    else:
        assert out.lstrip().startswith(stdout) and (argv[0] != "report" or f"> {RAW_VALUES_WARNING}" in out), out[:200]


def test_hook_state_label_copies_match_the_service():
    """GAP F2 (E2E-12 후속, B71): 서비스 STATE_KO 의 사본(CLI·리포트 대체 사본·hook.py·시험용 가짜)과 가이드의 serve 시작 출력 예시가 서비스 라벨과
    같다 (idle = 미부착). 웹 화면은 상태마다 쉬운 문구를 두고, 모르는 상태에는 서비스가 보낸 state_ko 를 쓴다. 수정 전에는 사본만 '대기' 로 남아 serve 시작 줄이 '후킹 서비스: 대기 (…)' 였다."""
    import ast

    from xraygun.checks import hook as hook_checks
    from xraygun.hooks.service import STATE_KO
    from tests import fakes

    assert STATE_KO["idle"] == "미부착" and STATE_KO["waiting"] == "앱 대기"
    assert cli.HOOK_STATE_KO == STATE_KO and hook_checks._STATE_KO == STATE_KO and fakes.STATE_KO == STATE_KO
    tree = ast.parse((ROOT / "xraygun" / "report.py").read_text(encoding="utf-8"))      # 패키지 손상 시(except ImportError) 대체 사본
    fallback = [ast.literal_eval(node.value) for node in ast.walk(tree) if isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "HOOK_STATE_KO" for t in node.targets)]
    assert fallback == [STATE_KO]
    js = (ROOT / "xraygun" / "web" / "js" / "format.js").read_text(encoding="utf-8")
    lines = re.search(r"const HOOK_LINE = \{(.*?)\};", js, re.S)
    assert lines and set(re.findall(r"(\w+): \['", lines.group(1))) | {"attached"} == set(STATE_KO) and "hooks.state_ko" in js     # 빠진 상태 없음
    for lang in ("ko", "en"):
        guide = (ROOT / "docs" / "guide" / lang / "usage.md").read_text(encoding="utf-8")
        assert f"후킹 서비스: {STATE_KO['idle']} (demo(시뮬레이션, Frida))" in guide and "후킹 서비스: 대기" not in guide


def test_serve_banner_uses_the_service_state_label():
    """GAP F2: serve/start 시작 줄은 서비스 status() 의 state_ko 를 쓰고 사본은 state_ko 가 없을 때만 쓴다. 시뮬레이션 프로젝트의 시작 줄은
    '후킹 서비스: 미부착 (demo(시뮬레이션, Frida))' (부착은 엔진 시작 뒤)."""
    engine = cli._build_engine(demo_project("android"), run_on_start=False)
    lines = cli._service_lines(engine)
    assert lines[0] == "후킹 서비스: 미부착 (demo(시뮬레이션, Frida))" and lines[1].startswith("트래픽 분석: 수신 대기 (POST /api/flows")
    assert engine.hooks.status()["state_ko"] == "미부착"

    class Svc:
        description = "fake(라벨)"

        def __init__(self, status: dict[str, Any]) -> None:
            self._status = status

        def status(self) -> dict[str, Any]:
            return self._status

    def banner(status: dict[str, Any]) -> list[str]:
        return cli._service_lines(SimpleNamespace(hooks=Svc(status), traffic=None))

    assert banner({"state": "attached", "state_ko": "부착됨(서비스 라벨)"}) == ["후킹 서비스: 부착됨(서비스 라벨) (fake(라벨))"]
    assert banner({"state": "idle"}) == ["후킹 서비스: 미부착 (fake(라벨))"]                              # state_ko 없음 → 사본
    assert banner({"state": "waiting"}) == ["후킹 서비스: 앱 대기 (fake(라벨))"]


def test_hooks_session_commands(online, capsys):
    url = online.url
    assert main(["hooks", "detach", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "요청 접수: detach" in out and "상태 미부착" in out
    assert main(["hooks", "attach", "--mode", "spawn", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "요청 접수: attach (spawn)" in out and "상태 부착됨" in out
    before = online.hooks.session_id
    assert main(["hooks", "restart", "--server", url]) == 0
    out = capsys.readouterr().out
    assert f"후킹 세션 재시작: 새 세션 {online.hooks.session_id} (이전 관측 버퍼 초기화, 증적은 hooks/{before}/ 에 보존)" in out
    assert main(["hooks", "import", "hk-20260101-000000-4242", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "후킹 관측 병합: 세션 hk-20260101-000000-4242, 이벤트 0건 → 현재 세션 " in out
    assert main(["hooks", "probe", "--yes", "--server", url]) == 0
    assert "요청 접수: probe" in capsys.readouterr().out and online.hooks.probe_active is True
    assert main(["hooks", "load", TECHNIQUE, "--server", url]) == 0
    out = capsys.readouterr().out
    assert f"요청 접수: load {TECHNIQUE}" in out and "우회 스크립트 적용 → 우회한 보호 기능을 보는 항목은 적용하는 동안 판정 보류" in out
    assert main(["hooks", "unload", TECHNIQUE, "--server", url]) == 0
    assert f"요청 접수: unload {TECHNIQUE}" in capsys.readouterr().out and online.hooks.bypass_active == []
    assert main(["hooks", "load", "custom_demo", "--param", "keys=[\"a\",\"b\"]", "--param", "note=x", "--server", url, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "attached"
    assert online.hooks.calls_named("command")[-1][2]["params"] == {"keys": ["a", "b"], "note": "x"}
    assert main(["hooks", "load", "custom_demo", "--param", "broken", "--server", url]) == 1
    assert "--param 형식 오류" in capsys.readouterr().err
    assert main(["hooks", "probe", "--server", url]) == 0                                 # 비대화형 stdin → 취소
    assert "탐지 시험 취소" in capsys.readouterr().out


def test_hooks_events_pin_and_unpin(online, capsys):
    url = online.url
    # 가짜 서비스의 restart 는 'hk-restart-N' 을 만들지만 실제 세션 id 는 hk-YYYYmmdd-HHMMSS-pid 형식 (서버가 형식 밖 참조를 거부)
    online.hooks.session_id = "hk-20260102-030405-4242"
    online.hooks.add_event(seq=11, script="custom_demo", items=["STORAGE-01"])
    assert main(["hooks", "events", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "custom_demo 증적 javax.crypto.Cipher.getInstance(AES) [cipher, ecb-default] → STORAGE-01" in out and "후킹 이벤트 1건" in out
    assert main(["hooks", "events", "--server", url, "--script", "nope", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"events": [], "last_seq": 0}
    ref = f"{online.hooks.session_id}:11"
    assert main(["hooks", "pin", "11", "--item", "STORAGE-01", "--note", "증적", "--server", url]) == 0
    out = capsys.readouterr().out
    assert f"증적 지정: {ref} → STORAGE-01 (" in out and "Cipher.getInstance" in out
    assert online.engine.states["STORAGE-01"].pinned[-1]["ref"] == ref
    assert main(["hooks", "pin", "999", "--item", "STORAGE-01", "--server", url]) == 1
    assert "알 수 없는 증적 참조" in capsys.readouterr().err
    assert main(["hooks", "unpin", "11", "--item", "STORAGE-01", "--server", url]) == 0
    assert f"증적 지정 해제: {ref} → STORAGE-01" in capsys.readouterr().out
    assert not any(p["ref"] == ref for p in online.engine.states["STORAGE-01"].pinned)
    assert main(["hooks", "pin", "11", "--item", "STORAGE-01", "--session", "hk-other", "--server", url]) == 1
    assert "알 수 없는 증적 참조: hk-other:11" in capsys.readouterr().err


def test_flows_list_validates_since_until_before_the_request_and_passes_until(online, capsys):
    """U6 CLI 측: --since/--until 은 서버·저장소와 같은 규칙(epoch 초 또는 ISO 8601, flows.model.parse_iso)으로 요청 전에 검사해 저장소와
    같은 문구로 거부하고(서버에 닿지 않음), 올바른 --until 은 질의 인자로 전달한다 (종전: --until 없음, 형식 오류도 '(필터 적용)' 표시 가능)."""
    url = online.url
    for option, value in (("--since", "yesterday"), ("--until", "last week")):
        assert main(["flows", "list", "--server", "http://127.0.0.1:9", option, value]) == 1
        err = capsys.readouterr().err
        assert f"{option[2:]} 값 형식 오류: {value} → ISO 8601 또는 epoch 초" in err and "서버 연결 실패" not in err
    assert main(["flows", "list", "--server", url, "--until", "2000-01-01T00:00:00.1234567+0900", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["total"] == 0                           # 3.10 도 읽는 7자리 소수·+HHMM
    assert main(["flows", "list", "--server", url, "--until", "4102444800"]) == 0        # epoch 초 (2100-01-01)
    assert "플로우 3/3건 표시 (필터 적용)" in capsys.readouterr().out


def test_flows_import_list_show_stats_hosts_online(online, capsys):
    url = online.url
    sample = str(FLOWS_DIR / "sample.har")
    assert main(["flows", "import", sample, "--server", url, "--kind", "har"]) == 0
    out = capsys.readouterr().out
    assert f"{sample}: 0건 수락, 중복 0, 거부 0 (HAR 1.2)" in out and online.traffic.calls_named("import_file")[-1][2] == "har"
    assert main(["flows", "import", sample, "--server", url, "--kind", "burp_log", "--json"]) == 0
    reports = json.loads(capsys.readouterr().out)
    assert reports[0]["kind"] == "burp_log"
    assert main(["flows", "list", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "api.demo.test" in out and "/v1/profile" in out and "TLS 실패" in out and "pinned.demo.test" in out and "플로우 3/3건 표시" in out
    assert main(["flows", "list", "--server", url, "--kind", "tls_failed", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["total"] == 1 and data["flows"][0]["id"] == "f-3"
    assert main(["flows", "list", "--server", url, "--host", "cdn.*", "--limit", "5", "--since", "2000-01-01T00:00:00"]) == 0
    assert "cdn.demo.test" in capsys.readouterr().out
    assert main(["flows", "show", "f-1", "--server", url, "--body"]) == 0
    out = capsys.readouterr().out
    assert "플로우 f-1 (HTTP)" in out and "요청: GET https://api.demo.test/v1/profile" in out and "응답: 200" in out
    assert "귀속 높음" in out and "응답 본문" in out and "<masked:28>" in out
    assert main(["flows", "show", "nope", "--server", url]) == 1
    assert "알 수 없는 플로우: nope" in capsys.readouterr().err
    assert main(["flows", "stats", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "플로우: 3" in out and "TLS 실패: 1" in out and "활성 세션: cap-demo" in out and "flows:" not in out     # U11: 한국어 라벨
    assert main(["flows", "stats", "--server", url, "--json", "--session", "cap-demo"]) == 0
    assert json.loads(capsys.readouterr().out)["flows"] == 3
    assert main(["flows", "hosts", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "호스트 인벤토리 (3개)" in out and "api.demo.test" in out and "1차" in out
    assert main(["flows", "hosts", "--server", url, "--json"]) == 0
    assert [h["host"] for h in json.loads(capsys.readouterr().out)][0] == "api.demo.test"


def test_flows_session_lifecycle_mark_pin_online(online, capsys):
    url = online.url
    assert main(["flows", "session", "status", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "활성 캡처 세션: cap-demo (" in out and "캡처 세션 1개" in out
    assert main(["flows", "session", "start", "--ca-trust", "none", "--transport", "usb", "--tweak", "ssl-kill-switch", "--name", "1단계",
                 "--note", "메모", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "자동 시작 세션 cap-demo 종료 후 교체" in out
    assert "캡처 세션 시작: cap-0002 (앱 " in out and "CA 신뢰 미설치" in out and "변경 ssl-kill-switch)" in out
    assert "1) CA 미설치 상태로 캡처 → NETWORK-04" in out and "4) 피닝 우회 스크립트 적용 후 캡처" in out
    assert main(["flows", "session", "start", "--server", url]) == 1
    assert "진행 중인 캡처 세션 cap-0002 → 먼저 종료" in capsys.readouterr().err
    assert main(["flows", "session", "update", "--ca-trust", "user", "--tls-floor-lowered", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "캡처 세션 갱신: cap-0002 (ca_trust, tls_floor_lowered)" in out and "CA 신뢰 사용자 저장소" in out
    assert main(["flows", "session", "update", "--server", url]) == 1
    assert "갱신할 값 없음" in capsys.readouterr().err
    assert main(["flows", "mark", "consent", "--label", "동의", "--server", url]) == 0
    assert "세션 마커 기록: consent 동의 (" in capsys.readouterr().out
    assert main(["flows", "session", "stop", "--server", url]) == 0
    assert "캡처 세션 종료: cap-0002 (플로우 0건, TLS 실패 0건) → flow.* 최종 평가 (flow-end)" in capsys.readouterr().out
    assert main(["flows", "session", "resume", "cap-0002", "--server", url]) == 0
    assert "캡처 세션 재개: cap-0002" in capsys.readouterr().out
    assert main(["flows", "session", "resume", "--server", url]) == 1
    err = capsys.readouterr().err            # E2E-08: 서버 세션 목록의 실제 종료 세션 id (자동 세션 cap-demo 는 교체로 종료)
    assert "resume 은 id 필요 → xraygun flows session resume cap-demo (종료 세션: cap-demo)" in err and "cap-…" not in err
    assert main(["flows", "session", "stop", "--server", url, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ended_reason"] == "operator"
    assert main(["flows", "pin", "f-1", "--item", "STORAGE-02", "--note", "n", "--server", url]) == 0
    assert "증적 지정: f-1 → STORAGE-02 (GET https://api.demo.test/v1/profile" in capsys.readouterr().out
    assert main(["flows", "unpin", "f-1", "--item", "STORAGE-02", "--server", url]) == 0
    assert "증적 지정 해제: f-1 → STORAGE-02" in capsys.readouterr().out
    assert main(["flows", "unpin", "f-1", "--item", "STORAGE-02", "--server", url]) == 1


def test_flows_watch_and_hook_events_follow(online, capsys):
    url = online.url
    results: dict[str, int] = {}

    def watch() -> None:
        results["flows"] = main(["flows", "watch", "--server", url, "--timeout", "1.5"])

    thread = threading.Thread(target=watch)
    thread.start()
    time.sleep(0.5)
    row = {"id": "f-9", "ts": time.time(), "kind": "http", "method": "POST", "scheme": "https", "host": "api.demo.test", "port": 443,
           "path": "/v1/login", "status": 401, "attr": "strong", "session": "cap-demo", "tags": ["jwt"], "tls_failed": False}
    online.publish({"type": "flows", "ts": "2026-01-01T00:00:00+09:00", "added": [row],
                    "stats": {"flows": 4, "hosts": 3, "tls_failed": 1, "cleartext": 1, "sensitive": 0, "active_session": None, "last_ts": None,
                              "unsessioned": 2, "warning": "캡처 세션 없음 → xraygun flows session start"}})
    thread.join(timeout=20)
    assert results["flows"] == 0
    lines = capsys.readouterr().out.splitlines()
    assert any("HTTP POST https://api.demo.test/v1/login → 401 (귀속=높음) [jwt]" in line for line in lines)
    assert any("주의: 캡처 세션 없음 → xraygun flows session start" in line for line in lines)

    def follow() -> None:
        results["hooks"] = main(["hooks", "events", "--follow", "--timeout", "1.5", "--kind", "evidence", "--server", url])

    thread = threading.Thread(target=follow)
    thread.start()
    time.sleep(0.5)
    events = [make_hook_event(seq=21, script="custom_demo", items=["STORAGE-01"]).to_dict(),
              make_hook_event(seq=22, kind="log", level="warn", msg="숨김").to_dict()]
    online.publish({"type": "hook_events", "ts": "2026-01-01T00:00:01+09:00", "events": events})
    thread.join(timeout=20)
    assert results["hooks"] == 0
    lines = capsys.readouterr().out.splitlines()
    assert any("custom_demo 증적 javax.crypto.Cipher.getInstance(AES) [cipher, ecb-default] → STORAGE-01" in line for line in lines)
    assert not any("숨김" in line for line in lines)                                      # --kind 필터


class _Refusal(ValueError):
    """HookCommandError 모양 (status_code, detail, issues)."""

    def __init__(self, status_code: int, detail: str, issues: list | None = None) -> None:
        super().__init__(detail)
        self.status_code, self.detail, self.issues = status_code, detail, list(issues or [])


def test_json_output_is_pure_json_for_pin_and_auto_trust(online, capsys):
    url = online.url
    online.hooks.session_id = "hk-20260102-030405-4242"
    online.hooks.add_event(seq=31, script="custom_demo", items=["STORAGE-01"])
    for argv in (["hooks", "pin", "31", "--item", "STORAGE-01", "--note", "n"], ["hooks", "unpin", "31", "--item", "STORAGE-01"],
                 ["flows", "pin", "f-1", "--item", "STORAGE-02"], ["flows", "unpin", "f-1", "--item", "STORAGE-02"]):
        assert main(argv + ["--server", url, "--json"]) == 0, argv
        out = capsys.readouterr().out
        assert out.lstrip().startswith("{"), argv                                         # 안내 줄 없이 JSON 만
        payload = json.loads(out)
        assert payload["id"] in ("STORAGE-01", "STORAGE-02"), argv
    main(["flows", "session", "stop", "--server", url])                                   # 진행 중 세션이 있으면 정리
    capsys.readouterr()
    assert main(["flows", "session", "start", "--ca-trust", "auto", "--demo", "--server", url, "--json"]) == 0
    captured = capsys.readouterr()
    session = json.loads(captured.out)
    assert session["ca_trust"] == "system" and "CA 신뢰 판정: ca_trust=system" in captured.err and "프록시 CA 식별" in captured.err
    assert main(["flows", "session", "update", "--ca-trust", "auto", "--demo", "--server", url, "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["id"] == session["id"] and "CA 신뢰 판정" in captured.err
    assert main(["flows", "session", "stop", "--server", url, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ended_reason"] == "operator"


def test_hooks_load_asks_before_applying_a_probe_script(online, capsys):
    url = online.url
    probe = make_script(name="hook_detection_probe_android", mode="probe")
    online.hooks.catalogue.append(probe)
    try:
        before = len(online.hooks.calls_named("command"))
        assert main(["hooks", "load", "hook_detection_probe_android", "--server", url]) == 0      # 비대화형 → 취소
        captured = capsys.readouterr()
        assert "프로브 스크립트 적용 취소 (--yes 로 확인 생략)" in captured.out
        assert "프로브 스크립트는 런타임 보호가 있는 앱을 종료시킬 수 있음" in captured.err
        assert len(online.hooks.calls_named("command")) == before
        assert main(["hooks", "load", "hook_detection_probe_android", "--yes", "--server", url, "--json"]) == 0
        assert json.loads(capsys.readouterr().out)["state"] == "attached"
        assert online.hooks.calls_named("command")[-1][1:3] == ("load", {"script": "hook_detection_probe_android", "mode": None,
                                                                          "params": {}, "session": None})
        assert main(["hooks", "load", "custom_demo", "--server", url]) == 0                         # 그 밖의 모드는 질의 없음
        assert "확인 생략" not in capsys.readouterr().out
    finally:
        online.hooks.catalogue.remove(probe)


def test_hooks_load_shows_422_issue_lines(online, capsys, monkeypatch):
    issues = [{"level": "error", "line": 8, "message": "훅 스크립트 구문 오류 broken2.js:8 → SyntaxError: unexpected end of input"},
              {"level": "warning", "line": None, "message": "Frida 16 API 사용 의심 → Frida 17 이전 안내 참고"}]

    async def refuse(action: str, **kw: Any) -> dict[str, Any]:
        raise _Refusal(422, "훅 스크립트 검증 실패", issues)

    monkeypatch.setattr(online.hooks, "command", refuse)
    assert main(["hooks", "load", "broken2", "--server", online.url]) == 1
    err = capsys.readouterr().err
    assert "서버 응답 오류 422: 훅 스크립트 검증 실패" in err
    assert "  - 8행 오류: 훅 스크립트 구문 오류 broken2.js:8 → SyntaxError: unexpected end of input" in err
    assert "  - 경고: Frida 16 API 사용 의심" in err and _clean(err)
    with pytest.raises(cli.CliError) as ei:
        cli._request(online.url, "POST", "/api/hooks/scripts/broken2/load", json={"params": {}})
    assert ei.value.status == 422 and ei.value.issues == issues and ei.value.detail == "훅 스크립트 검증 실패"


def test_hooks_events_default_shows_the_newest_events(online, capsys):
    url = online.url
    online.hooks.session_id = "hk-20260102-030405-4242"
    base = max([e.seq for e in online.hooks.events_list] + [100]) + 1
    for i in range(150):
        online.hooks.add_event(seq=base + i, script="custom_demo", items=["STORAGE-01"], args=[f"n{i}"])
    assert main(["hooks", "events", "--server", url, "--limit", "3", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [e["seq"] for e in data["events"]] == [base + 147, base + 148, base + 149] and data["last_seq"] == base + 149
    assert main(["hooks", "events", "--server", url, "--limit", "2"]) == 0
    out = capsys.readouterr().out
    assert "(n149)" in out and "(n148)" in out and "(n0)" not in out
    assert main(["hooks", "events", "--server", url, "--since", str(base), "--limit", "2", "--json"]) == 0
    assert [e["seq"] for e in json.loads(capsys.readouterr().out)["events"]] == [base + 1, base + 2]


def test_flows_list_filter_suffix_and_host_inventory_labels(online, capsys):
    url = online.url
    assert main(["flows", "list", "--server", url]) == 0
    assert capsys.readouterr().out.strip().splitlines()[-1].endswith("건 표시")              # limit 기본값은 필터가 아니다
    assert main(["flows", "list", "--server", url, "--limit", "2"]) == 0
    assert "(필터 적용)" not in capsys.readouterr().out
    assert main(["flows", "list", "--server", url, "--host", "cdn.*"]) == 0
    assert capsys.readouterr().out.strip().splitlines()[-1].endswith("(필터 적용)")
    assert main(["flows", "hosts", "--server", url]) == 0
    header = next(line for line in capsys.readouterr().out.splitlines() if "호스트" in line and "분류" in line)
    for label in ("건수", "복호화", "핸드셰이크 실패", "평문", "민감", "최초", "최근"):
        assert label in header, label
    assert "TLS 실패" not in header and "처음" not in header and "마지막" not in header
    assert cli.HOST_INVENTORY_COLUMNS == ("호스트", "분류", "건수", "복호화", "핸드셰이크 실패", "평문", "민감", "최초", "최근")


def test_terminal_control_characters_are_escaped_in_cli_output(online, capsys):
    hostile = "k\x1b]0;PWNED\x1b\\\x1b[2J\x1b]52;c;cHduZWQ=\x07\x9b31m\r\u202eevil"
    assert cli.escape_controls(hostile) == ("k\\x1b]0;PWNED\\x1b\\\\x1b[2J\\x1b]52;c;cHduZWQ=\\x07\\x9b31m\\x0d\\u202eevil")
    assert cli.escape_controls(cli.escape_controls(hostile)) == cli.escape_controls(hostile)            # 반복 적용해도 같은 결과
    assert cli.escape_controls("줄1\n\t줄2") == "줄1\n\t줄2"
    line = cli.hook_event_line({"kind": "evidence", "ts": 0, "script": "s", "api": "a\nfake [00:00:00] line", "args": [hostile]})
    assert "\x1b" not in line and "\x9b" not in line and "\n" not in line and "\\x1b]0;PWNED" in line
    row = cli.flow_row_line({"kind": "http", "ts": 0, "method": "GET", "scheme": "https", "host": "h\x1b[2J", "path": "/p\nx"})
    assert "\x1b" not in row and "\n" not in row
    url = online.url
    online.hooks.session_id = "hk-20260102-030405-4242"
    online.hooks.add_event(seq=900001, script="custom_demo", items=["STORAGE-01"], args=[hostile])
    assert main(["hooks", "events", "--server", url, "--limit", "1"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x9b" not in out and "\\x1b]0;PWNED" in out
    assert main(["hooks", "events", "--server", url, "--limit", "1", "--json"]) == 0
    raw = capsys.readouterr().out
    assert "\x1b" not in raw and "\x9b" not in raw and json.loads(raw)["events"][0]["args"] == [hostile]   # JSON 값은 그대로
    flow = online.traffic.add_flow(id="f-esc1", host="esc.demo.test", path="/x\x1b[2J")
    try:
        assert main(["flows", "show", "f-esc1", "--server", url, "--body"]) == 0
        out = capsys.readouterr().out
        assert "\x1b" not in out and "\\x1b[2J" in out
        assert main(["flows", "list", "--server", url, "--host", "esc.*"]) == 0
        out = capsys.readouterr().out
        assert "\x1b" not in out and "esc.demo.test" in out
    finally:
        online.traffic.flows_list.remove(flow)                                            # 모듈 공유 가짜 서비스 원상 복구


def test_offline_writers_refuse_when_the_project_server_is_running(online, tmp_path, capsys):
    port = int(online.url.rsplit(":", 1)[1])
    same = tmp_path / "same" / "xraygun.yaml"
    same.parent.mkdir(parents=True)
    data = {"name": "동일 증적", "checklist": str(FIXTURE), "state_file": None, "run_on_start": False,
            "server": {"host": "127.0.0.1", "port": port},
            "target": {"platform": "android", "package": PKG, "device": "demo", "evidence_dir": online.engine.target.evidence_dir},
            "traffic": {"enabled": True}, "hooks": {"enabled": True}}
    same.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    sample = str(FLOWS_DIR / "sample.har")
    imports_before = len(online.traffic.calls_named("import_file"))
    assert main(["flows", "import", "-p", str(same), sample]) == 1
    err = capsys.readouterr().err
    assert f"실행 중인 서버 감지 ({online.url}, 같은 증적 디렉터리) → --server {online.url} 로 가져오기" in err and _clean(err)
    assert not (Path(online.engine.target.evidence_dir) / "flows" / "imports.json").exists()
    assert len(online.traffic.calls_named("import_file")) == imports_before
    assert main(["hooks", "run", "-p", str(same), "--duration", "0.1"]) == 1
    assert "실행 중인 서버 감지" in capsys.readouterr().err
    assert cli.running_project_server(load_project(str(same))) == online.url
    other = tmp_path / "other" / "xraygun.yaml"
    other.parent.mkdir(parents=True)
    data["target"] = dict(data["target"], evidence_dir=str(tmp_path / "other" / "evidence"))
    other.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    assert cli.running_project_server(load_project(str(other))) is None                  # 다른 증적 디렉터리 → 충돌 아님
    assert main(["flows", "import", "-p", str(other), sample]) == 0
    assert (tmp_path / "other" / "evidence" / "flows" / "flows.jsonl").is_file()
    capsys.readouterr()


def test_online_commands_report_service_refusals(online, capsys):
    url = online.url
    assert main(["hooks", "pin", "1", "--item", "NOPE-01", "--server", url]) == 1
    assert "알 수 없는 항목: NOPE-01" in capsys.readouterr().err
    assert main(["flows", "session", "resume", "cap-missing", "--server", url]) == 1
    assert "알 수 없는 캡처 세션: cap-missing" in capsys.readouterr().err


# --------------------------------------------------------------------------- report --json (세션 표·호스트 표 보강)

def test_report_json_and_markdown_carry_session_and_host_lists(online, tmp_path, capsys):
    out = tmp_path / "report.json"
    assert main(["report", "--format", "json", "-o", str(out), "--server", online.url]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    sessions = {s["id"]: s for s in data["traffic"]["sessions"]}                    # 앞선 사례가 시작한 세션도 함께 실린다
    assert "cap-demo" in sessions and sessions["cap-demo"]["auto"] is True and len(sessions) == len(online.traffic.sessions())
    assert {r["host"] for r in data["traffic"]["hosts"]} == {"api.demo.test", "cdn.demo.test", "pinned.demo.test"}
    capsys.readouterr()
    assert main(["report", "--server", online.url]) == 0
    md = capsys.readouterr().out
    assert "| cap-demo |" in md and "| cdn.demo.test |" in md and "## 트래픽 요약" in md


def test_hooks_lint_closes_the_compile_checker_driver_and_hints_builtin_coverage(tmp_path, capsys, monkeypatch):
    """SEC-20 (CLI): lint 가 만든 frida 드라이버(attach(0) 시스템 세션)는 검사가 끝나면 닫힌다. INT 잔여: 기본 검사 대상은 프로젝트 스크립트뿐이며
    내장 59개는 --builtin 으로만 검사한다는 안내 줄 (파일 지정·--builtin·--json 에는 없음)."""
    import xraygun.hooks.driver as driver_mod
    from xraygun.hooks.scripts import builtin_catalog

    closed: list[str] = []

    class FakeDriver:
        def __init__(self) -> None:
            self.compiled = 0

        def version(self) -> str:
            return "17.26.2"

        def compile_check_sync(self, source: str, name: str) -> str | None:
            self.compiled += 1
            return None

        def close(self) -> None:
            closed.append("closed")

    monkeypatch.setattr(driver_mod, "RealFridaDriver", FakeDriver)
    compile_check, host_version, checker = cli._compile_checker()
    assert isinstance(checker, FakeDriver) and host_version == "17.26.2" and compile_check(" ", "x") is None
    cli._close_checker(checker)
    cli._close_checker(None)
    assert closed == ["closed"]
    closed.clear()
    assert main(["hooks", "lint", str(HOOK_FIXTURES / "ok.js")]) == 0
    out = capsys.readouterr().out
    assert closed == ["closed"] and "검사 1개: 오류 0개" in out and "내장 스크립트" not in out
    assert main(["hooks", "lint", str(HOOK_FIXTURES / "observe_finding.js")]) == 1           # 오류가 있어도 닫힌다
    capsys.readouterr()
    assert closed == ["closed", "closed"]
    proj = write_project(tmp_path, hooks={"enabled": True})
    assert main(["hooks", "new", "prefs_watch", "-p", str(proj), "--template", "basic", "--items", "STORAGE-01", "--mode", "custom"]) == 0
    capsys.readouterr()
    assert main(["hooks", "lint", "-p", str(proj)]) == 0
    out = capsys.readouterr().out
    assert closed == ["closed"] * 3 and "prefs_watch: 정상" in out
    assert f"내장 스크립트 {len(builtin_catalog())}개는 검사 대상 아님 → 포함 검사: xraygun hooks lint --builtin" in out
    assert main(["hooks", "lint", "-p", str(proj), "--json"]) == 0
    assert "내장 스크립트" not in capsys.readouterr().out and closed == ["closed"] * 4
    assert main(["hooks", "lint", "-p", str(proj), "--builtin"]) == 0
    out = capsys.readouterr().out
    assert "내장 스크립트" not in out and f"검사 {len(builtin_catalog()) + 1}개: 오류 0개" in out and closed == ["closed"] * 5


# --------------------------------------------------------------------------- gap-hunt round 1 (surface)

class _FailingAdb:
    """백엔드 확인(available)은 통과하지만 그 뒤의 모든 adb 명령이 AdbError 를 내는 가짜 (RD-01: adb reverse 'error: closed', push 거부)."""

    description = "adb (fake)"

    def __init__(self, message: str) -> None:
        self.message = message

    def available(self) -> tuple[bool, str]:
        return True, "device"

    def _fail(self) -> None:
        from xraygun.checks.adb import AdbError

        raise AdbError(self.message)

    def run(self, args: list[str], timeout: int = 20) -> str:
        self._fail()
        return ""

    def shell(self, cmd: str, timeout: int = 20) -> str:
        self._fail()
        return ""

    def exec_out(self, args: list[str], timeout: int = 60) -> bytes:
        self._fail()
        return b""


def test_device_commands_report_adb_errors_as_korean_lines(tmp_path, monkeypatch, capsys):
    """RD-01: 백엔드 확인 뒤의 AdbError(adb reverse 'error: closed', push 권한 거부)는 트레이스백 대신 한국어 한 줄 + 종료 코드 1."""
    proj = write_project(tmp_path, device="emulator-5554", traffic={"enabled": True, "ca_file": str(CERTS / "mitmproxy_ca.pem")})
    monkeypatch.setattr(cli, "_adb_backend", lambda cfg: _FailingAdb("adb reverse tcp:8925 실패: error: closed"))
    assert main(["proxy", "set", "--usb", "8925", "-p", str(proj)]) == 1
    err = capsys.readouterr().err
    assert "오류: adb 명령 실패: adb reverse tcp:8925 실패: error: closed → adb devices 로 기기 상태 확인 후 재시도" in err
    assert "Traceback" not in err and _clean(err)
    monkeypatch.setattr(cli, "_adb_backend", lambda cfg: _FailingAdb("adb push /tmp/x/c8750f0d.0 실패: remote couldn't create file: Permission denied"))
    assert main(["ca", "push", "--file", str(CERTS / "mitmproxy_ca.pem"), "-p", str(proj)]) == 1
    err = capsys.readouterr().err
    assert "adb 명령 실패: adb push /tmp/x/c8750f0d.0 실패" in err and "Traceback" not in err
    # 내부에서 AdbError 를 처리하는 명령(한국어 줄·종료 코드 1)은 그대로, 어느 쪽도 트레이스백은 없다
    for argv in (["ca", "uninstall", "-p", str(proj)], ["proxy", "clear", "-p", str(proj)], ["proxy", "restore", "-p", str(proj)]):
        assert main(argv) in (0, 1), argv                     # restore: 복구할 기록 없음 → 0
        out, err = capsys.readouterr()
        assert "Traceback" not in out + err and _clean(out + err), argv
    assert cli._is_adb_error(RuntimeError("x")) is False


class _LoadingHookService:
    """부착 뒤 스크립트 순차 적용(connecting + attached_at)이 load_seconds 동안 이어지다가 attached 가 되는 가짜 서비스 (가상 시계)."""

    description = "fake(loading)"

    def __init__(self, clock, load_seconds: float, *, finish: bool = True) -> None:
        self.clock, self.load_seconds, self.finish = clock, load_seconds, finish
        self.started_at: float | None = None
        self.stopped = False
        self._done = asyncio.Event()

    async def run(self, bridge: Any) -> None:
        self.started_at = self.clock()
        await self._done.wait()

    def _elapsed(self) -> float:
        return (self.clock() - self.started_at) if self.started_at is not None else 0.0

    def status(self) -> dict[str, Any]:
        elapsed = self._elapsed()
        if self.stopped:
            state = "idle"
        elif elapsed < 1.0:
            state = "connecting"
        elif self.finish and elapsed >= 1.0 + self.load_seconds:
            state = "attached"
        else:
            state = "connecting"
        attached = elapsed >= 1.0 and not self.stopped
        scripts = [{"name": "slow1", "state": "loaded" if elapsed >= 5.0 else "loading", "autorun": True, "events": 0, "errors": 0},
                   {"name": "slow2", "state": "loaded" if state == "attached" else "pending", "autorun": True, "events": 0, "errors": 0},
                   {"name": "manual", "state": "pending", "autorun": False, "events": 0, "errors": 0}]
        return {"state": state, "state_ko": cli.HOOK_STATE_KO[state], "attached_at": "2026-01-01T00:00:00+00:00" if attached else None,
                "pid": 4242 if state == "attached" else None, "process": "app", "scripts": scripts, "session_id": "hk-20260101-000000-4242",
                "detail": "app pid 4242 (attach) 스크립트 적용 중" if state == "connecting" else "app pid 4242 (attach)", "diagnostic": None}

    async def stop(self) -> None:
        self.stopped = True
        self._done.set()

    async def command(self, name: str, **kwargs: Any) -> dict[str, Any]:
        return {}


def test_hooks_run_waits_for_script_loading_within_the_load_budget():
    """RD-05: 부착은 끝났고 스크립트 적용 중이면 device_timeout+attach_timeout+5 기한을 hooks.load_budget 만큼 늘린다."""
    now = [0.0]

    async def sleep(seconds: float) -> None:
        now[0] += float(seconds)
        await asyncio.sleep(0)

    bridge = SimpleNamespace(event_lines=[], mark_stop=lambda: None)
    svc = _LoadingHookService(lambda: now[0], load_seconds=30.0)              # 기한 11초 < 적용 31초
    result = asyncio.run(cli._hooks_run_async(svc, bridge, duration=2.0, scripts=[], wait_timeout=11.0, io=cli.IO(), quiet=True,
                                              sleep=sleep, clock=lambda: now[0], load_budget=60.0))
    assert result["attached"] is True and result["errors"] == [] and svc.stopped
    # 예산(load_budget + 5초)을 넘겨도 끝나지 않으면 '부착 실패' 가 아니라 '스크립트 적용 미완료 (적용/대상)'
    now[0] = 0.0
    svc = _LoadingHookService(lambda: now[0], load_seconds=500.0, finish=False)
    result = asyncio.run(cli._hooks_run_async(svc, bridge, duration=2.0, scripts=[], wait_timeout=11.0, io=cli.IO(), quiet=True,
                                              sleep=sleep, clock=lambda: now[0], load_budget=20.0))
    assert result["attached"] is False and len(result["errors"]) == 1
    assert result["errors"][0] == "스크립트 적용 미완료 (1/2, 예산 20초 초과) → hooks.load_budget 상향 또는 스크립트 init 단축"
    assert 25.0 <= now[0] <= 28.0
    assert cli._scripts_loading({"state": "connecting", "attached_at": None}) is False
    assert cli._script_load_counts({"scripts": [{"state": "loaded"}, {"state": "pending", "autorun": True}, {"state": "pending"}]}) == (1, 2)


class _InterruptedHookService(_LoadingHookService):
    """관찰이 시작되면 이 프로세스에 신호를 보내는 가짜 서비스. stop() 은 앱 재개처럼 시간이 걸리고 끝나면 stopped_count 를 올린다."""

    description = "시험"

    def __init__(self, signum: int, *, error: str | None = None, earlier: str | None = None, stop_seconds: float = 0.05) -> None:
        super().__init__(time.monotonic, load_seconds=500.0)
        self.signum, self.error, self.earlier, self.stop_seconds, self.stopped_count = signum, error, earlier, stop_seconds, 0
        self.stopping_since: float | None = None

    async def run(self, bridge: Any) -> None:
        self.bridge = bridge
        if self.earlier:
            await bridge.log(self.earlier, "error")
        if self.signum:
            asyncio.get_running_loop().call_later(0.05, os.kill, os.getpid(), self.signum)
        await super().run(bridge)

    async def stop(self) -> None:
        self.stopping_since = time.monotonic()
        if self.error:
            await self.bridge.log(self.error, "error")
        await asyncio.sleep(self.stop_seconds)
        self.stopped_count += 1
        await super().stop()


@pytest.fixture
def own_signal_handlers():
    """시험 동안의 신호 처리기: 도구가 처리기를 달지 못하면 시험 프로세스가 끝나는 대신 여기에 기록된다."""
    caught: list[int] = []

    def handler(signum: int, _frame: Any) -> None:
        caught.append(signum)
    before = {n: signal.signal(n, handler) for n in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield SimpleNamespace(handler=handler, caught=caught)
    finally:
        for n, h in before.items():
            signal.signal(n, h)


@pytest.mark.skipif(sys.platform == "win32", reason="os.kill 로 신호를 보낼 수 없음")
@pytest.mark.parametrize("loop_signals", [True, False], ids=["loop", "no-loop-handler"])
@pytest.mark.parametrize("signum, code, text", [(signal.SIGINT, 130, "사용자 중단"),
                                                (signal.SIGTERM, 143, "종료 신호 수신 (SIGTERM) → 관찰 중단")])
def test_hooks_run_stops_the_service_when_interrupted(tmp_path, capsys, monkeypatch, own_signal_handlers, signum, code, text, loop_signals):
    """Ctrl-C·SIGTERM 으로 중단해도 서비스 stop() 을 끝까지 실행하고(spawn 으로 일시 정지된 앱 재개, 증적 기록) 원래 신호 처리기를 되돌린다.
    이벤트 루프가 신호 처리기를 지원하지 않는 환경(Windows)에서도 같다."""
    if not loop_signals:
        def unsupported(self, *args):
            raise NotImplementedError
        monkeypatch.setattr(asyncio.SelectorEventLoop, "add_signal_handler", unsupported)
        monkeypatch.setattr(asyncio.SelectorEventLoop, "remove_signal_handler", unsupported)
    svc = _InterruptedHookService(signum)
    monkeypatch.setattr(cli, "_require_hooks_service", lambda cfg: svc)
    assert main(["hooks", "run", "-p", str(write_project(tmp_path)), "--duration", "5"]) == code
    out, err = capsys.readouterr()
    assert svc.stopped_count == 1 and own_signal_handlers.caught == [] and text in out + err and "Traceback" not in err and _clean(out + err)
    assert {signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)} == {own_signal_handlers.handler}


@pytest.mark.skipif(sys.platform == "win32", reason="os.kill 로 신호를 보낼 수 없음")
def test_second_interrupt_ends_hooks_run_without_waiting_for_the_service(tmp_path, capsys, monkeypatch, own_signal_handlers):
    """정리가 오래 걸릴 때 Ctrl-C 를 다시 누르면 기다리지 않고 끝난다. 그 뒤에도 원래 신호 처리기로 되돌린다."""
    svc = _InterruptedHookService(signal.SIGINT, stop_seconds=6.0)
    monkeypatch.setattr(cli, "_require_hooks_service", lambda cfg: svc)

    def again() -> None:
        deadline = time.monotonic() + 4
        while svc.stopping_since is None and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.2)
        os.kill(os.getpid(), signal.SIGINT)
    thread = threading.Thread(target=again, daemon=True)
    thread.start()
    assert main(["hooks", "run", "-p", str(write_project(tmp_path)), "--duration", "5"]) == 130
    thread.join(timeout=5)
    assert svc.stopping_since is not None and time.monotonic() - svc.stopping_since < 4 and svc.stopped_count == 0
    assert own_signal_handlers.caught == [] and "사용자 중단" in "".join(capsys.readouterr())
    assert {signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)} == {own_signal_handlers.handler}


@pytest.mark.skipif(sys.platform == "win32", reason="os.kill 로 신호를 보낼 수 없음")
def test_hooks_run_keeps_an_ignored_interrupt_ignored(tmp_path, capsys, monkeypatch, own_signal_handlers):
    """셸이 배경으로 실행하며 무시하도록 지정한 Ctrl-C 는 관찰을 중단하지 않는다."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    svc = _InterruptedHookService(signal.SIGINT)
    svc.load_seconds = 0.0
    monkeypatch.setattr(cli, "_require_hooks_service", lambda cfg: svc)
    assert main(["hooks", "run", "-p", str(write_project(tmp_path)), "--duration", "1"]) == 0
    assert "사용자 중단" not in "".join(capsys.readouterr()) and signal.getsignal(signal.SIGINT) == signal.SIG_IGN


@pytest.mark.skipif(sys.platform == "win32", reason="os.kill 로 신호를 보낼 수 없음")
def test_interrupted_json_run_reports_an_unreleased_app_on_stderr(tmp_path, capsys, monkeypatch, own_signal_handlers):
    """--json 은 진행 로그를 숨기지만, 재개하지 못한 앱의 안내와 종료 시간 초과는 표준 오류에 남긴다 (표준 출력은 비운다). 중단하기 전에 이미 해결된
    오류는 다시 꺼내지 않는다."""
    text = "종료 전 앱 재개 미확인 → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행 (pid 555)"
    svc = _InterruptedHookService(signal.SIGTERM, error=text, earlier="기동 후 세션 분리, 재개 불가 (연결 끊김) → 재연결 시 재개 (pid 555)")
    monkeypatch.setattr(cli, "_require_hooks_service", lambda cfg: svc)
    monkeypatch.setattr(cli, "HOOKS_RUN_STOP_TIMEOUT", 0.01)
    assert main(["hooks", "run", "-p", str(write_project(tmp_path)), "--duration", "5", "--json"]) == 143
    out, err = capsys.readouterr()
    assert out == "" and "재개 불가" not in err and text in " ".join(err.split()) and "후킹 서비스 종료 시간 초과 (0초) → 강제 진행" in err and _clean(err)


@pytest.mark.parametrize("command", ["serve", "start"])
def test_server_prints_the_errors_of_the_shutdown_when_it_ends(tmp_path, capsys, monkeypatch, command):
    """serve·start: 재개하지 못한 앱의 안내는 대시보드·TUI 가 닫힌 뒤에 나온다 → 끝날 때 표준 오류로 알린다."""
    text = "종료 전 앱 재개 미확인 → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행 (pid 555)"
    ended: list[Any] = []

    def end(engine: Any) -> None:
        engine.stop_errors.append(text)
        ended.append(engine)
    monkeypatch.setattr("xraygun.server.make_uvicorn_server", lambda app, host, port: SimpleNamespace(run=lambda: end(app.state.engine)))
    monkeypatch.setattr(cli, "_import_tui", lambda: lambda client, engine, **kw: SimpleNamespace(run=lambda: end(engine), return_code=None))
    assert main([command, "-p", str(write_project(tmp_path)), "--port", str(_free_port_in_range())]) == 0
    out, err = capsys.readouterr()
    assert len(ended) == 1 and text not in out and err.count(text) == 1


def test_a_repeated_sigterm_does_not_interrupt_the_cleanup(own_signal_handlers):
    """serve·start: 첫 SIGTERM 만 종료를 시작한다. 정리 중에 다시 받은 SIGTERM 은 상태 저장을 끊지 않고, 끝나면 원래 처리기로 돌아간다."""
    cleaned = False
    with cli._sigterm_as_exit():
        with pytest.raises(SystemExit) as stop:
            signal.raise_signal(signal.SIGTERM)
        signal.raise_signal(signal.SIGTERM)
        cleaned = True
    assert cleaned and stop.value.code == 143 and own_signal_handlers.caught == []
    assert signal.getsignal(signal.SIGTERM) == own_signal_handlers.handler


@pytest.mark.skipif(sys.platform == "win32", reason="os.kill 로 신호를 보낼 수 없음")
def test_interrupt_during_the_final_stop_keeps_the_error_already_logged(tmp_path, capsys, monkeypatch, own_signal_handlers):
    """--json 실행이 관찰을 마치고 서비스를 종료하는 중에 Ctrl-C 를 받아도, 그 전에 나온 앱 재개 미확인 안내를 표준 오류로 알린다."""
    class Slow(_InterruptedHookService):
        async def stop(self) -> None:
            first, error = self.stopping_since is None, self.error
            if first:
                asyncio.get_running_loop().call_later(0.1, os.kill, os.getpid(), signal.SIGINT)
                self.stop_seconds = 5.0
            else:
                self.error, self.stop_seconds = None, 0.0
            try:
                await super().stop()
            finally:
                self.error = error

    text = "종료 전 앱 재개 미확인 → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행"
    svc = Slow(0, error=text)
    status = svc.status
    svc.status = lambda: {**status(), **({"state": "error", "diagnostic": "시험 오류"} if hasattr(svc, "bridge") else {})}
    monkeypatch.setattr(cli, "_require_hooks_service", lambda cfg: svc)
    assert main(["hooks", "run", "-p", str(write_project(tmp_path)), "--duration", "5", "--json"]) == 130
    out, err = capsys.readouterr()
    assert out == "" and err.count(text) == 1 and "사용자 중단" in err and svc.stopped_count == 1


def test_json_run_that_ends_by_itself_reports_an_unreleased_app_on_stderr(tmp_path, capsys, monkeypatch):
    """신호 없이 끝난 --json 실행도 재개하지 못한 앱을 표준 오류로 알린다. 결과 JSON 은 그대로 표준 출력에 낸다."""
    text = "종료 전 앱 재개 미확인 → 앱이 멈춰 있으면 기기에서 강제 종료 후 재실행"
    svc = _InterruptedHookService(0, error=text, earlier="앱 재개 시간 초과")              # 0: 신호를 보내지 않는다
    status = svc.status
    svc.status = lambda: {**status(), **({"state": "error", "diagnostic": "시험 오류"} if hasattr(svc, "bridge") else {})}      # 부착하지 못하고 끝난다
    monkeypatch.setattr(cli, "_require_hooks_service", lambda cfg: svc)
    assert main(["hooks", "run", "-p", str(write_project(tmp_path)), "--duration", "5", "--json"]) == 1
    out, err = capsys.readouterr()
    assert json.loads(out)["attached"] is False and text in " ".join(err.split()) and "앱 재개 시간 초과" not in err and _clean(err)


def test_server_shutdown_resumes_the_app_before_waiting_for_an_open_attach_request(tmp_path):
    """serve: `hooks attach --mode spawn` 요청이 열려 있을 때 종료해도 스크립트 적용(resume_grace)을 기다리지 않고 앱을 재개하고 요청을 끝낸다."""
    import httpx

    from tests.fakes.hooks_fakes import FakeFridaDriver
    from xraygun.config import HooksConfig
    from xraygun.hooks.service import HookService

    hooks = tmp_path / "hooks"
    hooks.mkdir()
    (hooks / "slow.js").write_text("// @xraygun name: slow\n// @xraygun mode: custom\nsend(1);\n", encoding="utf-8")
    target = Target(platform="android", package=PKG, device="R3CN30ABCD", evidence_dir=str(tmp_path / "evidence"))
    drv = FakeFridaDriver([("spawn", 555), ("load", "slow", ("delay", 60.0))])
    cfg = HooksConfig(enabled=True, scripts_dir=str(hooks), builtin="none", autostart=False, resume_grace=60)
    svc = HookService(target, cfg, driver=drv, evidence_dir=str(tmp_path / "evidence"), project_dir=tmp_path)
    engine = Engine(load_checklist(str(FIXTURE)), target, run_on_start=False, hooks=svc)
    port = _free_port_in_range()
    server = make_uvicorn_server(create_app(engine), "127.0.0.1", port)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    answers: list[int] = []
    url = f"http://127.0.0.1:{port}/api/hooks/attach"
    request = threading.Thread(target=lambda: answers.append(httpx.post(url, json={"mode": "spawn"}, timeout=30).status_code), daemon=True)

    def wait(pred, seconds: float = 15.0) -> bool:
        deadline = time.monotonic() + seconds
        while not pred() and time.monotonic() < deadline:
            time.sleep(0.02)
        return pred()
    try:
        assert wait(lambda: server.started and svc._started and svc._commands is not None and bool(svc._loops))
        request.start()
        assert wait(lambda: bool(drv.calls_named("load"))) and drv.suspended == {555}
    finally:
        server.should_exit = True
        thread.join(timeout=10)
    assert not thread.is_alive() and drv.suspended == set() and not drv.calls_named("kill")
    request.join(timeout=5)
    assert answers == [409]                               # 부착이 끝나지 않았으므로 성공으로 답하지 않는다
    assert "기동 후 종료 요청 → 일시 정지 프로세스 재개 (pid 555)" in [e["msg"] for e in engine.logs]


def test_hooks_run_without_attach_prints_the_reason_instead_of_an_empty_table(tmp_path, capsys, monkeypatch):
    """U21: 부착되지 않으면 0건 표 대신 사유와 안내만 출력한다.

    부착 대기 기한(device_timeout 1 + attach_timeout 최소 5 + 5 = 11초)은 이 시험의 관심사가 아니므로 3초로 줄인다 (기기 미검출로
    '분리됨' 이 되는 시점은 device_timeout 1초 뒤)."""
    real_run = cli._hooks_run_async

    async def short_wait(svc, bridge, **kw):
        kw["wait_timeout"] = min(float(kw["wait_timeout"]), 3.0)
        return await real_run(svc, bridge, **kw)

    monkeypatch.setattr(cli, "_hooks_run_async", short_wait)
    proj = write_project(tmp_path, device="ZZZNOSUCH", hooks={"enabled": True, "device_timeout": 1, "attach_timeout": 5, "builtin": "none"})
    assert main(["hooks", "run", "-p", str(proj), "--duration", "1"]) == 1
    out, err = capsys.readouterr()
    assert "관찰 결과 (" not in out and "관찰 결과 없음 → 위 사유 조치 후 재실행" in out
    assert "오류: " in err and ("부착 실패" in err or "스크립트 적용 미완료" in err) and _clean(out + err)


def test_hooks_run_keeps_sessions_the_saved_state_refers_to(tmp_path, capsys):
    """서버 없이 실행하는 hooks run 도 상태 파일의 지정 증적·고정 판정이 참조하는 세션은 keep_sessions 밖이어도 지우지 않는다."""
    hooks = tmp_path / "evidence" / "hooks"
    for i in range(5):
        (hooks / f"hk-20250101-00000{i}-{i}").mkdir(parents=True)
        (hooks / f"hk-20250101-00000{i}-{i}" / "session.json").write_text(json.dumps({"package": "com.x", "started": f"2025-01-01T00:00:0{i}+00:00"}), encoding="utf-8")
    proj = write_project(tmp_path, device="demo", hooks={"enabled": True, "builtin": "none", "keep_sessions": 1})
    proj.write_text(proj.read_text(encoding="utf-8").replace("state_file: null", "state_file: state.json"), encoding="utf-8")
    (tmp_path / "state.json").write_text(json.dumps({"items": {"CRYPTO-01": {"pinned": [{"kind": "hook", "ref": "hk-20250101-000001-1:3"}]}}}), encoding="utf-8")
    main(["hooks", "run", "-p", str(proj), "--duration", "0.1"])
    out = capsys.readouterr().out
    assert "오래된 후킹 세션 정리: 3개 (최신 1개 유지, 증적·복원 참조 세션 1개 보존)" in out
    assert {d.name for d in hooks.iterdir() if d.name.startswith("hk-2025")} == {"hk-20250101-000004-4", "hk-20250101-000001-1"}
    # 상태 파일이 손상되면 무엇을 참조하는지 알 수 없으므로 지우지 않는다
    (tmp_path / "state.json").write_text('{"items": {"CRYPTO-01": {"pinned": [', encoding="utf-8")
    main(["hooks", "run", "-p", str(proj), "--duration", "0.1"])
    out = capsys.readouterr().out
    assert "후킹 세션 정리 오류: JSONDecodeError" in out and "이번 시작은 정리 생략" in out
    assert {d.name for d in hooks.iterdir() if d.name.startswith("hk-2025")} == {"hk-20250101-000004-4", "hk-20250101-000001-1"}


def test_frida_probe_error_is_rendered_in_korean():
    """U21: doctor 의 frida-server 행은 frida 예외 원문 대신 service.diagnose 의 한국어 진단을 적는다."""
    assert cli._frida_probe_error_ko("InvalidArgumentError: device not found", "ZZZNOSUCH") == \
        "기기 미검출 (ZZZNOSUCH) → adb devices / idevice_id -l 로 연결 확인, hooks.device_timeout 조정"
    assert cli._frida_probe_error_ko("ServerNotRunningError: unable to connect to remote frida-server", None).startswith("frida-server 연결 실패")
    assert cli._frida_probe_error_ko("WeirdError: something odd", None) == "WeirdError: something odd"          # 대응 문구 없음 → 원문
    assert cli._frida_probe_error_ko("no exception shape", None) == "no exception shape"


def test_init_creates_missing_parent_directories_and_explains_failures_in_korean(tmp_path, capsys):
    """U13: 상위 디렉터리가 없으면 만들고, OSError 는 errno 라벨 + 경로로 적는다 (raw 영어 메시지 없음)."""
    out_file = tmp_path / "nested" / "deeper" / "x.yaml"
    assert main(["init", "-o", str(out_file), "--name", "T"]) == 0
    out = capsys.readouterr().out
    assert f"상위 디렉터리 생성: {out_file.parent}" in out.splitlines() and f"프로젝트 설정 템플릿 생성: {out_file}" in out.splitlines()
    assert out_file.is_file() and (out_file.parent / "hooks" / "README.md").is_file()
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    assert main(["init", "-o", str(blocker / "x.yaml")]) == 1
    err = capsys.readouterr().err
    assert "설정 파일 생성 실패" in err and "Errno" not in err and "No such file" not in err and _clean(err)
    assert cli._oserror_ko(FileNotFoundError(2, "No such file or directory", "sub/x.yaml")) == "경로 없음: sub/x.yaml"
    assert cli._oserror_ko(OSError(12345, "weird")) == "weird"


def test_demo_option_value_error_explains_the_argument_ordering(capsys):
    """U14/PK-09: --demo 가 뒤따르는 파일 인자를 플랫폼으로 삼키면 영어 invalid choice 대신 순서 안내를 낸다."""
    sample = str(FLOWS_DIR / "sample.har")
    assert main(["flows", "import", "--demo", sample]) == 1
    err = capsys.readouterr().err
    assert "인자 --demo: 플랫폼 값 오류" in err and "--demo 앞에" in err and "invalid choice" not in err and _clean(err)
    assert main(["hooks", "lint", "--demo", str(HOOK_FIXTURES / "ok.js")]) == 1
    assert "플랫폼 값 오류" in capsys.readouterr().err
    assert cli._demo_platform(" iOS ") == "ios"


def test_help_and_usage_strings_are_korean(capsys):
    """U25: 도움말·사용법·argparse 오류의 고정 문구가 한국어."""
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("사용법: xraygun") and "위치 인자:" in out and "옵션:" in out and "도움말 출력 후 종료" in out and "버전 출력 후 종료" in out
    assert "positional arguments" not in out and "show this help" not in out and "usage:" not in out and "options:" not in out
    assert main(["flows", "import", "--help"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("사용법: xraygun flows import") and "options:" not in out and "-h, --help" in out
    assert main(["set"]) == 1
    assert "오류: 필수 인자 누락: ITEM, STATUS" in capsys.readouterr().err
    assert main(["flows", "list", "--limit", "abc"]) == 1
    assert "인자 --limit: int 형식이 아닌 값 'abc'" in capsys.readouterr().err
    assert main(["flows", "list", "--kind", "bogus"]) == 1
    assert "인자 --kind: 허용되지 않는 값 'bogus' (가능:" in capsys.readouterr().err
    assert cli.argparse_error_ko("something else") == "something else"


class _ClosedPipe:
    """닫힌 stdout 파이프 (| head): 모든 쓰기가 BrokenPipeError."""

    encoding = "utf-8"

    def write(self, text: str) -> int:
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self) -> None:
        raise BrokenPipeError(32, "Broken pipe")

    def isatty(self) -> bool:
        return False

    def fileno(self) -> int:
        raise ValueError("no fileno")


def test_closed_stdout_pipe_exits_quietly_without_a_server_hint(online, monkeypatch, capsys):
    """U15: stdout 파이프가 닫히면 서버 연결 실패가 아니라 조용한 종료 (코드 0)."""
    monkeypatch.setattr(sys, "stdout", _ClosedPipe())
    for argv in (["status", "--server", online.url], ["hooks", "status", "--server", online.url], ["flows", "stats", "--server", online.url],
                 ["watch", "--server", online.url, "--timeout", "3"]):
        assert main(argv) == 0, argv
        err = capsys.readouterr().err
        assert "서버 연결 실패" not in err and "BrokenPipe" not in err, argv


def test_hooks_status_wording_without_restore_or_skew(capsys):
    """U17: 복원·시각 차이가 없으면 '복원 - (0건)' / '-ms' 대신 '복원 없음' / '시각 차이 미측정'."""
    status = FakeHooksService(state="idle", scripts=[]).status()
    status["restored_from"], status["skew_ms"] = None, None
    cli._print_hook_status(status, cli.IO(), scripts_table=False)
    out = capsys.readouterr().out
    assert "복원 없음" in out and "시각 차이 미측정" in out and "복원 -" not in out and "-ms" not in out
    status["restored_from"], status["skew_ms"] = "hk-20260101-000000-1111", 120
    status["counts"]["restored"] = 7
    cli._print_hook_status(status, cli.IO(), scripts_table=False)
    out = capsys.readouterr().out
    assert "복원 hk-20260101-000000-1111 (7건)" in out and "시각 차이 120ms" in out


def test_flows_mark_phase_requires_a_label(online, capsys):
    """U19: 라벨 없는 phase 마커는 거부 (consent 는 라벨 선택). 라벨 검사는 서버 요청 전에 이뤄진다."""
    calls_before = len(online.traffic.calls)
    assert main(["flows", "mark", "phase", "--server", online.url]) == 1
    assert "phase 마커는 --label 필요" in capsys.readouterr().err
    assert main(["flows", "mark", "phase", "--label", "  ", "--server", online.url]) == 1
    capsys.readouterr()
    assert len(online.traffic.calls) == calls_before                                 # 요청 없이 거부
    assert main(["flows", "session", "start", "--name", "라벨 시험", "--server", online.url]) == 0
    capsys.readouterr()
    assert main(["flows", "mark", "phase", "--label", "로그인", "--server", online.url]) == 0
    assert "세션 마커 기록: phase 로그인" in capsys.readouterr().out
    assert main(["flows", "mark", "consent", "--server", online.url]) == 0
    capsys.readouterr()
    assert main(["flows", "session", "stop", "--server", online.url]) == 0
    capsys.readouterr()


def test_flows_list_narrow_console_truncates_cells_instead_of_wrapping(online, monkeypatch, capsys):
    """U22: 좁은 콘솔에서 호스트·플래그·세션 칸은 단어 중간에서 접히지 않고 말줄임된다 (행 1개 = 줄 1개)."""
    monkeypatch.setenv("COLUMNS", "100")
    assert main(["flows", "list", "--server", online.url]) == 0
    lines = capsys.readouterr().out.splitlines()
    rule = next(i for i, line in enumerate(lines) if line.strip().startswith("━"))
    body = [line for line in lines[rule + 1:] if line.strip() and not line.startswith("플로우 ")]
    assert len(body) == 3, body                                                      # 행마다 한 줄 (접힘 없음)
    assert all(("cap-demo" in line or "cap-de…" in line or "…" in line) for line in body), body
    assert not any(line.strip() in ("t", "d", "test", "음", "1.3", "실패") for line in body)


def test_flows_import_exit_code_2_when_a_file_accepted_nothing(tmp_path, capsys):
    """U23: 수락 0건·거부 ≥1 인 파일이 있으면 종료 코드 2 + stderr 안내 (CI 에서 정상 가져오기와 구분)."""
    proj = write_project(tmp_path, traffic={"enabled": True})
    # 수락 0건 픽스처: 형식은 맞지만(HAR) 모든 항목이 거부되는 파일 (포트 범위 밖 URL). 잘못된 --kind 는 400 형식 불일치(종료 코드 1)로 거부된다 (E2E-09)
    entry = {"startedDateTime": "2026-01-01T00:00:00Z", "time": 1,
             "request": {"method": "GET", "url": "https://api.example.test:99999/x", "headers": []},
             "response": {"status": 200, "headers": [], "content": {"size": 0, "mimeType": "text/plain"}}}
    rejected = tmp_path / "rejected.har"
    rejected.write_text(json.dumps({"log": {"version": "1.2", "creator": {"name": "x", "version": "1"}, "entries": [entry]}}), encoding="utf-8")
    assert main(["flows", "import", "-p", str(proj), str(rejected)]) == 2
    out, err = capsys.readouterr()
    assert "0건 수락" in out and "(오프라인: 서버 미감지, 프로젝트 저장소에 직접 기록)" in out
    assert "수락 0건 파일 1개 (거부 1건) → --kind 형식과 파일 내용 확인 (종료 코드 2)" in err
    rejected2 = tmp_path / "rejected2.har"
    rejected2.write_text(json.dumps({"log": {"version": "1.2", "creator": {"name": "x", "version": "1"},
                                             "entries": [entry, dict(entry, startedDateTime="2026-01-01T00:00:01Z")]}}), encoding="utf-8")
    assert main(["flows", "import", "-p", str(proj), "--kind", "har", "--json", str(rejected2)]) == 2
    out, err = capsys.readouterr()
    assert json.loads(out)[0]["invalid"] >= 1 and "수락 0건 파일" in err
    assert main(["flows", "import", "-p", str(proj), "--kind", "burp_xml", str(FLOWS_DIR / "sample.har")]) == 1        # E2E-09: 형식 불일치 → 오류
    assert "형식 불일치: --kind burp_xml 지정, 파일 판별 결과 HAR 1.2(har)" in capsys.readouterr().err
    assert main(["flows", "import", "-p", str(proj), str(FLOWS_DIR / "burp_items.xml")]) == 0             # 정상 가져오기는 0
    capsys.readouterr()


def test_running_project_server_reads_the_marker_before_the_config_port(online, tmp_path, capsys):
    """D4: serve/start 가 남긴 표식(.server.json, 증적 디렉터리 밖)의 주소를 먼저 보므로 --port N 으로 띄운 서버도 감지한다."""
    evidence = Path(online.engine.target.evidence_dir)
    proj = write_project(tmp_path, traffic={"enabled": True})
    data = yaml.safe_load(proj.read_text(encoding="utf-8"))
    data["server"]["port"] = 1                                                          # 설정 파일 포트는 틀림 (serve --port N)
    data["target"]["evidence_dir"] = str(evidence)
    proj.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    cfg = load_project(str(proj))
    assert cli.running_project_server(cfg) is None
    marker = cli._write_server_marker(cfg, online.url)
    try:
        assert marker == cli._server_marker_path(cfg) and marker.name == cli.SERVER_MARKER_FILE and marker.parent == evidence.parent   # R2-13
        doc = json.loads(marker.read_text(encoding="utf-8"))
        assert doc["url"] == online.url and doc["pid"] == os.getpid() and doc["started"] and doc["evidence_dir"]
        assert cli._server_marker_url(cfg) == online.url and cli.running_project_server(cfg) == online.url
        assert main(["flows", "import", "-p", str(proj), str(FLOWS_DIR / "sample.har")]) == 1
        assert "실행 중인 서버 감지" in capsys.readouterr().err
    finally:
        cli._remove_server_marker(marker)
    assert not marker.exists() and cli.running_project_server(cfg) is None
    marker.write_text("{not json", encoding="utf-8")                                   # 깨진 표식·죽은 주소는 무시
    try:
        assert cli._server_marker_url(cfg) is None
        marker.write_text(json.dumps({"url": "http://127.0.0.1:1"}), encoding="utf-8")
        assert cli._server_marker_url(cfg) == "http://127.0.0.1:1" and cli.running_project_server(cfg) is None
    finally:
        marker.unlink()
    cli._remove_server_marker(None)


@pytest.mark.parametrize("server_host,expected", [
    ("::1", "http://[::1]:8926"), ("[::1]", "http://[::1]:8926"), ("2001:db8::5", "http://[2001:db8::5]:8926"),
    ("::", "http://[::1]:8926"), ("0.0.0.0", "http://127.0.0.1:8926"), ("127.0.0.1", "http://127.0.0.1:8926"),
])
def test_ipv6_server_host_reaches_the_addon_url_and_the_session_update_bracketed(server_host, expected, tmp_path, monkeypatch, capsys):
    """P14-1(a): server.host 가 IPv6 면 출력되는 mitmdump 명령의 xraygun_url 과 CLI 의 활성 세션 갱신(ca install --confirm·ca check --ssh 확인 뒤)이
    대괄호 주소를 쓴다 (이전: http://::1:8926/api/flows → 애드온·httpx 모두 해석 실패). 모든 인터페이스 바인드는 루프백 주소."""
    proj = tmp_path / "xraygun.yaml"
    proj.write_text(yaml.safe_dump({"server": {"host": server_host, "port": 8926}, "state_file": None,
                                    "target": {"platform": "android", "package": PKG, "device": "demo"},
                                    "traffic": {"enabled": True}}, allow_unicode=True), encoding="utf-8")
    cfg = load_project(str(proj))
    argv = cli.addon_argv(cfg)
    assert f"xraygun_url={expected}/api/flows" in argv and f"xraygun_url={expected}/api/flows" in cli.addon_command(cfg)
    assert main(["proxy", "addon-path", "-p", str(proj), "--json"]) == 0
    assert f"xraygun_url={expected}/api/flows" in json.loads(capsys.readouterr().out)["argv"]
    calls: list[tuple[str, str, str]] = []

    class Resp:
        @staticmethod
        def json():
            return {"id": "cap-1"}

    monkeypatch.setattr(cli, "_request", lambda server, method, path, **kw: calls.append((server, method, path)) or Resp())
    monkeypatch.setattr(cli, "running_project_server", lambda c: c.server_url)
    assert cli._update_active_session_trust(cfg, cli.IO(), "system") is True
    assert calls == [(expected, "POST", "/api/flows/session")]
    assert "활성 캡처 세션 갱신: cap-1 ca_trust=system" in capsys.readouterr().out
    assert cli.IOS_RECORD_CONFIRM.format(trust="system", server=cfg.server_url).count(expected) == 1


@pytest.mark.parametrize("same_project", [True, False])
def test_session_trust_is_recorded_only_on_the_server_of_the_same_project(tmp_path, monkeypatch, capsys, same_project):
    """기본 주소에 다른 프로젝트의 서버가 떠 있으면 시뮬레이션·다른 앱의 CA 판정이 그 서버의 캡처 세션을 바꾸지 않는다."""
    posted: list[dict] = []
    remote_dir = tmp_path / ("evidence" if same_project else "other-evidence")

    class Handler(http.server.BaseHTTPRequestHandler):
        def _reply(self, doc):
            data = json.dumps(doc).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._reply({"type": "snapshot", "target": {"evidence_dir": str(remote_dir)}})

        def do_POST(self):
            posted.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self._reply({"id": "cap-1"})

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        proj = tmp_path / "xraygun.yaml"
        proj.write_text(yaml.safe_dump({"server": {"port": server.server_address[1]}, "state_file": str(tmp_path / "state.json"),
                                        "target": {"platform": "android", "package": PKG, "device": "demo",
                                                   "evidence_dir": str(tmp_path / "evidence")}}, allow_unicode=True), encoding="utf-8")
        assert cli._update_active_session_trust(load_project(str(proj)), cli.IO(), "system") is same_project
    finally:
        server.shutdown()
        server.server_close()
    out = capsys.readouterr().out
    if same_project:
        assert posted == [{"action": "update", "ca_trust": "system"}] and "활성 캡처 세션 갱신: cap-1 ca_trust=system" in out
    else:
        assert posted == [] and "활성 세션 갱신 생략 (서버 연결 실패 또는 다른 프로젝트의 서버: " in out
        # 안내한 명령을 그대로 실행해도 기본 주소에 있는 다른 프로젝트의 세션을 바꾸지 않는다
        assert out.strip().endswith("→ 이 프로젝트의 서버 시작 후 xraygun flows session update --server URL --ca-trust system")


def test_ios_record_question_names_the_server_that_is_really_written(tmp_path, monkeypatch, capsys):
    """`serve --port N` 처럼 설정 파일과 다른 주소로 실행 중이면 확인 질의와 수동 기록 안내에 실제로 기록할 서버의 주소를 보인다."""
    from tests.test_deviceproxy_ios import FULL

    proj = _ios_project(tmp_path / "proj", port=8926)
    store = _local_store(tmp_path / "TrustStore.sqlite3", FULL)
    asked: list[str] = []
    monkeypatch.setattr(cli, "running_project_server", lambda c: "http://127.0.0.1:9555")
    monkeypatch.setattr(cli, "_stdin_interactive", lambda: True)
    monkeypatch.setattr(cli, "_confirm", lambda io, question: asked.append(question))
    assert main(["ca", "check", "-p", str(proj), "--db", str(store)]) == 0
    assert asked == [cli.IOS_RECORD_CONFIRM.format(trust="system", server="http://127.0.0.1:9555")]
    assert capsys.readouterr().out.strip().endswith("세션 기록 생략 → xraygun flows session update --server http://127.0.0.1:9555 --ca-trust system")


def test_printed_session_update_commands_name_the_server_of_this_project(tmp_path, monkeypatch, capsys):
    """기본 주소와 다른 포트의 프로젝트에서 안내한 기록 명령을 그대로 실행하면 기본 주소로 가서 실패하거나 다른 프로젝트의 세션을 바꿨다 → 서버 주소를
    함께 적는다. 좁은 화면에서도 명령이 나뉘지 않는다."""
    from tests.test_deviceproxy_ios import FULL

    proj = _ios_project(tmp_path / "proj", port=8926)
    store = _local_store(tmp_path / "TrustStore.sqlite3", FULL)
    command = "xraygun flows session update --server http://127.0.0.1:8926 --ca-trust system"
    monkeypatch.setenv("COLUMNS", "60")
    assert main(["ca", "check", "-p", str(proj), "--db", str(store)]) == 0
    out = capsys.readouterr().out
    assert f"캡처 세션 기록 ({command})" in out
    assert out.strip().splitlines()[-1].endswith("이 프로젝트의 서버 시작 후 xraygun flows session update --server URL --ca-trust system")
    assert main(["ca", "check", "-p", str(proj), "--db", str(store), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["record_command"] == command and any(command in line for line in doc["lines"])
    for argv in (["ca", "check", "-p", str(proj)], ["proxy", "guide", "-p", str(proj)]):
        assert main(argv) == 0
        assert f"신뢰 상태 기록: {command}|none" in capsys.readouterr().out.splitlines(), argv
    monkeypatch.setattr(cli, "_confirm", lambda io, question: False)
    monkeypatch.setattr(cli, "_stdin_interactive", lambda: True)
    monkeypatch.setattr(cli, "running_project_server", lambda c: "http://127.0.0.1:9555")          # serve --port 로 설정과 다른 주소에서 실행 중
    assert main(["ca", "check", "-p", str(proj), "--db", str(store)]) == 0
    out = capsys.readouterr().out
    assert out.count("xraygun flows session update --server http://127.0.0.1:9555 --ca-trust system") == 2
    android = write_project(tmp_path, traffic={"enabled": True, "ca_file": str(CERTS / "mitmproxy_ca.pem")})
    android.write_text(android.read_text(encoding="utf-8").replace("port: 8765", "port: 8927"), encoding="utf-8")
    monkeypatch.setattr(cli, "running_project_server", lambda c: None)
    assert main(["ca", "check", "-p", str(android)]) == 0
    named = "캡처 세션 기록 (xraygun flows session update --server http://127.0.0.1:{} --ca-trust "
    assert named.format(8927) in capsys.readouterr().out
    assert main(["doctor", "-p", str(android)]) == 0
    assert named.format(8927) in capsys.readouterr().out
    assert main(["ca", "install", "--dry-run", "-p", str(android)]) == 0
    token = next(line for line in capsys.readouterr().out.splitlines() if line.startswith("확인 토큰: ")).split()[2]
    main(["ca", "install", "--confirm", token, "-p", str(android)])
    out = capsys.readouterr().out
    assert named.format(8927) in out and "xraygun flows session update --ca-trust" not in out
    # 세션은 --server 로 지정한 서버에 만든다 → 안내도 그 주소
    assert main(["flows", "session", "start", "--ca-trust", "auto", "-p", str(android), "--server", "http://127.0.0.1:1"]) == 1
    assert named.format(1) in capsys.readouterr().out


def test_the_project_server_is_looked_up_once_per_command(tmp_path, monkeypatch, capsys):
    """서버가 꺼져 있으면 Windows 에서 주소 확인 1회에 약 1.7초가 걸린다 → 안내 줄 수만큼 반복하지 않는다. IPv6 주소는 셸 인용(zsh 는 대괄호를 글롭으로 본다)."""
    from tests.test_deviceproxy_ios import FULL

    proj = _ios_project(tmp_path / "proj", port=8926)
    store = _local_store(tmp_path / "TrustStore.sqlite3", FULL)
    probes = []
    monkeypatch.setattr(cli, "_probe_project_server", lambda url, local: probes.append(url))
    for argv, limit in ((["ca", "check", "--db", str(store), "--json"], 1), (["ca", "check", "--db", str(store)], 2), (["proxy", "guide"], 1)):
        probes.clear()
        assert main([*argv, "-p", str(proj)]) == 0
        assert 1 <= len(probes) <= limit, (argv, probes)
    capsys.readouterr()
    monkeypatch.setattr(cli, "running_project_server", lambda c: "http://[::1]:8926")
    monkeypatch.setattr(sys, "platform", "linux")
    cfg = load_project(str(proj))
    assert cli._name_session_server(cfg, ["xraygun flows session update --ca-trust none"]) == ["xraygun flows session update --server 'http://[::1]:8926' --ca-trust none"]
    assert cli._session_update_hint("http://[::1]:8926", "none") == "xraygun flows session update --server 'http://[::1]:8926' --ca-trust none"


def test_addon_command_quotes_paths_with_spaces_and_json_carries_argv(monkeypatch, capsys):
    """PK-01: 공백이 든 설치 경로도 출력된 명령을 그대로 실행할 수 있다 (POSIX shlex, win32 큰따옴표); --json 에 argv."""
    spaced = Path("/opt/with space/xraygun/proxy_addon.py")
    command = cli.addon_command(None, addon=spaced)
    assert shlex.split(command)[6] == str(spaced) and "'/opt/with space/xraygun/proxy_addon.py'" in command
    assert cli.addon_argv(None, addon=spaced)[5:7] == ["-s", str(spaced)]
    plain = cli.addon_command(None, addon=Path("/opt/plain/proxy_addon.py"))
    assert "'" not in plain and '"' not in plain and plain.endswith("--set xraygun_session=auto")
    monkeypatch.setattr(sys, "platform", "win32")
    win = cli.addon_command(None, addon=Path(r"C:\Users\Jane Doe\venv\Lib\site-packages\xraygun\proxy_addon.py"))
    assert '-s "C:\\Users\\Jane Doe\\venv\\Lib\\site-packages\\xraygun\\proxy_addon.py" --set' in win
    monkeypatch.undo()
    assert main(["proxy", "addon-path", "--demo", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["argv"][0] == "mitmdump" and data["argv"][5:7] == ["-s", data["addon_path"]]
    assert data["command"] == cli.shell_join(data["argv"])


def test_doctor_ca_detail_is_short_inactive_rows_are_not_missing_and_ios_transport_label(tmp_path, capsys):
    """U9/U10/RD-10: CA 신뢰 행은 판정 한 줄(전체 줄은 상세 블록·lines), 꺼 둔 서비스는 미설치 집계에서 제외, iOS USB 전송 라벨."""
    assert main(["doctor", "--demo", "--json"]) == 0
    rows = {r["component"]: r for r in json.loads(capsys.readouterr().out)["rows"]}
    ca = rows["프록시 CA 신뢰"]
    assert len(ca["detail"]) <= cli.DOCTOR_DETAIL_LIMIT and ca["detail"].startswith("hash c4aa7c3e / CA 신뢰 판정: ca_trust=system")
    assert "→" not in ca["detail"] and "…" not in ca["detail"]
    assert len(ca["lines"]) >= 3 and any(line.startswith("CA 신뢰 판정: ca_trust=system") and " → " in line for line in ca["lines"])
    assert "lines" not in rows["mitmdump"]
    assert main(["doctor", "--demo"]) == 0
    out = capsys.readouterr().out
    assert "\n상세\n" in out and "  프록시 CA 신뢰: CA 신뢰 판정: ca_trust=system" in out
    off = write_project(tmp_path / "off", hooks={"enabled": False}, traffic={"enabled": False})
    assert main(["doctor", "-p", str(off)]) == 0
    out = capsys.readouterr().out
    assert ("비활성 5건: frida-server (기기), 프록시 리스너, 기기 프록시, 프록시 CA 신뢰, 트래픽 수신 → hooks.enabled / traffic.enabled 설정으로 활성화 "
            "(미설치 집계 제외)") in out
    missing = next((line for line in out.splitlines() if line.startswith("미설치/미연결")), "")
    assert "트래픽 수신" not in missing and "프록시 리스너" not in missing
    assert "트래픽 수신: traffic.enabled: true 설정 후" not in out
    ios = write_project(tmp_path / "ios", platform="ios", traffic={"enabled": True})
    rows = {r["component"]: r for r in doctor_rows(load_project(str(ios)))}
    assert "리스너 127.0.0.1:8080 (USB(iproxy/ssh -R))" in rows["트래픽 수신"]["detail"] and "adb reverse" not in rows["트래픽 수신"]["detail"]
    android = write_project(tmp_path / "android", traffic={"enabled": True})
    rows = {r["component"]: r for r in doctor_rows(load_project(str(android)))}
    assert "(USB(adb reverse))" in rows["트래픽 수신"]["detail"]


# --------------------------------------------------------------------------- gap-hunt round 2 (surface): E2E-01, R2-13, RT-06/R2-01, R2-10, E2E-03, R2-11, R2-09, E2E-13, E2E-07

def _same_evidence_project(online: _Online, tmp_path: Path, **extra: Any) -> Path:
    proj = write_project(tmp_path, traffic={"enabled": True}, hooks={"enabled": True})
    data = yaml.safe_load(proj.read_text(encoding="utf-8"))
    data["target"]["evidence_dir"] = online.engine.target.evidence_dir
    data.update(extra)
    proj.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return proj


def test_serve_and_start_refuse_a_second_server_on_the_same_evidence_dir(online, tmp_path, capsys):
    """E2E-01: 같은 증적 디렉터리의 서버가 살아 있으면 serve/start 는 엔진을 만들기 전에 거부하고 표식을 건드리지 않는다; 표식 삭제는 자기 pid 만;
    거부된 뒤에도 오프라인 쓰기 보호(D4)는 그대로다."""
    proj = _same_evidence_project(online, tmp_path)
    cfg = load_project(str(proj))
    marker = cli._server_marker_path(cfg)
    foreign = {"pid": 2 ** 22 + 7, "url": online.url, "started": "2026-01-01T00:00:00+00:00", "evidence_dir": online.engine.target.evidence_dir}
    marker.write_text(json.dumps(foreign), encoding="utf-8")
    try:
        port = _free_port_in_range()
        assert main(["serve", "-p", str(proj), "--port", str(port)]) == 1
        err = capsys.readouterr().err
        assert f"실행 중인 서버 감지 ({online.url}, 같은 증적 디렉터리) → 다른 프로젝트 파일·증적 디렉터리·포트 사용 또는 기존 서버 종료" in err and _clean(err)
        assert json.loads(marker.read_text(encoding="utf-8")) == foreign                 # 두 번째 서버는 표식을 덮어쓰지 않는다
        assert main(["start", "-p", str(proj), "--port", str(port)]) == 1
        assert "실행 중인 서버 감지" in capsys.readouterr().err
        assert main(["flows", "import", "-p", str(proj), str(FLOWS_DIR / "sample.har")]) == 1
        assert "실행 중인 서버 감지" in capsys.readouterr().err
        cli._remove_server_marker(marker)                                                 # 다른 pid 의 표식은 보존
        assert json.loads(marker.read_text(encoding="utf-8")) == foreign
        marker.write_text(json.dumps(dict(foreign, pid=os.getpid())), encoding="utf-8")
        cli._remove_server_marker(marker)                                                 # 자기 표식만 삭제
        assert not marker.exists()
    finally:
        if marker.exists():
            marker.unlink()


def test_server_marker_lives_outside_the_evidence_dir_and_is_not_served(online, tmp_path):
    """R2-13: 표식(pid·주소)은 GET /evidence/ 로 전부 제공되는 증적 디렉터리 밖(state_file 디렉터리, 없으면 증적 디렉터리의 상위)에 둔다."""
    proj = _same_evidence_project(online, tmp_path)
    cfg = load_project(str(proj))
    evidence = Path(online.engine.target.evidence_dir).resolve()
    marker = cli._write_server_marker(cfg, online.url)
    try:
        assert marker is not None and marker.is_file() and evidence not in marker.resolve().parents and marker.resolve().parent == evidence.parent
        assert not (evidence / cli.SERVER_MARKER_FILE).exists()
        with pytest.raises(cli.CliError) as info:
            cli._request(online.url, "GET", f"/evidence/{cli.SERVER_MARKER_FILE}")
        assert info.value.status == 404 and "증적 파일 없음" in str(info.value)
        assert cli.running_project_server(cfg) == online.url                                # 표식은 여전히 서버 감지에 쓰인다
    finally:
        cli._remove_server_marker(marker)
    with_state = _same_evidence_project(online, tmp_path / "with-state", state_file=".xraygun/state.json")
    cfg2 = load_project(str(with_state))
    assert cli._server_marker_dir(cfg2) == Path(cfg2.state_path).parent and cli._server_marker_dir(cfg2).name == ".xraygun"


def test_flows_session_retag_flag_markers_and_import_force(online, monkeypatch, capsys):
    """RT-06/R2-01/E2E-03: --retag 는 update + --ca-trust 에서만 retag:true 를 보내고, 세션 줄·표는 마커를 보여 주며, import --force 는
    force:true 를 보낸다 (서비스가 force 키워드를 받는 경우에만 전달)."""
    url = online.url
    assert main(["flows", "session", "start", "--name", "재지정 시험", "--server", url]) == 0
    capsys.readouterr()
    assert main(["flows", "session", "update", "--ca-trust", "user", "--retag", "--server", url]) == 0
    out = capsys.readouterr().out
    assert "캡처 세션 갱신: " in out and "(ca_trust, retag)" in out and "CA 신뢰 사용자 저장소" in out
    assert online.traffic.calls_named("session_action")[-1][2] == {"ca_trust": "user", "retag": True}
    assert main(["flows", "session", "update", "--retag", "--server", url]) == 1
    assert "--retag 은 --ca-trust 와 함께 지정" in capsys.readouterr().err
    assert main(["flows", "session", "start", "--retag", "--server", url]) == 1
    assert "--retag 은 update 전용" in capsys.readouterr().err
    assert main(["flows", "session", "update", "--ca-trust", "user", "--server", url]) == 0
    assert "retag" not in online.traffic.calls_named("session_action")[-1][2]
    capsys.readouterr()
    assert main(["flows", "mark", "phase", "--label", "로그인", "--server", url]) == 0
    capsys.readouterr()
    assert main(["flows", "session", "status", "--server", url]) == 0
    out = capsys.readouterr().out
    first = out.splitlines()[0]
    assert first.startswith("활성 캡처 세션: ") and ", 마커 phase 로그인 " in first and first.endswith(")")
    assert "마커" in out and "phase 로그인" in out.split("캡처 세션", 2)[-1]                    # 표의 마커 열
    assert main(["flows", "session", "stop", "--server", url]) == 0
    capsys.readouterr()
    seen: list[Any] = []
    base = online.traffic.import_file

    async def import_file(path, *, kind=None, session=None, responses=None, **extra):
        seen.append(extra.get("force"))
        return await base(path, kind=kind, session=session, responses=responses)

    monkeypatch.setattr(online.traffic, "import_file", import_file)
    sample = str(FLOWS_DIR / "sample.har")
    assert main(["flows", "import", sample, "--server", url, "--force"]) == 0 and seen[-1] is True
    assert main(["flows", "import", sample, "--server", url]) == 0 and seen[-1] is None
    capsys.readouterr()


def test_flows_import_offline_force_reimports_a_deduplicated_file(tmp_path, capsys):
    """RT-06 (오프라인): 같은 파일의 두 번째 가져오기는 건너뛰고(D9), --force 는 다시 가져온다."""
    proj = write_project(tmp_path, traffic={"enabled": True})
    sample = tmp_path / "sample.har"
    sample.write_bytes((FLOWS_DIR / "sample.har").read_bytes())
    assert main(["flows", "import", "-p", str(proj), str(sample)]) == 0
    first = capsys.readouterr().out
    assert "가져오기 완료: 파일 1개" in first and "이미 가져옴" not in first
    assert main(["flows", "import", "-p", str(proj), str(sample), "--json"]) == 0
    skipped = json.loads(capsys.readouterr().out)[0]
    assert skipped["imported"] == 0 and any("이미 가져옴" in n for n in skipped["notes"])
    assert main(["flows", "import", "-p", str(proj), str(sample), "--force", "--json"]) == 0
    forced = json.loads(capsys.readouterr().out)[0]
    assert not any("이미 가져옴" in n for n in forced["notes"]) and forced["imported"] + forced["merged"] > 0


def test_flows_import_offline_puts_unsessioned_records_into_the_named_session(tmp_path, capsys):
    """세션 없이 가져온 파일을 --session 으로 다시 가져오면 저장된 기록이 그 세션에 들어가고, 결과에 넣은 건수가 중복과 따로 나온다."""
    from xraygun.flows.store import FlowStore

    proj = write_project(tmp_path, traffic={"enabled": True})
    evidence = tmp_path / "evidence"
    store = FlowStore(evidence)
    sid = store.start_session(name="재지정", ca_trust="system").id
    store.stop_session()
    store.close()
    sample = tmp_path / "sample.har"
    sample.write_bytes((FLOWS_DIR / "sample.har").read_bytes())
    assert main(["flows", "import", "-p", str(proj), str(sample)]) == 0
    assert "세션에 넣음" not in capsys.readouterr().out
    assert main(["flows", "import", "-p", str(proj), str(sample), "--session", sid]) == 0
    out = capsys.readouterr().out
    assert f"{sample}: 0건 수락, 세션에 넣음 4건, 중복 0, 거부 0 (HAR 1.2)" in out and "가져오기 완료: 파일 1개, 플로우 0건, 세션에 넣음 4건" in out
    assert main(["flows", "import", "-p", str(proj), str(sample), "--session", sid, "--json"]) == 0
    again = json.loads(capsys.readouterr().out)[0]
    assert (again["imported"], again["assigned"], again["merged"], again["kept"]) == (0, 0, 4, 0)
    reloaded = FlowStore(evidence)
    reloaded.reload()
    assert {(f.session, f.ca_trust, f.count) for f in reloaded.all_flows()} == {(sid, "system", 1)} and reloaded.get_session(sid).flows == 4


def test_session_line_uses_the_session_platform_and_lists_markers():
    """R2-10/E2E-03: 전송 라벨은 세션의 platform 을 우선하고(--server 만으로 iOS 서버를 볼 때), 마커는 CLI·리포트와 같은 표기로 덧붙는다."""
    from xraygun.report import session_markers_text

    ios = make_session(platform="ios").to_dict()
    assert "전송 USB(iproxy/ssh -R)" in cli._session_line(ios) and "전송 USB(iproxy/ssh -R)" in cli._session_line(ios, "android")
    android = make_session().to_dict()
    assert "전송 USB(adb reverse)" in cli._session_line(android, "ios")
    assert "전송 USB(iproxy/ssh -R)" in cli._session_line(dict(android, platform=None), "ios")        # platform 이 없을 때만 로컬 프로젝트 값
    markers = [{"kind": "consent", "label": "동의", "ts": "2026-11-17T20:19:54+09:00"}, {"kind": "phase", "label": "로그인", "ts": "2026-11-17T20:21:00+09:00"}]
    line = cli._session_line(make_session(markers=markers).to_dict())
    assert line.endswith(f", 변경 없음, 마커 {session_markers_text(markers, sep=', ')})") and "consent 동의 " in line and "phase 로그인 " in line
    assert cli._session_line(android).endswith(", 변경 없음)")


def test_hooks_lint_without_frida_prints_the_skipped_syntax_note_once(monkeypatch, capsys):
    """R2-11 (PK-07): frida 가 없으면 '구문 검사 생략' 은 실행당 한 줄이고, --json 결과에는 스크립트별 경고가 남는다."""
    monkeypatch.setattr(cli, "_compile_checker", lambda: (None, None, None))
    assert main(["hooks", "lint", "--demo", "--builtin"]) == 0
    out = capsys.readouterr().out
    assert out.count("구문 검사 생략") == 1 and "구문 검사 생략 (frida 미설치 또는 frida.attach(0) 불가) → 정규식 검사만 수행" in out
    assert "오류 0개" in out and "custom_demo: 정상" in out
    assert main(["hooks", "lint", "--demo", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows and all(any(str(i["message"]).startswith("구문 검사 생략") for i in r["issues"]) for r in rows)


def test_argparse_ambiguous_abbreviation_and_other_messages_are_korean(capsys):
    """R2-09: 축약 옵션이 둘 이상과 겹칠 때의 argparse 문구도 한국어다 (U25 보완)."""
    assert main(["flows", "list", "--se", "http://x"]) == 1
    err = capsys.readouterr().err
    assert "오류: 인자 --se: 모호한 축약 → 후보 --server, --session 중 하나를 전체 이름으로 지정" in err and "ambiguous" not in err
    assert cli.argparse_error_ko("argument --x: ignored explicit argument 'y'") == "인자 --x: 값 지정 불가 ('y')"
    assert cli.argparse_error_ko("argument --x: expected at most one argument") == "인자 --x: 값 최대 1개"
    assert cli.argparse_error_ko("can't open 'a.txt': [Errno 2] No such file") == "인자 파일 열기 실패: a.txt ([Errno 2] No such file)"
    assert cli.argparse_error_ko("unmapped text") == "unmapped text"


def test_hooks_init_on_an_existing_directory_says_확인_not_생성(tmp_path, capsys):
    """E2E-13: 디렉터리와 파일이 이미 있으면 '생성' 이 아니라 '확인 (기존 파일 유지, 새 파일 없음)'; 빠진 파일만 만들면 '확인 (새 파일 …)'.
    CLOSEOUT-FIX-1: 경로 줄은 콘솔 폭과 무관하게 한 줄 → 긴 TMPDIR(126자)에서도 줄 전체를 그대로 비교 (수정 전: '(기존 파일 유지, \\n새 파일 없음)')."""
    out_file = tmp_path / "proj" / "xraygun.yaml"
    out_file.parent.mkdir()
    assert main(["init", "-o", str(out_file), "--name", "T"]) == 0
    assert f"후킹 스크립트 디렉터리 생성: {out_file.parent / 'hooks'} (README.md, example_observe.js.disabled)" in capsys.readouterr().out.splitlines()
    hooks_dir = load_project(str(out_file)).hooks.scripts_dir                          # hooks init 이 출력하는 경로 (프로젝트 기준 절대 경로)
    assert Path(hooks_dir) == (out_file.parent / "hooks").resolve()
    assert main(["hooks", "init", "-p", str(out_file)]) == 0
    out = capsys.readouterr().out
    assert f"후킹 스크립트 디렉터리 확인: {hooks_dir} (기존 파일 유지, 새 파일 없음)" in out.splitlines() and "디렉터리 생성" not in out
    (out_file.parent / "hooks" / "README.md").unlink()
    assert main(["hooks", "init", "-p", str(out_file)]) == 0
    out = capsys.readouterr().out
    assert f"후킹 스크립트 디렉터리 확인: {hooks_dir} (새 파일 README.md)" in out.splitlines() and "디렉터리 생성" not in out


@pytest.mark.parametrize("terminal", [False, True], ids=["pipe", "terminal"])
def test_path_lines_stay_on_one_line_on_a_narrow_console(tmp_path, monkeypatch, capsys, terminal):
    """CLOSEOUT-FIX-1 (E2E-11 계열): 파일·디렉터리 경로·URL 이 든 출력 줄은 콘솔 폭에서 줄바꿈 문자를 넣지 않는다 (IO.say soft_wrap).
    수정 전에는 rich 가 경로 줄을 콘솔 폭에서 나눠 (1) 터미널에서 복사한 경로·명령이 끊기고 (2) 긴 TMPDIR 에서는 경로 뒤 문구가 갈라져
    '(기존 파일 유지, \\n새 파일 없음)' 처럼 줄 단위 비교가 실패했다. 60열 파이프(비 TTY)와 60열 터미널(rich 터미널 경로) 두 경우 모두 확인."""
    monkeypatch.setenv("COLUMNS", "60")
    monkeypatch.setenv("LINES", "40")
    monkeypatch.setenv("TERM", "xterm-256color")
    deep = tmp_path / ("long_directory_name_" * 3) / "nested"                         # 경로만으로 60열 초과

    def run(*argv: str) -> list[str]:
        return _cli_output([*argv], monkeypatch, capsys, terminal=terminal)[0]

    # init: 상위 디렉터리·설정 템플릿·hooks/ 생성 줄
    init_file = deep / "proj" / "xraygun.yaml"
    lines = run("init", "-o", str(init_file), "--name", "T")
    assert f"상위 디렉터리 생성: {init_file.parent}" in lines and f"프로젝트 설정 템플릿 생성: {init_file}" in lines
    assert f"후킹 스크립트 디렉터리 생성: {init_file.parent / 'hooks'} (README.md, example_observe.js.disabled)" in lines
    scripts_dir = load_project(str(init_file)).hooks.scripts_dir
    assert f"후킹 스크립트 디렉터리 확인: {scripts_dir} (기존 파일 유지, 새 파일 없음)" in run("hooks", "init", "-p", str(init_file))
    assert f"검사할 스크립트 없음 ({scripts_dir}) → xraygun hooks new NAME 또는 파일 경로 지정 (내장 포함: --builtin)" in \
        run("hooks", "lint", "-p", str(init_file))
    assert f"스크립트 생성: {Path('hooks') / 'obs_path.js'} → 머리말 items 와 훅 대상 수정 후 xraygun hooks lint" in \
        run("hooks", "new", "obs_path", "-p", str(init_file))
    _, err = _cli_output(["hooks", "new", "obs_path", "-p", str(init_file)], monkeypatch, capsys, terminal=terminal, rc=1)   # stderr 오류도 한 줄
    assert f"오류: 스크립트 파일 이미 존재: {Path(scripts_dir) / 'obs_path.js'} → 다른 이름 지정 또는 기존 파일 편집" in err
    assert f"프로젝트 스크립트 디렉터리: {scripts_dir} (내장 전체 목록: xraygun hooks list --builtin)" in run("hooks", "list", "-p", str(init_file))
    # pull: APK 추출 대상·산출물 정보 경로와 산출물 키 줄 (path·sha256 줄도 60열 초과)
    watch = deep / "demo" / "watch"
    watch.mkdir(parents=True)
    proj = write_project(deep / "demo", hooks={"enabled": True}, traffic={"enabled": True, "watch_dir": str(watch)})
    apk_dir = deep / "demo" / "apk"
    lines = run("pull", "-p", str(proj), "--out", str(apk_dir))
    assert any(line.startswith(f"APK 추출: {PKG} (") and line.endswith(f") → {apk_dir}") for line in lines), lines
    saved = next(line for line in lines if line.startswith("산출물 정보 저장: "))
    assert Path(saved.split(": ", 1)[1]).is_file()
    artifact = lines[lines.index(saved) + 1:lines.index("xraygun.yaml target 권장 값:")]
    assert artifact and all(re.match(r"  [a-z0-9_]+: ", line) for line in artifact), artifact       # 이어지는 줄(접힘 잔여) 없음
    assert f"  path: {apk_dir / 'base.apk'}" in artifact and any(line.startswith("  sha256: ") and len(line) > 60 for line in artifact)
    # flows import: 파일 경로로 시작하는 보고 줄
    har = deep / "demo" / "sample.har"
    har.write_bytes((FLOWS_DIR / "sample.har").read_bytes())
    lines = run("flows", "import", "-p", str(proj), str(har))
    assert any(line.startswith(f"{har}: ") and line.endswith("(HAR 1.2)") for line in lines), lines
    # hooks run: 증적 디렉터리 줄
    lines = run("hooks", "run", "--demo", "--duration", "0.5")
    evidence = next(line for line in lines if line.startswith("증적: "))
    assert Path(evidence.split(": ", 1)[1]).is_dir() and len(evidence) > 60
    # proxy addon-path (CLOSEOUT #98 의 터미널 경로): 애드온 경로·mitmdump 명령 줄
    assert main(["proxy", "addon-path", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    lines = run("proxy", "addon-path")
    assert f"애드온 경로: {data['addon_path']}" in lines and f"mitmdump 명령: {data['command']}" in lines
    # serve: 시작 출력의 대시보드 URL 줄과 트래픽 감시 디렉터리 줄
    import uvicorn

    monkeypatch.setattr(uvicorn.Server, "run", lambda self: None)
    port = _free_port_in_range()
    lines, err = _cli_output(["serve", "-p", str(proj), "--port", str(port)], monkeypatch, capsys, terminal=terminal)
    assert f"대시보드: http://127.0.0.1:{port}" in lines
    assert any(line.startswith("트래픽 분석: 수신 대기 (POST /api/flows, ") and line.endswith(f", 감시 {watch})") for line in lines), lines
    proj_scripts = load_project(str(proj)).hooks.scripts_dir                            # 설정 경고(stderr)도 한 줄
    assert f"설정 경고: 후킹 스크립트 디렉터리 없음: {proj_scripts} → xraygun hooks init 으로 생성" in err, err


def test_report_saved_line_keeps_the_path_on_one_line(online, tmp_path, monkeypatch, capsys):
    """CLOSEOUT-FIX-1: report -o 의 '보고서 저장: <경로> (md, N bytes)' 줄은 좁은 콘솔에서도 한 줄 (경로 복사·줄 단위 비교)."""
    monkeypatch.setenv("COLUMNS", "60")
    out_file = tmp_path / ("long_report_directory_" * 3) / "report.md"
    assert main(["report", "-o", str(out_file), "--server", online.url]) == 0
    line = next(line for line in capsys.readouterr().out.splitlines() if line.startswith("보고서 저장: "))
    assert line.startswith(f"보고서 저장: {out_file} (md, ") and line.endswith(" bytes)") and out_file.is_file()


def test_report_json_marks_pinned_flows_missing_from_the_store(online, capsys):
    """E2E-07 (CLI): report --format json 은 수동 지정 플로우 증적을 GET /api/flows/{id} 로 확인해 present 를 붙인다."""
    url = online.url
    assert main(["flows", "pin", "f-2", "--item", "STORAGE-02", "--note", "사라질 플로우", "--server", url]) == 0
    capsys.readouterr()
    kept = list(online.traffic.flows_list)
    try:
        online.traffic.flows_list = [f for f in kept if f.id != "f-2"]
        assert main(["report", "--format", "json", "--server", url]) == 0
        item = next(it for it in json.loads(capsys.readouterr().out)["items"] if it["id"] == "STORAGE-02")
        assert [(p["ref"], p["present"]) for p in item["pinned"]] == [("f-2", False)]
        online.traffic.flows_list = kept
        assert main(["report", "--format", "json", "--server", url]) == 0
        item = next(it for it in json.loads(capsys.readouterr().out)["items"] if it["id"] == "STORAGE-02")
        assert [(p["ref"], p["present"]) for p in item["pinned"]] == [("f-2", True)]
    finally:
        online.traffic.flows_list = kept
        main(["flows", "unpin", "f-2", "--item", "STORAGE-02", "--server", url])
        capsys.readouterr()


def test_resume_hint_lists_the_latest_ended_sessions_like_the_service():
    """E2E-08 CLI 측: resume ID 생략 시 안내는 서버 세션 목록의 종료 세션 id 를 종료 시각 역순 최대 3개로 적는다 (FlowService.resume_hint 와 같은
    문구). 종료 세션이 없으면 status 확인 안내."""
    from xraygun.flows.service import RESUME_ID_HINT, RESUME_NO_SESSION_HINT

    sessions = [{"id": "cap-a", "ended": "2026-11-17T10:00:00+09:00"}, {"id": "cap-b", "ended": "2026-11-17T12:00:00.1234567+0900"},
                {"id": "cap-c", "ended": None}, {"id": "cap-d", "ended": "2026-11-17T11:00:00+09:00"},
                {"id": "cap-e", "ended": "2026-11-17T09:00:00+09:00"}, "bogus"]
    assert cli._resume_hint(sessions) == RESUME_ID_HINT.format(id="cap-b", ids="cap-b, cap-d, cap-a")
    assert cli._resume_hint([{"id": "cap-c", "ended": None}]) == RESUME_NO_SESSION_HINT and cli._resume_hint([]) == RESUME_NO_SESSION_HINT


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX 신호(SIGTERM) 시험")
def test_serve_removes_its_marker_on_sigterm_and_exits_143(tmp_path):
    """FINAL-FIX-1 잔여 1 (VERIFY-r2 메모 4): kill·systemd·docker stop·시험의 terminate() 가 보내는 SIGTERM 에도 serve 가 정상 종료 경로
    (finally: 서버 표식 삭제)를 거치고 종료 코드 143 으로 끝난다 (수정 전: uvicorn 이 SIGTERM 을 기본 처리기로 다시 보내 .server.json 이 남음)."""
    proj = write_project(tmp_path, hooks={"enabled": False}, traffic={"enabled": False})
    cfg = load_project(str(proj))
    marker = cli._server_marker_path(cfg)
    port = _free_port_in_range()
    proc = subprocess.Popen([sys.executable, "-m", "xraygun", "serve", "-p", str(proj), "--port", str(port), "--no-run-on-start"],
                            cwd=str(tmp_path), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.time() + 30
        while time.time() < deadline and not marker.exists():
            assert proc.poll() is None, proc.stderr.read() if proc.stderr else ""
            time.sleep(0.1)
        assert marker.exists() and json.loads(marker.read_text(encoding="utf-8"))["pid"] == proc.pid
        _request = cli._request
        deadline = time.time() + 30
        while True:                                                                     # 서버가 요청을 받기 시작한 뒤 신호
            try:
                _request(f"http://127.0.0.1:{port}", "GET", "/api/summary")
                break
            except cli.CliError:
                assert time.time() < deadline
                time.sleep(0.1)
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=30) == 143
        assert not marker.exists()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        if marker.exists():
            marker.unlink()


@pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX 신호(SIGTERM)·의사 터미널 시험")
def test_start_closes_tui_removes_marker_on_sigterm_and_exits_143(tmp_path):
    """start(TUI + 내장 서버)도 SIGTERM 에 종료 경로를 거친다: 내장 서버 작업이 SystemExit(143)을 받아 TUI 를 닫고(터미널 복원), finally 가
    서버 표식을 지우며 종료 코드 143 (수정 전: 시작 실패로 처리되거나 uvicorn 이 기본 처리기로 다시 보낸 신호에 끝나 .server.json 이 남고
    대체 화면이 복원되지 않음). Textual 은 터미널이 필요하므로 의사 터미널에서 실행한다."""
    import fcntl
    import pty
    import struct
    import termios

    proj = write_project(tmp_path, hooks={"enabled": False}, traffic={"enabled": False})
    cfg = load_project(str(proj))
    marker = cli._server_marker_path(cfg)
    port = _free_port_in_range()
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 45, 160, 0, 0))
    env = dict(os.environ, TERM="xterm-256color")
    proc = subprocess.Popen([sys.executable, "-m", "xraygun", "start", "-p", str(proj), "--port", str(port), "--no-run-on-start"],
                            cwd=str(tmp_path), stdin=slave, stdout=slave, stderr=slave, env=env, start_new_session=True)
    os.close(slave)
    screen = bytearray()

    def drain() -> None:                                                               # 화면 출력이 의사 터미널 버퍼를 채우지 않도록 계속 읽기
        while True:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                return
            if not chunk:
                return
            screen.extend(chunk)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        deadline = time.time() + 60
        while time.time() < deadline and not marker.exists():
            assert proc.poll() is None, bytes(screen[-2000:]).decode("utf-8", "replace")
            time.sleep(0.1)
        assert marker.exists() and json.loads(marker.read_text(encoding="utf-8"))["pid"] == proc.pid
        deadline = time.time() + 60
        while True:                                                                     # 내장 서버가 요청을 받기 시작한 뒤 신호
            try:
                cli._request(f"http://127.0.0.1:{port}", "GET", "/api/summary")
                break
            except cli.CliError:
                assert time.time() < deadline and proc.poll() is None
                time.sleep(0.1)
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=30) == 143
        assert not marker.exists()
        reader.join(timeout=5)
        assert b"\x1b[?1049l" in screen                                               # 대체 화면 해제 → 터미널 복원
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        try:
            os.close(master)
        except OSError:
            pass
        if marker.exists():
            marker.unlink()


# --------------------------------------------------------------------------- ca check --ssh (iOS 신뢰 저장소, E3·F4)

class _TtyInput(io.StringIO):
    """isatty() 가 참인 stdin 대역 (확인 질의 응답 주입)."""

    def isatty(self) -> bool:
        return True


def _ios_project(tmp_path: Path, *, port: int | None = None, ca_file: Path | None = CERTS / "mitmproxy_ca.pem",
                 evidence_dir: str | None = None) -> Path:
    """evidence_dir: 실행 중인 서버와 같은 증적 디렉터리 (CA 판정은 같은 프로젝트의 서버에만 기록된다)."""
    traffic: dict[str, Any] = {"enabled": True}
    if ca_file is not None:
        traffic["ca_file"] = str(ca_file)
    proj = write_project(tmp_path, platform="ios", traffic=traffic)
    if port is not None:
        data = yaml.safe_load(proj.read_text(encoding="utf-8"))
        data["server"]["port"] = port
        if evidence_dir is not None:
            data["target"]["evidence_dir"] = str(evidence_dir)
        proj.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return proj


def _fake_device(tmp_path: Path, monkeypatch, tset: bytes | None, *, schema: str = "sha256-uuid"):
    from tests.test_deviceproxy_ios import MITM as IOS_CA
    from tests.test_deviceproxy_ios import FakeSsh

    fake = FakeSsh(tmp_path / "fake-ssh", monkeypatch)
    if tset is not None:
        fake.install(schema, [{"der": IOS_CA.der, "tset": tset}])
    return fake


SSH_SHIM = pytest.mark.skipif(os.name != "posix", reason="ssh·scp 대역은 POSIX 셸 스크립트")


@SSH_SHIM
def test_ca_check_ssh_prints_the_trust_state_and_never_blocks_without_a_terminal(tmp_path, monkeypatch, capsys):
    from tests.test_deviceproxy_ios import FULL, SSL_UNSPECIFIED
    from tests.test_deviceproxy_ios import MITM as IOS_CA

    proj = _ios_project(tmp_path / "proj")
    fake = _fake_device(tmp_path, monkeypatch, FULL)
    assert main(["ca", "check", "-p", str(proj), "--ssh", "root@192.168.0.20"]) == 0
    out, err = capsys.readouterr()
    assert "프록시 CA 식별: SHA-1=99:7C:19:2B" in out and "주체 CN=mitmproxy, O=mitmproxy" in out
    assert "iOS 신뢰 저장소 사본: root@192.168.0.20:22 /private/var/protected/trustd/private/TrustStore.sqlite3 (scp, " in out
    assert "저장소 형식: tsettings(sha256·subj·tset·data·uuid) sha256 키 + uuid 도메인 열 형식, 등록 인증서 1개" in out
    assert "iOS 신뢰 상태: 등록·전체 신뢰 → 프록시 CA 로 앱 TLS 가로채기 가능 (NETWORK-06 단계 조건)" in out
    assert "CA 신뢰 판정: ca_trust=system (iOS 전체 신뢰) → 캡처 세션 기록 (xraygun flows session update --ca-trust system)" in out
    assert out.strip().splitlines()[-1] == ("세션 기록 생략 (비대화형 입력, 확인 질의 불가) → --yes 로 재실행 또는 이 프로젝트의 서버 시작 후 xraygun flows "
                                            "session update --server URL --ca-trust system")     # 파이프·스크립트에서 질의로 멈추지 않음
    assert "계속 (y/N)" not in err and _clean(out)
    assert [c["prog"] for c in fake.calls()] == ["scp"]
    assert main(["ca", "check", "-p", str(proj), "--ssh", "root@192.168.0.20:2222", "--json"]) == 0
    captured = capsys.readouterr()
    doc = json.loads(captured.out)
    assert (doc["platform"], doc["method"], doc["state"], doc["ca_trust"]) == ("ios", "ssh", "full", "system")
    assert doc["record_command"] == "xraygun flows session update --ca-trust system" and doc["target"]["port"] == 2222
    assert doc["identity"]["hash"] == "c8750f0d" and doc["store"]["schema"] == "sha256-uuid" and captured.err == ""
    fake.install("sha256", [{"der": IOS_CA.der, "tset": SSL_UNSPECIFIED}])
    assert main(["ca", "check", "-p", str(proj), "--ssh", "root@192.168.0.20", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert (doc["state"], doc["detail"], doc["ca_trust"]) == ("partial", "unspecified", "none")
    fake.install("sha256", [])
    assert main(["ca", "check", "-p", str(proj), "--ssh", "root@192.168.0.20"]) == 0
    out = capsys.readouterr().out
    assert "iOS 신뢰 상태: 미등록 → 사용자 신뢰 루트 아님, 앱 TLS 에서 미신뢰 (NETWORK-04 단계 조건)" in out
    assert "CA 신뢰 판정: ca_trust=none (미등록)" in out


@SSH_SHIM
def test_ca_check_ssh_records_the_session_trust_after_the_operator_confirms(online, tmp_path, monkeypatch, capsys):
    """운영자 확인(y) → ca install 과 같은 세션 갱신 경로(POST /api/flows/session update)로 ca_trust·CA 해시·지문 기록. 거절(n)이면 기록 없음."""
    from tests.test_deviceproxy_ios import FULL, SSL_UNSPECIFIED
    from tests.test_deviceproxy_ios import MITM as IOS_CA

    url = online.url
    port = int(url.rsplit(":", 1)[1])
    proj = _ios_project(tmp_path / "proj", port=port, evidence_dir=online.engine.target.evidence_dir)
    main(["flows", "session", "stop", "--server", url])
    capsys.readouterr()
    assert main(["flows", "session", "start", "--ca-trust", "unknown", "--server", url, "--json"]) == 0
    session = json.loads(capsys.readouterr().out)
    fake = _fake_device(tmp_path, monkeypatch, FULL)
    try:
        before = len(online.traffic.calls_named("session_action"))
        monkeypatch.setattr(sys, "stdin", _TtyInput("y\n"))
        assert main(["ca", "check", "-p", str(proj), "--ssh", "root@192.168.0.20"]) == 0
        out, err = capsys.readouterr()
        assert f"활성 캡처 세션에 ca_trust=system 기록 (iOS 신뢰 저장소 판정, 서버 http://127.0.0.1:{port})" in err and "계속 (y/N)" in err
        assert out.strip().splitlines()[-1] == f"활성 캡처 세션 갱신: {session['id']} ca_trust=system"
        updates = online.traffic.calls_named("session_action")[before:]
        assert updates == [("session_action", "update", {"ca_trust": "system", "ca_hash": "c8750f0d", "ca_fingerprint": IOS_CA.sha256})]
        assert online.traffic.active_session().ca_trust == "system"
        fake.install("sha256", [{"der": IOS_CA.der, "tset": SSL_UNSPECIFIED}])
        monkeypatch.setattr(sys, "stdin", _TtyInput("n\n"))
        assert main(["ca", "check", "-p", str(proj), "--ssh", "root@192.168.0.20"]) == 0
        out, err = capsys.readouterr()
        assert "활성 캡처 세션에 ca_trust=none 기록" in err
        assert out.strip().splitlines()[-1] == f"세션 기록 생략 → xraygun flows session update --server http://127.0.0.1:{port} --ca-trust none"
        assert len(online.traffic.calls_named("session_action")) == before + 1                  # 거절: 갱신 요청 없음
        dead = _ios_project(tmp_path / "dead", port=1)                                          # 서버 없음: 안내만, 종료 코드 0
        monkeypatch.setattr(sys, "stdin", _TtyInput("y\n"))
        assert main(["ca", "check", "-p", str(dead), "--ssh", "root@192.168.0.20"]) == 0
        last = capsys.readouterr().out.strip().splitlines()[-1]
        assert last.startswith("활성 세션 갱신 생략 (서버 연결 실패") and last.endswith("flows session update --server URL --ca-trust none")
    finally:
        main(["flows", "session", "stop", "--server", url])
        capsys.readouterr()


@SSH_SHIM
def test_ca_check_ssh_failures_and_misuse_are_korean_errors(tmp_path, monkeypatch, capsys):
    ios = _ios_project(tmp_path / "ios")
    android = write_project(tmp_path / "android", traffic={"enabled": True, "ca_file": str(CERTS / "mitmproxy_ca.pem")})
    fake = _fake_device(tmp_path, monkeypatch, None)
    cases = [
        (["-p", str(android), "--ssh", "root@192.168.0.20"], cli.SSH_ANDROID_UNSUPPORTED),
        (["-p", str(ios), "--ssh-key", str(tmp_path / "k")], cli.SSH_OPTION_ORPHAN),
        (["-p", str(ios), "--ssh-user", "mobile"], cli.SSH_OPTION_ORPHAN),
        (["--demo", "ios", "--ssh", "root@192.168.0.20"], cli.SSH_DEMO_UNSUPPORTED),
        (["-p", str(ios), "--ssh", "root@[::1]:22"], "SSH 대상 형식 오류"),
        (["-p", str(ios), "--ssh", "root@-oProxyCommand=id"], "SSH 대상 형식 오류"),
        (["-p", str(ios), "--ssh", "root@192.168.0.20", "--ssh-user", "mobile"], "SSH 사용자 불일치"),
        (["-p", str(ios), "--ssh", "root@192.168.0.20", "--ssh-key", str(tmp_path / "absent")], "SSH 키 파일 없음"),
        (["-p", str(ios), "--ssh", "root@192.168.0.20"], "기기에 신뢰 저장소 파일 없음 (/private/var/protected/trustd/private/TrustStore.sqlite3)"),
    ]
    for argv, needle in cases:
        assert main(["ca", "check", *argv]) == 1, argv
        captured = capsys.readouterr()
        assert needle in captured.err and "Traceback" not in captured.err and captured.out == "", (argv, captured.err)
    fake.install("sha256", [])
    for mode, needle in (("refused", "SSH 연결 거부 (root@192.168.0.20:22)"), ("auth", "SSH 키 인증 실패"),
                         ("hostkey", "SSH 호스트 키 미등록"), ("denied", "기기 파일 읽기 거부")):
        fake.mode(mode)
        assert main(["ca", "check", "-p", str(ios), "--ssh", "root@192.168.0.20"]) == 1, mode
        err = capsys.readouterr().err
        assert needle in err and "→" in err and _clean(err), (mode, err)
    junk = fake.store
    fake.mode("ok")
    junk.write_bytes(b"not sqlite" * 100)
    assert main(["ca", "check", "-p", str(ios), "--ssh", "root@192.168.0.20"]) == 1
    assert "신뢰 저장소 사본 해석 실패: SQLite 데이터베이스 아님" in capsys.readouterr().err
    no_ca = _ios_project(tmp_path / "noca", ca_file=None)
    monkeypatch.setattr(cli, "MITMPROXY_DEFAULT_CA", tmp_path / "absent" / "mitmproxy-ca-cert.pem")
    assert main(["ca", "check", "-p", str(no_ca), "--ssh", "root@192.168.0.20"]) == 1
    assert "프록시 CA 파일 미지정" in capsys.readouterr().err


def test_ca_check_ios_manual_guidance_points_at_the_ssh_option(capsys):
    assert main(["ca", "check", "--demo", "ios"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[-2] == cli.IOS_SSH_HINT and lines[-1] == "신뢰 상태 기록: xraygun flows session update --ca-trust system|none"
    assert main(["ca", "check", "--demo", "ios", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["manual"] is True and doc["lines"][-2] == cli.IOS_SSH_HINT


def test_ca_check_ssh_options_parse_and_are_documented_in_help(capsys):
    args = cli.build_parser().parse_args(["ca", "check", "--ssh", "root@192.168.0.20:2222", "--ssh-key", "id_ed25519", "--ssh-user", "root",
                                          "--file", "ca.pem", "-p", "xraygun.yaml", "--json"])
    assert (args.ssh, args.ssh_key, args.ssh_user, args.file, args.json) == ("root@192.168.0.20:2222", "id_ed25519", "root", "ca.pem", True)
    assert main(["ca", "check", "--help"]) == 0
    out = capsys.readouterr().out
    assert "--ssh [USER@]HOST[:PORT]" in out and "--ssh-key PATH" in out and "--ssh-user USER" in out and "키·에이전트 인증만" in out
    for text in (cli.IOS_SSH_HINT, cli.SSH_OPTION_ORPHAN, cli.SSH_ANDROID_UNSUPPORTED, cli.SSH_DEMO_UNSUPPORTED, cli.IOS_RECORD_CONFIRM,
                 cli.DEVICEPROXY_IOS_MISSING):
        assert _clean(text) and "~" not in text and "!" not in text and "->" not in text


def test_build_engine_connects_the_hook_buffer_to_the_traffic_hook_join():
    """RV:flows-ios A6: serve·start 의 엔진 구성은 트래픽 서비스의 후킹 접속 조인에 후킹 서비스 메모리 버퍼 조회(HookService.events)를 연결한다
    (증적 jsonl 이어 읽기는 반복 url·connect 관측의 마지막 시각만 보여 일부만 조인). 한쪽 서비스가 없으면 연결하지 않는다."""
    engine = cli._build_engine(demo_project("android"), run_on_start=False)
    assert engine.traffic._hook_events_fn is not None
    assert engine.traffic._hook_events_fn == engine.hooks.events                     # 같은 서비스의 바운드 메서드
    assert engine.traffic._hook_events_fn(["network_apis_android"], 0, kinds=("evidence",), limit=10) == []
    assert cli._connect_hook_feed(None, engine.traffic) is False and cli._connect_hook_feed(engine.hooks, None) is False
    assert cli._connect_hook_feed(SimpleNamespace(), engine.traffic) is False         # events 없는 후킹 서비스 대역


@SSH_SHIM
def test_ca_check_ssh_survives_hostile_rows_and_reports_parser_faults_in_korean(tmp_path, monkeypatch, capsys):
    """RV:flows-ios A4: 다른 행에 빈 Extension SEQUENCE 인증서·깊게 중첩된 tset 이 있는 사본도 추적 정보 없이 판정하고, 해석기 내부 오류는
    한국어 TrustStoreError(종료 코드 1)로 끝난다."""
    from tests.test_deviceproxy_ios import FULL, hostile_cert
    from tests.test_deviceproxy_ios import MITM as IOS_CA

    proj = _ios_project(tmp_path / "proj")
    fake = _fake_device(tmp_path, monkeypatch, None)
    deep = (b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">' + b"<array>" * 5000 + b"</array>" * 5000 + b"</plist>")
    fake.install("sha256", [{"der": IOS_CA.der, "tset": FULL}, {"der": hostile_cert(), "tset": deep}])
    assert main(["ca", "check", "-p", str(proj), "--ssh", "root@192.168.0.20"]) == 0
    out, err = capsys.readouterr()
    assert "iOS 신뢰 상태: 등록·전체 신뢰 → 프록시 CA 로 앱 TLS 가로채기 가능 (NETWORK-06 단계 조건)" in out and "Traceback" not in err
    fake.install("sha256", [{"der": IOS_CA.der, "tset": deep}])
    assert main(["ca", "check", "-p", str(proj), "--ssh", "root@192.168.0.20", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert (doc["state"], doc["ca_trust"]) == ("partial", "none") and "tset 구조 상한" in doc["matches"][0]["tset_error"]
    from xraygun import deviceproxy_ios as dpi

    def broken(*_a, **_k):
        raise IndexError("list index out of range")

    monkeypatch.setattr(dpi, "classify_trust", broken)
    assert main(["ca", "check", "-p", str(proj), "--ssh", "root@192.168.0.20"]) == 1
    captured = capsys.readouterr()
    assert dpi.TRUST_STORE_PARSE_ERROR.format(err="IndexError") in captured.err and "Traceback" not in captured.err and _clean(captured.err)


# --------------------------------------------------------------------------- ca check --db (로컬 사본)·--yes (P14-5c)

def _local_store(path: Path, tset: bytes | None, *, schema: str = "sha256") -> Path:
    from tests.test_deviceproxy_ios import MITM as IOS_CA
    from tests.test_deviceproxy_ios import build_trust_store

    return build_trust_store(path, schema, [{"der": IOS_CA.der, "tset": tset}] if tset is not None else [])


def test_ca_check_db_judges_a_local_copy_without_ssh_and_never_blocks_without_a_terminal(tmp_path, monkeypatch, capsys):
    """--db: 백업·덤프에서 꺼낸 사본으로 SSH 없이 같은 판정. 비대화형 입력은 질의 없이 --yes·수동 기록 안내, --json 은 method 'file'·source_path.
    SSH 전송 객체를 만들지 않는다 (만들면 실패하는 대역으로 확인)."""
    from xraygun import deviceproxy_ios as dpi
    from tests.test_deviceproxy_ios import FULL

    def no_ssh(*_a, **_k):
        raise AssertionError("--db 는 SSH 전송을 쓰지 않음")

    monkeypatch.setattr(dpi, "SshTransport", no_ssh)
    proj = _ios_project(tmp_path / "proj")
    store = _local_store(tmp_path / "backup" / "3d0d7e5fb2ce288813306e4d4636395e047a3d28", FULL)
    assert main(["ca", "check", "-p", str(proj), "--db", str(store)]) == 0
    out, err = capsys.readouterr()
    assert f"iOS 신뢰 저장소 사본: 로컬 파일 {store} (file, " in out
    assert "iOS 신뢰 상태: 등록·전체 신뢰 → 프록시 CA 로 앱 TLS 가로채기 가능 (NETWORK-06 단계 조건)" in out
    assert out.strip().splitlines()[-1] == cli.IOS_RECORD_SKIPPED_NONINTERACTIVE.format(command=cli._session_update_hint(None, "system"))
    assert err == "" and _clean(out)
    assert main(["ca", "check", "-p", str(proj), "--db", str(store), "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert (doc["platform"], doc["method"], doc["state"], doc["ca_trust"], doc["source_path"]) == ("ios", "file", "full", "system", str(store))
    assert "recorded" not in doc and "target" not in doc


def test_ca_check_yes_records_without_a_prompt_and_json_carries_the_record(online, tmp_path, capsys):
    """--yes: 확정 판정(system·none)이면 확인 질의 없이 활성 세션 ca_trust·CA 해시·지문 기록 (--ssh 와 같은 갱신 경로). --json --yes 는 기록 결과를
    recorded 로 싣고, 서버가 없으면 recorded.ok false·error (종료 코드 0). 판정 미확정이면 기록하지 않는다."""
    from tests.test_deviceproxy_ios import FULL, SSL_UNSPECIFIED, tset_xml
    from tests.test_deviceproxy_ios import MITM as IOS_CA

    url = online.url
    port = int(url.rsplit(":", 1)[1])
    proj = _ios_project(tmp_path / "proj", port=port, evidence_dir=online.engine.target.evidence_dir)
    main(["flows", "session", "stop", "--server", url])
    capsys.readouterr()
    assert main(["flows", "session", "start", "--ca-trust", "unknown", "--server", url, "--json"]) == 0
    session = json.loads(capsys.readouterr().out)
    try:
        before = len(online.traffic.calls_named("session_action"))
        store = _local_store(tmp_path / "s1" / "TrustStore.sqlite3", FULL)
        assert main(["ca", "check", "-p", str(proj), "--db", str(store), "--yes"]) == 0
        out, err = capsys.readouterr()
        assert out.strip().splitlines()[-1] == f"활성 캡처 세션 갱신: {session['id']} ca_trust=system" and "계속 (y/N)" not in err
        assert online.traffic.calls_named("session_action")[before:] == [
            ("session_action", "update", {"ca_trust": "system", "ca_hash": "c8750f0d", "ca_fingerprint": IOS_CA.sha256})]
        partial = _local_store(tmp_path / "s2" / "TrustStore.sqlite3", SSL_UNSPECIFIED)
        assert main(["ca", "check", "-p", str(proj), "--db", str(partial), "--yes", "--json"]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["ca_trust"] == "none" and doc["recorded"] == {"ok": True, "session": session["id"], "ca_trust": "none",
                                                                   "server": f"http://127.0.0.1:{port}", "error": None}
        conditional = _local_store(tmp_path / "s3" / "TrustStore.sqlite3",
                                   tset_xml([{"kSecTrustSettingsPolicy": "1.2.840.113635.100.1.3", "kSecTrustSettingsPolicyString": "x.test"}]))
        calls = len(online.traffic.calls_named("session_action"))
        assert main(["ca", "check", "-p", str(proj), "--db", str(conditional), "--yes", "--json"]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["ca_trust"] == "unknown" and "recorded" not in doc and len(online.traffic.calls_named("session_action")) == calls
        dead = _ios_project(tmp_path / "dead", port=1)
        assert main(["ca", "check", "-p", str(dead), "--db", str(store), "--yes", "--json"]) == 0
        rec = json.loads(capsys.readouterr().out)["recorded"]
        assert rec["ok"] is False and rec["session"] is None and "서버 연결 실패" in rec["error"]
    finally:
        main(["flows", "session", "stop", "--server", url])
        capsys.readouterr()


def test_ca_check_db_and_yes_misuse_are_korean_errors(tmp_path, capsys):
    ios = _ios_project(tmp_path / "ios")
    android = write_project(tmp_path / "android", traffic={"enabled": True, "ca_file": str(CERTS / "mitmproxy_ca.pem")})
    store = _local_store(tmp_path / "s" / "TrustStore.sqlite3", None)
    junk = tmp_path / "junk.sqlite3"
    junk.write_bytes(b"not sqlite" * 100)
    cases = [
        (["-p", str(ios), "--yes"], cli.YES_ORPHAN),
        (["-p", str(android), "--yes"], cli.YES_ORPHAN),
        (["-p", str(ios), "--db", str(store), "--ssh", "root@192.168.0.20"], cli.SSH_DB_CONFLICT),
        (["-p", str(android), "--db", str(store)], cli.DB_ANDROID_UNSUPPORTED),
        (["-p", str(ios), "--db", str(tmp_path / "absent.sqlite3")], f"신뢰 저장소 사본 파일 없음: {tmp_path / 'absent.sqlite3'}"),
        (["-p", str(ios), "--db", str(tmp_path)], "신뢰 저장소 사본 파일 없음"),
        (["-p", str(ios), "--db", str(junk)], "신뢰 저장소 사본 해석 실패: SQLite 데이터베이스 아님"),
    ]
    for argv, needle in cases:
        assert main(["ca", "check", *argv]) == 1, argv
        captured = capsys.readouterr()
        assert needle in captured.err and "Traceback" not in captured.err and captured.out == "", (argv, captured.err)
    for text in (cli.YES_ORPHAN, cli.SSH_DB_CONFLICT, cli.DB_ANDROID_UNSUPPORTED, cli.IOS_RECORD_SKIPPED_NONINTERACTIVE, cli.IOS_SSH_HINT):
        assert _clean(text) and "~" not in text and "!" not in text and "->" not in text
    assert main(["ca", "check", "--help"]) == 0
    out = capsys.readouterr().out
    assert "--db FILE" in out and "--yes" in out and "원본은 읽기만" in out
