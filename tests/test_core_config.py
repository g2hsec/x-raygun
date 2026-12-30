"""설정·모델 회귀 테스트 (CFG-01/02/03/04, UI-16/REQ-17, UI-07, AND-11): target 정규화, ~ 확장, 증적 기본 경로,
init 템플릿의 내장 체크리스트 안내, 오류 메시지 명사형, target.package 형식 검증."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import re

import pytest
import yaml

from xraygun.checklist import ChecklistError, builtin_checklists, load_checklist, resolve_checklist_path
from xraygun.config import demo_project, load_project, render_project_template, write_project_template
from xraygun.engine import Engine
from xraygun.models import ANDROID_PACKAGE_RX, IOS_BUNDLE_RX, Target, validate_package

POLITE = re.compile(r"(합니다|습니다|입니다|세요|십시오)")


def write_yaml(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------- CFG-01

def test_platform_is_normalized_and_validated(tmp_path):
    assert Target.from_dict({"platform": " Android "}).platform == "android"
    assert Target.from_dict({"platform": "IOS"}).platform == "ios"
    with pytest.raises(ValueError) as ei:
        Target.from_dict({"platform": "andriod"})
    assert "target.platform" in str(ei.value) and "andriod" in str(ei.value)
    proj = write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "Android", "package": "com.x"}})
    cfg = load_project(proj)
    assert cfg.target.platform == "android"
    engine = Engine(load_checklist(str(ROOT / "tests" / "fixtures" / "cli_checklist.yaml")), cfg.target, run_on_start=False)
    engine._apply_platform_na()
    assert engine.summary()["counts"]["na"] < engine.summary()["total"]      # 전 항목 해당없음이 되지 않음
    with pytest.raises(ValueError):
        load_project(write_yaml(tmp_path / "bad.yaml", {"target": {"platform": "web"}}))


# ---------------------------------------------------------------------------- CFG-02

def test_yaml_scalars_are_coerced(tmp_path):
    t = Target.from_dict({"device": 1234567890, "package": "com.x", "api_hosts": "api.example.com", "apk": 123})
    assert t.device == "1234567890" and t.api_hosts == ["api.example.com"] and t.apk == "123"
    assert Target.from_dict({"device": "  "}).device is None
    assert Target.from_dict({"api_hosts": ["a.example", None, " b.example:8443 "]}).api_hosts == ["a.example", "b.example:8443"]
    assert Target.from_dict({"api_hosts": None}).api_hosts == []
    for bad in ({"device": ["a"]}, {"device": {"serial": "x"}}, {"device": True}, {"api_hosts": {"h": 1}}, {"extra": "x"}):
        with pytest.raises(ValueError):
            Target.from_dict(bad)
    proj = write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android", "device": 1234567890, "api_hosts": "api.example.com"}})
    cfg = load_project(proj)
    assert cfg.target.device == "1234567890" and cfg.target.api_hosts == ["api.example.com"]
    engine = Engine(load_checklist(str(ROOT / "tests" / "fixtures" / "cli_checklist.yaml")), cfg.target, run_on_start=False)
    assert "1234567890" in engine.backend_description()                       # adb -s <serial> 설명이 문자열 결합 가능


# ---------------------------------------------------------------------------- CFG-03 / CFG-04

def test_tilde_paths_are_expanded_relative_to_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home" / "cl").mkdir(parents=True)
    checklist_copy = tmp_path / "home" / "cl" / "list.yaml"
    checklist_copy.write_text((ROOT / "tests" / "fixtures" / "cli_checklist.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    proj = write_yaml(tmp_path / "proj" / "xraygun.yaml", {
        "state_file": "~/cases/state.json", "checklist": "~/cl/list.yaml",
        "target": {"platform": "android", "apk": "~/apps/app.apk", "source_dir": "jadx"}})
    cfg = load_project(proj)
    assert cfg.state_path == tmp_path / "home" / "cases" / "state.json"
    assert cfg.target.apk == str(tmp_path / "home" / "apps" / "app.apk")
    assert cfg.target.source_dir == str(tmp_path / "proj" / "jadx")              # 상대 경로는 프로젝트 파일 기준
    assert cfg.target.evidence_dir == str(tmp_path / "home" / "cases" / "evidence")
    assert cfg.checklist == str(checklist_copy) and load_checklist(cfg.checklist).items
    assert resolve_checklist_path("~/cl/list.yaml") == checklist_copy
    assert "~" not in cfg.target.apk and not (tmp_path / "proj" / "~").exists()


def test_evidence_dir_defaults_to_project_dir_when_state_file_is_null(tmp_path, monkeypatch):
    proj = write_yaml(tmp_path / "proj" / "xraygun.yaml", {"state_file": None, "target": {"platform": "ios", "package": "com.x"}})
    monkeypatch.chdir(tmp_path)                                                 # 실행 디렉터리와 무관해야 함
    cfg = load_project(proj)
    assert cfg.state_path is None
    assert cfg.target.evidence_dir == str(tmp_path / "proj" / ".xraygun" / "evidence")
    engine = Engine(load_checklist(str(ROOT / "tests" / "fixtures" / "cli_checklist.yaml")), cfg.target, run_on_start=False)
    assert Path(engine.target.evidence_dir).is_absolute()
    explicit = load_project(write_yaml(tmp_path / "p2" / "xraygun.yaml", {"target": {"platform": "ios", "evidence_dir": "ev"}}))
    assert explicit.target.evidence_dir == str(tmp_path / "p2" / "ev")


# ---------------------------------------------------------------------------- UI-16 / REQ-17

def test_init_template_lists_only_existing_builtin_checklists(tmp_path):
    text = render_project_template("테스트")
    assert "web_kisa_ko" not in text
    line = next(l for l in text.splitlines() if l.startswith("checklist:"))
    for name in builtin_checklists():
        assert name in line
    data = yaml.safe_load(text)
    assert data["checklist"] in builtin_checklists() and data["target"]["platform"] == "android"
    assert data["target"]["device"] is None and data["target"]["api_hosts"] == []
    out = write_project_template(tmp_path / "xraygun.yaml", "테스트")
    assert out.read_text(encoding="utf-8") == text
    with pytest.raises(FileExistsError) as ei:
        write_project_template(out)
    assert "이미 존재" in str(ei.value) and not POLITE.search(str(ei.value))
    assert not POLITE.search(text)


def test_init_template_device_comment_states_octal_quoting_rule():
    """README 3.1/4.2: 숫자만으로 된 시리얼은 문자열로 변환되므로 따옴표는 0 으로 시작하는 값(YAML 8진수)에만 필요하다."""
    text = render_project_template("테스트")
    line = next(l for l in text.splitlines() if l.strip().startswith("device:"))
    comment = line.split("#", 1)[1]
    assert "0 으로 시작" in comment and "8진수" in comment and "따옴표" in comment
    assert "숫자만" not in comment                       # 모든 숫자 시리얼에 따옴표를 요구하던 문구 제거
    assert not POLITE.search(comment) and "!" not in comment
    data = yaml.safe_load(text.replace("device:", 'device: "0123456"', 1))
    assert data["target"]["device"] == "0123456"


# ---------------------------------------------------------------------------- UI-07 / REQ-11 (메시지 명사형)

def test_error_messages_use_noun_form(tmp_path):
    with pytest.raises(ChecklistError) as ei:
        load_checklist("no_such_checklist_xyz")
    assert "체크리스트 없음" in str(ei.value) and "mobile_masvs_ko" in str(ei.value) and not POLITE.search(str(ei.value))
    bad_items = [
        ({"items": [{"id": "A-01", "method": "weird"}]}, "method 는"),
        ({"items": [{"id": "A-01", "severity": "x"}]}, "severity 는"),
        ({"items": [{"id": "A-01", "method": "auto"}]}, "checks 필요"),
        ({"items": [{"id": "A-01", "checks": [{"params": {}}]}]}, "name 누락"),
        ({"items": [{"title": "no id"}]}, "id 없는 항목"),
        ({"groups": [{"title": "x"}], "items": []}, "id 없는 group"),
        ({"name": "x"}, "items 키 없음"),
    ]
    for data, expected in bad_items:
        p = write_yaml(tmp_path / "cl.yaml", data)
        with pytest.raises(ChecklistError) as ei:
            load_checklist(str(p))
        assert expected in str(ei.value) and not POLITE.search(str(ei.value)), str(ei.value)
    with pytest.raises(ValueError) as ei:
        demo_project("web")
    assert not POLITE.search(str(ei.value))
    with pytest.raises(FileNotFoundError) as ei:
        load_project(tmp_path / "none.yaml")
    assert "xraygun init" in str(ei.value) and "세요" not in str(ei.value)


def test_missing_project_file_message_is_noun_form_exact(tmp_path):
    p = tmp_path / "none.yaml"
    with pytest.raises(FileNotFoundError) as ei:
        load_project(p)
    assert str(ei.value) == f"프로젝트 설정 파일 없음: {p} → xraygun init 으로 생성 또는 --demo 로 실행"
    assert not POLITE.search(str(ei.value))


# ---------------------------------------------------------------------------- AND-11 (target.package 형식 검증)

ANDROID_OK = ["com.example.app", "a.b", "com.example_app.v2", "Com.Example.App", "org.x9.y_", "kr.co.bank.mobile"]
ANDROID_BAD = ["com", "com..x", ".com.x", "com.x.", "com.1x", "com.x y", "com.x; rm -rf /", 'com.x"', "com.x'", "$(id)",
               "`id`", "com/example", "com.example-app", "com.x|y", "com.x&&id", "com.x\\y", "com.x>out", "com.x$HOME"]
IOS_OK = ["com.example.App", "com.example.my-app", "1234.app", "MyApp", "com.example_app", "a-b.c-d"]
IOS_BAD = ["com.example app", "com.example;id", "-com.x", 'com.x"', "com.x'", "$(id)", "com/x", "com.x_app-x!", "com.x|y"]


@pytest.mark.parametrize("value", ANDROID_OK)
def test_android_package_accepts_identifier_form(value):
    assert ANDROID_PACKAGE_RX.match(value)
    assert Target.from_dict({"platform": "android", "package": value}).package == value
    assert Target.from_dict({"platform": "ios", "package": value}).package == value       # Android 형식은 iOS 에서도 허용
    assert validate_package(value, "android") == value


@pytest.mark.parametrize("value", ANDROID_BAD)
def test_android_package_rejects_metacharacters_whitespace_and_malformed_names(value):
    with pytest.raises(ValueError) as ei:
        Target.from_dict({"platform": "android", "package": value})
    msg = str(ei.value)
    assert msg.startswith("target.package 형식 오류: ") and repr(value) in msg and "→" in msg and "허용" in msg
    assert not POLITE.search(msg) and "!" not in msg.replace(repr(value), "")


@pytest.mark.parametrize("value", IOS_OK)
def test_ios_bundle_id_accepts_bundle_identifier_form(value):
    assert IOS_BUNDLE_RX.match(value) or ANDROID_PACKAGE_RX.match(value)      # 번들 ID 형식 또는 Android 패키지명 형식
    assert Target.from_dict({"platform": "ios", "package": value}).package == value
    assert validate_package(value, "ios") == value


@pytest.mark.parametrize("value", IOS_BAD)
def test_ios_bundle_id_rejects_metacharacters_and_whitespace(value):
    with pytest.raises(ValueError) as ei:
        Target.from_dict({"platform": "ios", "package": value})
    assert str(ei.value).startswith("target.package 형식 오류: ") and repr(value) in str(ei.value) and "번들 ID" in str(ei.value)


def test_ios_only_bundle_forms_are_rejected_on_android():
    for value in ("com.example.my-app", "MyApp", "1234.app"):
        with pytest.raises(ValueError):
            Target.from_dict({"platform": "android", "package": value})
        assert Target.from_dict({"platform": "ios", "package": value}).package == value


def test_empty_or_blank_package_stays_allowed():
    assert Target.from_dict({"platform": "android"}).package == ""
    assert Target.from_dict({"platform": "ios", "package": None}).package == ""
    assert Target.from_dict({"platform": "android", "package": "   "}).package == ""
    assert Target.from_dict({"platform": "android", "package": " com.x "}).package == "com.x"       # 양끝 공백은 정규화
    assert validate_package("", "android") == "" and validate_package("", "ios") == ""
    assert demo_project("android").target.package == "com.example.demoapp"
    assert Target.from_dict(demo_project("ios").target.to_dict()).package == "com.example.demoapp"


def test_load_project_surfaces_package_error_through_cli_value_error_path(tmp_path, capsys, monkeypatch):
    proj = write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android", "package": "com.x; id"}})
    with pytest.raises(ValueError) as ei:
        load_project(proj)
    assert str(ei.value).startswith("target.package 형식 오류: 'com.x; id' → ")
    # CLI 는 설정 로드의 ValueError 를 "프로젝트 설정 파일 해석 실패" 로 감싸 종료 코드 1 로 끝낸다 (cli._load_cfg)
    from xraygun.cli import main
    monkeypatch.setenv("COLUMNS", "400")
    assert main(["items", "-p", str(proj)]) == 1
    err = capsys.readouterr().err
    assert "프로젝트 설정 파일 해석 실패" in err and "target.package 형식 오류" in err and "'com.x; id'" in err
    assert not POLITE.search(err)
    ok = write_yaml(tmp_path / "ok.yaml", {"target": {"platform": "ios", "package": "com.example.my-app"}})
    assert load_project(ok).target.package == "com.example.my-app"


# ---------------------------------------------------------------------------- 강화 3차: engine 매핑 (max_parallel / device_poll / watch_inputs)

from xraygun.config import EngineConfig, ProjectConfig


def test_engine_mapping_defaults_and_explicit_values(tmp_path):
    cfg = load_project(write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android", "package": "com.x"}}))
    assert isinstance(cfg.engine, EngineConfig)
    assert cfg.engine.to_dict() == {"max_parallel": 4, "device_poll": 5, "watch_inputs": True}
    assert cfg.to_dict()["engine"] == {"max_parallel": 4, "device_poll": 5, "watch_inputs": True}
    assert ProjectConfig().engine.to_dict() == EngineConfig().to_dict()
    explicit = load_project(write_yaml(tmp_path / "explicit.yaml", {
        "target": {"platform": "android"}, "engine": {"max_parallel": 2, "device_poll": 0, "watch_inputs": False}}))
    assert explicit.engine.to_dict() == {"max_parallel": 2, "device_poll": 0, "watch_inputs": False}
    partial = load_project(write_yaml(tmp_path / "partial.yaml", {"target": {"platform": "ios"}, "engine": {"device_poll": 30}}))
    assert partial.engine.to_dict() == {"max_parallel": 4, "device_poll": 30, "watch_inputs": True}
    assert load_project(write_yaml(tmp_path / "null.yaml", {"target": {"platform": "ios"}, "engine": None})).engine.max_parallel == 4
    engine = Engine(load_checklist(str(ROOT / "tests" / "fixtures" / "cli_checklist.yaml")), explicit.target, run_on_start=False,
                    **explicit.engine.to_dict())
    assert (engine.max_parallel, engine.device_poll, engine.watch_inputs) == (2, 0, False)


@pytest.mark.parametrize("engine_block, expected", [
    ({"max_parallel": 0}, "engine.max_parallel 은 1 이상 64 이하의 정수"),
    ({"max_parallel": 65}, "engine.max_parallel 은 1 이상 64 이하의 정수"),
    ({"max_parallel": "4"}, "engine.max_parallel 은 1 이상 64 이하의 정수"),
    ({"max_parallel": True}, "engine.max_parallel 은 1 이상 64 이하의 정수"),
    ({"device_poll": -1}, "engine.device_poll 은 0 이상 86400 이하의 정수"),
    ({"device_poll": 2.5}, "engine.device_poll 은 0 이상 86400 이하의 정수"),
    ({"watch_inputs": "yes"}, "engine.watch_inputs 는 true 또는 false"),
    ({"poll": 5}, "engine 에 알 수 없는 키: poll"),
    ("fast", "engine 은 max_parallel/device_poll/watch_inputs 매핑이어야 함"),
])
def test_engine_mapping_validation_errors_are_noun_form(tmp_path, engine_block, expected):
    proj = write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android"}, "engine": engine_block})
    with pytest.raises(ValueError) as ei:
        load_project(proj)
    msg = str(ei.value)
    assert expected in msg and not POLITE.search(msg) and "!" not in msg


def test_init_template_documents_engine_block():
    text = render_project_template("테스트")
    data = yaml.safe_load(text)
    assert data["engine"] == {"max_parallel": 4, "device_poll": 5, "watch_inputs": True}
    block = text[text.index("engine:"):text.index("target:")]
    for key, hint in (("max_parallel", "동시"), ("device_poll", "기기 연결"), ("watch_inputs", "재실행")):
        line = next(l for l in block.splitlines() if l.strip().startswith(f"{key}:"))
        assert "#" in line and hint in line.split("#", 1)[1], line
    assert "0 이면" in block and not POLITE.search(block) and "!" not in block
    assert load_project.__module__ == "xraygun.config"


# ---------------------------------------------------------------------------- P12 G0: hooks / traffic 매핑, 경로 해석, 시작 경고, 템플릿

import os

from xraygun.config import (HooksConfig, TrafficConfig, _float_option, _resolve_service_paths, demo_work_dir, looks_like_certificate,
                           INGEST_TOKEN_ENV)

CERTS = ROOT / "tests" / "fixtures" / "certs"
HOOKS_KEYS = ["enabled", "scripts_dir", "mode", "autostart", "autobind", "builtin", "disabled", "bridges", "bridges_dir", "runtime",
              "remote", "remote_token", "device_timeout", "attach_timeout", "script_timeout", "resume_grace", "reconnect",
              "reconnect_delay", "reconnect_max", "max_events", "max_file_bytes", "version_policy", "params", "spawn_aux",
              "wait_for_app", "load_budget", "restore_hours", "keep_sessions"]
TRAFFIC_KEYS = ["enabled", "proxy_tool", "proxy_listen", "transport", "ca_file", "ingest_token", "allow_remote_ingest", "max_flows",
                "body_limit", "body_preview", "persist", "watch_dir", "import_dirs", "first_party_hosts", "ignore_hosts",
                "min_attribution", "mask_mode", "pii_markers", "tracker_list", "foreground_sampler", "auto_session", "import_max_mb",
                "bodies_max_mb", "scan_binary", "uid_lookup", "wireguard_apps", "wireguard_peer"]


def test_hooks_and_traffic_defaults_match_the_fixed_names_contract(tmp_path):
    h, t = HooksConfig(), TrafficConfig()
    assert list(h.to_dict()) == HOOKS_KEYS and list(t.to_dict()) == TRAFFIC_KEYS
    assert (h.enabled, h.scripts_dir, h.mode, h.autostart, h.autobind, h.builtin, h.bridges, h.runtime) == (False, "hooks", "attach", True, True, "auto", "lazy", "default")
    assert (h.version_policy, h.wait_for_app, h.load_budget, h.restore_hours, h.reconnect_max, h.max_events, h.keep_sessions) == ("warn", True, 120, 24, 10, 5000, 20)
    assert h.resume_grace == 7    # 실기기 회귀: 10초였을 때 Android 의 앱 시작 제한(10초)과 겹쳐 spawn 한 앱이 "start timeout" 으로 강제 종료됐다
    assert (t.enabled, t.proxy_tool, t.proxy_listen, t.transport, t.mask_mode, t.min_attribution) == (False, "mitmproxy", "127.0.0.1:8080", "usb", "off", 0.6)
    assert (t.foreground_sampler, t.auto_session, t.import_max_mb, t.bodies_max_mb, t.scan_binary, t.body_limit) == (False, True, 64, 1024, True, 262144)
    assert (t.uid_lookup, t.wireguard_apps, t.wireguard_peer) == (True, [], "10.0.0.1")
    assert (t.listen_host, t.listen_port, t.listen_is_loopback) == ("127.0.0.1", 8080, True)
    assert ProjectConfig().hooks.to_dict() == h.to_dict() and ProjectConfig().traffic.to_dict() == t.to_dict() and ProjectConfig().warnings == []
    cfg = load_project(write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android", "package": "com.x"}}))
    assert cfg.hooks.enabled is False and cfg.traffic.enabled is False and cfg.warnings == []
    assert cfg.hooks.scripts_dir == str(tmp_path / "hooks")                 # 기본 hooks 도 프로젝트 기준 절대 경로
    assert cfg.to_dict()["hooks"]["enabled"] is False and cfg.to_dict()["traffic"]["enabled"] is False and cfg.to_dict()["warnings"] == []
    none = load_project(write_yaml(tmp_path / "null.yaml", {"target": {"platform": "ios"}, "hooks": None, "traffic": None}))
    assert none.hooks.to_dict() == dict(h.to_dict(), scripts_dir=str(tmp_path / "hooks")) and none.traffic.to_dict() == t.to_dict()


@pytest.mark.parametrize("block, expected", [
    ("fast", "hooks 는 매핑이어야 함 (허용 키: enabled, scripts_dir"),
    ({"zzz": 1}, "hooks 에 알 수 없는 키: zzz (허용: enabled"),
    ({"enabled": "yes"}, "hooks.enabled 는 true 또는 false (현재 값: 'yes')"),
    ({"autostart": 1}, "hooks.autostart 는 true 또는 false"),
    ({"autobind": "no"}, "hooks.autobind 는 true 또는 false"),
    ({"reconnect": "x"}, "hooks.reconnect 는 true 또는 false"),
    ({"wait_for_app": 0}, "hooks.wait_for_app 는 true 또는 false"),
    ({"mode": "inject"}, "hooks.mode 는 attach 또는 spawn (현재 값: 'inject')"),
    ({"builtin": 3}, "hooks.builtin 은 auto, all, none 또는 내장 스크립트 이름 목록"),
    ({"builtin": ["ok", 3]}, "hooks.builtin 은 auto, all, none 또는 내장 스크립트 이름 목록"),
    ({"disabled": {"a": 1}}, "hooks.disabled 는 문자열 목록이어야 함"),
    ({"bridges": "eager"}, "hooks.bridges 는 lazy, prepend 또는 none (현재 값: 'eager')"),
    ({"runtime": "jsc"}, "hooks.runtime 는 default, qjs 또는 v8"),
    ({"remote": "host"}, "hooks.remote 는 host:port 형식 (현재 값: 'host')"),
    ({"remote": "host:70000"}, "hooks.remote 는 host:port 형식"),
    ({"remote": "::1:27042"}, "hooks.remote 는 host:port 형식"),
    ({"remote": 27042}, "hooks.remote 는 host:port 형식 (현재 값: 27042)"),
    ({"remote_token": ["t"]}, "hooks.remote_token 는 문자열"),
    ({"device_timeout": 0}, "hooks.device_timeout 은 1 이상 120 이하의 정수"),
    ({"attach_timeout": 4}, "hooks.attach_timeout 은 5 이상 300 이하의 정수"),
    ({"script_timeout": 301}, "hooks.script_timeout 은 5 이상 300 이하의 정수"),
    ({"resume_grace": 61}, "hooks.resume_grace 은 0 이상 60 이하의 정수"),
    ({"reconnect_delay": 0}, "hooks.reconnect_delay 은 1 이상 300 이하의 정수"),
    ({"reconnect_max": 101}, "hooks.reconnect_max 은 0 이상 100 이하의 정수"),
    ({"max_events": 99}, "hooks.max_events 은 100 이상 100000 이하의 정수"),
    ({"max_file_bytes": 1000}, "hooks.max_file_bytes 은 1024 이상 104857600 이하의 정수"),
    ({"load_budget": 29}, "hooks.load_budget 은 30 이상 900 이하의 정수"),
    ({"restore_hours": 721}, "hooks.restore_hours 은 0 이상 720 이하의 정수"),
    ({"keep_sessions": 0}, "hooks.keep_sessions 은 1 이상 1000 이하의 정수"),
    ({"keep_sessions": 1001}, "hooks.keep_sessions 은 1 이상 1000 이하의 정수 (현재 값: 1001)"),
    ({"device_timeout": True}, "hooks.device_timeout 은 1 이상 120 이하의 정수 (현재 값: True)"),
    ({"version_policy": "exact"}, "hooks.version_policy 는 strict, warn 또는 ignore (현재 값: 'exact')"),
    ({"params": []}, "hooks.params 는 {스크립트 이름: {파라미터: 값}} 매핑"),
    ({"params": {"s": 1}}, "hooks.params 는 {스크립트 이름: {파라미터: 값}} 매핑"),
    ({"spawn_aux": {"flags": 1}}, "hooks.spawn_aux 허용 키: activity, receiver, action, uid"),
    ({"spawn_aux": "x"}, "hooks.spawn_aux 허용 키: activity, receiver, action, uid"),
])
def test_hooks_mapping_validation_errors_are_noun_form(tmp_path, block, expected):
    proj = write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android"}, "hooks": block})
    with pytest.raises(ValueError) as ei:
        load_project(proj)
    msg = str(ei.value)
    assert expected in msg and not POLITE.search(msg) and "!" not in msg, msg


@pytest.mark.parametrize("block, expected", [
    ("fast", "traffic 은 매핑이어야 함 (허용 키: enabled, proxy_tool"),
    ({"zzz": 1}, "traffic 에 알 수 없는 키: zzz (허용: enabled"),
    ({"enabled": "yes"}, "traffic.enabled 는 true 또는 false (현재 값: 'yes')"),
    ({"persist": 1}, "traffic.persist 는 true 또는 false"),
    ({"foreground_sampler": "x"}, "traffic.foreground_sampler 는 true 또는 false"),
    ({"auto_session": "x"}, "traffic.auto_session 는 true 또는 false"),
    ({"scan_binary": "x"}, "traffic.scan_binary 는 true 또는 false"),
    ({"uid_lookup": "on"}, "traffic.uid_lookup 는 true 또는 false (현재 값: 'on')"),
    ({"wireguard_apps": {"a": 1}}, "traffic.wireguard_apps 는 패키지 이름 목록"),
    ({"wireguard_apps": [3]}, "traffic.wireguard_apps 는 패키지 이름 목록"),
    ({"wireguard_apps": ["demoapp"]}, "traffic.wireguard_apps 원소는 패키지 이름 형식 (예: com.example.app, 현재 값: 'demoapp')"),
    ({"wireguard_apps": ["com.example/app"]}, "traffic.wireguard_apps 원소는 패키지 이름 형식"),
    ({"wireguard_apps": [f"com.example.a{i}" for i in range(65)]}, "traffic.wireguard_apps 는 64개 이하 (현재 65개)"),
    ({"wireguard_peer": "10.0.0"}, "traffic.wireguard_peer 는 IP 주소 (예: 10.0.0.1, 현재 값: '10.0.0')"),
    ({"wireguard_peer": "[fd00::1]"}, "traffic.wireguard_peer 는 IP 주소"),
    ({"wireguard_peer": 10}, "traffic.wireguard_peer 는 IP 주소 (예: 10.0.0.1, 현재 값: 10)"),
    # 기기 터널 주소가 될 수 없는 주소 (루프백이면 호스트 도구·adb reverse 의 루프백 플로우까지 터널 플로우로 귀속)
    ({"wireguard_peer": "127.0.0.1"}, ("traffic.wireguard_peer 는 기기 WireGuard 터널 주소(유니캐스트 IP, 예: 10.0.0.1) → 루프백·미지정·"
                                       "멀티캐스트·브로드캐스트 주소 불가 (현재 값: '127.0.0.1')")),
    ({"wireguard_peer": "::1"}, "→ 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가 (현재 값: '::1')"),
    ({"wireguard_peer": "::ffff:127.0.0.1"}, "→ 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가"),
    ({"wireguard_peer": "0.0.0.0"}, "→ 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가 (현재 값: '0.0.0.0')"),
    ({"wireguard_peer": "::"}, "→ 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가"),
    ({"wireguard_peer": "224.0.0.1"}, "→ 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가 (현재 값: '224.0.0.1')"),
    ({"wireguard_peer": "ff02::1"}, "→ 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가"),
    ({"wireguard_peer": "255.255.255.255"}, "→ 루프백·미지정·멀티캐스트·브로드캐스트 주소 불가"),
    ({"proxy_tool": "zap"}, "traffic.proxy_tool 는 mitmproxy, burp 또는 caido (현재 값: 'zap')"),
    ({"proxy_listen": "8080"}, "traffic.proxy_listen 는 host:port 형식 (현재 값: '8080')"),
    ({"proxy_listen": 8080}, "traffic.proxy_listen 는 host:port 형식 (현재 값: 8080)"),
    ({"proxy_listen": "host:0"}, "traffic.proxy_listen 는 host:port 형식"),
    ({"transport": "bluetooth"}, "traffic.transport 는 usb, wifi, wireguard 또는 manual (현재 값: 'bluetooth')"),
    ({"ingest_token": "short"}, "traffic.ingest_token 은 16자 이상 문자열 (현재 길이: 5)"),
    ({"ingest_token": ["x"]}, "traffic.ingest_token 은 16자 이상 문자열"),
    ({"allow_remote_ingest": True}, "traffic.allow_remote_ingest 는 ingest_token 설정 시에만 true 가능"),
    ({"max_flows": 99}, "traffic.max_flows 은 100 이상 200000 이하의 정수"),
    ({"body_limit": -1}, "traffic.body_limit 은 0 이상 4194304 이하의 정수"),
    ({"body_preview": 65537}, "traffic.body_preview 은 0 이상 65536 이하의 정수"),
    ({"import_max_mb": 7}, "traffic.import_max_mb 은 8 이상 2048 이하의 정수"),
    ({"bodies_max_mb": 63}, "traffic.bodies_max_mb 은 64 이상 65536 이하의 정수"),
    ({"import_dirs": {"a": 1}}, "traffic.import_dirs 는 문자열 목록이어야 함"),
    ({"first_party_hosts": {"h": 1}}, "traffic.first_party_hosts 는 호스트 목록이어야 함"),
    ({"ignore_hosts": {"h": 1}}, "traffic.ignore_hosts 는 호스트 목록이어야 함"),
    ({"min_attribution": 1.5}, "traffic.min_attribution 은 0.0 이상 1.0 이하의 실수 (현재 값: 1.5)"),
    ({"min_attribution": "0.5"}, "traffic.min_attribution 은 0.0 이상 1.0 이하의 실수 (현재 값: '0.5')"),
    ({"min_attribution": True}, "traffic.min_attribution 은 0.0 이상 1.0 이하의 실수 (현재 값: True)"),
    ({"mask_mode": "none"}, "traffic.mask_mode 는 off, partial 또는 full (현재 값: 'none')"),
    ({"mask_mode": True}, "traffic.mask_mode 는 off, partial 또는 full (현재 값: True)"),
    ({"pii_markers": ["abc"]}, "traffic.pii_markers 원소는 4자 이상"),
    ({"pii_markers": {"m": 1}}, "traffic.pii_markers 는 문자열 목록이어야 함"),
    ({"ca_file": ["x"]}, "traffic.ca_file 는 문자열"),
    ({"ca_file": "missing.pem"}, "traffic.ca_file 없음: "),
    ({"tracker_list": "no_such.json"}, "traffic.tracker_list 파일 없음: "),
])
def test_traffic_mapping_validation_errors_are_noun_form(tmp_path, block, expected):
    proj = write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android"}, "traffic": block})
    with pytest.raises(ValueError) as ei:
        load_project(proj)
    msg = str(ei.value)
    assert expected in msg and not POLITE.search(msg) and "!" not in msg, msg


@pytest.mark.parametrize("line,expected", [("", "off"), ("  mask_mode: off\n", "off"), ('  mask_mode: "off"\n', "off"), ("  mask_mode: Partial\n", "partial"),
                                           ("  mask_mode: full\n", "full")])
def test_mask_mode_defaults_to_off_and_accepts_the_unquoted_yaml_word(tmp_path, line, expected):
    """YAML 1.1 은 따옴표 없는 off 를 false 로 읽는다: 설정 파일에 off 를 그대로 적어도 원문 저장으로 해석한다."""
    proj = tmp_path / "xraygun.yaml"
    proj.write_text("target:\n  platform: android\ntraffic:\n  enabled: false\n" + line, encoding="utf-8")
    cfg = load_project(proj)
    assert cfg.traffic.mask_mode == expected and cfg.traffic.to_dict()["mask_mode"] == expected and cfg.warnings == []


def test_float_option_accepts_numbers_and_rejects_bool_and_range():
    assert _float_option("traffic.min_attribution", 0, 0.0, 1.0) == 0.0 and _float_option("k", 1, 0.0, 1.0) == 1.0
    assert _float_option("k", 0.25, 0.0, 1.0) == 0.25 and isinstance(_float_option("k", 1, 0.0, 1.0), float)
    for bad in (True, False, "0.5", None, -0.1, 1.01, [0.5]):
        with pytest.raises(ValueError) as ei:
            _float_option("traffic.min_attribution", bad, 0.0, 1.0)
        assert str(ei.value) == f"traffic.min_attribution 은 0.0 이상 1.0 이하의 실수 (현재 값: {bad!r})"
        assert not POLITE.search(str(ei.value))


def test_hooks_values_are_normalized_and_kept(tmp_path):
    cfg = load_project(write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android"}, "hooks": {
        "enabled": True, "mode": "SPAWN", "builtin": "ALL", "disabled": "logging_android", "bridges": "prepend", "runtime": "v8",
        "remote": "[::1]:27042", "remote_token": "secret-token-value", "params": {"crypto_params_android": {"keys": ["a"]}, "x": None},
        "spawn_aux": {"activity": ".Main", "uid": None}, "version_policy": "strict", "wait_for_app": False, "reconnect_max": 0}}))
    h = cfg.hooks
    assert (h.mode, h.builtin, h.disabled, h.bridges, h.runtime, h.remote, h.remote_token) == ("spawn", "all", ["logging_android"], "prepend", "v8", "[::1]:27042", "secret-token-value")
    assert h.params == {"crypto_params_android": {"keys": ["a"]}, "x": {}} and h.spawn_aux == {"activity": ".Main"}
    assert (h.version_policy, h.wait_for_app, h.reconnect_max) == ("strict", False, 0)
    dumped = h.to_dict()
    assert dumped["remote_token"] == "설정됨 (18자)" and "secret" not in str(dumped)
    assert HooksConfig.from_dict({"remote": "frida.lab.local:27042"}).remote == "frida.lab.local:27042"
    assert HooksConfig.from_dict({"remote": "10.0.0.5:27042", "remote_token": None}).remote_token is None
    assert HooksConfig(remote_token=None).to_dict()["remote_token"] is None
    assert cfg.warnings == [f"후킹 스크립트 디렉터리 없음: {tmp_path / 'hooks'} → xraygun hooks init 으로 생성"]


def test_hooks_keep_sessions_is_a_config_key_the_service_reads(tmp_path):
    """GAP RT-11/R2-06: 세션 보존 개수 hooks.keep_sessions (기본 20 = HOOK_SESSIONS_KEEP, 1 이상 1000 이하 = KEEP_SESSIONS_RANGE) 는
    xraygun.yaml 에서 설정되고 to_dict 에 실리며 HookService._keep_sessions 가 그 값을 그대로 읽는다 (D3 핵심 후속)."""
    from xraygun.hooks.protocol import HOOK_SESSIONS_KEEP
    from xraygun.hooks.service import KEEP_SESSIONS_RANGE, HookService
    assert HooksConfig().keep_sessions == HOOK_SESSIONS_KEEP == 20 and KEEP_SESSIONS_RANGE == (1, 1000)
    cfg = load_project(write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android", "package": "com.example.app"},
                                                            "hooks": {"enabled": True, "keep_sessions": 50}}))
    assert cfg.hooks.keep_sessions == 50 and cfg.hooks.to_dict()["keep_sessions"] == 50
    assert HookService(cfg.target, cfg.hooks, driver=None, evidence_dir=None)._keep_sessions() == 50
    assert HooksConfig.from_dict({"keep_sessions": 1}).keep_sessions == 1 and HooksConfig.from_dict({"keep_sessions": 1000}).keep_sessions == 1000
    assert HooksConfig.from_dict({"keep_sessions": None}).keep_sessions == 20 and HooksConfig.from_dict({}).keep_sessions == 20
    for bad in (0, 1001, "50", True, 5.0):
        with pytest.raises(ValueError, match="hooks.keep_sessions 은 1 이상 1000 이하의 정수"):
            HooksConfig.from_dict({"keep_sessions": bad})
    assert "keep_sessions" in render_project_template("t")


def test_hooks_builtin_list_is_checked_against_the_catalogue_when_present(monkeypatch):
    import xraygun.config as config_mod
    monkeypatch.setattr(config_mod, "_builtin_script_names", lambda: None)
    assert HooksConfig.from_dict({"builtin": ["anything_android"]}).builtin == ["anything_android"]   # 목록 없으면 검증 생략
    monkeypatch.setattr(config_mod, "_builtin_script_names", lambda: {"crypto_params_android", "logging_ios"})
    assert HooksConfig.from_dict({"builtin": ["crypto_params_android"]}).builtin == ["crypto_params_android"]
    with pytest.raises(ValueError) as ei:
        HooksConfig.from_dict({"builtin": ["crypto_params_android", "nope_android"]})
    assert str(ei.value) == "hooks.builtin 에 알 수 없는 내장 스크립트: nope_android → xraygun hooks list --builtin"
    assert config_mod._builtin_script_names() is None or isinstance(config_mod._builtin_script_names(), set)


def test_extra_paths_are_resolved_relative_to_the_project_file(tmp_path, monkeypatch):
    project = tmp_path / "work" / "xraygun.yaml"
    project.parent.mkdir()
    project.write_text("target:\n  platform: ios\n  package: com.example.app\n  extra:\n    entitlements: app/ent.plist\n    res_dir: res\n    sca_files: [Podfile.lock]\n",
                       encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    extra = load_project(str(project)).target.extra
    base = project.parent.resolve()
    assert [Path(extra["entitlements"]), Path(extra["res_dir"]), Path(extra["sca_files"][0])] == [base / "app" / "ent.plist", base / "res", base / "Podfile.lock"]


def test_a_jadx_sources_folder_is_read_together_with_its_resources(tmp_path):
    project = tmp_path / "xraygun.yaml"
    project.write_text("target:\n  platform: android\n  package: com.example.app\n  source_dir: jadx/sources\n", encoding="utf-8")
    (tmp_path / "jadx" / "sources").mkdir(parents=True)
    assert Path(load_project(str(project)).target.source_dir) == (tmp_path / "jadx" / "sources").resolve()
    (tmp_path / "jadx" / "resources").mkdir()
    (tmp_path / "jadx" / "resources" / "AndroidManifest.xml").write_text("<manifest/>", encoding="utf-8")
    assert Path(load_project(str(project)).target.source_dir) == (tmp_path / "jadx").resolve()


def test_service_paths_are_resolved_relative_to_the_project_file(tmp_path):
    proj_dir = tmp_path / "proj"
    (proj_dir / "scripts").mkdir(parents=True)
    bridges = proj_dir / "bridges"
    bridges.mkdir()
    for name in ("java.js", "objc.js", "swift.js"):
        (bridges / name).write_text("// bundle", encoding="utf-8")
    (proj_dir / "exports").mkdir()
    (proj_dir / "trackers.json").write_text("{}", encoding="utf-8")
    ca = proj_dir / "ca.pem"
    ca.write_bytes((CERTS / "selfsigned_ca.pem").read_bytes())
    cfg = load_project(write_yaml(proj_dir / "xraygun.yaml", {
        "target": {"platform": "android"},
        "hooks": {"enabled": True, "scripts_dir": "scripts", "bridges_dir": "bridges"},
        "traffic": {"enabled": True, "ca_file": "ca.pem", "watch_dir": "exports", "import_dirs": ["exports", "/abs/dir"],
                    "tracker_list": "trackers.json", "first_party_hosts": "api.example.com", "ignore_hosts": ["*.gstatic.com"]}}))
    assert cfg.hooks.scripts_dir == str(proj_dir / "scripts") and cfg.hooks.bridges_dir == str(bridges)
    assert cfg.traffic.ca_file == str(ca) and cfg.traffic.watch_dir == str(proj_dir / "exports")
    assert cfg.traffic.import_dirs == [str(proj_dir / "exports"), str(Path("/abs/dir"))] and cfg.traffic.tracker_list == str(proj_dir / "trackers.json")
    assert cfg.traffic.first_party_hosts == ["api.example.com"] and cfg.traffic.ignore_hosts == ["*.gstatic.com"]
    assert cfg.warnings == []
    der = load_project(write_yaml(proj_dir / "der.yaml", {"target": {"platform": "ios"}, "traffic": {"ca_file": str(CERTS / "mitmproxy_ca.cer")}}))
    assert der.traffic.ca_file == str(CERTS / "mitmproxy_ca.cer")
    for name in ("objc.js",):
        (bridges / name).unlink()
    with pytest.raises(ValueError) as ei:
        load_project(write_yaml(proj_dir / "b.yaml", {"target": {"platform": "android"}, "hooks": {"bridges_dir": "bridges"}}))
    assert str(ei.value) == f"hooks.bridges_dir 에 java.js/objc.js/swift.js 없음: {bridges}"
    (proj_dir / "garbage.pem").write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", encoding="utf-8")
    with pytest.raises(ValueError) as ei:
        load_project(write_yaml(proj_dir / "c.yaml", {"target": {"platform": "android"}, "traffic": {"ca_file": "garbage.pem"}}))
    assert str(ei.value) == f"traffic.ca_file 인증서 해석 실패: {proj_dir / 'garbage.pem'}"
    assert not POLITE.search(str(ei.value))


def test_looks_like_certificate_accepts_pem_and_der_fixtures():
    for name in ("selfsigned_ca.pem", "selfsigned_ca.der", "mitmproxy_ca.pem", "mitmproxy_ca.cer"):
        assert looks_like_certificate((CERTS / name).read_bytes()), name
    assert looks_like_certificate((CERTS / "selfsigned_ca.der").read_bytes() + b"\n")        # 끝 개행 허용
    assert not looks_like_certificate(b"") and not looks_like_certificate(b"hello world") and not looks_like_certificate(b"\x30\x03\x02\x01\x01")
    assert not looks_like_certificate(b"-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n")


def test_ingest_token_env_overrides_file_value_and_is_redacted(tmp_path, monkeypatch):
    proj = write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "android"},
                                                 "traffic": {"ingest_token": "file-token-0123456789", "pii_markers": ["alice@demo.test", "01012345678"]}})
    monkeypatch.delenv(INGEST_TOKEN_ENV, raising=False)
    cfg = load_project(proj)
    assert cfg.traffic.ingest_token == "file-token-0123456789"
    monkeypatch.setenv(INGEST_TOKEN_ENV, "env-token-abcdefghijklmnop")
    cfg = load_project(proj)
    assert cfg.traffic.ingest_token == "env-token-abcdefghijklmnop"
    dumped = cfg.to_dict()["traffic"]
    assert dumped["ingest_token"] == "설정됨 (26자)" and dumped["pii_markers"] == ["<marker:1>", "<marker:2>"]
    assert "env-token" not in str(cfg.to_dict()) and "alice" not in str(cfg.to_dict()) and "0101234" not in str(cfg.to_dict())
    env_only = load_project(write_yaml(tmp_path / "noblock.yaml", {"target": {"platform": "ios"}}))
    assert env_only.traffic.ingest_token == "env-token-abcdefghijklmnop"       # traffic 블록이 없어도 환경 변수 적용
    remote_ok = load_project(write_yaml(tmp_path / "remote.yaml", {"target": {"platform": "ios"}, "traffic": {"allow_remote_ingest": True}}))
    assert remote_ok.traffic.allow_remote_ingest is True                        # 환경 변수 토큰으로 조건 충족
    monkeypatch.setenv(INGEST_TOKEN_ENV, "short")
    with pytest.raises(ValueError) as ei:
        load_project(proj)
    assert "traffic.ingest_token 은 16자 이상 문자열 (현재 길이: 5)" in str(ei.value)
    monkeypatch.setenv(INGEST_TOKEN_ENV, "   ")
    assert load_project(proj).traffic.ingest_token == "file-token-0123456789"      # 공백만인 환경 변수는 무시


def test_startup_warnings_are_collected_only_for_enabled_services(tmp_path):
    base = {"target": {"platform": "android"}}
    off = load_project(write_yaml(tmp_path / "off.yaml", dict(base, hooks={"enabled": False}, traffic={"enabled": False, "watch_dir": "nope", "transport": "wifi"})))
    assert off.warnings == []
    on = load_project(write_yaml(tmp_path / "on.yaml", dict(base, hooks={"enabled": True}, traffic={"enabled": True, "watch_dir": "nope", "transport": "wifi"})))
    assert on.warnings == [
        f"후킹 스크립트 디렉터리 없음: {tmp_path / 'hooks'} → xraygun hooks init 으로 생성",
        f"트래픽 감시 디렉터리 없음: {tmp_path / 'nope'} → traffic.watch_dir 경로 확인 또는 디렉터리 생성",
        "transport: wifi 에서 proxy_listen 이 루프백 → 기기 도달 불가, proxy_listen 을 호스트 LAN 주소로 지정",
    ]
    assert all(not POLITE.search(w) and "!" not in w for w in on.warnings)
    wg = TrafficConfig.from_dict({"transport": "wireguard", "proxy_listen": "localhost:8080"})
    assert wg.startup_warnings() == ["transport: wireguard 에서 proxy_listen 이 루프백 → 기기 도달 불가, proxy_listen 을 호스트 LAN 주소로 지정"]
    assert TrafficConfig.from_dict({"transport": "wifi", "proxy_listen": "192.168.0.10:8080"}).startup_warnings() == []
    assert TrafficConfig.from_dict({"transport": "usb"}).startup_warnings() == []
    (tmp_path / "hooks").mkdir()
    fixed = load_project(write_yaml(tmp_path / "on.yaml", dict(base, hooks={"enabled": True})))
    assert fixed.warnings == [] and _resolve_service_paths(fixed) == []


def test_init_template_documents_hooks_and_traffic_blocks_and_round_trips(tmp_path, monkeypatch):
    text = render_project_template("테스트")
    data = yaml.safe_load(text)
    assert data["hooks"]["enabled"] is False and data["traffic"]["enabled"] is False
    assert list(data["hooks"]) == ["enabled", "scripts_dir", "mode", "autostart", "autobind", "builtin", "bridges", "runtime", "remote",
                                   "version_policy", "keep_sessions", "params"]
    assert list(data["traffic"]) == ["enabled", "proxy_tool", "proxy_listen", "transport", "wireguard_apps", "ca_file", "ingest_token",
                                     "watch_dir", "auto_session", "first_party_hosts", "pii_markers", "mask_mode"]
    assert data["traffic"]["wireguard_apps"] == []
    assert data["hooks"]["params"] == {} and data["hooks"]["remote"] is None and data["traffic"]["ca_file"] is None
    assert data["traffic"]["first_party_hosts"] == [] and data["traffic"]["pii_markers"] == []
    block = text[text.index("hooks:"):text.index("target:")]
    assert text.index("engine:") < text.index("hooks:") < text.index("traffic:") < text.index("target:")
    assert not POLITE.search(block) and "!" not in block and "~" not in block and "→" in block
    for key, hint in (("enabled", "frida-server"), ("scripts_dir", "autorun"), ("mode", "spawn"), ("builtin", "hooks list --builtin"),
                      ("keep_sessions", "(1–1000)"), ("ingest_token", "XRAYGUN_INGEST_TOKEN"), ("transport", "adb reverse"),
                      ("pii_markers", "마커 이름"), ("mask_mode", "원문 저장")):
        line = next(l for l in block.splitlines() if l.strip().startswith(f"{key}:"))
        assert "#" in line and hint in line.split("#", 1)[1], line
    assert HooksConfig.from_dict(data["hooks"]).to_dict() == HooksConfig().to_dict()      # 템플릿 값 = 기본값
    assert TrafficConfig.from_dict(data["traffic"]).to_dict() == TrafficConfig().to_dict()
    from xraygun.cli import main
    monkeypatch.delenv(INGEST_TOKEN_ENV, raising=False)
    out = tmp_path / "xraygun.yaml"
    assert main(["init", "-o", str(out), "--name", "init 검증"]) == 0
    cfg = load_project(out)
    assert cfg.hooks.enabled is False and cfg.traffic.enabled is False and cfg.warnings == []
    assert cfg.hooks.scripts_dir == str(tmp_path / "hooks") and cfg.traffic.proxy_listen == "127.0.0.1:8080"


def test_demo_project_enables_hooks_and_traffic_simulations():
    for platform in ("android", "ios"):
        cfg = demo_project(platform)
        work = demo_work_dir(platform)
        assert cfg.hooks.enabled and cfg.hooks.autostart and cfg.hooks.mode == "attach" and cfg.hooks.builtin == "auto"
        assert cfg.hooks.scripts_dir == str(work / "hooks") and cfg.target.evidence_dir == str(work / "evidence")
        assert Path(cfg.hooks.scripts_dir).parent == Path(cfg.target.evidence_dir).parent        # 쓰기 가능한 임시 작업 디렉터리
        assert not str(cfg.hooks.scripts_dir).startswith(str(cfg.base_dir))                      # 패키지 데모 디렉터리에는 쓰지 않음
        assert cfg.traffic.enabled and cfg.traffic.first_party_hosts == ["*.demo.test"] and cfg.traffic.pii_markers == ["alice@demo.test"]
        assert cfg.traffic.to_dict()["pii_markers"] == ["<marker:1>"] and cfg.warnings == []
        assert load_project(None, demo=platform).hooks.scripts_dir == cfg.hooks.scripts_dir
    assert str(demo_work_dir("android")).endswith("xraygun-demo-android")


def test_target_extra_process_accepts_name_or_pid_only():
    assert Target.from_dict({"process": "BankApp"}).extra["process"] == "BankApp"
    assert Target.from_dict({"process": " com.example.app:remote "}).extra["process"] == "com.example.app:remote"
    assert Target.from_dict({"process": 4242}).extra["process"] == 4242
    assert Target.from_dict({"extra": {"process": 7}}).extra["process"] == 7
    # RT-01: YAML 에서 따옴표로 적은 pid("12345")는 정수 pid 로 (후킹 서비스 _identifier 와 같은 규칙), 숫자가 섞인 이름은 문자열 그대로
    assert Target.from_dict({"process": "12345"}).extra["process"] == 12345 and Target.from_dict({"extra": {"process": " 42 "}}).extra["process"] == 42
    assert Target.from_dict({"process": "app2"}).extra["process"] == "app2" and Target.from_dict({"process": "12345678901"}).extra["process"] == "12345678901"
    assert "process" not in Target.from_dict({"platform": "ios"}).extra
    for bad in (True, ["a"], {"n": 1}, "  "):
        with pytest.raises(ValueError) as ei:
            Target.from_dict({"process": bad})
        assert str(ei.value).startswith("target.extra.process 는 프로세스명 또는 pid 정수") and not POLITE.search(str(ei.value))


# ---------------------------------------------------------------------------- SEC-08: hooks.params 출력 가림, YAML 값의 JSON 정규화

import datetime as dt
import json

from xraygun.models import json_compatible

PARAM_SECRETS = ("tester01@example.com", "010-1234-5678", "qa.user@example.org", "supersecretvalue123", "hunter22",
                 "refresh-abcdef-0123", "0000-1111", "alice@demo.test", "rTk9Zq#Lm2Xw-v7P")


def _sec08_project(tmp_path: Path) -> Path:
    """README 가 안내하는 스크립트별 마커 덮어쓰기(hooks.params.<스크립트>.pii_markers)와 사용자 스크립트 자격증명 파라미터."""
    return write_yaml(tmp_path / "xraygun.yaml", {
        "target": {"platform": "android", "package": "com.example.app"},
        "hooks": {"remote_token": "rTk9Zq#Lm2Xw-v7P", "params": {
            "sdk_data_android": {"pii_markers": ["tester01@example.com", "010-1234-5678"], "rate": 10, "sdk_methods": ["a.B!c"]},
            "sdk_data_ios": {"pii_markers": {"1": "qa.user@example.org"}},
            "custom_probe": {"api_token": "supersecretvalue123", "password": "hunter22", "pin": 1234, "enabled": True,
                             "nested": [{"pii_markers": "alice@demo.test", "refresh_token": "refresh-abcdef-0123", "label": "keep"}],
                             "credentials": {"user": "qa", "otp": "0000-1111"}, "use_password_check": False}}},
        "traffic": {"pii_markers": ["alice@demo.test"]}})


def test_hooks_params_markers_and_secret_names_are_redacted_in_to_dict(tmp_path, monkeypatch):
    monkeypatch.delenv(INGEST_TOKEN_ENV, raising=False)
    cfg = load_project(_sec08_project(tmp_path))
    dumped = cfg.to_dict()["hooks"]
    assert dumped["params"] == {
        "sdk_data_android": {"pii_markers": ["<marker:1>", "<marker:2>"], "rate": 10, "sdk_methods": ["a.B!c"]},
        "sdk_data_ios": {"pii_markers": {"1": "<marker:1>"}},
        "custom_probe": {"api_token": "설정됨 (19자)", "password": "설정됨 (8자)", "pin": "설정됨 (4자)", "enabled": True,
                         "nested": [{"pii_markers": "<marker:1>", "refresh_token": "설정됨 (19자)", "label": "keep"}],
                         "credentials": {"user": "설정됨 (2자)", "otp": "설정됨 (9자)"}, "use_password_check": False}}
    assert dumped["remote_token"] == "설정됨 (16자)"
    text = json.dumps(cfg.to_dict(), ensure_ascii=False)
    assert not [s for s in PARAM_SECRETS if s in text]
    # 출력용 사본만 가린다: 후킹 서비스가 스크립트에 넘기는 실제 설정값은 그대로
    assert cfg.hooks.params["sdk_data_android"]["pii_markers"] == ["tester01@example.com", "010-1234-5678"]
    assert cfg.hooks.params["custom_probe"]["password"] == "hunter22" and cfg.hooks.params["custom_probe"]["pin"] == 1234
    assert cfg.hooks.params["custom_probe"]["nested"][0]["pii_markers"] == "alice@demo.test"


def test_doctor_json_prints_no_hooks_param_markers_or_secrets(tmp_path, capsys, monkeypatch):
    from xraygun import cli
    monkeypatch.delenv(INGEST_TOKEN_ENV, raising=False)
    monkeypatch.setattr(cli, "doctor_rows", lambda cfg: [])          # 도구·기기 탐색 없이 프로젝트 출력만 검사
    assert cli.main(["doctor", "-p", str(_sec08_project(tmp_path)), "--json"]) == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["rows"] == [] and data["project"]["hooks"]["params"]["sdk_data_android"]["pii_markers"] == ["<marker:1>", "<marker:2>"]
    assert data["project"]["hooks"]["params"]["custom_probe"]["password"] == "설정됨 (8자)"
    assert data["project"]["traffic"]["pii_markers"] == ["<marker:1>"]
    assert not [s for s in PARAM_SECRETS if s in out]


def test_param_redaction_keeps_shape_and_never_fails_on_constructed_configs():
    h = HooksConfig(params={"s": {"pii_markers": ("a1234", "b1234"), "Token": {"x", "y"}, "when": dt.date(2024, 1, 1),
                                  "raw": b"\x00", "tags": {"z", "y"}, "PII_Markers": None, "count": 3}})
    d = h.to_dict()["params"]["s"]
    assert d == {"pii_markers": ["<marker:1>", "<marker:2>"], "Token": ["설정됨 (1자)", "설정됨 (1자)"], "when": "2024-01-01",
                 "raw": "b'\\x00'", "tags": ["y", "z"], "PII_Markers": None, "count": 3}
    assert json.loads(json.dumps(h.to_dict()))["params"]["s"] == d                       # doctor --json 직렬화 가능
    assert h.params["s"]["pii_markers"] == ("a1234", "b1234") and h.params["s"]["Token"] == {"x", "y"}   # 원본 불변
    markers = lambda v: HooksConfig(params={"s": {"pii_markers": v}}).to_dict()["params"]["s"]["pii_markers"]
    assert markers({"email": "a@b.cd", "phone": "01012345678"}) == {"email": "<marker:1>", "phone": "<marker:2>"}
    assert markers({"3": "x@y.zz"}) == {"3": "<marker:3>"} and markers(1012345678) == "<marker:1>" and markers("x@y.zz") == "<marker:1>"
    assert markers("") == "" and markers([]) == [] and markers({}) == {} and markers(None) is None
    assert HooksConfig().to_dict()["params"] == {} and HooksConfig(params={"s": {}}).to_dict()["params"] == {"s": {}}


def test_builtin_script_parameters_stay_visible_except_pii_markers():
    """내장 스크립트 머리말 params 의 이름은 민감 이름 규칙에 걸리지 않아 doctor 출력에 그대로 보인다 (pii_markers 기본값은 빈 목록)."""
    params: dict[str, dict] = {}
    for path in sorted((ROOT / "xraygun" / "hooks" / "builtin").glob("*.js")):
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.match(r"//\s*@xraygun\s+params:\s*(\{.*\})\s*$", line.strip())
            if m:
                params[path.stem] = json.loads(m.group(1))
    assert len(params) >= 20 and [n for n, p in params.items() if "pii_markers" in p]
    assert all(p.get("pii_markers", []) == [] for p in params.values())
    assert HooksConfig(params=params).to_dict()["params"] == params


def test_yaml_dates_and_sets_in_hooks_params_and_target_extra_become_json_values(tmp_path):
    proj = tmp_path / "xraygun.yaml"
    proj.write_text(
        "target:\n"
        "  platform: android\n"
        "  build_date: 2024-01-01\n"
        "  extra:\n"
        "    seen_at: 2024-01-02 03:04:05\n"
        "hooks:\n"
        "  params:\n"
        "    custom_probe:\n"
        "      since: 2024-01-01\n"
        "      hosts: !!set {b.example: null, a.example: null}\n"
        "      password: 2024-05-06\n", encoding="utf-8")
    cfg = load_project(proj)
    assert cfg.hooks.params["custom_probe"] == {"since": "2024-01-01", "hosts": ["a.example", "b.example"], "password": "2024-05-06"}
    assert cfg.target.extra == {"build_date": "2024-01-01", "seen_at": "2024-01-02T03:04:05"}
    dumped = json.loads(json.dumps(cfg.to_dict(), ensure_ascii=False))         # doctor --json·WS 스냅샷 직렬화가 실패하지 않음
    assert dumped["hooks"]["params"]["custom_probe"] == {"since": "2024-01-01", "hosts": ["a.example", "b.example"], "password": "설정됨 (10자)"}
    assert dumped["target"]["extra"] == {"build_date": "2024-01-01", "seen_at": "2024-01-02T03:04:05"}
    bad = tmp_path / "bad.yaml"
    bad.write_text("target: {platform: android}\nhooks:\n  params:\n    custom_probe:\n      blob: !!binary aGVsbG8=\n", encoding="utf-8")
    with pytest.raises(ValueError) as ei:
        load_project(bad)
    assert str(ei.value) == "hooks.params.custom_probe.blob 는 JSON 값(문자열·숫자·true/false·null·목록·매핑)이어야 함 (현재 형식: bytes)"
    assert not POLITE.search(str(ei.value))
    with pytest.raises(ValueError) as ei:
        Target.from_dict({"platform": "ios", "blob": b"x"})
    assert str(ei.value) == "target.extra.blob 는 JSON 값(문자열·숫자·true/false·null·목록·매핑)이어야 함 (현재 형식: bytes)"


def test_json_compatible_normalizes_yaml_values_and_names_the_offending_key():
    value = {"a": (1, 2), 3: {dt.date(2024, 1, 1)}, "n": None, "f": 1.5, "b": True,
             "t": dt.datetime(2024, 1, 2, 3, 4, 5, tzinfo=dt.timezone(dt.timedelta(hours=9)))}
    assert json_compatible(value, "x") == {"a": [1, 2], "3": ["2024-01-01"], "n": None, "f": 1.5, "b": True,
                                           "t": "2024-01-02T03:04:05+09:00"}
    assert json_compatible({"b", 1, "a"}, "x") == [1, "a", "b"]
    assert json_compatible("text", "x") == "text" and json_compatible(None, "x") is None
    with pytest.raises(ValueError) as ei:
        json_compatible({"k": [object()]}, "hooks.params.s")
    assert str(ei.value) == "hooks.params.s.k[0] 는 JSON 값(문자열·숫자·true/false·null·목록·매핑)이어야 함 (현재 형식: object)"


def test_traffic_attribution_keys_normalise_and_warn_on_inapplicable_wireguard_declarations(tmp_path):
    """P13 F3: uid_lookup(bool), wireguard_apps(패키지 이름 목록, 중복 제거·문자열 하나도 목록), wireguard_peer(IP 리터럴 정규 표기).
    포함 앱 선언은 transport: wireguard + Android 대상 + 대상 앱 포함일 때만 의미가 있으므로 나머지 조합은 시작 경고(오류 아님)."""
    t = TrafficConfig.from_dict({"uid_lookup": False, "wireguard_apps": "com.example.app", "wireguard_peer": " fd00:0::1 "})
    assert (t.uid_lookup, t.wireguard_apps, t.wireguard_peer) == (False, ["com.example.app"], "fd00::1")
    for peer in ("10.0.0.1", "10.64.0.2", "100.64.0.1", "fd00::2", "::ffff:10.0.0.1"):                     # 유니캐스트 터널 주소는 허용
        assert TrafficConfig.from_dict({"wireguard_peer": peer}).wireguard_peer == peer
    assert TrafficConfig.from_dict({"wireguard_apps": ["com.example.app", "com.example.app", "kr.co.bank_app.m1"]}).wireguard_apps == [
        "com.example.app", "kr.co.bank_app.m1"]
    assert t.to_dict()["wireguard_apps"] == ["com.example.app"] and t.to_dict()["uid_lookup"] is False
    base = {"target": {"platform": "android", "package": "com.example.app"}}
    usb = load_project(write_yaml(tmp_path / "usb.yaml", dict(base, traffic={"enabled": True, "wireguard_apps": ["com.example.app"]})))
    assert usb.warnings == ["traffic.wireguard_apps 는 transport: wireguard 에서만 적용 → 현재 usb, 앱별 터널 귀속 미적용"]
    wg = {"enabled": True, "transport": "wireguard", "proxy_listen": "192.168.0.10:51820"}
    other = load_project(write_yaml(tmp_path / "other.yaml", dict(base, traffic=dict(wg, wireguard_apps=["com.other.app"]))))
    assert other.warnings == ["traffic.wireguard_apps 에 대상 앱 com.example.app 없음 → 터널 플로우 귀속 상향 없음 (근거만 기록)"]
    ios = load_project(write_yaml(tmp_path / "ios.yaml", {"target": {"platform": "ios", "package": "com.example.app"},
                                                          "traffic": dict(wg, wireguard_apps=["com.example.app"])}))
    assert ios.warnings == ["iOS WireGuard 앱은 앱별 터널(Included Applications) 미지원 → traffic.wireguard_apps 는 Android 대상에만 적용"]
    ok = load_project(write_yaml(tmp_path / "ok.yaml", dict(base, traffic=dict(wg, wireguard_apps=["com.example.app"]))))
    assert ok.warnings == [] and ok.traffic.wireguard_apps == ["com.example.app"] and ok.traffic.wireguard_peer == "10.0.0.1"
    off = load_project(write_yaml(tmp_path / "off.yaml", dict(base, traffic={"wireguard_apps": ["com.example.app"]})))
    assert off.warnings == []                                                   # traffic.enabled: false 면 경고 없음
    for msg in usb.warnings + other.warnings + ios.warnings:
        assert "→" in msg and not POLITE.search(msg) and "!" not in msg and "~" not in msg


# ---------------------------------------------------------------------------- P14-1: IPv6 서버 주소

@pytest.mark.parametrize("host,bind,url,listen", [
    ("::1", "::1", "http://[::1]:8765", "[::1]:8765"),
    ("[::1]", "::1", "http://[::1]:8765", "[::1]:8765"),
    (" [::1] ", "::1", "http://[::1]:8765", "[::1]:8765"),
    ("2001:db8::5", "2001:db8::5", "http://[2001:db8::5]:8765", "[2001:db8::5]:8765"),
    ("::", "::", "http://[::1]:8765", "[::]:8765"),                       # IPv6 전체 바인드 → IPv6 루프백 (V6ONLY 소켓)
    ("[::]", "::", "http://[::1]:8765", "[::]:8765"),
    ("0.0.0.0", "0.0.0.0", "http://127.0.0.1:8765", "0.0.0.0:8765"),
    ("", "127.0.0.1", "http://127.0.0.1:8765", "127.0.0.1:8765"),          # 빈 값은 기본 주소 (모든 인터페이스 아님)
    ("127.0.0.1", "127.0.0.1", "http://127.0.0.1:8765", "127.0.0.1:8765"),
    ("localhost", "localhost", "http://localhost:8765", "localhost:8765"),
    ("192.168.0.10", "192.168.0.10", "http://192.168.0.10:8765", "192.168.0.10:8765"),
])
def test_server_url_brackets_ipv6_and_bind_host_drops_the_brackets(host, bind, url, listen):
    """ProjectConfig.host 는 바인드 표기(대괄호 없음), server_url·listen_address 는 IPv6 대괄호 표기. 모든 인터페이스 바인드의 접속 주소는 루프백."""
    from xraygun.config import ProjectConfig, bind_host, connect_host, is_wildcard_host, url_host

    cfg = ProjectConfig(host=host)
    assert (cfg.host, cfg.server_url, cfg.listen_address) == (bind, url, listen)
    assert bind_host(host) == (host.strip().strip("[]") or "") and url_host(bind) == listen.rsplit(":", 1)[0]
    assert connect_host(host) == url[len("http://"):].rsplit(":", 1)[0]
    assert is_wildcard_host(bind) == (bind in ("0.0.0.0", "::")) and is_wildcard_host("") and is_wildcard_host("[::]")
    assert "http://::" not in cfg.server_url and cfg.server_url.count("[") == cfg.server_url.count("]")


def test_ipv6_server_host_is_normalised_at_every_load_path(tmp_path):
    """--host '[::1]'·server.host: '[::1]'·데모 프로젝트 모두 '::1' 로 보관 (바인드), server_url 은 http://[::1]:PORT. server.host: null 은 기본 주소."""
    proj = write_yaml(tmp_path / "xraygun.yaml", {"server": {"host": "[::1]", "port": 8926}, "target": {"platform": "android"}})
    cfg = load_project(proj)
    assert (cfg.host, cfg.server_url, cfg.to_dict()["server"]) == ("::1", "http://[::1]:8926", {"host": "::1", "port": 8926})
    over = load_project(proj, host="[2001:db8::7]", port=8927)
    assert (over.host, over.server_url) == ("2001:db8::7", "http://[2001:db8::7]:8927")
    assert load_project(proj, host="::1").server_url == "http://[::1]:8926"
    demo = load_project(None, demo="ios", host="[::1]", port=8928)
    assert (demo.host, demo.server_url) == ("::1", "http://[::1]:8928")
    assert demo_project("android", host="[::1]").host == "::1"
    for empty in (None, "", " "):
        nulled = write_yaml(tmp_path / "null.yaml", {"server": {"host": empty}, "target": {"platform": "android"}})
        assert load_project(nulled).host == "127.0.0.1"                       # 빈 값·null → 기본 주소 (경고 없는 전체 인터페이스 바인드 방지)


# ---------------------------------------------------------------------------- target.sensitive_names

def test_sensitive_names_are_read_and_documented(tmp_path):
    """난독화한 저장 키처럼 이름만으로 알 수 없는 자리를 프로젝트가 지정한다."""
    path = write_yaml(tmp_path / "xraygun.yaml", {"target": {"name": "a", "platform": "android", "package": "com.example.app", "sensitive_names": ["k7", " usr_*_cd ", "k7", "비번"]}})
    assert load_project(str(path)).target.extra["sensitive_names"] == ["k7", "usr_*_cd", "비번"]
    assert "sensitive_names: []" in render_project_template("테스트")
    single = write_yaml(tmp_path / "one.yaml", {"target": {"name": "a", "platform": "android", "package": "com.example.app", "sensitive_names": "k7"}})
    assert load_project(str(single)).target.extra["sensitive_names"] == ["k7"]


@pytest.mark.parametrize("value", [{"k7": 1}, True, ["*"], ["**"], [["k7"]], ["x" * 300]])
def test_sensitive_names_that_match_everything_or_nothing_are_refused(tmp_path, value):
    path = write_yaml(tmp_path / "xraygun.yaml", {"target": {"name": "a", "platform": "android", "package": "com.example.app", "sensitive_names": value}})
    with pytest.raises(ValueError, match="sensitive_names"):
        load_project(str(path))


# ---------------------------------------------------------------------------- target.ssh

def test_ssh_account_name_is_read_and_checked(tmp_path):
    """값은 등록한 계정의 이름이고, false 는 SSH 를 쓰지 않는다는 뜻이다. 계정의 내용은 설정 파일에 적지 않는다."""
    load = lambda value: load_project(str(write_yaml(tmp_path / "xraygun.yaml", {"target": {"platform": "ios", "package": "com.example.app", "ssh": value}}))).target.extra.get("ssh")
    assert load("iphone") == "iphone" and load(False) is False and not load("") and not load(None)
    assert "ssh:" in render_project_template("테스트")
    for wrong in ({"name": "iphone", "password": "hunter2"}, ["iphone"], True):
        with pytest.raises(ValueError, match="target.ssh") as e:
            load(wrong)
        assert "hunter2" not in str(e.value)


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_saving_the_ssh_account_keeps_the_rest_of_the_file(tmp_path, newline):
    from xraygun.config import save_target_ssh

    path = tmp_path / "xraygun.yaml"
    text = newline.join(["# 머리말", "name: 시험", "target:   # 대상", "    platform: ios", "    device: null   # 기기", "    package: com.example.app", "", "server: {port: 8877}", ""])
    path.write_bytes(text.encode("utf-8"))
    save_target_ssh(path, "iphone")
    saved = path.read_bytes().decode("utf-8")
    assert [x for x in saved.split(newline) if "ssh:" not in x] == text.split(newline) and load_project(str(path)).target.extra["ssh"] == "iphone"
    save_target_ssh(path, "second")
    assert path.read_bytes().decode("utf-8") == saved.replace("iphone", "second")
    save_target_ssh(path, "")
    assert not load_project(str(path)).target.extra.get("ssh") and [p.name for p in tmp_path.iterdir()] == ["xraygun.yaml"]
    template = tmp_path / "template.yaml"
    template.write_text(render_project_template("시험"), encoding="utf-8")
    save_target_ssh(template, "iphone")
    changed = [(a, b) for a, b in zip(render_project_template("시험").splitlines(), template.read_text(encoding="utf-8").splitlines(), strict=True) if a != b]
    assert len(changed) == 1 and "ssh:" in changed[0][1]


@pytest.mark.skipif(os.name != "posix", reason="파일 권한은 POSIX 에만 있음")
def test_saving_the_ssh_account_keeps_the_file_mode(tmp_path):
    """수집 토큰이 든 설정 파일을 본인만 읽게 해 두었으면 그대로 둔다."""
    from xraygun.config import save_target_ssh

    path = tmp_path / "xraygun.yaml"
    path.write_text("target:\n  platform: ios\n", encoding="utf-8")
    path.chmod(0o600)
    save_target_ssh(path, "iphone")
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("text", ["target: {platform: ios, package: com.example.app}\n", "name: 시험\n"])
def test_a_layout_that_cannot_be_edited_safely_is_left_alone(tmp_path, text):
    from xraygun.config import save_target_ssh

    path = tmp_path / "xraygun.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="직접 입력"):
        save_target_ssh(path, "iphone")
    assert path.read_text(encoding="utf-8") == text
