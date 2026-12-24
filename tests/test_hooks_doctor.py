"""xraygun.hooks.doctor: 기기 frida-server 버전 확인 (RD-08) — 실행된 바이너리의 --version 만 '일치/불일치' 의 근거, 파일명에서 읽은 값은 표시만."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import shlex

from xraygun.hooks import doctor as D
from xraygun.models import Target


class _Adb:
    def __init__(self, out: str) -> None:
        self.out = out
        self.cmds: list[str] = []

    def shell(self, cmd: str, timeout: int = 20) -> str:
        self.cmds.append(cmd)
        return self.out


def test_server_version_command_tries_every_frida_server_binary_and_lists_the_files():
    assert D.SERVER_VERSION_CMD.startswith("for f in /data/local/tmp/frida-server*; do")
    assert '"$f" --version 2>/dev/null' in D.SERVER_VERSION_CMD and D.EXEC_MARK in D.SERVER_VERSION_CMD and D.SERVER_VERSION_CMD.endswith("ls /data/local/tmp/frida-server* 2>/dev/null")
    cmd = D.server_version_command(Target(platform="android", device="R3CN30ABCD"))
    assert cmd.startswith("adb -s R3CN30ABCD shell ") and shlex.split(cmd)[4] == D.SERVER_VERSION_CMD


def test_parse_server_version_prefers_the_executed_binary_and_labels_filename_only_values():
    executed = "17.26.2\n__xraygun_exec=/data/local/tmp/frida-server-17.26.2-android-arm64\n/data/local/tmp/frida-server-16.5.9-android-arm64\n/data/local/tmp/frida-server-17.26.2-android-arm64\n"
    assert D.parse_server_version(executed) == ("17.26.2", "exec")
    not_executable = "/data/local/tmp/frida-server-16.5.9-android-arm64\n/data/local/tmp/frida-server-17.26.2-android-arm64\n"
    assert D.parse_server_version(not_executable) == ("17.26.2", "filename")
    assert D.parse_server_version("/data/local/tmp/frida-server\n") == (None, None)
    assert D.parse_server_version("") == (None, None) and D.parse_server_version(None) == (None, None)
    assert D.parse_server_version("/system/bin/sh: /data/local/tmp/frida-server: inaccessible or not found\n") == (None, None)


def test_probe_frida_marks_filename_versions_as_unconfirmed(monkeypatch):
    import xraygun.checks.demo as demo
    recorded: dict[str, _Adb] = {}

    def fake_make_adb(device, *, evidence_dir=None):
        recorded["adb"] = _Adb("/data/local/tmp/frida-server-17.26.2-android-arm64\n")
        recorded["evidence_dir"] = evidence_dir
        return recorded["adb"]
    monkeypatch.setattr(demo, "make_adb", fake_make_adb)
    version, source = D._adb_server_version(Target(platform="android", device="R3CN30ABCD", evidence_dir="/cases/x/evidence"))
    assert (version, source) == ("17.26.2", "filename") and recorded["adb"].cmds == [D.SERVER_VERSION_CMD]
    assert recorded["evidence_dir"] == "/cases/x/evidence"            # GAP F1: 시뮬레이션 기기 상태 파일과 같은 증적 디렉터리 전달
    assert D._adb_server_version(Target(platform="ios")) == (None, None)

    class _Frida:
        __version__ = "17.26.2"

        @staticmethod
        def enumerate_devices():
            return []

        @staticmethod
        def get_device(device_id, timeout):
            raise RuntimeError("no device")
    import importlib
    monkeypatch.setattr(importlib, "import_module", lambda name: _Frida if name == "frida" else importlib.__import__(name))
    out = D.probe_frida(Target(platform="android", device="R3CN30ABCD"), type("Cfg", (), {"hooks": type("H", (), {"bridges_dir": None, "remote": None, "remote_token": None})()})())
    assert out["server_version"] == "17.26.2" and out["server_version_source"] == "filename" and out["match"] == "미확인"
    assert out["detail"] == "기기 R3CN30ABCD frida-server 17.26.2 (파일명 기준, 실행 불가 → 실행 권한·root 확인) / 호스트 17.26.2 (미확인)"
    recorded["adb"].out = "17.26.2\n__xraygun_exec=/data/local/tmp/frida-server-17.26.2-android-arm64\n/data/local/tmp/frida-server-17.26.2-android-arm64\n"
    monkeypatch.setattr(demo, "make_adb", lambda device, *, evidence_dir=None: recorded["adb"])
    out = D.probe_frida(Target(platform="android", device="R3CN30ABCD"), type("Cfg", (), {"hooks": type("H", (), {"bridges_dir": None, "remote": None, "remote_token": None})()})())
    assert out["server_version_source"] == "exec" and out["match"] == "일치" and out["detail"].endswith("frida-server 17.26.2 / 호스트 17.26.2 (일치)")
    assert "!" not in out["detail"]


def test_demo_probe_reports_an_executed_version():
    out = D.probe_frida(Target(platform="android", device="demo"), type("Cfg", (), {"hooks": type("H", (), {"bridges_dir": None})()})())
    assert out["server_version_source"] == "exec" and out["match"] == "일치"
