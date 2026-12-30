"""연결된 기기 확인: xraygun/devices.py, xraygun devices(cli_devices.py), GET /api/devices, xraygun doctor 의 요약.

기기는 모두 가짜다. Android 는 adb 를 실행하는 함수(run_captured)를 바꿔 어느 운영체제에서나 같은 답을 주고, iPhone 은 test_usbmux 의 가짜 usbmuxd 를 쓴다.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from test_usbmux import UDID, VALUES, banner, silent, usbmuxd  # noqa: E402, F401 - usbmuxd 는 픽스처

from xraygun import devices, usbmux  # noqa: E402
from xraygun.checks import adb as adb_module  # noqa: E402
from xraygun.checklist import load_checklist  # noqa: E402
from xraygun.cli import main  # noqa: E402
from xraygun.cli_devices import quoted, replace_value  # noqa: E402
from xraygun.engine import Engine  # noqa: E402
from xraygun.models import Target  # noqa: E402
from xraygun.server import create_app  # noqa: E402

APP = "com.example.bank"
PHONE = "0A1B2C3D4E5F"
HOST = "17.32.3"
PROPS = {"ro.product.manufacturer": "samsung", "ro.product.model": "SM-G991N", "ro.build.version.release": "15", "ro.build.version.sdk": "35", "ro.product.cpu.abi": "arm64-v8a", "ro.hardware": "exynos2100"}
DUMPSYS = f"""Packages:
  Package [{APP}] (5f1c2a3):
    versionCode=812 minSdk=26 targetSdk=34
    versionName=8.1.2
    User 0: ceDataInode=1 installed=USER0 hidden=false stopped=false
    User 10: ceDataInode=0 installed=USER10 hidden=false stopped=false
Hidden system packages:
  Package [{APP}] (77aa):
    versionCode=1 minSdk=26 targetSdk=30
    versionName=1.0
    User 0: ceDataInode=1 installed=false hidden=false
"""
PS = "USER PID PPID VSZ RSS WCHAN ADDR S NAME\nroot 1 0 1 1 0 0 S init\n"


class Phone:
    """adb 로 답하는 Android 기기. slow 에 든 명령은 제한 시간까지 답하지 않는다."""

    def __init__(self, **kw: Any) -> None:
        self.props = dict(PROPS)
        self.su = "uid=0(root) gid=0(root)"
        self.uid = "2000"
        self.user = "RUNNING_UNLOCKED"
        self.dumpsys = DUMPSYS.replace("USER0", "true").replace("USER10", "false")
        self.ps = f"{PS}u0_a321 4321 1 1 1 0 0 S {APP}\nroot 900 1 1 1 0 0 S frida-server\n"
        self.running = HOST                     # 실행 중인 frida-server 의 버전. None 이면 프로세스가 이미 없음
        self.stored = f"{HOST}\n__xraygun_exec=/data/local/tmp/frida-server\n/data/local/tmp/frida-server\n"
        self.tcp = ""
        self.slow: tuple[str, ...] = ()
        self.asked: list[str] = []
        self.__dict__.update(kw)

    def shell(self, cmd: str) -> str:
        self.asked.append(cmd)
        if any(word in cmd for word in self.slow):
            raise TimeoutError
        if cmd == "getprop":
            return "".join(f"[{k}]: [{v}]\r\n" for k, v in self.props.items())
        if cmd == "id -u":
            return self.uid + "\n"
        if cmd == "su -c id 2>&1":
            return self.su + "\n"
        if cmd == "su 0 sh -c id 2>&1":
            return "/system/bin/sh: su: inaccessible or not found\n"
        if cmd.startswith("am get-started-user-state"):
            return self.user + "\n"
        if cmd.startswith("dumpsys package"):
            return self.dumpsys
        if cmd == "ps -A":
            return self.ps + ("shell 901 1 1 1 0 0 S frida-server\n" if any("frida-server*" in c for c in self.asked) else "")      # --version 을 물은 뒤에만 잠깐 보이는 프로세스
        if cmd.startswith("pidof"):
            return ""
        if "frida-server*" in cmd:
            return self.stored
        script = shlex.split(cmd)[-1] if cmd.startswith("su ") else cmd
        if "/exe --version" in script:
            return "" if self.running is None else f"{self.running}\n__xraygun_exec=900\n"
        if "/proc/net/tcp" in script:
            return self.tcp
        raise AssertionError(cmd)


@pytest.fixture
def adb(monkeypatch):
    """adb(목록 글, {시리얼: Phone}, …) 로 adb 를 바꾼다."""
    monkeypatch.setattr(devices, "frida_host", lambda: HOST)
    monkeypatch.setattr(usbmux, "list_devices", lambda timeout=5.0: [])
    which = devices.shutil.which

    def install(listing: str = f"{PHONE}  device product:o1s model:SM_G991N device:o1s transport_id:1", phones: dict[str, Phone] | None = None, error: str = "", missing: bool = False) -> dict[str, Phone]:
        phones = phones if phones is not None else {PHONE: Phone()}

        def run(cmd: list[str], *, timeout: float, encoding: str | None = None, errors: str | None = None) -> subprocess.CompletedProcess[Any]:
            if cmd[1:] == ["devices", "-l"]:
                if error == "slow":
                    time.sleep(timeout)
                    raise subprocess.TimeoutExpired(cmd, timeout)
                return subprocess.CompletedProcess(cmd, 1 if error else 0, "" if error else f"* daemon started successfully\nList of devices attached\n{listing}\n\n", error)
            assert cmd[:2] == ["adb", "-s"] and cmd[3] == "shell", cmd                      # 읽기 명령만, 언제나 기기를 지정해서
            try:
                out = phones[cmd[2]].shell(cmd[4])
            except TimeoutError:
                time.sleep(timeout)
                raise subprocess.TimeoutExpired(cmd, timeout) from None
            return subprocess.CompletedProcess(cmd, 0, out, "")
        monkeypatch.setattr(devices, "run_captured", run)
        monkeypatch.setattr(adb_module, "run_captured", run)
        monkeypatch.setattr(devices.shutil, "which", lambda name, *a, **kw: (None if missing else "/bin/adb") if name == "adb" else which(name, *a, **kw))
        return phones
    return install


def android(**kw: Any) -> Target:
    return Target(**{"platform": "android", "package": APP, **kw})


def one(target: Target | None = None, **kw: Any) -> dict[str, Any]:
    found = devices.scan(target, **kw)
    assert len(found["devices"]) == 1, found
    return found["devices"][0]


# ---------------------------------------------------------------- Android
def test_a_ready_phone_tells_everything_the_checks_need(adb):
    adb()
    found = devices.scan(android())
    d = found["devices"][0]
    assert (d["platform"], d["id"], d["connection"], d["name"], d["model"], d["os"], d["abi"]) == ("android", PHONE, "USB", "samsung SM-G991N", "SM-G991N", "Android 15 (API 35)", "arm64-v8a")
    assert (d["state"], d["message"], d["actions"]) == ("ready", "", []) and (d["root"], d["root_text"]) == ("yes", "su -c(root)")
    assert d["app"] == {"id": APP, "installed": True, "version": "8.1.2", "version_code": "812", "running": True, "pid": 4321, "note": ""}
    assert d["frida"] == {"running": True, "version": HOST, "source": "running", "host": HOST, "match": "일치", "text": f"실행 중, {HOST}, PC 와 일치"}
    assert (found["selected"], found["choice"], d["selected"]) == (PHONE, "하나뿐인 Android 기기", True)
    assert found["problems"] == [] and found["hints"] == [] and found["frida_host"] == HOST and not found["simulated"]
    json.dumps(found)


@pytest.mark.parametrize("line, state, connection, words", [
    ("X1  unauthorized usb:1-2 transport_id:3", "unauthorized", "USB", "USB 디버깅 허용"),
    ("X1  offline transport_id:3", "offline", "USB", "케이블 다시 연결"),
    ("X1  no permissions (user in plugdev group; are your udev rules wrong?); see [http://developer.android.com/tools/device.html] usb:1-2", "error", "USB", "udev"),
    ("192.168.0.10:5555  offline", "offline", "Wi-Fi", "케이블"),
    ("adb-X1-ab12 (2)._adb-tls-connect._tcp  unauthorized", "unauthorized", "Wi-Fi", "허용"),
    ("emulator-5554  offline", "offline", "에뮬레이터", "adb kill-server"),
    ("X1  recovery product:x", "error", "USB", "정상 부팅"),
    ("X1  detached product:x device:o1s", "error", "USB", "detached"),
    ("(no serial number)  offline usb:1-2", "offline", "USB", "케이블"),
])
def test_a_phone_that_is_not_ready_says_what_to_do_and_is_not_asked(adb, line, state, connection, words):
    phones = adb(line, {})
    d = one(android())
    assert (d["state"], d["connection"]) == (state, connection) and words in d["message"] and "→" in d["message"] and not phones
    assert d["id"] == line.split("  ")[0]


@pytest.mark.parametrize("phone, root, text", [
    ({"uid": "0"}, "yes", "adb root(shell uid 0)"),
    ({"su": "/system/bin/sh: su: inaccessible or not found"}, "no", "su 없음"),
    ({"su": "Permission denied"}, "no", "su 권한 거부"),
    ({"slow": ("su -c",)}, "unknown", "su 응답 없음"),
])
def test_root_is_yes_no_or_unknown(adb, monkeypatch, phone, root, text):
    monkeypatch.setattr(devices, "SU_SECONDS", 0.3)
    adb(phones={PHONE: Phone(**phone)})
    d = one(android())
    assert (d["root"], d["root_text"]) == (root, text) and d["state"] == "ready" and d["app"]["installed"]
    assert any(text in line for line in d["actions"]) == (text in ("su 권한 거부", "su 응답 없음"))
    assert d["frida"]["running"] is True and d["frida"]["source"] == ("running" if root == "yes" else "exec")


def test_a_pc_without_frida_is_told_next_to_the_version_of_the_phone(adb, monkeypatch):
    adb()
    monkeypatch.setattr(devices, "frida_host", lambda: None)
    frida = one(android())["frida"]
    assert frida["text"] == f"실행 중, {HOST}, PC 에 frida 없음" and (frida["host"], frida["match"]) == (None, "미확인")


def test_aosp_su_is_used_for_the_running_server_too(adb, monkeypatch):
    phone = Phone(su="su: invalid uid/gid '-c'")
    plain = phone.shell
    monkeypatch.setattr(phone, "shell", lambda cmd: "uid=0(root)\n" if cmd == "su 0 sh -c id 2>&1" else plain(cmd))
    adb(phones={PHONE: phone})
    d = one(android())
    assert (d["root"], d["root_text"], d["frida"]["source"]) == ("yes", "su 0(root)", "running") or d["root_text"].startswith("su 0")
    assert any(c.startswith("su 0 sh -c ") and "/exe --version" in c for c in phone.asked)


def test_a_phone_that_does_not_answer_neither_delays_nor_hides_the_other(adb):
    adb(f"DEAD  device model:Old\n{PHONE}  device model:SM_G991N", {"DEAD": Phone(slow=("",)), PHONE: Phone()})
    started = time.monotonic()
    found = devices.scan(android(device=PHONE), seconds=2.5)
    assert time.monotonic() - started < 3.5
    dead, alive = found["devices"]
    assert dead["state"] == "offline" and "기기 응답 없음" in dead["message"] and dead["name"] == "Old"
    assert alive["state"] == "ready" and alive["root"] == "yes" and alive["selected"] and not dead["selected"]


@pytest.mark.parametrize("slow", ["", "dumpsys", "ps -A", "su -c", "frida-server*"])
def test_no_adb_process_is_left_when_the_scan_ends(adb, slow):
    """명령줄 프로그램은 확인이 끝나면 바로 종료하므로 그때 남은 스레드는 끝나지 않은 adb 프로세스를 남긴다."""
    adb(phones={PHONE: Phone(slow=(slow,))})
    devices.scan(android(), seconds=2.5)
    assert [t.name for t in threading.enumerate() if t.name.startswith("devices-")] == []


def test_a_silent_usbmuxd_takes_no_time_from_the_android_phone(adb, monkeypatch):
    def list_devices(timeout: float) -> list[Any]:
        time.sleep(timeout)
        raise usbmux.UsbmuxError("usbmuxd 응답 시간 초과", "timeout")
    monkeypatch.setattr(usbmux, "list_devices", list_devices)
    adb()
    found = devices.scan(android(), seconds=2.5)
    d, = found["devices"]
    assert d["root"] == "yes" and d["actions"] == [] and d["app"]["installed"] and d["frida"]["source"] == "running"
    p, = found["problems"]
    assert p["tool"] == "usbmuxd" and "→ iPhone 을 다시 연결" in p["message"] and "iOS 기기를 점검할 때만 필요" in p["message"] and p["needed"] is False


def test_su_that_had_no_time_is_not_called_silent(adb):
    adb(phones={PHONE: Phone(slow=("su -c",))})
    d = one(android(), seconds=2.5)
    assert (d["root"], d["root_text"], d["actions"]) == ("unknown", "확인 안 됨", [])


def test_one_slow_answer_leaves_only_that_value_unknown(adb):
    adb(phones={PHONE: Phone(slow=("dumpsys",))})
    d = one(android(), seconds=2.5)
    assert d["state"] == "ready" and d["name"] == "samsung SM-G991N" and d["root"] == "yes" and d["app"]["installed"] is None and d["app"]["running"] is None


def test_a_locked_phone_and_an_emulator_are_told_apart(adb):
    adb("127.0.0.1:5555  device", {"127.0.0.1:5555": Phone(user="RUNNING_LOCKED")})
    d = one(android())
    assert d["state"] == "locked" and "잠금 해제" in d["message"] and d["connection"] == "에뮬레이터"
    adb(phones={PHONE: Phone(props={**PROPS, "ro.hardware": "ranchu"})})
    assert one()["connection"] == "에뮬레이터"


def test_app_of_a_work_profile_another_user_and_a_missing_app(adb):
    work = DUMPSYS.replace("USER0", "false").replace("USER10", "true")
    adb(phones={PHONE: Phone(dumpsys=work, ps=PS + f"u10_a321 77 1 1 1 0 0 S {APP}\n")})
    app = one(android())["app"]
    assert (app["installed"], app["version"], app["running"], app["pid"], app["note"]) == (True, "8.1.2", True, 77, "Android 사용자 10")
    d = one(android(extra={"user": 0}))
    assert d["app"]["installed"] is False and "Android 사용자 0 에 없음" in d["actions"][0]
    adb(phones={PHONE: Phone(dumpsys=f"Unable to find package: {APP}\n")})
    d = one(android())
    assert d["app"]["installed"] is False and f"대상 앱 {APP} 미설치" in d["actions"][0]
    adb(phones={PHONE: Phone(ps=PS)})
    assert one(android())["app"]["running"] is False


def test_frida_server_version_is_that_of_the_running_process(adb):
    adb(phones={PHONE: Phone(running="17.1.0")})                                            # 파일은 PC 와 같은 버전, 실행 중인 것은 옛 버전
    d = one(android())
    assert (d["frida"]["version"], d["frida"]["match"]) == ("17.1.0", "불일치") and "같은 버전으로 교체" in d["actions"][0]
    adb(phones={PHONE: Phone(running="", su="su: not found")})                              # 루트가 없으면 파일에 묻는다
    assert one(android())["frida"]["source"] == "exec"
    adb(phones={PHONE: Phone(running="", su="su: not found", stored="/data/local/tmp/frida-server-17.1.0-android-arm64\n")})
    frida = one(android())["frida"]
    assert (frida["source"], frida["match"]) == ("filename", "미확인") and "파일 이름 기준" in frida["text"]


def test_asking_the_file_for_its_version_is_not_taken_for_a_running_server(adb):
    phone = Phone(ps=PS)
    adb(phones={PHONE: phone})
    assert one(android())["frida"]["text"] == f"실행 안 됨, 기기 파일 {HOST}, PC 와 일치"
    phone = Phone(running=None)                                                             # 목록에 보인 프로세스가 그 사이 끝남
    adb(phones={PHONE: phone})
    assert one(android())["frida"]["running"] is False
    adb(phones={PHONE: Phone(ps=PS, stored="")})
    assert one(android())["frida"]["text"] == "실행 안 됨"


def test_a_renamed_server_is_found_by_its_port(adb):
    adb(phones={PHONE: Phone(ps=PS, stored="", tcp="  sl  local_address rem_address   st\n   0: 0100007F:69A2 00000000:0000 0A 0 0\n")})
    frida = one(android())["frida"]
    assert frida["running"] is True and frida["match"] == "미확인" and frida["text"] == "실행 중, 버전 확인 안 됨"


# ---------------------------------------------------------------- iOS
@pytest.fixture
def iphone(adb, usbmuxd, monkeypatch):  # noqa: F811
    real = usbmux.list_devices

    def start(*phones: dict[str, Any], **kw: Any):
        adb(**{"missing": True, **kw})
        monkeypatch.setattr(usbmux, "list_devices", REAL_LIST)
        return usbmuxd(*phones)
    assert real is not REAL_LIST
    return start


REAL_LIST = usbmux.list_devices


def ios(**kw: Any) -> Target:
    return Target(**{"platform": "ios", "package": APP, **kw})


def test_an_iphone_is_read_over_usb_without_any_tool(iphone):
    iphone({"ports": {22: banner, 2222: banner, 44: lambda conn: conn.sendall(b"HTTP/1.1")}})
    found = devices.scan(ios(device=UDID.replace("-", "").lower()))
    d = found["devices"][0]
    assert (d["id"], d["connection"], d["name"], d["model"], d["os"], d["state"]) == (UDID, "USB", "점검용 iPhone", "iPhone14,2", "iOS 16.7.10 (20H350)", "ready")
    assert d["ssh_ports"] == [22, 2222] and d["root_text"] == "SSH 응답 있음 (포트 22, 2222)" and d["root"] == "unknown"
    assert d["frida"]["running"] is False and d["app"]["installed"] is None and "ideviceinstaller" in d["app"]["note"]
    assert d["selected"] and found["selected"] == UDID
    assert [p["tool"] for p in found["problems"]] == ["adb"] and "Platform-Tools" in found["problems"][0]["message"]


@pytest.mark.parametrize("pair, state, words", [("none", "untrusted", "이 컴퓨터를 신뢰"), ("revoked", "untrusted", "신뢰 선택"), ("locked", "locked", "잠금 해제")])
def test_an_iphone_that_is_not_trusted_or_locked(iphone, pair, state, words):
    iphone({"pair": pair, "values": {"ProductType": "iPad13,1", "ProductVersion": "17.5", "DeviceClass": "iPad"}})
    d = one(ios())
    assert d["state"] == state and words in d["message"] and d["root_text"] == "확인 안 됨" and d["os"] == "iPadOS 17.5"


def test_a_silent_iphone_ends_in_time_and_the_android_phone_is_complete(iphone):
    iphone({"lockdown": silent, "ports": {22: silent}}, missing=False)
    started = time.monotonic()
    found = devices.scan(ios(), seconds=2.5)
    assert time.monotonic() - started < 3.5
    phone, apple = found["devices"]
    assert phone["state"] == "ready" and phone["frida"]["running"] and not phone["selected"] and phone["why"] == "프로젝트 플랫폼(iOS)과 다름" and phone["app"] is None
    assert apple["state"] == "offline" and "기기 응답 없음" in apple["message"] and apple["ssh_ports"] == [] and apple["selected"]


def test_an_iphone_is_complete_when_adb_does_not_answer(iphone):
    iphone({"ports": {22: banner}}, missing=False, error="slow")
    found = devices.scan(ios(), seconds=2.5)
    d, = found["devices"]
    assert (d["state"], d["name"], d["ssh_ports"], d["message"]) == ("ready", "점검용 iPhone", [22], "") and found["selected"] == UDID
    p, = found["problems"]
    assert p["tool"] == "adb" and "adb 서버 응답 없음" in p["message"] and not p["needed"]


def test_only_a_cabled_iphone_is_taken_when_none_is_named(iphone):
    """점검(checks.ios)은 UDID 를 지정하지 않으면 USB 로 연결한 기기만 쓴다."""
    wifi = {"udid": "b" * 40, "type": "Network"}
    iphone(wifi)
    found = devices.scan(ios())
    assert found["selected"] is None and "Wi-Fi 로만 연결됨 → USB 케이블" in found["choice"] and found["devices"][0]["why"] == "USB 케이블로 연결하지 않음"
    assert devices.scan(ios(device="B" * 40))["selected"] == "b" * 40
    iphone(wifi, {})
    found = devices.scan(ios())
    assert found["selected"] == UDID and found["choice"] == "USB 로 연결한 하나뿐인 iOS 기기" and [d["selected"] for d in found["devices"]] == [True, False]


def test_an_iphone_that_hangs_up_is_an_error_not_a_silent_one(iphone):
    iphone({"pair": "none", "lockdown": lambda conn: conn.recv(1)})
    d = one(ios())
    assert d["state"] in ("error", "untrusted") and "→" in d["message"] and d["name"] == "" and d["os"] == ""
    iphone({"lockdown": lambda conn: conn.recv(1)})
    d = one(ios())
    assert d["state"] == "error" and "lockdownd" in d["message"] and "케이블 다시 연결" in d["message"]


def test_the_app_of_an_iphone_is_read_through_frida_server(iphone, monkeypatch):
    app = SimpleNamespace(identifier=APP, pid=512, parameters={"version": "8.1.2", "build": "812"})
    apps = [app]
    asked = []

    class Device:
        def enumerate_applications(self, identifiers, scope):
            asked.append((identifiers, scope))
            return apps
    monkeypatch.setitem(sys.modules, "frida", SimpleNamespace(get_device=lambda udid, timeout: Device() if udid == UDID else None))
    iphone({"ports": {devices.FRIDA_PORT: silent}})
    d = one(ios())
    assert d["app"] == {"id": APP, "installed": True, "version": "8.1.2", "version_code": "812", "running": True, "pid": 512, "note": ""} and asked == [([APP], "metadata")]
    assert d["frida"]["text"] == "실행 중, 버전 확인 안 됨"
    apps.clear()
    d = one(ios())
    assert d["app"]["installed"] is False and "미설치" in d["actions"][0]


# ---------------------------------------------------------------- 점검 대상, 도구 문제
def test_which_phone_the_project_uses(adb):
    two = f"{PHONE}  device\nX2  unauthorized"
    adb(two)
    found = devices.scan(android())
    assert found["selected"] is None and "Android 기기 2대 연결, target.device 미지정" in found["choice"] and "--use" in found["choice"]
    assert not any(d["selected"] for d in found["devices"]) and "2대" in found["devices"][0]["why"]
    assert devices.scan(android(device="X2"))["selected"] == "X2"
    found = devices.scan(android(device="GONE"))
    assert found["selected"] is None and "GONE 연결 없음" in found["choice"] and found["devices"][0]["why"] == "target.device 와 다른 기기"
    found = devices.scan(None)
    assert found["selected"] is None and found["project"] is None and "프로젝트 없음" in found["choice"] and found["devices"][0]["app"] is None


@pytest.mark.parametrize("error, words", [("adb: failed to check server version: cannot connect to daemon", "cannot connect to daemon"), ("slow", "adb 서버 응답 없음")])
def test_adb_problems_are_told(adb, error, words):
    adb(error=error)
    found = devices.scan(android(), seconds=1.6)
    assert found["devices"] == [] and words in found["problems"][0]["message"] and found["hints"] == []


def test_without_devices_the_way_to_connect_one_is_told(adb, monkeypatch):
    adb("", {})
    assert [h.split(" → ")[0] for h in devices.scan(None)["hints"]] == ["연결된 Android 기기 없음", "연결된 iOS 기기 없음"]
    found = devices.scan(android())
    assert len(found["hints"]) == 1 and "USB 디버깅" in found["hints"][0] and found["choice"] == "점검할 Android 기기 없음"

    def absent(timeout: float = 5.0) -> list[Any]:
        raise usbmux.UsbmuxError(f"usbmuxd 응답 없음 → {usbmux.service_hint()}", "absent")
    monkeypatch.setattr(usbmux, "list_devices", absent)
    found = devices.scan(ios())
    assert found["hints"] == [] and found["problems"][0]["tool"] == "usbmuxd"


@pytest.mark.parametrize("platform", ["android", "ios"])
def test_simulation_shows_one_simulated_phone_and_no_real_one(adb, monkeypatch, platform):
    adb()
    monkeypatch.setattr(devices, "run_captured", lambda *a, **kw: pytest.fail("시뮬레이션에서 실제 기기를 찾음"))
    monkeypatch.setattr(usbmux, "list_devices", lambda *a, **kw: pytest.fail("시뮬레이션에서 실제 기기를 찾음"))
    found = devices.scan(Target(platform=platform, package="com.example.demoapp", device="demo"))
    d, = found["devices"]
    assert found["simulated"] and d["id"] == "demo" == found["selected"] and d["platform"] == platform and d["state"] == "ready" and d["frida"]["running"]
    assert d["app"]["installed"] and d["app"]["version"] == "1.4.2" and d["os"] and d["name"] and (d["root"] == "yes" or d["ssh_ports"])


# ---------------------------------------------------------------- xraygun devices
CONFIG = """# 우리 은행 점검
name: "점검"
checklist: mobile_masvs_ko
target:
  platform: android               # android | ios
  package: com.example.bank
  # 기기는 여기
  device:                         # adb 시리얼 (비우면 첫 번째 기기)
  extra:
    device: 다른 뜻의 값
engine:
  device_poll: 5
"""


@pytest.fixture
def project(tmp_path):
    path = tmp_path / "xraygun.yaml"
    path.write_text(CONFIG, encoding="utf-8", newline="")
    return path


def test_command_keeps_every_column_at_100_columns(adb, project, monkeypatch, capsys):
    adb(f"{PHONE}  device\nX2  unauthorized model:Pixel_6")
    monkeypatch.setenv("COLUMNS", "100")
    assert main(["devices", "-p", str(project)]) == 0
    out = capsys.readouterr().out
    head = next(line for line in out.splitlines() if "frida-server" in line)
    assert all(name in head for name in ("기기", "연결", "상태", "운영체제", "루트·탈옥", "대상 앱"))
    for text in (PHONE, "samsung", "사용 가능", "승인 필요", "Android 15", "arm64-v8a", "8.1.2", HOST, "점검 대상 미정", f"xraygun devices --use X2 -p {project}"):
        assert text in out, text
    assert "Pixel 6: USB 디버깅 미승인 → " in out


def test_command_to_choose_a_phone_can_be_pasted_when_the_path_has_a_blank(adb, tmp_path, capsys):
    path = tmp_path / "우리 앱.yaml"
    path.write_text(CONFIG, encoding="utf-8")
    adb(f"{PHONE}  device\nX2  unauthorized")
    assert main(["devices", "-p", str(path)]) == 0
    assert f'xraygun devices --use X2 -p "{path}"' in capsys.readouterr().out


def test_a_broken_default_project_file_is_told_and_devices_are_still_listed(adb, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    adb()
    Path("xraygun.yaml").write_text("target: [", encoding="utf-8")
    assert main(["devices", "--json"]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["devices"][0]["id"] == PHONE and "점검 대상 표시 생략: 프로젝트 설정 파일 해석 실패" in err
    assert main(["devices", "--use", PHONE]) == 1


def test_command_exit_codes_and_json(adb, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    adb()
    assert main(["devices", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["devices"][0]["id"] == PHONE
    adb("", {}, missing=True)
    assert main(["devices"]) == 1
    out = capsys.readouterr().out
    assert "  adb 없음 → " in out and "연결된 iOS 기기 없음" in out
    assert main(["devices", "--demo", "ios"]) == 0
    assert "연결된 기기 1대 (시뮬레이션)" in capsys.readouterr().out


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_use_changes_one_line_of_the_file(adb, project, capsys, newline):
    adb(f"{PHONE}  device\nX2  unauthorized")
    project.write_bytes(CONFIG.replace("\n", newline).encode())
    assert main(["devices", "-p", str(project), "--use", PHONE]) == 0
    before, after = CONFIG.splitlines(), project.read_bytes().decode().split(newline)[:-1]
    changed = [(a, b) for a, b in zip(before, after, strict=True) if a != b]
    assert changed == [("  device:                         # adb 시리얼 (비우면 첫 번째 기기)", f'  device: "{PHONE}"          # adb 시리얼 (비우면 첫 번째 기기)')]
    out = capsys.readouterr().out
    assert "target.device: " + PHONE in out and "다시 시작" in out and "주석은 유지되지 않음" not in out
    assert main(["devices", "-p", str(project), "--use", "X2"]) == 0
    assert yaml.safe_load(project.read_text(encoding="utf-8"))["target"]["device"] == "X2" and "USB 디버깅 미승인" in capsys.readouterr().out


def test_use_writes_the_file_of_a_home_path_and_a_link(adb, project, tmp_path, monkeypatch):
    """PowerShell 과 따옴표 안의 ~ 는 셸이 풀지 않는다."""
    adb(f"{PHONE}  device\nX2  unauthorized")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    assert main(["devices", "-p", f"~/{project.name}", "--use", "X2"]) == 0
    assert yaml.safe_load(project.read_text(encoding="utf-8"))["target"]["device"] == "X2"
    link = tmp_path / "link.yaml"
    try:
        link.symlink_to(project)
    except OSError:                                                                         # 권한 없는 Windows 계정
        return
    assert main(["devices", "-p", str(link), "--use", PHONE]) == 0
    assert link.is_symlink() and yaml.safe_load(project.read_text(encoding="utf-8"))["target"]["device"] == PHONE


def test_use_refuses_an_unknown_phone_and_the_other_platform(iphone, project, capsys):
    iphone({}, missing=False)
    for wanted, words in (("NOPE", "연결되지 않은 기기: NOPE"), (UDID, "iOS 기기를 Android 프로젝트의 점검 대상으로 쓸 수 없음")):
        assert main(["devices", "-p", str(project), "--use", wanted]) == 1
        assert words in capsys.readouterr().err
    assert project.read_text(encoding="utf-8") == CONFIG
    assert main(["devices", "--demo", "--use", PHONE]) == 1
    assert "프로젝트 설정 파일" in capsys.readouterr().err


def test_use_leaves_the_file_as_it_was_when_it_cannot_be_written(adb, project, monkeypatch, capsys):
    adb()

    def refuse(*a: Any) -> None:
        raise PermissionError(13, "잠김")
    with monkeypatch.context() as m:                                                        # 다 쓰기 전에 멈춘 저장
        m.setattr("xraygun.cli_devices.os.replace", refuse)
        assert main(["devices", "-p", str(project), "--use", PHONE]) == 1
    project.chmod(0o444)
    try:
        if not os.access(project, os.W_OK):                                                 # root 로 돌리는 시험에서는 읽기 전용 파일이 없다
            assert main(["devices", "-p", str(project), "--use", PHONE]) == 1
    finally:
        project.chmod(0o644)
    assert "다른 프로그램이 사용 중이거나 권한 없음" in capsys.readouterr().err
    assert project.read_text(encoding="utf-8") == CONFIG and [p.name for p in project.parent.iterdir()] == [project.name]


def test_use_moves_a_simulated_project_to_a_real_phone(adb, project):
    adb()
    project.write_text(CONFIG.replace("device:        ", "device: demo"), encoding="utf-8")
    assert main(["devices", "-p", str(project), "--use", PHONE]) == 0
    assert yaml.safe_load(project.read_text(encoding="utf-8"))["target"]["device"] == PHONE


def test_use_on_a_one_line_target_says_that_the_comments_are_gone(adb, project, capsys):
    adb()
    project.write_text(f"name: 점검   # 메모\ntarget: {{platform: android, package: {APP}}}\n", encoding="utf-8")
    assert main(["devices", "-p", str(project), "--use", PHONE]) == 0
    assert "주석은 유지되지 않음" in capsys.readouterr().out
    assert yaml.safe_load(project.read_text(encoding="utf-8"))["target"] == {"platform": "android", "package": APP, "device": PHONE}


@pytest.mark.parametrize("before, after", [
    ("target:\n  platform: ios\n", 'target:\n  device: "0012"\n  platform: ios\n'),
    ("target:   # 대상\n    device: 'a''b'  # 옛 기기\nname: x\n", 'target:   # 대상\n    device: "0012"  # 옛 기기\nname: x\n'),
    ('target:\n  device: "1#2"\n', 'target:\n  device: "0012"\n'),
    ("\ufefftarget:\n  device: X\n", '\ufefftarget:\n  device: "0012"\n'),               # 메모장이 앞에 붙인 BOM
    ("name: x\n", None),
    ("target: {device: 1}\n", None),
])
def test_replace_value(before, after):
    assert replace_value(before, "device", "0012") == after


def test_write_target_merges_extra_and_keeps_other_lines(tmp_path):
    from xraygun.cli_devices import write_target

    path = tmp_path / "xraygun.yaml"
    path.write_text("name: x   # 메모\ntarget:\n  apk:            # APK\n  extra: {user: 10}   # 업무 프로필\n", encoding="utf-8")
    assert write_target(path, {"apk": "apk/base.apk", "extra": {"manifests": ["apk/m.xml"]}})
    text = path.read_text(encoding="utf-8")
    assert yaml.safe_load(text)["target"] == {"apk": "apk/base.apk", "extra": {"user": 10, "manifests": ["apk/m.xml"]}} and "# 메모" in text and "# 업무 프로필" in text


GUIDE = """target:
  apk: .xraygun/apk/base.apk         # 아래 세 줄은 도구가 채움
  extra:   # 부가 설정
    user: 10                         # 업무 프로필
    since: 2026-01-02
    manifests:
    - old/a.xml
    - old/b.xml

# 후킹
hooks:
  enabled: true   # 켬
"""


@pytest.mark.parametrize("before", [
    GUIDE,                                                                                      # 가이드의 예시처럼 여러 줄로 적은 extra
    GUIDE.replace("    - old", "      - old"),
    GUIDE.replace("    manifests:\n    - old/a.xml\n    - old/b.xml\n", ""),                   # manifests 가 없으면 extra 아래에 넣음
    GUIDE.replace("    manifests:\n    - old/a.xml\n    - old/b.xml\n", "    manifests: [old/a.xml]   # 분할\n"),
    GUIDE.replace("\n", "\r\n"),
    "target:\n  extra: {user: 10, since: 2026-01-02}   # 날짜\n",
])
def test_write_target_changes_only_the_new_lines_of_a_block(tmp_path, before):
    from xraygun.cli_devices import write_target

    path, old = tmp_path / "xraygun.yaml", yaml.safe_load(before)
    path.write_bytes(before.encode("utf-8"))
    assert write_target(path, {"extra": {"manifests": ["새 폴더/a.xml", "b #1.xml"]}})
    text = path.read_bytes().decode("utf-8")
    old["target"]["extra"]["manifests"] = ["새 폴더/a.xml", "b #1.xml"]
    assert yaml.safe_load(text) == old and re.findall("# .+", text) == re.findall("# .+", before)
    assert text.count("\r\n") == (text.count("\n") if "\r\n" in before else 0)


def test_write_target_says_when_the_replaced_lines_held_comments(tmp_path):
    from xraygun.cli_devices import write_target

    path = tmp_path / "xraygun.yaml"
    path.write_text("target:\n  extra:\n    since: 2026-01-02\n    manifests:\n    - a.xml   # 첫 파일\n", encoding="utf-8")
    assert not write_target(path, {"extra": {"manifests": ["b.xml"]}})
    assert str(yaml.safe_load(path.read_text(encoding="utf-8"))["target"]["extra"]) == "{'since': datetime.date(2026, 1, 2), 'manifests': ['b.xml']}"


@pytest.mark.parametrize("value, text", [("R3CN30ABCD", "R3CN30ABCD"), ("emulator-5554", "emulator-5554"), ("0123456789", '"0123456789"'), ("192.168.0.10:5555", '"192.168.0.10:5555"'), ("null", '"null"'), ("1e5", '"1e5"'), (UDID, f'"{UDID}"')])
def test_a_serial_that_yaml_could_read_as_a_number_is_quoted(value, text):
    assert quoted(value) == text and yaml.safe_load(f"device: {text}") == {"device": value}


def test_the_program_itself_lists_an_iphone(usbmuxd, tmp_path):  # noqa: F811
    """xraygun 을 따로 실행한다. adb 도 iOS 도구도 없는 PC 에 iPhone 만 연결된 상태."""
    fake = usbmuxd({})
    env = {**os.environ, "USBMUXD_SOCKET_ADDRESS": fake.address, "PYTHONPATH": str(ROOT), "PYTHONUTF8": "1", "COLUMNS": "120"}
    done = subprocess.run([sys.executable, "-m", "xraygun", "devices"], cwd=tmp_path, env=env, capture_output=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    assert UDID in done.stdout and VALUES["DeviceName"] in done.stdout and "iOS 16.7.10" in done.stdout


# ---------------------------------------------------------------- doctor, API
def test_doctor_lists_the_connected_devices_shortly(iphone, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    iphone({"pair": "none"}, missing=False)
    assert main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "연결된 기기 2대 (자세히: xraygun devices)" in out and "이 컴퓨터를 신뢰하지 않음 → " in out
    assert f"Android, samsung SM-G991N, {PHONE}, USB, Android 15 (API 35), arm64-v8a, 사용 가능, 루트: 사용 가능, su -c(root), frida-server: 실행 중" in out
    assert "iOS 연결 확인과 기본 기기 정보는 도구 없이 동작" in out
    assert main(["doctor", "--json"]) == 0
    assert [d["id"] for d in json.loads(capsys.readouterr().out)["devices"]["devices"]] == [PHONE, UDID]


@pytest.fixture
def api(tmp_path):
    target = Target(platform="android", package="com.example.demoapp", device="demo", evidence_dir=str(tmp_path / "evidence"))
    engine = Engine(load_checklist("mobile_masvs_ko"), target, run_on_start=False)
    with TestClient(create_app(engine, manage_lifecycle=False, allowed_hosts=["testserver"])) as client:
        yield client


def test_api_devices_shares_one_scan_for_a_few_seconds(api, monkeypatch):
    seen = []

    def scan(target: Target) -> dict[str, Any]:
        seen.append(target.device)
        return {"devices": [], "n": len(seen)}
    monkeypatch.setattr(devices, "scan", scan)
    assert [api.get("/api/devices").json()["n"] for _ in range(3)] == [1, 1, 1] and seen == ["demo"]
    time.sleep(0.03)                                                                        # Windows 의 시계 눈금(약 16ms)보다 길게
    assert api.get("/api/devices?refresh=1").json()["n"] == 2 and api.get("/api/devices").json()["n"] == 2
    monkeypatch.setattr("xraygun.server.DEVICES_TTL", 0.0)
    time.sleep(0.03)
    assert api.get("/api/devices").json()["n"] == 3


def test_api_devices_has_the_same_access_rules_as_api_device(api):
    found = api.get("/api/devices").json()
    assert found["simulated"] and found["devices"][0]["id"] == "demo" and found["devices"][0]["selected"]
    for headers in ({"Host": "evil.example"}, {"Origin": "http://evil.example"}, {}):
        assert api.get("/api/devices", headers=headers).status_code == api.get("/api/device", headers=headers).status_code
    assert api.get("/api/devices", headers={"Host": "evil.example"}).status_code == 400
