"""연결된 기기 확인: Android(adb)와 iOS(usbmuxd)를 프로젝트의 플랫폼과 관계없이 함께 찾고, 기기마다 점검 준비 상태를 한 번에 읽는다.

scan(target) → {devices, problems, hints, selected, choice, project, frida_host, simulated, scanned, took}
- devices: 기기마다 한 항목 (열쇠는 _row 참고). state 는 ready | unauthorized | offline | locked | untrusted | error
- problems: 기기를 찾는 도구의 문제 (adb 없음, usbmuxd 미동작). needed 가 False 이면 지금 쓰지 않는 플랫폼의 도구. hints: 기기가 없을 때 확인할 것
- selected, choice: 프로젝트가 쓰는 기기와 그 까닭. target.device 가 있으면 그 기기, 없으면 그 플랫폼의 하나뿐인 기기

기기에는 읽는 명령만 보낸다. 두 플랫폼과 모든 기기를 따로, 동시에 확인하고 SCAN_SECONDS 안에 끝나지 않은 답은 '확인 안 됨'으로 남긴다: 응답 없는 기기나
adb·usbmuxd, 화면에서 승인을 기다리는 su 가 다른 기기의 결과를 가리지 않는다. target.device 가 demo 이면 실제 기기를 찾지 않고 시뮬레이션 기기 하나만 돌려준다.
"""
from __future__ import annotations

import importlib
import re
import shutil
import subprocess
import sys
import threading
import time
from importlib import metadata
from typing import Any, Callable

from . import usbmux
from .checks.adb import ACCESS_ADB_ROOT, ACCESS_SU_0, ACCESS_SU_C, Adb, AdbError, android_user, app_pids, parse_version_info, shell_quote, shell_uid, valid_package
from .hooks.doctor import EXEC_MARK, SERVER_VERSION_CMD, parse_server_version
from .models import Target, now_iso
from .proc import run_captured
from .usbmux import UsbmuxError

SCAN_SECONDS = 6.0
SU_SECONDS = 3.0                        # 기기 화면의 루트 권한 요청에 답이 없을 때 기다리는 시간
SSH_PORTS = (22, 44, 2222)              # 탈옥 도구가 SSH 를 여는 포트: OpenSSH, dropbear(checkra1n·palera1n), 대체 포트
FRIDA_PORT = 27042
PLATFORM_NAME = {"android": "Android", "ios": "iOS"}
STATE_KO = {"ready": "사용 가능", "unauthorized": "승인 필요", "offline": "응답 없음", "locked": "잠김", "untrusted": "신뢰 필요", "error": "오류"}
UNKNOWN = "확인 안 됨"
SU_SILENT, SU_REFUSED = "su 응답 없음", "su 권한 거부"
# adb devices 의 상태 → (state, 문장)
ADB_STATES: dict[str, tuple[str, str]] = {
    "device": ("ready", ""),
    "unauthorized": ("unauthorized", "USB 디버깅 미승인 → 기기 화면의 'USB 디버깅 허용' 창에서 허용 (창이 없으면 개발자 옵션의 'USB 디버깅 권한 승인 취소' 후 케이블 다시 연결)"),
    "authorizing": ("unauthorized", "USB 디버깅 승인 대기 중 → 기기 화면의 'USB 디버깅 허용' 창에서 허용"),
    "connecting": ("offline", "연결하는 중 → 잠시 뒤 다시 확인"),
    "offline": ("offline", "기기가 adb 에 응답하지 않음 → 케이블 다시 연결, 계속되면 adb kill-server 실행 후 재시도"),
    "no permissions": ("error", "USB 접근 권한 없음 → udev 규칙 추가 (Debian/Ubuntu: apt install android-sdk-platform-tools-common) 후 케이블 다시 연결"),
    "recovery": ("error", "복구 모드 → 정상 부팅 후 재시도"), "sideload": ("error", "복구 모드(sideload) → 정상 부팅 후 재시도"),
    "rescue": ("error", "복구 모드(rescue) → 정상 부팅 후 재시도"), "bootloader": ("error", "부트로더 모드 → 정상 부팅 후 재시도"),
}
ADB_SILENT = "adb 서버 응답 없음 → 잠시 뒤 다시 확인, 계속되면 adb kill-server 실행"
MUX_SILENT = "iPhone 연결 서비스(usbmuxd) 응답 시간 초과 → iPhone 을 다시 연결, 계속되면 PC 재부팅"
ADB_MISSING = "adb 없음 → Android SDK Platform-Tools 설치 후 PATH 등록 (developer.android.com/tools/releases/platform-tools)"
NO_ANSWER = "기기 응답 없음 (제한 시간 초과) → 화면 잠금 해제 후 케이블 다시 연결"
BEFORE_UNLOCK = "재부팅 뒤 한 번도 잠금을 풀지 않음 → 화면 잠금 해제 (그 전에는 앱 실행과 앱 데이터 읽기 불가)"
UNTRUSTED = "이 컴퓨터를 신뢰하지 않음 → 기기 잠금 해제 후 '이 컴퓨터를 신뢰' 창에서 신뢰 선택 (창이 없으면 케이블 다시 연결" + ("" if sys.platform == "win32" else ", 그래도 없으면 idevicepair pair 실행") + ")"
LOCKED = "기기 잠김 → 암호를 입력해 잠금 해제 후 다시 확인"
HINTS = {"android": "연결된 Android 기기 없음 → 개발자 옵션의 USB 디버깅 켜기, 데이터 전송이 되는 케이블 확인" + (", 제조사 USB 드라이버(Google USB Driver) 설치" if sys.platform == "win32" else ""),
         "ios": "연결된 iOS 기기 없음 → 케이블 연결 후 잠금 해제, '이 컴퓨터를 신뢰' 창에서 신뢰 선택"}
_ADB_LINE = re.compile(rf"^(\S.*?)\s+({'|'.join(ADB_STATES)})(?=\s|$)(.*)$")          # 시리얼에 빈칸이 있을 수 있다: (no serial number), Wi-Fi 디버깅 이름의 (2)
_ADB_OTHER = re.compile(r"^(\S+)\s+(\w+)(.*)$")
_PROP = re.compile(r"^\[([^\]]+)\]: \[(.*)\]$", re.M)
_USER_STATE = re.compile(r"^\s*User (\d+):.*?\binstalled=(true|false)", re.M)


def together(jobs: dict[str, Callable[[], Any]], until: float) -> dict[str, Any]:
    """jobs 를 동시에 실행하고 until(monotonic) 까지 끝난 답만 모은다. 예외는 답 자리에 넣고, 끝나지 않은 스레드는 기다리지 않는다."""
    done: dict[str, Any] = {}

    def work(name: str, job: Callable[[], Any]) -> None:
        try:
            done[name] = job()
        except Exception as e:  # noqa: BLE001 - 확인 하나의 실패가 다른 확인을 막지 않는다
            done[name] = e
    threads = [threading.Thread(target=work, args=item, daemon=True, name=f"devices-{item[0]}") for item in jobs.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, until - time.monotonic()))
    return dict(done)


def _left(until: float, most: float = SCAN_SECONDS) -> float:
    return max(0.2, min(most, until - time.monotonic()))


def _timed_out(e: Any) -> bool:
    return isinstance(getattr(e, "__cause__", None), subprocess.TimeoutExpired)


def _with_action(problem: Any, action: str) -> str:
    """할 일이 이미 적힌 문장에는 덧붙이지 않는다."""
    return str(problem) if "→" in str(problem) else f"{problem} → {action}"


class _Timed:
    """until 까지만 기다리는 adb 셸. 답 없는 기기에 보낸 adb 프로세스가 확인이나 프로그램이 끝난 뒤까지 남지 않게 한다."""

    def __init__(self, adb: Any, until: float):
        self.adb, self.until = adb, until

    def shell(self, cmd: str, timeout: float = SCAN_SECONDS) -> str:
        return self.adb.shell(cmd, timeout=_left(self.until, timeout))


def _row(platform: str, device_id: str, connection: str, state: str = "ready", message: str = "") -> dict[str, Any]:
    """기기 한 항목. root 는 Android 의 su·adb root 사용 가능 여부(yes | no | unknown). iOS 는 SSH 없이 알 수 없어 늘 unknown 이고 root_text 와
    ssh_ports 에 SSH 응답만 적는다. app 은 프로젝트가 없거나 다른 플랫폼의 기기이거나 기기를 읽지 못했으면 None 이다. app.installed·app.running·frida.running 의 None 은 확인하지 못함."""
    return {"platform": platform, "id": device_id, "connection": connection, "name": "", "model": "", "os": "", "os_version": "", "abi": "",
            "state": state, "message": message, "actions": [], "root": "unknown", "root_text": UNKNOWN, "ssh_ports": [],
            "app": None, "frida": _frida(None, None, None, None), "selected": False, "why": ""}


def frida_host() -> str | None:
    """PC 에 설치된 frida 버전. frida 를 불러오지 않고 패키지 정보만 읽는다."""
    try:
        return metadata.version("frida")
    except metadata.PackageNotFoundError:
        return None


def _frida(running: bool | None, version: str | None, source: str | None, host: str | None) -> dict[str, Any]:
    """source: running(실행 중인 서버에 물음) | exec(기기의 파일을 실행) | filename(파일 이름). 이름으로만 읽은 버전은 PC 와 비교하지 않는다."""
    match = "미확인" if not (host and version) or source == "filename" else "일치" if host == version else "불일치"
    parts = [UNKNOWN if running is None else "실행 중" if running else "실행 안 됨"]
    if version:
        parts.append(f"{version}{' (파일 이름 기준)' if source == 'filename' else ''}" if running else f"기기 파일 {version}")
        parts += [f"PC 와 {match}"] if match != "미확인" else ["PC 에 frida 없음"] if not host else []
    elif running:
        parts.append(f"버전 {UNKNOWN}")
    return {"running": running, "version": version, "source": source, "host": host, "match": match, "text": ", ".join(parts)}


def _app(package: str, installed: bool | None = None, version: Any = None, code: Any = None, running: bool | None = None, pid: int | None = None, note: str = "") -> dict[str, Any]:
    return {"id": package, "installed": installed, "version": str(version or ""), "version_code": str(code or ""), "running": running, "pid": pid, "note": note}


# ---------------------------------------------------------------- Android

def _adb_list(until: float) -> tuple[list[dict[str, Any]], str]:
    """`adb devices -l` 의 기기와 도구 문제. 기기 쪽 상태 문장은 ADB_STATES 가 정한다."""
    if not shutil.which("adb"):
        return [], ADB_MISSING
    try:
        out = run_captured(["adb", "devices", "-l"], timeout=_left(until), encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return [], ADB_SILENT
    except OSError as e:
        return [], f"adb 실행 실패: {e} → adb 설치 상태 확인"
    if out.returncode != 0:
        return [], f"adb 서버 오류: {' '.join(out.stderr.split())[:200] or f'종료 코드 {out.returncode}'} → adb kill-server 실행 후 재시도"
    rows = []
    for line in out.stdout.splitlines():
        found = _ADB_LINE.match(line.strip()) or _ADB_OTHER.match(line.strip())
        if not found or line.startswith(("List of", "adb ", "* ")):                    # 머리글과 서버를 시작하며 내는 안내 줄
            continue
        serial, word, rest = found.groups()
        state, message = ADB_STATES.get(word, ("error", f"adb 상태 {word} → 케이블 다시 연결 후 재시도"))
        row = _row("android", serial, _adb_connection(serial), state, message)
        model = re.search(r"\bmodel:(\S+)", rest)
        row["model"] = row["name"] = model.group(1).replace("_", " ") if model else ""
        rows.append(row)
    return rows, ""


def _adb_connection(serial: str) -> str:
    if serial.startswith(("emulator-", "127.0.0.1:", "localhost:")):
        return "에뮬레이터"
    return "Wi-Fi" if re.search(r":\d+$|\._adb-tls-", serial) else "USB"


def _root(adb: _Timed) -> tuple[str, str]:
    """checks.adb 가 앱 데이터를 읽을 때 쓰는 순서와 같다: adb root 셸, su -c(Magisk·SuperSU), su 0 sh -c(AOSP). 찾은 방법은 root_text 에."""
    if shell_uid(adb) == 0:
        return "yes", ACCESS_ADB_ROOT
    refused = ""
    for command, how in (("su -c id 2>&1", ACCESS_SU_C), ("su 0 sh -c id 2>&1", ACCESS_SU_0)):
        answered = _left(adb.until, SU_SECONDS) >= SU_SECONDS                          # 남은 시간이 모자라 끊은 것은 su 가 답하지 않은 것과 다르다
        try:
            out = adb.shell(command, timeout=SU_SECONDS)
        except AdbError as e:
            if _timed_out(e):
                return "unknown", SU_SILENT if answered else UNKNOWN
            continue
        if "uid=0" in out:
            return "yes", how
        if re.search(r"denied|not allowed", out, re.I):
            refused = SU_REFUSED
    return "no", refused or "su 없음"


def _app_android(adb: Any, target: Target) -> dict[str, Any]:
    """`dumpsys package` 한 번으로 설치 사용자와 버전, ps 로 실행 여부."""
    pkg = target.package
    try:
        user = android_user(target)
    except ValueError:
        user = None
    out = adb.shell(f"dumpsys package {shell_quote(pkg)}")
    found = re.search(rf"^\s*Package \[{re.escape(pkg)}\]", out, re.M)
    users = {int(u): state == "true" for u, state in reversed(_USER_STATE.findall(out[found.start():]))} if found else {}      # 앞의 것이 쓰는 앱, 뒤는 업데이트로 가려진 시스템 앱
    if user is None:
        user = next((u for u in sorted(users) if users[u]), 0)
    installed = bool(found) and users.get(user, not users)
    if not installed:
        return _app(pkg, False, note=f"Android 사용자 {user} 에 없음" if found else "")
    info = parse_version_info(out[found.start():])                                      # type: ignore[union-attr]
    pids = app_pids(adb, pkg, user)
    return _app(pkg, True, info["version_name"], info["version_code"], None if pids is None else bool(pids), pids[0] if pids else None, f"Android 사용자 {user}" if user else "")


def _server_pid(adb: Any) -> int | None:
    """frida-server 프로세스. 실행 파일 이름에 버전을 붙여 둔 경우(frida-server-17.2.0-android-arm64)도 찾는다."""
    for line in adb.shell("ps -A").splitlines():
        parts = line.split()
        if len(parts) > 2 and parts[1].isdigit() and "frida-server" in parts[-1]:
            return int(parts[1])
    return None


def _running_server(adb: Any, how: str, pid: int | None) -> tuple[bool, str | None]:
    """루트 셸로 본 (실행 여부, 실행 중인 서버의 버전). 기기에 파일이 여럿이면 실행 중인 것의 버전은 그 프로세스만 안다. 프로세스 이름을 바꿔 둔
    서버는 기본 포트의 대기 소켓으로 찾는다."""
    script = f"[ -d /proc/{pid} ] && {{ /proc/{pid}/exe --version 2>/dev/null; echo {EXEC_MARK}{pid}; }}" if pid else "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"
    out = adb.shell(script if how == ACCESS_ADB_ROOT else f"{'su -c' if how == ACCESS_SU_C else 'su 0 sh -c'} {shell_quote(script)}")
    if pid:
        return EXEC_MARK in out, parse_server_version(out)[0]
    return any(len(p) > 3 and p[1].upper().endswith(f":{FRIDA_PORT:04X}") and p[3] == "0A" for p in map(str.split, out.splitlines())), None


def _android(row: dict[str, Any], adb: Any, target: Target | None, host: str | None, until: float) -> None:
    pkg = target.package if target is not None and target.platform == "android" and valid_package(target.package) else ""
    first, later = _Timed(adb, until - 1.4), _Timed(adb, until - 0.3)                   # 앞의 확인이 끝까지 늦어져도 뒤의 버전 확인에 쓸 시간을 남긴다
    jobs: dict[str, Callable[[], Any]] = {
        "props": lambda: dict(_PROP.findall(first.shell("getprop").replace("\r", ""))), "root": lambda: _root(first),
        "user": lambda: first.shell("am get-started-user-state 0 2>&1"), "server": lambda: _server_pid(first)}
    if pkg:
        jobs["app"] = lambda: _app_android(first, target)                               # type: ignore[arg-type]
    got = together(jobs, until - 1.1)
    props = got.get("props")
    if not isinstance(props, dict):
        row.update(state="offline", message=NO_ANSWER if props is None or _timed_out(props) else _with_action(f"기기 정보 읽기 실패: {props}", "케이블 다시 연결 후 재시도"))
        return
    if props.get("ro.kernel.qemu") == "1" or props.get("ro.boot.qemu") == "1" or props.get("ro.hardware") in ("goldfish", "ranchu", "vbox86"):
        row["connection"] = "에뮬레이터"
    maker, model = props.get("ro.product.manufacturer", ""), props.get("ro.product.model", "")
    release, sdk = props.get("ro.build.version.release", ""), props.get("ro.build.version.sdk", "")
    row.update(model=model or row["model"], name=props.get("ro.product.marketname") or (model if model.lower().startswith(maker.lower()) else f"{maker} {model}").strip() or row["name"],
               os=f"Android {release or '?'}" + (f" (API {sdk})" if sdk else ""), os_version=release, abi=props.get("ro.product.cpu.abi", ""))
    if "RUNNING_LOCKED" in str(got.get("user")):
        row.update(state="locked", message=BEFORE_UNLOCK)
    root = got.get("root")
    if isinstance(root, tuple):
        row["root"], row["root_text"] = root
    if row["root_text"] == SU_SILENT:
        row["actions"].append(f"{SU_SILENT} → 기기 화면의 루트 권한 요청에서 셸(shell) 허용")
    elif row["root_text"] == SU_REFUSED:
        row["actions"].append(f"{SU_REFUSED} → 루트 관리 앱(Magisk 등)에서 셸(shell) 허용")
    if pkg:
        app = got.get("app")
        row["app"] = app if isinstance(app, dict) else _app(pkg)
    pid = got.get("server", 0)
    running = None if isinstance(pid, Exception) or pid == 0 else pid is not None       # 0: 제한 시간 안에 답이 없음
    # 파일의 버전을 물으면 frida-server --version 이 잠깐 실행되므로 프로세스 목록을 읽은 뒤에 묻는다
    jobs = {"file": lambda: parse_server_version(later.shell(SERVER_VERSION_CMD))}
    if running is not None and row["root"] == "yes":
        jobs["server"] = lambda: _running_server(later, row["root_text"], pid)          # type: ignore[arg-type]
    got = together(jobs, until)
    version, source = got["file"] if isinstance(got.get("file"), tuple) else (None, None)
    if isinstance(got.get("server"), tuple):
        running, asked = got["server"]
        version, source = (asked, "running") if asked else (version, source)
    row["frida"] = _frida(running, version, source, host)


# ---------------------------------------------------------------- iOS

def _ios_list(until: float) -> tuple[list[tuple[dict[str, Any], usbmux.MuxDevice]], str]:
    """USB 와 Wi-Fi 로 함께 보이는 기기는 USB 항목 하나로 합친다."""
    try:
        found = usbmux.list_devices(_left(until, usbmux.TIMEOUT))
    except UsbmuxError as e:
        return [], MUX_SILENT if e.kind == "timeout" else _with_action(e, "iPhone 을 다시 연결")
    best: dict[str, usbmux.MuxDevice] = {}
    for dev in sorted(found, key=lambda d: d.connection != "USB"):
        best.setdefault(dev.udid, dev)
    return [(_row("ios", dev.udid, "USB" if dev.connection == "USB" else "Wi-Fi"), dev) for dev in best.values()], ""


def _port(dev: usbmux.MuxDevice, port: int, until: float) -> bool | None:
    """기기의 포트가 열려 있는지. SSH 포트는 첫 줄(SSH-2.0-…)을 받아야 응답으로 본다. 알 수 없으면 None."""
    try:
        with usbmux.connect(dev.device_id, port, _left(until)) as sock:
            if port == FRIDA_PORT:
                return True
            sock.settimeout(_left(until, 3.0))
            return sock.recv(16).startswith(b"SSH-")
    except UsbmuxError as e:
        return False if e.kind == "refused" else None
    except OSError:
        return None


def _app_ios(udid: str, bundle: str, by_frida: bool, paired: bool) -> dict[str, Any]:
    """설치 앱은 페어링한 도구나 frida-server 로만 읽을 수 있다. frida-server 가 있으면 실행 여부까지 안다."""
    if by_frida:
        try:
            device = importlib.import_module("frida").get_device(udid, timeout=2)
            app = next(iter(device.enumerate_applications([bundle], scope="metadata")), None)
        except Exception:  # noqa: BLE001 - frida 미설치·접속 실패 → 다음 방법
            pass
        else:
            if app is None:
                return _app(bundle, False)
            info = app.parameters or {}
            return _app(bundle, True, info.get("version"), info.get("build"), bool(app.pid), app.pid or None)
    if paired and shutil.which("ideviceinstaller"):
        from .checks.ios import Ios, IosError
        try:
            app = next((a for a in Ios(udid).installed_apps() if a.get("CFBundleIdentifier") == bundle), None)
        except IosError as e:
            return _app(bundle, note=str(e))
        return _app(bundle, app is not None, (app or {}).get("CFBundleShortVersionString"), (app or {}).get("CFBundleVersion"))
    return _app(bundle, note="설치 여부는 기기의 frida-server 또는 ideviceinstaller 가 있어야 확인")


def _ios(row: dict[str, Any], dev: usbmux.MuxDevice, target: Target | None, host: str | None, until: float) -> None:
    jobs: dict[str, Callable[[], Any]] = {"values": lambda: usbmux.lockdown_values(dev.device_id, timeout=_left(until)), "pair": lambda: usbmux.pair_state(dev, _left(until))}
    jobs |= {str(port): lambda port=port: _port(dev, port, until) for port in (*SSH_PORTS, FRIDA_PORT)}
    got = together(jobs, until - 0.8)
    values, pair = got.get("values"), got.get("pair")
    if isinstance(values, dict) and values:
        version, build = values.get("ProductVersion", ""), values.get("BuildVersion", "")
        family = "iPadOS" if values.get("DeviceClass") == "iPad" else "iOS"
        row.update(name=values.get("DeviceName", ""), model=values.get("ProductType", ""), os=f"{family} {version or '?'}" + (f" ({build})" if build else ""), os_version=version)
    if pair in ("untrusted", "locked"):
        row.update(state=pair, message=UNTRUSTED if pair == "untrusted" else LOCKED)
    elif isinstance(values, dict) and pair != "paired":
        row["actions"].append("신뢰 여부 확인 안 됨 → 앱 목록이나 시스템 로그 읽기가 실패하면 '이 컴퓨터를 신뢰' 다시 선택")
    elif not isinstance(values, dict):
        silent = values is None or getattr(values, "kind", "") == "timeout"
        row.update(state="offline" if silent else "error", message=NO_ANSWER if silent else _with_action(values, "케이블 다시 연결 후 재시도"))
    row["ssh_ports"] = [port for port in SSH_PORTS if got.get(str(port)) is True]
    if row["ssh_ports"]:
        row["root_text"] = f"SSH 응답 있음 (포트 {', '.join(map(str, row['ssh_ports']))})"
    running = got.get(str(FRIDA_PORT))
    row["frida"] = _frida(running if isinstance(running, bool) else None, None, None, host)
    if target is not None and target.platform == "ios" and target.package:
        app = together({"app": lambda: _app_ios(dev.udid, target.package, running is True, pair == "paired")}, until).get("app")
        row["app"] = app if isinstance(app, dict) else _app(target.package)


# ---------------------------------------------------------------- 전체

def _simulated(target: Target) -> dict[str, Any]:
    """시뮬레이션 기기 한 항목. 점검·후킹이 쓰는 시뮬레이션 백엔드의 값을 읽어 다른 화면과 같은 기기로 보인다."""
    host = frida_host()
    if target.platform == "ios":
        from .checks.ios import DemoIos
        ios = DemoIos()
        info = ios.info()
        row = _row("ios", "demo", "USB")
        row.update(name=info["DeviceName"], model=info["ProductType"], os=f"iOS {info['ProductVersion']} ({info['BuildVersion']})", os_version=info["ProductVersion"],
                   ssh_ports=[22], root_text="SSH 응답 있음 (포트 22)", app=_app(target.package), frida=_frida(True, None, None, host))
        app = next((a for a in ios.installed_apps() if a["CFBundleIdentifier"] == target.package), None)
        row["app"] = _app(target.package, app is not None, (app or {}).get("CFBundleShortVersionString"), (app or {}).get("CFBundleVersion"), None if app is None else True)
        return row
    from .checks.demo import make_adb
    row = _row("android", "demo", "에뮬레이터")
    _android(row, make_adb("demo", evidence_dir=target.evidence_dir), target, host, time.monotonic() + SCAN_SECONDS)
    row.update(root="yes", root_text=ACCESS_SU_C, actions=[], abi=row["abi"] or "x86_64", frida=_frida(True, host, "exec" if host else None, host))
    return row


def _choose(rows: list[dict[str, Any]], target: Target | None) -> tuple[str | None, str]:
    """프로젝트가 쓰는 기기를 표시하고 (id, 문장)을 돌려준다. target.device 가 없으면 점검이 쓰는 도구와 같이 하나뿐인 기기를 쓴다. iOS 점검은 UDID 를
    지정하지 않으면 USB 로 연결한 기기만 본다 (checks.ios)."""
    if target is None:
        for row in rows:
            row["why"] = "프로젝트 없음"
        return None, "프로젝트 없음 → -p 로 설정 파일을 지정하면 점검 대상 기기를 표시"
    name = PLATFORM_NAME.get(target.platform, target.platform)
    mine = [r for r in rows if r["platform"] == target.platform]
    wanted = str(target.device or "")
    if wanted:
        chosen = [r for r in mine if (usbmux.same_udid(r["id"], wanted) if target.platform == "ios" else r["id"] == wanted)]
        why, other = "target.device 로 지정", "target.device 와 다른 기기"
        text = f"target.device 로 지정한 기기 {wanted} 연결 없음 → 그 기기를 연결하거나 xraygun devices --use <ID> 로 변경" if not chosen else ""
    else:
        usable = [r for r in mine if target.platform != "ios" or r["connection"] == "USB"]
        chosen = usable if len(usable) == 1 else []
        why = f"하나뿐인 {name} 기기" if len(mine) == 1 else f"USB 로 연결한 하나뿐인 {name} 기기"
        other = f"{name} 기기 {len(mine)}대, target.device 미지정" if usable else "USB 케이블로 연결하지 않음"
        text = (f"점검할 {name} 기기 없음" if not mine else f"{name} 기기가 Wi-Fi 로만 연결됨 → USB 케이블로 연결" if not usable
                else f"{name} 기기 {len(usable)}대 연결, target.device 미지정 → xraygun devices --use <ID> 로 점검할 기기 선택")
    for row in rows:
        row["selected"] = row in chosen
        row["why"] = why if row["selected"] else other if row in mine else f"프로젝트 플랫폼({name})과 다름"
    return (chosen[0]["id"], why) if chosen else (None, text)


def _advise(row: dict[str, Any]) -> None:
    """프로젝트가 쓰는 기기에서 점검 전에 할 일."""
    app, frida = row["app"], row["frida"]
    if app and app["installed"] is False:
        row["actions"].append(f"대상 앱 {app['id']} 미설치{' (' + app['note'] + ')' if app['note'] else ''} → 앱 설치 또는 target.package 확인")
    if frida["match"] == "불일치":
        row["actions"].append(f"frida-server {frida['version']} 과 PC 의 frida {frida['host']} 불일치 → 같은 버전으로 교체")


def _probe(rows: list[dict[str, Any]], jobs: dict[str, Callable[[], None]], until: float) -> list[dict[str, Any]]:
    """기기마다 확인(jobs: id → 자기 항목을 채우는 함수)을 실행하고 항목을 돌려준다. 끝나지 않았거나 실패한 기기는 그렇게 적는다."""
    answers = together(jobs, until)
    for row in rows:
        failed = answers.get(row["id"])
        if failed:
            row.update(state="error", message=f"기기 확인 실패: {type(failed).__name__}: {failed} → 케이블 다시 연결 후 재시도")
        elif row["id"] in jobs and row["id"] not in answers:
            row.update(state="offline", message=NO_ANSWER)
    return [{**row, "actions": list(row["actions"])} for row in rows]                   # 늦게 끝난 스레드가 돌려준 값을 바꾸지 않게 한다


def _scan_android(target: Target | None, host: str | None, until: float) -> tuple[list[dict[str, Any]], str]:
    rows, problem = _adb_list(until - 1.5)
    return _probe(rows, {row["id"]: lambda row=row: _android(row, Adb(row["id"]), target, host, until - 0.1) for row in rows if row["state"] == "ready"}, until), problem


def _scan_ios(target: Target | None, host: str | None, until: float) -> tuple[list[dict[str, Any]], str]:
    found, problem = _ios_list(until - 1.5)
    return _probe([row for row, _ in found], {row["id"]: lambda row=row, dev=dev: _ios(row, dev, target, host, until - 0.1) for row, dev in found}, until), problem


def scan(target: Target | None = None, *, seconds: float = SCAN_SECONDS) -> dict[str, Any]:
    """연결된 기기를 모두 확인한다. target 은 프로젝트의 진단 대상 (없으면 점검 대상 기기와 앱 정보가 빠진다)."""
    started = time.monotonic()
    until = started + seconds
    failures: list[tuple[str, str, str]] = []
    rows: list[dict[str, Any]] = []
    simulated = target is not None and target.device == "demo"
    host = frida_host()
    if simulated:
        rows = [_simulated(target)]                                                     # type: ignore[arg-type]
    else:
        got = together({"android": lambda: _scan_android(target, host, until - 0.1), "ios": lambda: _scan_ios(target, host, until - 0.1)}, until)
        for platform, tool, silent in (("android", "adb", ADB_SILENT), ("ios", "usbmuxd", MUX_SILENT)):
            answer = got.get(platform)
            found, problem = answer if isinstance(answer, tuple) else ([], silent if answer is None else f"{PLATFORM_NAME[platform]} 기기 확인 실패: {type(answer).__name__}: {answer}")
            rows += found
            failures += [(platform, tool, problem)] if problem else []
    selected, choice = _choose(rows, target)
    for row in rows:
        if row["selected"]:
            _advise(row)
    wanted = [target.platform] if target is not None else list(PLATFORM_NAME) if not rows else []
    problems = [{"platform": platform, "tool": tool, "message": text if platform in wanted else f"{text} ({PLATFORM_NAME[platform]} 기기를 점검할 때만 필요)", "needed": platform in wanted}
                for platform, tool, text in failures]
    hints = [HINTS[p] for p in wanted if p in HINTS and not any(p == r["platform"] for r in [*rows, *problems])]
    project = None if target is None else {"platform": target.platform, "package": target.package, "device": target.device}
    return {"devices": rows, "problems": problems, "hints": hints, "selected": selected, "choice": choice, "project": project, "frida_host": host,
            "simulated": simulated, "scanned": now_iso(), "took": round(time.monotonic() - started, 2)}


def summary(row: dict[str, Any]) -> str:
    """기기 한 줄 요약 (doctor)."""
    parts = [PLATFORM_NAME.get(row["platform"], row["platform"]), row["name"] or row["model"] or "이름 확인 안 됨", row["id"], row["connection"], row["os"], row["abi"], STATE_KO.get(row["state"], row["state"])]
    if row["state"] in ("ready", "locked"):
        parts += [f"{'루트' if row['platform'] == 'android' else '탈옥'}: {root_label(row)}", f"frida-server: {row['frida']['text']}"]
    return ", ".join(p for p in parts if p)


def root_label(row: dict[str, Any]) -> str:
    if row["platform"] == "ios" or row["root"] == "unknown":
        return row["root_text"]
    return f"사용 가능, {row['root_text']}" if row["root"] == "yes" else f"사용 불가, {row['root_text']}"
