"""iOS 기기 백엔드 (libimobiledevice CLI 래퍼) 및 시뮬레이션 백엔드.

실기기 점검은 탈옥 없이 가능한 범위(기기 정보, 설치 앱 목록, 시스템 로그, 스크린샷)를 대상으로 한다.
필요 도구: idevice_id, ideviceinfo, ideviceinstaller, idevicesyslog, idevicescreenshot (libimobiledevice).
idevice_id·ideviceinfo 가 없는 PC(Windows)에서는 연결 확인과 기본 기기 정보를 usbmuxd 에 직접 묻는다 (xraygun.usbmux). 나머지는 도구가 있어야 한다.

도구 버전별 출력 차이를 이 모듈에서 흡수한다.
- idevicesyslog: 상태 줄은 master `[connected:UDID]` / 1.3.0 `[connected]`(UDID 없음) 두 형식, 로그 줄은 1.3.0 이후 기기명 없음,
  master(os_trace)는 시각에 마이크로초. `-p` 는 1.2.x 이전 미지원(로컬 필터)이고 1.3.0 이후는 접두 일치(`-p Foo` 가 FooBank 줄도
  통과)이므로 지원 여부와 무관하게 프로세스명 정확 일치로 후처리한다.
- ideviceinstaller: 1.1.x `-l -o <option> [-o xml]`, 1.2.0 이후 `list --user|--system|--all [--xml]` 명령 구문. `--help` 출력의
  "COMMANDS:" 로 판별해 인스턴스별로 캐시한다. 텍스트 출력은 머리글 행의 열 이름으로 해석한다(1.1.1 기본 2열은 CFBundleVersion).
- idevicescreenshot·ideviceinfo: 오류를 stdout 으로 내고 비정상 종료하므로 종료 코드 기준(strict)으로 실패를 판정한다.
"""
from __future__ import annotations

import csv
import plistlib
import random
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .. import usbmux
from ..proc import run_captured


class IosError(RuntimeError):
    pass


# idevicesyslog 로그 한 줄 (버전별 형식):
#   1.2.x 이전(syslog_relay 원문): "Nov  8 10:00:00 iPhone DemoApp(UIKitCore)[412] <Notice>: message"  (기기명 포함)
#   1.3.0:                          "Nov  8 10:00:00 DemoApp(UIKitCore)[412] <Notice>: message"         (기기명 없음)
#   master(os_trace):               "Nov  8 10:00:00.123456 DemoApp(UIKitCore)[412] <Notice>: message"  (마이크로초)
# host 는 기기명 토큰(있을 때만), proc 는 프로세스명, 괄호 안은 서브시스템(선택).
SYSLOG_LINE_RX = re.compile(
    r"^\S+ +\d+ \d\d:\d\d:\d\d(?:\.\d+)? (?:(?P<host>[^\s\[(<]+) )?(?P<proc>[^\s\[(<][^\[(]*?)(?:\([^()]*\))?\[\d+\] <\w+>:")
# 도구 자체 상태 줄: master "[connected:UDID]" / 1.3.0 "[connected]" (UDID 없음), "[disconnected...]" 도 같은 두 형식
SYSLOG_STATUS_RX = re.compile(r"^\[(?:dis)?connected(?::[^\]]*)?\]$")
_OPTION_ERROR_MARKERS = ("unrecognized option", "invalid option", "unknown option", "illegal option")

# ideviceinstaller 명령 구문
INSTALLER_SYNTAX_LEGACY = "legacy"      # 1.1.x: -l -o <option> [-o xml]
INSTALLER_SYNTAX_COMMAND = "command"    # 1.2.0 이후: list --user|--system|--all [--xml]
INSTALLER_OPTION_FLAGS = {"list_user": "--user", "list_system": "--system", "list_all": "--all"}
# 1.1.1 텍스트 출력(print_apps_header)의 기본 열: 머리글이 없을 때의 열 이름
INSTALLER_TEXT_COLUMNS: tuple[str, ...] = ("CFBundleIdentifier", "CFBundleVersion", "CFBundleDisplayName")
APPS_CACHE_TTL = 120.0                  # 설치 앱 목록 캐시 유지 시간(초): 30초 주기 플러그인이 매번 전체 목록을 재조회하지 않도록

# idevicescreenshot 의 개발자 디스크 이미지 관련 실패 문구 (iOS 17 이상 판별에 사용)
DDI_MARKERS = ("developer disk image", "developerdiskimage")


def syslog_process(line: str) -> str | None:
    """로그 한 줄의 프로세스명. idevicesyslog 형식이 아니면 None (기기명 토큰이 있으면 그 뒤의 이름)."""
    m = SYSLOG_LINE_RX.match(line)
    return m.group("proc").strip() if m else None


def _syslog_process_names(line: str) -> tuple[str, ...]:
    """프로세스명 후보. 기기명이 없는 1.3.0 형식에서 공백이 든 프로세스명("Demo App")은 기기명+프로세스명으로도 해석되므로
    두 해석을 모두 돌려준다 (정확 일치 필터에서 어느 쪽이든 일치하면 해당 프로세스의 줄)."""
    m = SYSLOG_LINE_RX.match(line)
    if not m:
        return ()
    proc = m.group("proc").strip()
    host = m.group("host")
    return (proc, f"{host} {proc}") if host else (proc,)


def is_syslog_status_line(line: str) -> bool:
    """idevicesyslog 자체 상태 줄([connected] / [connected:UDID] / [disconnected...]) 여부."""
    return SYSLOG_STATUS_RX.match(line.strip()) is not None


def filter_syslog(text: str, process: str | None = None) -> str:
    """idevicesyslog 자체 상태 줄과 빈 줄을 제거하고, process 지정 시 해당 프로세스 줄만 남긴다 (정확 일치).

    레코드 머리줄(시각·프로세스·pid)이 없는 줄은 다중 줄 메시지의 연속 줄로 보고 직전 머리줄의 판정을 따른다.
    """
    out: list[str] = []
    keep = process is None
    for line in text.splitlines():
        s = line.strip()
        if not s or SYSLOG_STATUS_RX.match(s):
            continue
        if process is not None:
            names = _syslog_process_names(line)
            if names:
                keep = process in names
            if not keep:
                continue
        out.append(line)
    return "\n".join(out) + ("\n" if out else "")


def _text(data: Any) -> str:
    if data is None:
        return ""
    return data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data)


def _detail(*outputs: Any, limit: int = 200) -> str:
    """오류 문구용 출력 요약: stdout·stderr 의 비어 있지 않은 마지막 줄들."""
    lines: list[str] = []
    for o in outputs:
        lines += [l.strip() for l in _text(o).splitlines() if l.strip()]
    return " / ".join(lines[-2:])[:limit]


def _option_unsupported(stdout: str, stderr: str) -> bool:
    """옵션 미지원으로 종료했는지 판별 (getopt 오류 메시지 또는 사용법 출력)."""
    low = (stderr + "\n" + stdout).lower()
    return any(m in low for m in _OPTION_ERROR_MARKERS) or stdout.lstrip().lower().startswith("usage:")


def parse_installer_text(text: str) -> list[dict[str, Any]]:
    """ideviceinstaller 텍스트 출력(CSV: 머리글 행 + `id, "값", "값"` 행) 해석.

    머리글 행(CFBundleIdentifier 로 시작)의 열 이름으로 값을 매핑하고, 머리글이 없으면 1.1.1 기본 열
    (CFBundleIdentifier, CFBundleVersion, CFBundleDisplayName)을 쓴다. "Total: N apps" 요약 줄은 무시한다.
    """
    columns = list(INSTALLER_TEXT_COLUMNS)
    rows: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("Total"):
            continue
        if s.startswith("CFBundleIdentifier"):
            columns = [c.strip() for c in s.split(",")]
            continue
        rows.append(line)
    apps: list[dict[str, Any]] = []
    for parts in csv.reader(rows, skipinitialspace=True):
        parts = [p.strip() for p in parts]
        if not parts or "." not in parts[0]:
            continue
        app = {col: parts[i] for i, col in enumerate(columns) if col and i < len(parts)}
        if app.get("CFBundleIdentifier"):
            apps.append(app)
    return apps


class Ios:
    """libimobiledevice 명령행 도구 래퍼."""

    REQUIRED = ("idevice_id", "ideviceinfo")

    def __init__(self, udid: str | None = None):
        self.udid = udid
        self._syslog_filter_supported = True  # idevicesyslog -p 지원 여부 (구버전에서 미지원이면 로컬 필터)
        self._installer_syntax: str | None = None   # ideviceinstaller 구문 (첫 호출 시 --help 로 판별, 캐시)
        self._apps_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}   # option → (조회 시각, 목록)

    @property
    def description(self) -> str:
        return f"{'usbmuxd' if self._missing() else 'libimobiledevice'}{' -u ' + self.udid if self.udid else ''}"

    def _udid_args(self) -> list[str]:
        return ["-u", self.udid] if self.udid else []

    def _missing(self) -> list[str]:
        return [t for t in self.REQUIRED if not shutil.which(t)]

    def available(self) -> tuple[bool, str]:
        missing = self._missing()
        try:
            if missing:
                devices = list(dict.fromkeys(d.udid for d in usbmux.list_devices() if d.connection == "USB" or (self.udid and usbmux.same_udid(d.udid, self.udid))))
            else:
                out = run_captured(["idevice_id", "-l"], timeout=15, encoding="utf-8", errors="replace")
                devices = [l.split()[0] for l in out.stdout.splitlines() if l.strip()]
        except usbmux.UsbmuxError as e:
            return False, f"libimobiledevice 도구 없음: {', '.join(missing)} (설치 후 PATH 확인), {e}"
        except (OSError, subprocess.TimeoutExpired) as e:
            return False, f"idevice_id 실행 실패: {e}"
        if not devices:
            return False, "연결된 iOS 기기 없음 (USB 연결/신뢰 설정 확인)"
        if self.udid:
            if not any(usbmux.same_udid(self.udid, d) for d in devices):
                return False, f"UDID {self.udid} 기기가 연결되어 있지 않음 (연결됨: {', '.join(devices)})"
        elif len(devices) > 1:
            return False, f"기기 2대 이상 연결 → target.device 에 UDID 지정 필요 (연결됨: {', '.join(devices)})"
        return True, "ok"

    def run(self, tool: str, args: list[str], timeout: int = 20, binary: bool = False, strict: bool = False) -> Any:
        """도구 실행 후 stdout 반환. 비정상 종료는 strict=True 이면 무조건, 아니면 stdout 이 비어 있을 때 IosError.

        idevicescreenshot·ideviceinfo 는 오류 문구를 stdout 으로 내므로 strict 로 호출한다 (stdout+stderr 를 오류 문구에 포함).
        """
        if not shutil.which(tool):
            raise IosError(f"{tool} 실행 파일을 찾을 수 없음")
        cmd = [tool] + self._udid_args() + args
        try:
            out = run_captured(cmd, timeout=timeout, **({} if binary else {"encoding": "utf-8", "errors": "replace"}))
        except (OSError, subprocess.TimeoutExpired) as e:
            raise IosError(f"{tool} 실패: {e}") from e
        if out.returncode != 0 and (strict or not out.stdout):
            detail = _detail(out.stdout if strict else None, out.stderr)
            raise IosError(f"{tool} 실패 (종료 코드 {out.returncode}): {detail or '출력 없음'}")
        return out.stdout

    def info(self, key: str | None = None, domain: str | None = None) -> Any:
        """ideviceinfo. key 지정 시 값 문자열, 미지정 시 {키: 값} dict. 비정상 종료(기기 없음·lockdownd 오류)는 IosError."""
        if not domain and not shutil.which("ideviceinfo"):
            return self._usbmux_info(key)
        args: list[str] = []
        if domain:
            args += ["-q", domain]
        if key:
            return self.run("ideviceinfo", args + ["-k", key], strict=True).strip()
        out = self.run("ideviceinfo", args + ["-x"], strict=True)
        try:
            data = plistlib.loads(out.encode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            result: dict[str, str] = {}
            for line in self.run("ideviceinfo", args, strict=True).splitlines():
                if ": " in line:
                    k, _, v = line.partition(": ")
                    result[k.strip()] = v.strip()
            return result

    def _usbmux_info(self, key: str | None) -> Any:
        """ideviceinfo 없이 lockdownd 가 페어링 전에도 주는 값 (기기 이름, 모델, 버전). 나머지 키는 빈 값이다."""
        try:
            udid = self.udid or next((d.udid for d in usbmux.list_devices() if d.connection == "USB"), None)
            if udid is None:
                raise IosError("연결된 iOS 기기 없음 (USB 연결/신뢰 설정 확인)")
            values = usbmux.lockdown_values(usbmux.find_device(udid).device_id, None)
        except usbmux.UsbmuxError as e:
            raise IosError(f"기기 정보 읽기 실패: {e}") from e
        values.setdefault("UniqueDeviceID", udid)
        return values if key is None else str(values.get(key, ""))

    def installer_syntax(self) -> str:
        """ideviceinstaller 구문 판별: `--help` 출력에 "COMMANDS:" 가 있으면 1.2.0 이후 명령 구문, 아니면 1.1.x 옵션 구문. 캐시."""
        if self._installer_syntax is None:
            try:
                out = run_captured(["ideviceinstaller", "--help"], timeout=15, encoding="utf-8", errors="replace")
                text = (out.stdout or "") + "\n" + (out.stderr or "")
            except (OSError, subprocess.TimeoutExpired):
                text = ""
            self._installer_syntax = INSTALLER_SYNTAX_COMMAND if "COMMANDS:" in text else INSTALLER_SYNTAX_LEGACY
        return self._installer_syntax

    def _installer_args(self, option: str, xml: bool) -> list[str]:
        if self.installer_syntax() == INSTALLER_SYNTAX_COMMAND:
            flag = INSTALLER_OPTION_FLAGS.get(option) or "--" + option.removeprefix("list_")
            return ["list", flag] + (["--xml"] if xml else [])
        return ["-l", "-o", option] + (["-o", "xml"] if xml else [])

    def installed_apps(self, option: str = "list_user", use_cache: bool = True) -> list[dict[str, Any]]:
        """설치 앱 목록. 반환: [{CFBundleIdentifier, CFBundleVersion, CFBundleDisplayName, CFBundleExecutable, ...}]

        XML(plist) 출력을 우선 사용하고 실패하면 텍스트 출력으로 대체한다. 둘 다 실패하면 두 시도의 오류(stderr)를 담은 IosError.
        성공한 결과는 option 별로 APPS_CACHE_TTL 초 동안 캐시한다 (여러 플러그인이 같은 백엔드를 공유).
        """
        cached = self._apps_cache.get(option)
        if use_cache and cached and time.monotonic() - cached[0] < APPS_CACHE_TTL:
            return list(cached[1])
        if not shutil.which("ideviceinstaller"):
            raise IosError("ideviceinstaller 실행 파일을 찾을 수 없음 (설치 앱 목록 조회에 필요)")
        errors: list[str] = []
        try:
            out = self.run("ideviceinstaller", self._installer_args(option, True), timeout=60)
            data = plistlib.loads(out.encode("utf-8"))
            if isinstance(data, list):
                apps = [d for d in data if isinstance(d, dict)]
                self._apps_cache[option] = (time.monotonic(), apps)
                return list(apps)
            errors.append("xml 출력이 목록 형식이 아님")
        except IosError as e:
            errors.append(str(e))
        except Exception as e:  # noqa: BLE001 - XML 미지원·해석 실패 → 텍스트 출력으로 대체
            errors.append(f"xml 해석 실패: {e}")
        try:
            out = self.run("ideviceinstaller", self._installer_args(option, False), timeout=60)
        except IosError as e:
            errors.append(str(e))
            raise IosError("ideviceinstaller 실패 (xml·텍스트 출력 모두 실패): " + " / ".join(errors)) from e
        apps = parse_installer_text(out)
        self._apps_cache[option] = (time.monotonic(), apps)
        return list(apps)

    def _capture(self, cmd: list[str], seconds: float) -> tuple[str, str, int | None]:
        """seconds 동안 명령을 실행한다. 반환: (stdout, stderr, 종료 코드; 시간 내 스스로 종료하지 않았으면 None)."""
        try:
            out = run_captured(cmd, timeout=seconds)
        except subprocess.TimeoutExpired as e:
            return _text(e.stdout), _text(e.stderr), None
        except OSError as e:
            raise IosError(f"{cmd[0]} 실패: {e}") from e
        return _text(out.stdout), _text(out.stderr), out.returncode

    def syslog_sample(self, seconds: float = 4.0, process: str | None = None) -> str:
        """idevicesyslog 를 seconds 동안 실행해 수집한 로그 반환 (process 지정 시 해당 프로세스만).

        idevicesyslog 는 정상 동작 시 종료하지 않으므로, 시간 내에 스스로 종료하거나(옵션 오류, 기기 없음) 로그 없이
        stderr 오류만 출력하면(lockdownd 연결·서비스 시작 실패, 기기 대기) IosError 를 올린다. -p 옵션을 지원하지
        않는 구버전은 전체 로그를 받아 로컬에서 거르고, 지원하는 버전도 접두 일치(-p Foo 가 FooBank 통과)이므로
        프로세스명 정확 일치로 후처리한다. 도구 자체 상태 줄([connected], [connected:UDID])은 제거한다.
        """
        if not shutil.which("idevicesyslog"):
            raise IosError("idevicesyslog 실행 파일을 찾을 수 없음")
        base = ["idevicesyslog"] + self._udid_args()
        if process and not self._syslog_filter_supported:
            out, err, code = self._capture(base, seconds)
        else:
            out, err, code = self._capture(base + (["-p", process] if process else []), seconds)
            if process and code is not None and _option_unsupported(out, err):
                self._syslog_filter_supported = False
                out, err, code = self._capture(base, seconds)
        text = filter_syslog(out, process or None)
        if not text.strip():
            detail = _detail(err.strip() or out.strip())
            if code is not None:
                raise IosError(f"idevicesyslog 조기 종료 (코드 {code}){': ' + detail if detail else ''}")
            if err.strip():
                raise IosError(f"idevicesyslog 로그 수신 없음: {detail}")
        return text

    def screenshot(self, dest: str) -> bool:
        """idevicescreenshot 으로 dest 에 저장. 비정상 종료 또는 저장 확인 실패(저장 메시지·파일 모두 없음)는 IosError."""
        out = self.run("idevicescreenshot", [dest], timeout=30, strict=True)
        if "screenshot saved" not in _text(out).lower() and not Path(dest).is_file():
            raise IosError(f"idevicescreenshot 실패 (저장 확인 메시지·캡처 파일 없음): {_detail(out) or '출력 없음'}")
        return True


SYSLOG_NORMAL = [
    "DemoApp(UIKitCore)[412] <Notice>: Scene activation completed",
    "DemoApp(CFNetwork)[412] <Notice>: Task <A1B2> finished successfully",
    "DemoApp[412] <Notice>: AccountViewController viewDidAppear",
    "DemoApp(Foundation)[412] <Notice>: cache hit for key accounts",
    "DemoApp[412] <Notice>: session refresh_token=<private> expires=3600",   # unified logging 비공개 마스킹 (값 미노출)
]
SYSLOG_LEAK = [
    "DemoApp[412] <Notice>: LoginService request user=demo_user password=P@ssw0rd!",
    "DemoApp[412] <Notice>: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789",
    "DemoApp[412] <Notice>: transfer card=1234-5678-9012-3456 amount=10000",
]


def syslog_timestamp(t: float | None = None) -> str:
    """idevicesyslog 1.3.0 형식의 시각 "Nov  8 10:00:00" (일은 공백 채움, 플랫폼 무관)."""
    lt = time.localtime(t)
    return f"{time.strftime('%b', lt)} {lt.tm_mday:2d} {time.strftime('%H:%M:%S', lt)}"


class DemoIos:
    """시뮬레이션 iOS 백엔드 (iOS 16 기기). 일부 상태가 주기적으로 바뀌어 실시간 갱신을 보여준다."""

    description = "demo(시뮬레이션, iOS)"
    PROCESS = "DemoApp"
    BUNDLE = "com.example.demoapp"

    def __init__(self, seed: int | None = None):
        self.rnd = random.Random(seed)
        self.started = time.time()

    def available(self) -> tuple[bool, str]:
        return True, "ok"

    def _tick(self) -> int:
        return int((time.time() - self.started) // 20)

    def info(self, key: str | None = None, domain: str | None = None) -> Any:
        data = {"ProductType": "iPhone14,2", "ProductName": "iPhone OS", "ProductVersion": "16.7.10",
                "BuildVersion": "20H350", "DeviceName": "demo-iphone", "UniqueDeviceID": "00008110-000000000000001E",
                "CPUArchitecture": "arm64e", "ModelNumber": "MLPF3", "SerialNumber": "F2LDEMO0001E",
                "ActivationState": "Activated", "PasswordProtected": True}
        return data.get(key, "") if key else data

    def jailbroken(self) -> bool:
        """3구간 중 2구간은 탈옥 스토어(Sileo)가 설치된 상태로 시뮬레이션."""
        return self._tick() % 3 != 1

    def installed_apps(self, option: str = "list_user") -> list[dict[str, Any]]:
        if option == "list_system":
            return [{"CFBundleIdentifier": "com.apple.mobilesafari", "CFBundleShortVersionString": "16.7",
                     "CFBundleDisplayName": "Safari"}]
        apps = [{"CFBundleIdentifier": self.BUNDLE, "CFBundleShortVersionString": "1.4.2", "CFBundleVersion": "142",
                 "CFBundleDisplayName": "DemoApp", "CFBundleExecutable": self.PROCESS}]
        if option in ("list_user", "list_all") and self.jailbroken():
            apps.append({"CFBundleIdentifier": "org.coolstar.SileoStore", "CFBundleShortVersionString": "2.4",
                         "CFBundleVersion": "2.4", "CFBundleDisplayName": "Sileo"})
        return apps

    def syslog_sample(self, seconds: float = 4.0, process: str | None = None) -> str:
        """idevicesyslog 1.3.0 형식(기기명 없음)의 표본. 상태 줄([connected])은 실제 래퍼가 제거하므로 포함하지 않는다."""
        n = self.rnd.randint(3, 8)
        lines = []
        for _ in range(n):
            msg = self.rnd.choice(SYSLOG_LEAK) if self.rnd.random() < 0.25 else self.rnd.choice(SYSLOG_NORMAL)
            lines.append(f"{syslog_timestamp()} {msg}")
        if process:
            lines = [l for l in lines if syslog_process(l) == process]
        return "\n".join(lines) + ("\n" if lines else "")

    def screenshot(self, dest: str) -> bool:
        from .demo import DEMO_PNG   # 1x1 유효 PNG (대시보드 증적 갤러리가 해석 가능; PNG 서명 8바이트만 쓰면 이미지 해석 실패)

        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        Path(dest).write_bytes(DEMO_PNG)
        return True


def make_ios(device: str | None):
    """target.device 값에 따라 실제 libimobiledevice 백엔드 또는 시뮬레이션 백엔드 생성."""
    if device == "demo":
        return DemoIos()
    return Ios(udid=device or None)
