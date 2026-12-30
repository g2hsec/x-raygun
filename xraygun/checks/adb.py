"""adb 기반 동적 점검 (연결된 Android 기기/에뮬레이터)."""
from __future__ import annotations

import bisect
import dataclasses
import functools
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import urllib.request
from datetime import date
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from .. import known
from ..models import now_iso
from ..proc import run_captured
from .base import CheckContext, errored, failed, mask, passed, register, review, skipped, supported

# 본문·로그에서 eyJ 가 토큰의 시작인 자리. 퍼센트·JSON 이스케이프(%22, \n, \u0022)의 끝 글자는 토큰의 앞 글자가 아니다. eyJ 앞이 아니라 뒤에 붙인다:
# 정규식이 고정 문자열로 시작해야 토큰이 없는 긴 본문을 글자마다 검사하지 않고 건너뛴다 (256 KiB 본문에서 약 7ms 차이)
AFTER_TOKEN_START = r"(?:(?<![A-Za-z0-9_-]eyJ)|(?<=%[0-9A-Fa-f]{2}eyJ)|(?<=\\[bfnrt]eyJ)|(?<=\\u[0-9A-Fa-f]{4}eyJ))"
SENSITIVE_PATTERNS: list[dict[str, str]] = [
    {"regex": r"(?i)(password|passwd|pwd|passphrase|비밀번호)[\"']?\s*[:=]\s*\S+", "desc": "비밀번호"},
    {"regex": r"(?i)(access[_-]?token|refresh[_-]?token|api[_-]?key|secret[_-]?key|authorization)[\"']?\s*[:=]\s*[\"']?"
              r"(?:(?:bearer|basic|token)\s+)?\S+", "desc": "토큰/키"},
    {"regex": r"Bearer\s+[A-Za-z0-9\-_\.=]{16,}", "desc": "Bearer 토큰"},
    # 헤더.클레임[.서명]: 서명까지 한 구간으로 본다 (flows.masking.mask_jwts 와 같은 범위)
    # 단어 중간의 시작은 512자까지만 본다: eyJ 가 이어지는 긴 문자열에서 시작마다 끝까지 훑으면 길이의 제곱 시간이 걸린다
    {"regex": r"eyJ(?:" + AFTER_TOKEN_START + r"[A-Za-z0-9\-_]{10,}|[A-Za-z0-9\-_]{10,512})\.[A-Za-z0-9\-_]{10,}(?:\.[A-Za-z0-9\-_]*)?", "desc": "JWT"},
    {"regex": r"\b\d{6}-[1-4]\d{6}\b", "desc": "주민등록번호"},
    {"regex": r"\b(?:\d{4}[- ]){3}\d{4}\b", "desc": "카드번호"},
    {"regex": r"\b01[016789]-?\d{3,4}-?\d{4}\b", "desc": "휴대폰번호"},
]

# Android 패키지명: 점으로 구분된 2개 이상의 Java 식별자 (셸 명령에 삽입되므로 형식을 강제)
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")

# run-as/su 스크립트 실행 성공을 식별하는 표식 (stderr 를 받지 못하는 구형 adb 대비)
DATA_DIR_MARK = "__XRAYGUN_OK__"
# 앱 데이터 디렉터리 접근 방식 (evidence 의 "접근 방식:" 에 그대로 표기)
ACCESS_RUN_AS = "run-as(debuggable)"
ACCESS_ADB_ROOT = "adb root(shell uid 0)"
ACCESS_SU_C = "su -c(root)"
ACCESS_SU_0 = "su 0(root)"

LOGCAT_TS = re.compile(r"^(\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})")
MAX_LOG_PIDS = 6
# 플러그인 상태(ctx.state)에 캐시하는 Android 사용자 탐지 결과 키
USER_KEY = "_android_user"
# exec-out 은 원격 종료 코드를 전달하지 않고 기기 stderr 가 stdout 에 합류하므로, 짧은 출력이 도구 오류 문구이면 읽기 실패로 본다
READ_FAILURE_LIMIT = 1024
_READ_FAILURE_RX = re.compile(
    r"^(?:/system/bin/)?(?:head|cat|sh|mksh|toybox|toolbox|run-as|su)(?:\s*:|\s[^\n]{0,60}:)"
    r"|Permission denied|No such file or directory|inaccessible or not found|:\s*not found|not debuggable"
    r"|unknown package|is not installed for user|invalid uid|Operation not permitted", re.I | re.M)
# DevTools 원격 디버깅 소켓 (@webview_devtools_remote_<pid>, @chrome_devtools_remote[_<pid>])
DEVTOOLS_SOCKET_RX = re.compile(r"@((?:webview|chrome)_devtools_remote(?:_(\d+))?)\b")
# 누적 카운터(adb.logcat_sensitive, adb.clipboard, ios.syslog_sensitive)의 집계 시작 시각을 보관하는 플러그인 상태 키
SINCE_KEY = "since"


class AdbError(RuntimeError):
    pass


def _cmd_label(args: list[str]) -> str:
    """오류 문구용 짧은 명령 표기: 하위 명령 + 첫 단어 (예: 'shell ls', 'pull /data/app/x/base.apk')."""
    if not args:
        return ""
    label = args[0]
    if len(args) > 1:
        first = str(args[1]).split()
        if first:
            label += " " + first[0]
    return label[:60]


class Adb:
    """실제 adb 바이너리 래퍼."""

    def __init__(self, serial: str | None = None, binary: str = "adb"):
        self.serial = serial
        self.binary = binary

    @property
    def description(self) -> str:
        return f"adb{' -s ' + self.serial if self.serial else ''}"

    def _base(self) -> list[str]:
        cmd = [self.binary]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def available(self) -> tuple[bool, str]:
        if not shutil.which(self.binary):
            return False, f"'{self.binary}' 실행 파일을 찾을 수 없음 (PATH 확인)"
        try:
            out = run_captured(self._base() + ["get-state"], timeout=10, encoding="utf-8", errors="replace")
        except (OSError, subprocess.TimeoutExpired) as e:
            return False, f"adb 실행 실패: {e}"
        if out.returncode != 0 or "device" not in out.stdout:
            msg = (out.stderr or out.stdout).strip()
            low = msg.lower()
            if "more than one" in low:
                return False, f"기기 2대 이상 연결 → target.device 에 adb 시리얼 지정 필요 (adb get-state: {msg[:80]})"
            if "unauthorized" in low:
                return False, f"기기 미승인 상태 → 기기 화면에서 USB 디버깅 허용 필요 (adb get-state: {msg[:80]})"
            return False, f"기기 미연결 또는 상태 비정상 (adb get-state: {msg[:120] or '응답 없음'})"
        return True, "ok"

    def run(self, args: list[str], timeout: int = 20) -> str:
        """`adb <args>` 텍스트 출력. 기기 출력은 UTF-8 이므로 호스트 로케일(Windows cp949 등)과 무관하게 UTF-8 로 디코딩한다."""
        try:
            out = run_captured(self._base() + args, timeout=timeout, encoding="utf-8", errors="replace")
        except (OSError, subprocess.TimeoutExpired) as e:
            raise AdbError(f"adb {_cmd_label(args)} 실패: {e}") from e
        if out.returncode != 0 and not out.stdout:
            detail = out.stderr.strip()[:200] or f"종료 코드 {out.returncode}, 출력 없음"
            raise AdbError(f"adb {_cmd_label(args)} 실패: {detail}")
        return out.stdout

    def shell(self, cmd: str, timeout: int = 20) -> str:
        return self.run(["shell", cmd], timeout=timeout)

    def logcat(self, args: list[str], timeout: int = 20) -> str:
        return self.run(["logcat"] + args, timeout=timeout)

    def exec_out(self, args: list[str], timeout: int = 60) -> bytes:
        """`adb exec-out <args>`: 바이너리 안전 출력 (스크린샷, DB 파일 등).

        adb 클라이언트는 첫 인자 이후의 각 인자를 작은따옴표로 인용해 기기 셸에 넘기므로(escape_arg), 호출자는 인자를
        인용하지 않은 원문으로 전달한다 (`su -c` 의 명령 문자열 안에서만 경로를 인용). 원격 종료 코드는 전달되지 않고
        기기 stderr 가 stdout 에 합류하므로 읽기 실패 여부는 read_failure_text 로 판정한다.
        """
        try:
            out = run_captured(self._base() + ["exec-out"] + args, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise AdbError(f"adb exec-out {_cmd_label(args)} 실패: {e}") from e
        if out.returncode != 0 and not out.stdout:
            err = out.stderr.decode("utf-8", "replace") if out.stderr else ""
            detail = err.strip()[:200] or f"종료 코드 {out.returncode}, 출력 없음"
            raise AdbError(f"adb exec-out {_cmd_label(args)} 실패: {detail}")
        return out.stdout

    def jdwp(self, timeout: float = 3.0) -> list[int]:
        """`adb jdwp` 가 출력하는 디버거 연결 가능 프로세스 pid 목록. 명령이 종료하지 않으므로 timeout 까지만 수집."""
        try:
            out = run_captured(self._base() + ["jdwp"], timeout=timeout, encoding="utf-8", errors="replace")
            data: Any = out.stdout or ""
        except subprocess.TimeoutExpired as e:
            data = e.stdout or b""
        except OSError as e:
            raise AdbError(f"adb jdwp 실패: {e}") from e
        if isinstance(data, bytes):
            data = data.decode("utf-8", "replace")
        pids: set[int] = set()
        for line in str(data).splitlines():
            s = line.strip()
            if s.isdigit():
                pids.add(int(s))
        return sorted(pids)


# --- 공통 헬퍼 ----------------------------------------------------------------

def _unproven(result: Any, params: dict) -> Any:
    """params.fail_as_review 가 있는 행의 취약을 확인필요로 낮추고 요약의 판단을 그 문구로 바꾼다. 값이 있다는 사실만으로는 항목의 약점이 아니고
    점검자의 조작(로그아웃 등) 뒤에도 남아야 약점인 항목에 쓴다: 도구는 그 조작을 했는지 알 수 없다. 증적과 data 는 그대로 둔다."""
    step = str((params or {}).get("fail_as_review") or "").strip()
    if not step or getattr(result, "status", None) != "fail":
        return result
    return dataclasses.replace(result, status="review", summary=f"{result.summary.split(' → ', 1)[0]} → {step}")


def _safe(fn: Callable[[CheckContext, dict], Any]) -> Callable[[CheckContext, dict], Any]:
    """플러그인 내부 예외를 errored 결과로 변환 (엔진 밖으로 예외를 내보내지 않음). 공통 params(fail_as_review)도 여기서 적용한다."""

    @functools.wraps(fn)
    def wrapper(ctx: CheckContext, params: dict) -> Any:
        try:
            return _unproven(fn(ctx, params), params)
        except AdbError as e:
            return errored(f"adb 명령 실패: {e}")
        except Exception as e:  # noqa: BLE001
            return errored(f"플러그인 내부 오류({fn.__name__}): {type(e).__name__}: {e}")

    return wrapper


def aggregation_start(state: dict[str, Any]) -> str:
    """누적 카운터(adb.logcat_sensitive, adb.clipboard, ios.syslog_sensitive)의 집계 시작 시각(ISO 8601).

    첫 실행에 플러그인 상태(ctx.state)에 기록하고 이후 실행은 그 값을 그대로 쓴다. 항목을 미점검으로 초기화하면 엔진이
    플러그인 상태를 비우므로(_reset_plugin_state) 집계 시각도 다시 시작한다. 누적 수치가 어느 시점부터의 값인지 증적에서
    식별할 수 있게 하는 용도.
    """
    ts = state.get(SINCE_KEY)
    if not ts:
        ts = now_iso()
        state[SINCE_KEY] = ts
    return str(ts)


def since_line(state: dict[str, Any]) -> str:
    """누적 결과의 첫 증적 줄: '집계 시작 <ISO 시각>'."""
    return f"집계 시작 {aggregation_start(state)}"


def valid_package(pkg: Any) -> bool:
    return isinstance(pkg, str) and bool(PACKAGE_RE.match(pkg))


def shell_quote(value: str) -> str:
    """기기 셸(mksh, POSIX 호환)에 넘길 인자 인용. 안전한 문자만 있으면 원문 그대로."""
    return shlex.quote(str(value))


def _get_adb(ctx: CheckContext):
    if ctx.target.platform != "android":
        return None, skipped("Android 대상에서만 수행")
    adb = ctx.adb
    if adb is None:
        return None, skipped("adb 백엔드가 설정되지 않음 (target.device 확인)")
    pkg = ctx.target.package
    if not pkg:
        return None, skipped("target.package 미설정 (Android 패키지명 필요)")
    if not valid_package(pkg):
        return None, errored(f"target.package 형식 오류('{str(pkg)[:40]}') → Android 패키지명(예: com.example.app) 확인")
    try:
        android_user(ctx.target)
    except ValueError as e:
        return None, errored(f"{e} → 업무 프로필은 10, Secure Folder 는 150 등 pm list users 의 사용자 id 지정")
    ok, why = adb.available()
    if not ok:
        return None, errored(f"adb 사용 불가: {why}")
    return adb, None


# --- Android 사용자(다중 사용자·업무 프로필·Secure Folder) ----------------------------------------

def android_user(target: Any) -> int | None:
    """target.extra.user (Android 사용자 id, 0=주 사용자, 10=업무 프로필, 150=Samsung Secure Folder 등).

    미설정이면 None (플러그인이 pm list packages 로 설치 사용자를 탐지). 정수가 아니거나 음수면 ValueError.
    """
    extra = getattr(target, "extra", None)
    if not isinstance(extra, dict):
        return None
    raw = extra.get("user")
    if raw is None or isinstance(raw, bool) or (isinstance(raw, str) and not raw.strip()):
        return None
    try:
        user = int(str(raw).strip())
    except ValueError:
        raise ValueError(f"target.extra.user 형식 오류({raw!r}): 정수 사용자 id 필요") from None
    if user < 0:
        raise ValueError(f"target.extra.user 형식 오류({raw!r}): 0 이상의 사용자 id 필요")
    return user


def list_users(adb: Any) -> list[int]:
    """`pm list users` 의 사용자 id 목록 (UserInfo{10:Work profile:1030} → 10). 조회 실패면 빈 목록."""
    try:
        out = adb.shell("pm list users 2>/dev/null")
    except AdbError:
        return []
    return [int(m.group(1)) for m in re.finditer(r"UserInfo\{(\d+):", out)]


def detect_user(adb: Any, pkg: str, candidates: tuple[int, ...] = (0, 10)) -> int | None:
    """패키지가 설치된 Android 사용자 id 를 `pm list packages --user <u> <pkg>` 로 탐지 (0 → 나머지 사용자 순).

    사용자 목록을 읽지 못하면 candidates(주 사용자 0, 업무 프로필 10)만 확인한다. 어느 사용자에도 없으면 None.
    """
    users = list_users(adb) or list(candidates)
    for u in [0] + [x for x in users if x != 0]:
        try:
            out = adb.shell(f"pm list packages --user {u} {shell_quote(pkg)} 2>/dev/null")
        except AdbError:
            continue
        if any(line.strip() == f"package:{pkg}" for line in out.splitlines()):
            return u
    return None


def resolve_user(ctx: CheckContext, adb: Any) -> tuple[int, str]:
    """점검 대상 Android 사용자 id 와 출처 표기 (증적 첫 줄용).

    target.extra.user 가 있으면 그 값, 없으면 pm list packages 로 탐지한 결과를 플러그인 상태에 캐시해 재사용한다.
    탐지 실패 시 0(기본값) 으로 두고 그 사실을 표기한다.
    """
    configured = android_user(ctx.target)
    if configured is not None:
        return configured, f"{configured}(target.extra.user)"
    cached = ctx.state.get(USER_KEY)
    if isinstance(cached, dict) and "user" in cached:
        return int(cached["user"]), str(cached.get("note") or cached["user"])
    found = detect_user(adb, ctx.target.package)
    if found is None:
        user, note = 0, "0(기본값, pm list packages 로 설치 사용자 미탐지)"
    else:
        user, note = found, f"{found}(pm list packages 탐지)"
    ctx.state[USER_KEY] = {"user": user, "note": note}
    return user, note


def data_dir(pkg: str, user: int = 0) -> str:
    """앱 데이터 디렉터리: 주 사용자는 /data/data/<pkg>(=/data/user/0), 다른 사용자는 /data/user/<u>/<pkg>."""
    return f"/data/data/{pkg}" if not user else f"/data/user/{int(user)}/{pkg}"


def external_dir(user: int = 0) -> str:
    """외부 저장소 루트: 주 사용자는 /sdcard, 다른 사용자는 /storage/emulated/<u> (adb 셸의 /sdcard 는 사용자 0 뷰)."""
    return "/sdcard" if not user else f"/storage/emulated/{int(user)}"


def _ps_user_matches(column: str, user: int) -> bool:
    """ps 의 USER 열(u0_a123, u10_a123, u0_i9001)이 대상 사용자의 앱 uid 인지. 형식이 다르면(root 등) 사용자 무관으로 본다."""
    m = re.match(r"^u(\d+)_", column)
    return m is None or int(m.group(1)) == int(user)


def _ps_pids(adb: Any, pkg: str, user: int, secondary: bool) -> tuple[list[int], bool]:
    """`ps -A`(구형 기기는 `ps`) 에서 패키지 프로세스 pid 목록과 ps 성공 여부. USER 열 접두 u<user>_ 로 사용자를 거른다."""
    for cmd in ("ps -A", "ps"):
        try:
            out = adb.shell(cmd)
        except AdbError:
            continue
        pids: list[int] = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 3 or not parts[1].isdigit():
                continue
            name = parts[-1]
            if name != pkg and not (secondary and name.startswith(pkg + ":")):
                continue
            if not _ps_user_matches(parts[0], user):
                continue
            pid = int(parts[1])
            if pid not in pids:
                pids.append(pid)
        if pids or "PID" in out:
            return pids, True
    return [], False


def app_pid(adb: Any, pkg: str, user: int = 0) -> int | None:
    """메인 프로세스(cmdline == 패키지명, 대상 사용자) pid. ps 를 읽지 못하면 pidof(사용자 구분 없음)로 대체."""
    pids, ok = _ps_pids(adb, pkg, user, secondary=False)
    if pids:
        return pids[0]
    if ok:
        return None
    try:
        out = adb.shell(f"pidof {shell_quote(pkg)}").strip()
    except AdbError:
        return None
    return int(out.split()[0]) if out and out.split()[0].isdigit() else None


def app_pids(adb: Any, pkg: str, user: int = 0) -> list[int] | None:
    """패키지의 모든 프로세스 pid (메인 + `<pkg>:name` 보조 프로세스, 대상 사용자). `ps -A` 미지원 구형 기기는 `ps` 로 재시도.

    프로세스 목록 명령이 모두 실패하면 None (미실행과 구분).
    """
    pids, ok = _ps_pids(adb, pkg, user, secondary=True)
    if not pids:
        try:
            out = adb.shell(f"pidof {shell_quote(pkg)}").strip()
            pids = [int(t) for t in out.split() if t.isdigit()]
        except AdbError:
            if not ok:
                return None
    return pids


def root_indicators(adb: Any) -> list[str]:
    ev: list[str] = []
    for cmd, desc in [
        ("which su", "su 바이너리"),
        ("ls -l /system/xbin/su /system/bin/su /sbin/su /su/bin/su 2>/dev/null", "su 경로"),
        ("ls /data/adb/magisk 2>/dev/null | head -3", "Magisk 디렉터리"),
        ("getprop ro.build.tags", "build.tags"),
        ("pm list packages 2>/dev/null | grep -E 'magisk|supersu|superuser|kingroot' ", "루팅 관리 앱"),
    ]:
        try:
            out = adb.shell(cmd).strip()
        except AdbError:
            continue
        if not out:
            continue
        if desc == "build.tags":
            if "test-keys" in out:
                ev.append(f"{desc}: {out}")
            continue
        ev.append(f"{desc}: {out.splitlines()[0][:100]}")
    return ev


def frida_indicators(adb: Any) -> list[str]:
    ev: list[str] = []
    try:
        ps = adb.shell("ps -A")
        for line in ps.splitlines():
            if re.search(r"frida|xposed|substrate", line, re.I):          # gadget 만으로는 Android 의 USB 서비스(usb.gadget-service)와 구분되지 않는다
                ev.append(f"프로세스: {line.strip()[:120]}")
    except AdbError:
        pass
    try:
        tcp = adb.shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null")
        for line in tcp.splitlines():
            parts = line.split()
            if len(parts) > 3 and parts[1].upper().endswith(":69A2") and parts[3] == "0A":
                ev.append("TCP 27042(frida-server 기본 포트) LISTEN")
                break
    except AdbError:
        pass
    try:
        pk = adb.shell("pm list packages 2>/dev/null | grep -iE 'xposed|lsposed|frida|edxposed'").strip()
        if pk:
            ev.append(f"패키지: {pk.splitlines()[0][:100]}")
    except AdbError:
        pass
    return ev


def parse_package_flags(dumpsys: str) -> set[str]:
    flags: set[str] = set()
    for m in re.finditer(r"(?:pkgFlags|flags)=\[\s*([A-Z_ ]+)\]", dumpsys):
        flags.update(m.group(1).split())
    return flags


def parse_target_sdk(dumpsys: str) -> int | None:
    m = re.search(r"\btargetSdk=(\d+)", dumpsys)
    return int(m.group(1)) if m else None


def package_info(adb: Any, pkg: str) -> tuple[set[str], int | None]:
    """`dumpsys package <pkg>` 의 (flags 집합, targetSdk)."""
    out = adb.shell(f"dumpsys package {shell_quote(pkg)}")
    return parse_package_flags(out), parse_target_sdk(out)


def package_flags(adb: Any, pkg: str) -> set[str]:
    return package_info(adb, pkg)[0]


def device_build_info(adb: Any) -> dict[str, str]:
    """기기 빌드 속성 (ro.debuggable, ro.build.type). 조회 실패 시 '?'."""
    info: dict[str, str] = {}
    for p in ("ro.debuggable", "ro.build.type"):
        try:
            info[p] = adb.shell(f"getprop {p}").strip() or "?"
        except AdbError:
            info[p] = "?"
    return info


def device_is_debuggable(info: dict[str, str]) -> bool | None:
    """ro.debuggable=1(userdebug/eng) 기기는 Zygote 가 모든 앱에 JDWP 를 허용한다. 판단 불가면 None."""
    dbg = info.get("ro.debuggable", "?")
    if dbg == "1":
        return True
    if dbg == "0":
        return False
    build_type = info.get("ro.build.type", "?")
    if build_type in ("userdebug", "eng"):
        return True
    if build_type == "user":
        return False
    return None


# --- 민감 패턴 스캔, 값 가림 -----------------------------------------------------
# 점검 증적은 원문을 남긴다. 값을 가리는 함수는 traffic.mask_mode 를 partial·full 로 지정한 트래픽 저장(flows.masking, hooks.protocol)에서 쓴다

_KEY_VALUE = re.compile(r"^(?P<key>[^:=\s]{1,40}[\"']?\s*[:=]\s*[\"']?)(?P<prefix>(?i:bearer|basic|token)\s+)?(?P<value>\S.*)$",
                        re.S)


def _mask_secret(value: str) -> str:
    """길이에 비례해 노출 문자 수를 줄인 마스킹 (12자 미만은 앞뒤 1자, 24자 미만은 2자, 이상은 4자)."""
    if not value:
        return value
    keep = 4 if len(value) >= 24 else (2 if len(value) >= 12 else 1)
    return mask(value, keep)


def mask_value(value: str) -> str:
    """값 전체를 길이 비례로 마스킹한다 (키/값 분리 없음). 구간이 값만으로 이루어진 것이 확실할 때 사용
    (base64 패딩 `=` 가 있는 값을 mask_match 의 `key=value` 해석에 맡기면 키로 오인되므로)."""
    return _mask_secret(value)


# 포맷 자리표시자(%@, %s, %.2f, %{public}s, {0}, ${VAR}, $VAR, <value>): 템플릿 인자이지 비밀값이 아님
_FORMAT_PLACEHOLDER_RX = re.compile(
    r"^(?:%[-+ #0-9.*]*(?:hh|h|ll|l|z|j|t|L)?[@sdiuxXofeEgGcpaA]|%\{[^{}]*\}[A-Za-z@]?|\{[^{}]*\}|\$\{[^{}]*\}"
    r"|\$[A-Za-z_][A-Za-z0-9_]*|<[^<>]*>)$")


# 비밀 키의 배열 값: 여는 괄호까지(중첩 배열 포함) 찾고, 그 뒤는 문자열·괄호·맨글자 단위로 훑는다
JSON_LIST_RX = re.compile(r'"(?P<key>(?:[^"\\]|\\.){1,64})"\s*:\s*(?P<open>\[[\s\[]*)')
JSON_TOKEN_RX = re.compile(r'(?P<text>"(?:[^"\\]|\\[\s\S])*(?:"|\\?\Z))(?P<name>\s*:)?|(?P<open>[\[{])|(?P<close>[\]}])|'
                           r'(?P<bare><(?:masked|marker):\d+(?: \([a-z0-9-]+\))?>|[^\s\[\]{}",:]+)')
JSON_BARE_LIMIT = 16                                        # 한 배열에서 JSON 이 아닌 맨글자를 이만큼 만나면 JSON 이 아닌 것으로 보고 멈춘다
_JSON_NUMBER_RX = re.compile(r"-?\d[\d.eE+-]*|<(?:masked|marker):\d+(?: \([a-z0-9-]+\))?>")       # 숫자, 또는 앞 단계가 바꾼 자리표시자
_JSON_BRACKETS_RX = re.compile(r"[\[\]{}(),\s\"']+")


def mask_json_lists(text: str, sensitive_key: Callable[[str], Any], mask: Callable[[str], str]) -> str:
    """비밀 키의 JSON 배열 값(`"password": ["…", ["…"], {…}]`) 가림. 민감 패턴은 `키: 값` 한 토막만 보므로 줄을 나눈 배열에서는 여는 괄호만,
    원소가 여럿이면 첫 원소만 가려진다. 배열이 닫힐 때까지 중첩 배열과 객체 안의 값까지 mask 를 적용하고 null·true·false, 객체의 키, 구조는
    남긴다. mask 가 그대로 돌려준 값은 원문을 유지한다. 첫 원소가 객체인 배열은 레코드 목록(`"cards": [{…}]`)이므로 그대로 두고 안쪽 키를 따로 본다. 훑은 곳을 다시 보지 않는다 (선형)."""
    pieces: list[str] = []
    copied = at = 0
    while "[" in text and (m := JSON_LIST_RX.search(text, at)):
        at = m.end()
        first = JSON_TOKEN_RX.match(text, at)
        if first is None or first["open"] or first["close"] or first["name"] or not sensitive_key(m["key"]):
            continue
        nesting, bare = ["["] * m["open"].count("["), 0
        for token in JSON_TOKEN_RX.finditer(text, at):
            at = token.end()
            if token["open"]:
                nesting.append(token["open"])
            elif token["close"]:
                nesting.pop()
                if not nesting:
                    break
            elif not (token["name"] and nesting[-1] == "{"):
                raw = token["text"] or token["bare"]
                value = raw[1:].removesuffix('"') if token["text"] else raw
                if value and raw not in ("null", "true", "false") and (hidden := mask(value)) != value:
                    pieces += [text[copied:token.start()], f'"{hidden}"', token["name"] or ""]
                    copied = at
                bare += bool(token["bare"]) and raw not in ("null", "true", "false") and not _JSON_NUMBER_RX.fullmatch(raw)
                if bare >= JSON_BARE_LIMIT:
                    break
    return "".join(pieces) + text[copied:]


def mask_match(text: str, keep_placeholders: bool = False) -> str:
    """정규식 일치 구간 마스킹. `key=value`/`key: Bearer value` 형태는 키와 접두어를 남기고 값만 가린다 (길이 유지).

    keep_placeholders=True 이면 값이 포맷 자리표시자(%@, %s, {0} 등)인 구간은 원문을 유지한다 (바이너리 문자열의
    `password=%@` 같은 포맷 문자열은 비밀값이 아니므로).
    """
    m = _KEY_VALUE.match(text)
    value = m.group("value") if m else text
    if keep_placeholders and _FORMAT_PLACEHOLDER_RX.match(value.strip()):
        return text
    if m and _JSON_BRACKETS_RX.fullmatch(value):
        return text                                          # `"password": [` 처럼 괄호뿐인 값: 가릴 비밀값이 없음
    if m and not value.strip("="):
        return _mask_secret(text)                            # base64 의 끝 채움(`==`)을 구분자로 잘못 본 경우: 전체가 값
    if m:
        return m.group("key") + (m.group("prefix") or "") + _mask_secret(value)
    return _mask_secret(text)


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for s, e in sorted(spans):
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def show_line(line: str, start: int, end: int, limit: int = 200) -> str:
    """증적에 적을 한 줄 (원문). 긴 줄은 일치 구간(start–end)이 보이는 곳을 limit 자까지 적는다."""
    line = line.rstrip()
    at = 0 if len(line) <= limit or end <= limit else max(0, min(start - 40, len(line) - limit))
    return ("…" if at else "") + line[at:at + limit].strip()


_HIT_LABEL = re.compile(r"\[([^\]]+)\] ")


def pattern_names(names: Iterable[str], limit: int = 3) -> str:
    """요약에 적을 지정 패턴의 이름: 앞의 limit 개와 나머지 종류 수."""
    kinds = list(dict.fromkeys(names))
    return ", ".join(kinds[:limit]) + (f" 외 {len(kinds) - limit}종" if len(kinds) > limit else "")


def searched_names(patterns: list[dict[str, str]]) -> str:
    """항목이 지정한 패턴의 이름. 그 패턴만 찾은 행이 '민감 패턴 없음' 으로 적으면 다른 민감정보도 없다는 말이 된다."""
    return pattern_names(str(p.get("desc") or p["regex"]) for p in patterns)


def found_names(hits: list[str]) -> str:
    """scan_sensitive 형식의 증적 줄(`[desc] 줄`)에서 일치한 패턴의 이름."""
    return pattern_names(m.group(1) for m in map(_HIT_LABEL.match, hits) if m)


# INSERT·REPLACE 문은 컬럼 이름과 값이 떨어져 있어 `이름=값` 패턴으로 찾지 못한다. 후킹 스크립트 logging_android.js·logging_ios.js 에 같은 규칙이 있다:
# 낱말 목록, 이름의 판단(secretNoun), 값의 판단(secretLiteral), `이름=값` 의 판단(pairSecrets)을 같은 순서로 적어 두었으므로 함께 고친다 (tests/test_sql_secret_parity.py 가 같은 자료로 비교)
SQL_LABEL = "SQL 민감 컬럼 값"
SQL_MAX, SQL_TOTAL = 8192, 65536          # 문장 하나와 글 하나에서 읽는 글자 수
# 두 언어가 공백으로 보는 문자가 다르다(U+001F, U+0085, U+FEFF). 같은 길이의 빈칸과 줄바꿈으로 바꾼 뒤 ASCII 규칙(re.A)으로 읽는다
_ODD_BLANK = re.compile(r"[^\S \t\n\r]|\ufeff")
_EVEN_BLANK = {ord(c): "\n" if c in "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029" else " " for c in map(chr, (*range(0x3001), 0xFEFF)) if _ODD_BLANK.match(c)}
_SQL_GAP = r"(?:\s|/\*(?:[^*]|\*(?!/)){0,200}\*/|--[^\n]{0,200}\n)+"          # 낱말 사이의 공백과 주석
_SQL_INTO = re.compile(rf"(?ai)(?<![A-Za-z0-9_])(?:insert(?:{_SQL_GAP}or{_SQL_GAP}\w{{1,10}})?|replace){_SQL_GAP}into\b")
_SQL_TOKEN = re.compile(r"\s+|--[^\n]*|/\*[^*]*(?:\*(?!/)[^*]*)*(?:\*/)?|'[^']*(?:''[^']*)*'|\"[^\"]*(?:\"\"[^\"]*)*\"|(?:[^\s'\"(),;\-/]|-(?!-)|/(?!\*))+|[\s\S]", re.A)
_SQL_BLANK = re.compile(r"\s|--|/\*", re.A)          # 공백과 주석
_SQL_END = re.compile(r"(?ai)where|from|returning|order|limit")
# 로그의 일치는 취약 근거이므로 이름이 비밀값의 이름으로 끝나는 컬럼만 본다. 앞에는 누구의 무엇인지(mbr_, sns_)가 자유롭게 붙는다. 뒤에 붙은 낱말은 비밀값의
# 속성(pwd_chg_dt, password_hint), 보호한 결과(password_hash), 식별자(token_id)를 뜻하므로 뜻을 바꾸지 않는 _SQL_AFTER 만 허용한다
_SQL_PLAIN = {"value", "val", "plain", "plaintext", "raw", "text", "str", "string", "original", "new", "old", "current", "cur", "prev", "previous", "saved", "last",
              "temp", "tmp", "confirm", "again", "repeat"}
_SQL_AFTER = _SQL_PLAIN | {"my", "main", "code", "key", "auth", "access", "refresh", "session", "api", "private", "master", "sign", "user", "usr", "member", "customer",
                           "client", "admin", "account", "acct", "login", "signin", "app", "server", "web", "site", "service", "db", "database", "wifi", "sms", "card",
                           "bank", "pay", "payment", "jwt", "oauth", "kakao", "naver", "google", "facebook", "apple", "no", "num", "number"}
_SQL_SEALED = {"hash", "hashed", "enc", "encrypt", "encrypted", "crypt", "cipher", "ciphertext", "masked", "mask", "digest", "md", "sha", "bcrypt", "salted", "sealed"}
_SQL_MERGED = re.compile(r"\bpass (?=(?:word|wd|phrase|code)\b)|\bpin (?=code\b)")          # 대소문자로 나뉜 passWord 를 한 낱말로 본다
# 줄임말과 붙여 적은 이름 (공공·금융 앱의 USER_PSWD, ACNT_NO, ACCESS_TKN, 주민등록번호의 RRNO·IHIDNUM)
_SPELLED = {"secretkey": "secret key", "privatekey": "private key", "apikey": "api key", "accesstoken": "access token", "refreshtoken": "refresh token", "authtoken": "auth token", "usertoken": "user token", "bearertoken": "bearer token", "secrettoken": "secret token", "consumersecret": "consumer secret", "tkn": "token", "atkn": "access token", "rtkn": "refresh token", "acs": "access", "rfsh": "refresh", "pswd": "password", "passwrd": "password",
            "acnt": "account", "acc": "account", "acno": "account no", "actno": "account no", "accno": "account no", "acntno": "account no", "crd": "card",
            "crdno": "card no", "creditcard": "credit card", "debitcard": "debit card", "ccno": "credit card no", "ccnum": "credit card no", "ccnumber": "credit card no", "panno": "card no",
            "rrno": "rrn", "juminno": "jumin", "rsdnt": "jumin", "ihidnum": "jumin", "enckey": "encryption key", "encryptkey": "encryption key", "authkey": "auth key", "jsessionid": "session cookie",
            "phpsessid": "session cookie", "sessid": "session id", "sessionid": "session id"}
_SQL_PHRASES = [(re.compile(form), words) for form, words in (
    (r"\b(?:enc|encrypt|crypt|crypto|cipher) key\b", "encryption key"), (r"\bcc (?=(?:no|num|number)\b)", "credit card "), (r"\bpan (?=(?:no|num|number)\b)", "card "), (r"\bap ns\b", "apns"))]
# usertoken, appsecret, cardnum: 붙여 적은 낱말을 나눈다
_SQL_JOINED = re.compile(rf"\b(?:(?:{'|'.join(sorted(_SQL_AFTER))})(?=(?:token|secret|key|cookie|passcode|pincode|pass|pw|pin|num)\b)|acct(?=(?:no|number)\b)|pin(?=no\b)|otp(?=(?:code|no|num|number)\b))")
_SQL_GLUED = re.compile(r"(?!\w*(?:enc|hash|crypt|public\w*key))\w+(?:password|passwd|passphrase|pwd|pswd|(?:access|refresh|auth)token|(?:api|secret|private)key)")          # mbrpwd
_SQL_KO = re.compile(r"(?!\w*(?:암호화(?!폐)|해시|마스킹|[cx]srf))(?!\w*(?:푸시|기기|페이지|fcm|push)\w*(?:토큰|인증키))\w*?"
                     r"(?P<noun>비밀번호|패스워드|비번|암호(?!화)|핀번호|주민(?:등록)?번호|계좌번호|계좌|카드번호|인증번호|인증토큰|토큰|인증키)\d*(?:값|원문|평문|원본|확인)?\d*")
# 주인이 붙어야 뜻이 분명한 이름: pass 는 시험·탑승권일 수도 있고, 여섯 자리 pincode 는 인도의 우편번호일 수도 있다
_PASS_OWNERS = {"user", "usr", "member", "mbr", "mem", "login", "admin", "root", "account", "acct", "db", "database", "email", "mail", "wifi", "smtp",
                "ftp", "ssh", "vpn", "proxy", "server"}
_PASS_USERS = {"user", "username", "userid", "login", "loginid", "email"}          # pass 컬럼 옆에 있으면 로그인 정보인 이름
_PIN_OWNERS = {"user", "usr", "member", "login", "admin", "db", "app", "lock", "door", "device", "wallet", "card", "security"}
# token 하나로는 자격증명인지 알 수 없다: 목록의 커서, 푸시 등록 토큰, 분석 도구의 식별자, 가상자산의 이름과 주소도 token 이다. 쿠키에도 광고·동의용이 있다
_SQL_LOOSE = {"token", "jwt", "bearer", "cookie", "cookies"}
_OTHER_TOKENS = {"page", "next", "sync", "continuation", "cursor", "resume", "search", "csrf", "xsrf", "voip", "apn", "ad", "ads", "install", "installation", "instance",
                 "tracking", "analytics", "idempotency", "consent", "request", "cancel", "trace", "dedupe", "upload", "download", "card"}
# 번호를 매긴 키(주문, 좌석)에도 쓰는 말이므로 값이 임의로 만든 것일 때만 본다. app_key·user_key 는 공개 식별자로도 쓰여 넣지 않는다
_LOOSE_KEYS = {"auth", "login", "signin", "sess", "db", "database", "sqlcipher", "service", "server", "shared", "otp", "bill", "billing"}
_CODE_SENDERS = {"sms", "verification", "verify"}
_BANK_WORDS = {"bank", "virtual", "rcv", "wdrw", "withdraw", "deposit"}
# session_id, auth_header: 임의의 값일 때만 본다. 분석 도구의 세션 번호(시각, UUID)와 구분한다
_SQL_SESSION = re.compile(rf"(?:.* )?(?:sess(?:ion)?(?: id)?|auth(?:orization)?(?: header)?)(?: (?:{'|'.join(sorted(_SQL_PLAIN))}))*")
_ASSETS = {"symbol", "decimals", "chain", "contract", "coin", "mint", "balance", "erc", "nft"}
# pin 은 지도의 핀일 수도 있다(표의 이름이나 좌표 컬럼으로 구분). 주소가 있는 행의 여섯 자리 pin 은 우편번호일 수 있다. 메일·기기·지갑의 주소는 주소가 아니다
_SQL_MAP = {"place", "places", "map", "maps", "marker", "markers", "location", "locations", "board", "boards", "gpio"}
_PIN_TLS = {"certificate", "certificates", "cert", "certs", "ssl", "tls", "spki", "pinning", "public"}
_HASH_SAID = {"hash", "hashed", "digest", "md", "sha"}
_PIN_HOSTS = {"pins", "host", "hostname", "domain", "server"}          # 서버 인증서를 고정하는 표의 낱말: ssl_pins(host, pin)
_SQL_SPOT = {"lat", "lng", "lon", "latitude", "longitude", "marker", "gpio"}
_SQL_POSTAL = {"address", "addresses", "addr", "city", "street", "district", "location", "place", "postal", "delivery", "shipping"}
_SQL_ZIP = {"zip", "zipcode", "postal", "postcode"}
_NOT_POSTAL = {"email", "mail", "mac", "ip", "bt", "ble", "bluetooth", "wallet", "web", "server", "host"}
_SIX_DIGITS = re.compile(r"[1-9]\d{2}-?\d{3}", re.A)
# 번호를 담는 컬럼은 값도 그 번호의 모양이어야 한다: 핀의 이름, 결제의 rrn(거래 조회 번호), 카드번호 뒤 네 자리는 아니다. card_no·account_no 는 회원 카드나
# 고객의 일련번호에도 쓰므로 결제 카드와 계좌의 자릿수만 본다
_SQL_NUMBERS = {name: re.compile(form, re.A) for names, form in (
    (("pin", "pincode", "핀번호"), r"[\d-]{4,12}"), (("cvc", "cvv"), r"\d{3,4}"), (("sms code", "인증번호"), r"\d{6}"),
    (("rrn", "jumin", "주민번호", "주민등록번호"), r"\d{6}-?[1-8]\d{6}"), (("ssn",), r"\d{3}-?\d{2}-?\d{4}|\d{6}-?[1-8]\d{6}"),
    (("cardno", "cardnumber", "카드번호"), r"(?:\d-?){12,19}"), (("card no",), r"(?:2-?[2-7]|[3-69]-?\d)(?:-?\d){13,14}"),
    (("accountno", "accountnumber", "계좌번호"), r"(?:\d-?){8,20}"),
    (("account no", "계좌"), r"(?!20[0-4]\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d+$)(?:\d-?){10,16}")) for name in names}          # 날짜로 시작하면 접수 번호이다
_RANDOM_NAMES = re.compile(r"authorization|token|key|secret|credential|jwt|bearer|session|토큰|인증키")
_OPAQUE_NAMES = {"authorization", "token", "jwt", "bearer", "session", "key", "토큰", "인증키"}          # 임의로 만든 값일 때만 비밀값으로 보는 이름
_SQL_ID = re.compile(r"(?:[A-Za-z]*\d*[_\-.:/#@|])*[A-Za-z]*\d*", re.A)          # room_10234, MK-000123, ORD20241228001: 다른 표의 식별자
_PUBLIC_TOKEN = re.compile(r"0x(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{1,16})|[\w\-]+:APA91[\w\-]+", re.A)          # 계약 주소, 메모리 주소, 푸시 등록 토큰
_ANY_UUID = re.compile(r"[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}")
_RAW_UUID = re.compile(r"[0-9A-Fa-f]{12}4[0-9A-Fa-f]{3}[89ABab][0-9A-Fa-f]{15}")          # 붙임표를 뺀 UUID (Firebase 의 세션 번호)
_AUTH_SCHEME = re.compile(r"(?i)(?:bearer|basic|token|kakaoak|apikey|api-key|oauth|jwt|key|firebase|session|ssws|client-id)[ \t]+")
_PEM_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----")
# 쿠키의 속성, 방문 통계 쿠키, 요청 위조 방지 값, 부하 분산·봇 차단 서비스의 쿠키(AWS, Cloudflare, Akamai, Imperva, Azure, F5). cf_clearance 는 차단을 통과시키는 값이라 넣지 않는다
_PLAIN_COOKIE = re.compile(r"(?ai)(?:domain|path|expires|max-age|samesite|_g(?:a|id|at|cl)\w*|_fb[pc]|__utm\w*|[\w.\-]*[cx]srf[\w.\-]*"
                           r"|awsalb\w*|__cf\w*|_cfuvid|ak_bmsc|bm_\w+|_abck|incap_ses\w*|visid_incap\w*|nlbi_\w+|arraffinity\w*|ingresscookie|bigipserver[\w.~\-]*|pcid|wmonid|scouter|nnb|amp_\w+|mp_\w+|optanon\w*|ajs_\w+|_hj\w+|_cl(?:ck|sk)|device_?id)=")
# 따옴표 안에 적은 바인딩 이름, <masked:12> 같은 자리표시. 숫자는 :p1, @password2 처럼 바인딩에 쓰는 이름에만 붙는다 (@dmin2026 은 사람이 정한 비밀번호)
_SQL_HOLDER = re.compile(r"[:@$](?:[A-Za-z_]+|(?:p|param|arg|val|value|(?:new|old|user)?_?(?:pw|pwd|pass|passwd|password|pin|token|key))_?[0-9]{1,3})|<[^<>]*>", re.A | re.I)
_SQL_FORMAT = re.compile(r"%(?:\d{1,2}\$)?[sdx@]|\{\w*\}", re.A)
_SQL_MASKED = re.compile(r"[*#•●∙·○█■＊]{3}|[xX]{4}|[가-힣]")          # 가린 값이나 한글 문구
_SQL_ABOUT = re.compile(r"(?ai)(?:min|max)?[_-]?(?:len|length|size|count|chars?)\s*[=:]\s*\d+|\{?\d{1,2}[-~,]\d{1,2}\}?"          # 값 대신 적은 길이와 자릿수(8-20)
                        r"|[a-z_]\w{2,30}[=:](?:true|false|null|nil|none|undefined)|\w{0,30}(?:type|code|status|state|score|strength|level|start|end|ret|rc|result|expires_?(?:in|at)?)[=:]-?(?:\d{1,13}|0x[0-9a-f]{1,8})"          # isValid=false, status=200
                        r"|-\d{1,6}|\d{1,5}[_\-]?(?:ms|sec|min|times|chars?|digits?|bytes?|bits?|dp|sp|px)|\d{1,2}:\d{2}(?::\d{2})?|(?:redacted|masked|filtered|hidden|omitted|censored)[:_]\d{1,4}"          # 오류 번호, 3min, 02:59
                        r"|(?:pbkdf2with)?hmac[_\-]?sha[_\-]?\d{1,3}|sha[_\-]?(?:1|224|256|384|512)|aes[_/\-]?(?:128|192|256)?(?:[_/\-](?:gcm|cbc|ecb|ctr|siv|[a-z0-9]{0,20}padding))*|rsa[_/\-]?(?:1024|2048|3072|4096)?|secp\d{3}[rk]1|[rhep]s(?:256|384|512)|argon2(?:id?|d)?|oauth[_\-]?[12](?:\.0)?|md[245]|pbkdf2|blake2[bs]?"          # 알고리즘의 이름
                        r"|(?:rsa|des(?:ede)?|aes|blowfish|chacha20)[_\-]?\d{0,4}/(?:ecb|cbc|gcm|ctr|cfb|ofb|none)/[\w\-]{1,40}|base(?:32|64)(?:url)?|utf[_\-]?(?:8|16)")          # 암호화 방식과 부호화의 이름
_SQL_DATE = re.compile(r"\d{4}[-/.]\d{2}[-/.]\d{2}(?![\dA-SU-Za-z!@#$%^&*])", re.A)          # 3333-01-1234567 은 계좌번호, 2024-12-25Love! 는 비밀번호이다


def _sql_words(name: str) -> list[str]:
    """표나 컬럼 이름의 낱말. 100자를 넘는 것은 이름이 아니다 (긴 글에서 느려지지 않게 나누지 않는다)."""
    return name_tokens(name) if len(name) <= 100 else []


# 한국어를 로마자로 적은 이름과 위의 목록에 없는 줄임말. 이름의 토막을 _ 로 이은 글에서 찾고, 값의 모양은 다른 이름과 같이 본다. 후킹 스크립트의 목록과 견주는
# 집합에는 넣지 않았다 (스크립트는 로그에서 이 이름들을 모른다)
_ROMAN_NO = r"_?(?:b(?:eo|u|o|ur)n?ho|no|num|number)"          # 번호
_SHORT_NAMES = [(re.compile(form), noun) for form, noun in (
    (rf"(?:^|_)bimil(?:{_ROMAN_NO}|_?key)?(?=_|$)|bimilb(?:eo|u|o|ur)n?ho(?=_|$)|(?:^|_)(?:amho|bibeon)(?:{_ROMAN_NO})?(?=_|$)", "password"),
    (r"(?:^|_)(?:user|usr|login|member|mbr)?_?(?:psswd|paswd|pwrd|pswrd|passwort|kennwort|contrasena|motdepasse)(?=_|$)", "password"),
    (rf"(?:^|_)(?:(?:simple|smpl|easy)_?(?:auth|login|cert|injeung)|ganpyeon_?(?:auth|injeung)|secret|scrt){_ROMAN_NO}(?=_|$)", "pin"),
    (rf"(?:^|_)jumin(?:deungrok)?{_ROMAN_NO}(?=_|$)", "jumin"),
    (rf"(?:^|_)(?:gyejwa|gyejoa|gyeja|kyejwa|kyejoa|gejwa)(?:{_ROMAN_NO})?(?=_|$)", "계좌번호"),
    (rf"(?:^|_)injeung{_ROMAN_NO}(?=_|$)", "인증번호"),
    (r"(?:^|_)(?:access|acs|acss)_?(?:tokn|tok|tkn)(?=_|$)", "access token"), (r"(?:^|_)(?:refresh|rfsh|rfrsh)_?(?:tokn|tok|tkn)(?=_|$)", "refresh token"),
    (r"(?:^|_)(?:auth|user|login)_?(?:tokn|tok)(?=_|$)", "auth token"), (r"(?:^|_)scrt_?key(?=_|$)", "secret key"), (r"(?:^|_)scrt(?=_|$)", "secret"))]
OWN_NAME = "지정한 이름"          # target.sensitive_names 에 적은 이름의 값


def short_noun(name: str) -> str:
    """로마자나 줄임말로 적은 이름이 뜻하는 비밀값. 뒤에 속성을 뜻하는 낱말이 붙으면(bimil_cnt) 비밀값의 자리가 아니다."""
    parts = [t for t in _sql_words(name) if not t.isdigit()]
    if _SQL_SEALED.intersection(parts):
        return ""
    text = "_".join(parts)
    for form, noun in _SHORT_NAMES:
        if m := form.search(text):
            return noun if set(filter(None, text[m.end():].split("_"))) <= _SQL_PLAIN else ""
    return ""


@functools.lru_cache(maxsize=4096)
def _secret_noun(name: str) -> str:
    """컬럼 이름이 뜻하는 비밀값(password, access token, pin, card no). 비밀값의 자리가 아니면 빈 문자열."""
    if known.named(name):
        return OWN_NAME
    if re.search(r"[가-힣]", name):
        m = _SQL_KO.fullmatch("".join(_sql_words(name)))
        return m["noun"] if m else ""
    if short := short_noun(name):
        return short
    name = name[1:] if re.fullmatch(r"Z[A-Z0-9_]{2,}", name) else name          # Core Data 의 ZPASSWORD, ZCARDNUMBER
    text = _SQL_JOINED.sub(r"\g<0> ", _SQL_MERGED.sub(lambda m: m.group().strip(), " ".join(_SPELLED.get(t, t) for t in _sql_words(name) if not t.isdigit())))
    for form, meant in _SQL_PHRASES:
        text = form.sub(meant, text)
    words = text.split()
    if _SQL_SEALED.intersection(words):
        return ""
    for at in range(len(words) - 1, -1, -1):
        word, before, after = words[at], words[at - 1] if at else "", set(words[at + 1:])
        for base in ("token", "key"):                   # access_token, token_access. id_token 은 토큰이고 token_id 는 식별자이다
            if base in (word, before) and word != "id" and (mate := {word, before} & (_STRONG_PAIRS[base] | {"session"})):
                return "" if "public" in words else f"{mate.pop()} {base}"
        if word == "key" and before == "access" and "secret" in words:
            return "secret key"
        if word == "key" and before in _LOOSE_KEYS:
            return "" if "public" in words else word
        if word == "code" and before in _CODE_SENDERS:
            return "sms code"
        if word in ("no", "num", "number") and before in ("account", "acct") or word == "account" and before in _BANK_WORDS:
            return "account no"
        if word == "card" and before in ("credit", "debit"):          # 신용카드라고 적은 번호는 자릿수만 본다 (시험용 번호 1234567812345678)
            return "cardnumber"
        if word in ("no", "num", "number") and before == "card":
            if at < 2 or words[at - 2] not in ("credit", "debit"):
                return "card no"
        elif word in ("card", "pan") and not after - _SQL_PLAIN and (word == "pan" or not before):
            return "card no"
        if word in _SQL_LOOSE:
            return "" if after - _SQL_PLAIN or (_PUSH_TOKENS | _OTHER_TOKENS | _ASSETS).intersection(words) else word.removesuffix("s")
        if _SQL_SESSION.fullmatch(" ".join(words[:at + 1])) and not (_PUSH_TOKENS | _OTHER_TOKENS).intersection(words) and not after - _SQL_PLAIN:
            return "session"
        if word == "pass":
            return word if before in _PASS_OWNERS or not before and after & _PASS_OWNERS else ""
        if word == "pin" and _PIN_UI.intersection(words):
            return ""
        if word in ("pin", "pincode") or word in _NAME_STRONG or _SQL_GLUED.fullmatch(word):
            return "" if after & {"no", "num", "number"} and re.search(r"passw|pw", word) else word          # pwd_no 는 순번이다
        if word not in _SQL_AFTER:
            return ""
    return ""


# 이름에서 암호화나 해시를 뜻하는 우리말. 미암호화, 암호화 전, 암호화 실패, 암호화 통신은 값을 암호화했다는 말이 아니다
SEALED_KO = r"(?<![미비])(?:암호화(?!폐|용|\s?키)|해시|마스킹)(?!\s?(?:(?:이?전|안)(?![가-힣])|없이|하지|할|실패|통신|모듈|대상|해제))"
_SEALED_SAID = re.compile(rf"{SEALED_KO}(?:된|한|값)?")
_SEALED_SIGN = re.compile(r"[!@#%^&*?~]")          # 상태나 알고리즘의 이름에는 쓰지 않는 기호
# 암호화나 해시라고 적은 이름 옆에 값 대신 적는 글: 판 번호(v1.2), 키의 이름(KEY_ALIAS_1), 128 같은 길이, 크기와 걸린 시간(120000 iterations, 180ms, 64 MiB, 50%), 시각과 날짜, 메모리 주소
_SEAL_UNIT = r"(?:ms(?:ec)?|millis|[uµμ]s|[KMGkm]i?[Bb]|bits?|bytes?|blocks?|(?:k )?(?:rounds?|iterations?|iters?)|ops/s|times|chars?|digits?|seconds?|회|초|비트|바이트|자리)(?![\w가-힣])"
_SEAL_COUNT = rf"\d{{1,9}}(?:[.,]\d{{1,6}})?(?: ?{_SEAL_UNIT}|k? {_SEAL_UNIT}|%|[nuµμ]s|s|secs?|mins?|B)"
_SEAL_COLON = re.compile(r"([A-Za-z_]{2,30}):-?\d{1,3}", re.A)          # cost:12, len:8. 앞의 말이 설정이나 상태의 이름일 때만 본다 (Kim:7 은 아니다)
_SEAL_SETTING = re.compile(rf"v?\d{{1,3}}(?:\.\d{{1,3}}){{1,3}}|[A-Z]{{2,}}(?:_[A-Z]{{2,}})+_\d{{1,3}}|128|160|192|224|256|384|512|[~+<(]{{0,3}}{_SEAL_COUNT}(?:[~\-]{_SEAL_COUNT})?[)!.]{{0,3}}"
                           r"|\d{1,2}:\d{2}(?::\d{2}(?:[.,]\d{1,9})?)?|\d{1,2}/\d{1,2}/\d{4}|20\d{6}T\d{6}Z?|0x[0-9A-Fa-f]{1,16}|\$2[abxy]?\$\d{2}\$?", re.A)
_SEAL_AMOUNT = re.compile(rf"\d{{1,9}}(?:[.,]\d{{1,6}})?k? {_SEAL_UNIT}", re.A)
# 알고리즘 뒤에 띄어 적은 반복 횟수와 설정: PBKDF2/120000, bcrypt/12, scrypt(N=16384
_SEAL_TIMES = re.compile(r"(?<=[/\-_:, $(])(?:[A-Za-z]{1,2}=\d{1,9}|\d{1,2}|\d{2,7}00)(?=$|[/\-_:, $)])")
# 값이 들어갈 자리와 코드의 식, 객체를 출력한 글: #{encPassword, \(encPw), ^[a-f0-9]{64}$, required|min:8, @+id/et_pw, bcryptjs@2.4.3, EncryptedValue@6f1a2b, byte[32], Optional<Data>
_SEAL_FORM = re.compile(r"[#$]\{.*|\\\(\w+\)|\^.*\$|[A-Za-z_]+(?::\d+)?(?:\|[A-Za-z_]+(?::\d+)?)+|@\+?(?:id|string|layout)/[\w.]+|%5B\w+%5D|[a-z][\w\-]*@v?\d+(?:\.\d+){1,3}"
                        r"|(?=[A-Z]\w*[a-z]\w*[A-Z])\w+@[0-9a-f]{5,8}|[@:$]p?\d{1,3}|\w+\[\d{0,9}\]|[A-Z]\w*<[\w<>, ?]*>\??|\w+:", re.A)
_SEAL_STATE = re.compile(r"[A-Za-z]+(?:[-_ ][A-Za-z]+)*[-_:# ]\d{1,3}", re.A)          # error-14
# 결과를 이름표나 함수로 감싼 글(sha256=…, B64(…))과 설정(alias=login_key, varchar(255)). 안쪽의 값은 암호문이나 해시일 때만 보고, 비밀 이름이면 그 이름으로 따로 본다
_SEAL_LABEL = re.compile(r"[A-Za-z_][\w.\-]{0,30}(?:=(?!=)(.+)|\((.*?)\)?)", re.A | re.S)
_SEAL_NEXT = re.compile(r"[ \t]*,?[ \t]*[A-Za-z_][\w.\-]{0,30}=(?!=)", re.A)
# 바이트를 그대로 출력한 글과 뒤를 자른 글: D2:17:6C:…, <89b83ed2 9286c3e1 …>, 0x8d7c1c49 ... dd05a17b, c5212f47f1cb...
_SEAL_DUMP = re.compile(r"(?=[<0-9x:\- .]{0,40}[A-Fa-f])<?(?:(?:0x)?[0-9A-Fa-f]{2}(?:([:\- ])[0-9A-Fa-f]{2})(?:\1[0-9A-Fa-f]{2}){6,}|[0-9A-Fa-f]{8}(?: [0-9A-Fa-f]{8})+(?: [0-9A-Fa-f]{2,6})?|(?:0x)?[0-9A-Fa-f]{8,}(?: ?(?:\.{3}|…)(?: ?[0-9A-Fa-f]+)?)+ ?)>?(?![\w=+/])"
                        r"|(?=[A-Za-z+/]*\d)[A-Za-z0-9+/]{6,}(?:\.{3}|…)(?![\w=+/])", re.A)
# 알고리즘과 방식의 이름, 그 사이에 쓰는 말. 한 글자(x, k)는 따로 적었을 때만 본다
_SEAL_WORD = re.compile(r"(?:pbkdf|pbes?|hkdf|argon|[bs]?crypt|[hckg]mac|sha|shake|keccak|md|ripemd|whirlpool|blake|lsh|crc|murmur|aes|aria|seed|lea|hight|desede|des|rsa|ec(?:dsa|ies|dh|c)?|eddsa|ed|sm|rc|blowfish|twofish|camellia|x?chacha|x?salsa|poly|salt(?:ed)?|pepper|iterations?|rounds?|cost"
                        r"|scram|gcm|cbc|ecb|ctr|cfb|ofb|ccm|siv|xts|oaep|pss|pkcs|(?:no)?padding|mgf|ntlmv?|hs|base|hex|tink|tls|with|and|bits?)+[bdikpxv]?|id|[a-z]")
_SEAL_SIZES = {str(n) for n in (*range(1, 17), 20, 32, 64, 128, 160, 192, 224, 256, 320, 384, 448, 512, 521, 1024, 1305, 2048, 3072, 4096, 16384, 25519, 32768, 65536)}
# 알고리즘의 이름에 바로 이어 적는 숫자: AES256, SHA-256, RSA2048. 맞지 않는 숫자(Des1024)나 숫자를 붙여 적지 않는 말(salt256, cost12)이면 사람이 정한 글일 수 있다
_SEAL_NUMBERS = [(re.compile(rf"(?:{words})$"), set(numbers.split())) for words, numbers in (
    ("aes|aria|lea|camellia|twofish", "128 192 256"), ("seed|hight", "64 128 256"), ("desede", "112 168"), ("des", "56 64"), ("blowfish", "128 256 448"),
    ("ripemd", "128 160 256 320"), ("sha|shake|keccak|lsh|[hckg]mac|hkdf|hs", "1 2 3 128 160 224 256 384 512"), ("md", "2 4 5"), ("blake", "2 3 256 512"),
    ("crc|murmur", "2 3 16 32 64 128"), ("rsa", "512 1024 2048 3072 4096"), ("ec(?:dsa|ies|dh|c)?", "192 224 256 384 521"), ("ed|eddsa", "25519 448"), ("sm|rc", "2 3 4 5 6"),
    ("chacha|salsa", "8 12 20"), ("poly", "1305"), ("pbkdf|pbes?|ntlmv?|mgf|tls", "1 2"), ("pkcs", "1 5 7 8 12"), ("argon", "2"), ("id", "13"), ("base", "16 32 64"),
    ("gcm|cbc|ecb|ctr|cfb|ofb|ccm|siv|xts|oaep|pss", "1 8 16 64 128 192 256"))]
_SEAL_GLUED = re.compile(r"([a-z]{2,24})([-_ ]?)(\d+)")
_SEAL_LONG = 24          # 알고리즘의 이름을 이어 적은 말의 길이(pbewithhmacsha). 더 긴 글은 나누는 방법이 많아 보지 않는다


@functools.lru_cache(maxsize=4096)
def sealed_named(name: str) -> bool:
    """이름이 값을 암호화하거나 해시한 결과라고 말하는지 (enc_pin, passwordHash, 비밀번호 해시)."""
    return not _SQL_SEALED.isdisjoint(_sql_words(name)) or _SEALED_SAID.search(name) is not None


@functools.lru_cache(maxsize=4096)
def log_noun(name: str) -> str:
    """로그에 적은 이름이 뜻하는 비밀값. 암호화나 해시를 뜻하는 낱말은 빼고 읽는다: enc_pin 에도 원문을 적는 일이 있으므로 평문인지 암호문인지는 기기 파일과 같이 값으로
    가른다(sealed_note). 임의로 만든 값의 이름(token_hash, session_hash, key_hash)은 자격증명의 해시인지 알 수 없어 보지 않는다."""
    if (noun := _secret_noun(name)) or len(name) > 100 or not sealed_named(name) or "mask" in _sql_words(name) or re.search(r"마스킹(?![된한값])", name):          # account_no_mask: 화면에 가려 보이는 틀
        return noun
    noun = _secret_noun(" ".join(w for w in _sql_words(_SEALED_SAID.sub("", name)) if w not in _SQL_SEALED))          # 비밀번호_hash 처럼 한글과 영문을 섞은 이름도 있다
    signing = noun in ("signing key", "sign key") and not _HASH_SAID.isdisjoint(_sql_words(name))          # 앱 서명 인증서의 지문은 공개된 값이다
    summed = (m := _FILE_SUM.search(name)) is not None and not _secret_noun(m[1])          # 파일의 해시: password.db md5
    return "" if noun in _OPAQUE_NAMES or noun == "cookie" or signing or summed or _only_card(name) else noun


_FILE_SUM = re.compile(r"\w\.([a-z][a-z0-9]{0,7})[ _](?:md5|sha-?\d+|hash|checksum|digest)$", re.A | re.I)


def _ends_sealed(name: str) -> bool:
    """이름이 암호화나 해시를 뜻하는 말로 끝나는지 (password hash, 비밀번호 암호화). 그 뒤에는 결과 대신 상태나 걸린 시간을 적기도 한다."""
    last = (_sql_words(name) or [""])[-1]
    return last in _SQL_SEALED or any(m.end() == len(last) for m in _SEALED_SAID.finditer(last))


def _about_seal(name: str, text: str) -> bool:
    """원문이 아니라 암호화하거나 해시한 방법을 적은 글인지: PBKDF2-SHA256, SEED/CBC/PKCS5Padding, 120000 iterations, 180ms. 끝의 ! 는 이름이 암호화나 해시라는 말로 끝날 때만
    문장의 끝으로 본다 (password hash: MD5!). enc_password=Aes256! 는 비밀번호일 수 있다."""
    from . import android_storage as storage

    if text.endswith("=") and len(text) <= 24 and (storage.plain_text(storage.unbase64(text, short=True) or b"") or "").lower() in _STATE_WORDS:          # UkVEQUNURUQ=: 값 대신 적는 REDACTED
        return True
    if len(text) > 60 or _SEAL_SETTING.fullmatch(text) or _SEAL_FORM.fullmatch(text) or _SEAL_STATE.fullmatch(text) and _STATE_WORDS.issuperset(w for w in _sql_words(text) if not w.isdigit()):
        return len(text) <= 60
    if (m := _SEAL_COLON.fullmatch(text)) and (_SQL_ABOUT.fullmatch(text) or _STATE_WORDS.issuperset(_sql_words(m[1]))):
        return True
    return seal_method(text.rstrip("!") if _ends_sealed(name) else text)


def seal_method(text: str) -> bool:
    """글 전체가 암호화나 해시 방식의 이름인지: SHA-256, AES/CBC/PKCS5Padding, PBKDF2WithHmacSHA256. 숫자까지 그 방식의 크기와 맞아야 한다 (Des1024, seed1024 는 아니다)."""
    low = _SEAL_TIMES.sub("", text.lower())
    parts = re.findall(r"[a-z]+|\d+", low)
    return re.fullmatch(r"[A-Za-z0-9\-_/ ,+.:()$=]+", text) is not None and any(len(p) > 1 for p in parts if p.isalpha()) \
        and all(p in _SEAL_SIZES if p.isdigit() else len(p) <= _SEAL_LONG and _SEAL_WORD.fullmatch(p) is not None for p in parts) \
        and all(_fits(*m.groups()) for m in _SEAL_GLUED.finditer(low)) and re.match(r"(?!3des|\d+(?:bits?)?(?![a-z]{2}))\d+[a-z]{2}", low) is None


def _fits(word: str, gap: str, number: str) -> bool:
    numbers = next((numbers for form, numbers in _SEAL_NUMBERS if form.search(word)), None)
    return number in numbers if numbers is not None else gap != ""


CODE_NOTE = "짧은 코드나 상태의 이름일 수 있는 값, 평문 여부 확인"


def _seal_code(noun: str, name: str, value: str) -> bool:
    """암호화하거나 해시했다는 이름에 적은 읽을 수 있는 글이 비밀값인지 코드나 상태의 이름인지 가를 수 없는지. 기호가 가운데에 있거나(Dragon!fly1) 영문과 숫자를 길게 섞은 글(Summer2026),
    PIN 의 자릿수를 채운 숫자(482913)는 비밀번호로 본다. step1, E1001, login_key_2048, 세 자리 이하와 끝이 00 인 숫자(120000)는 가를 수 없다."""
    from . import android_storage as storage

    text = value.strip()
    if noun == OWN_NAME or not sealed_named(name) or not (_PASSWORD_NAMES.search(noun) or noun in ("pin", "pincode", "cvc", "cvv", "secret")) or len(text) > 40 or re.search(r"[\s가-힣]", text):
        return False
    if re.fullmatch(r"\d+", text, re.A):
        return text.endswith("00") or text in _SEAL_SIZES or len(text) < 4 and noun not in ("cvc", "cvv") or re.fullmatch(r"(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:(?:[01]\d|2[0-3])[0-5]\d[0-5]\d)?", text, re.A) is not None
    if text.endswith("=") and (raw := storage.unbase64(text, short=True)) and (plain := storage.plain_text(raw)) is not None:          # 글을 base64 로만 적은 값
        text = plain
    body = text.rstrip("!?.")
    if _SEALED_SIGN.search(body) or "$" in body:
        return re.fullmatch(r"[A-Za-z]+#\d{1,3}", body, re.A) is not None
    if text.endswith("!") and re.fullmatch(r"[A-Za-z]{3,}\d{3,}", body, re.A):          # Des1024!: 코드의 이름에는 숫자 뒤에 ! 를 붙이지 않는다
        return False
    tail = re.search(r"\d*$", body, re.A)[0]
    return re.fullmatch(r"(?=(?:\d*[A-Za-z]){3})(?=(?:[A-Za-z]*\d){2})[A-Za-z\d]{8,}", body, re.A) is None or len(tail) > 2 and tail in _SEAL_SIZES


def beside_seal(noun: str, name: str, value: str) -> bool:
    """암호화하거나 해시했다는 이름에 적은 글이 비밀값이 아닌지. 인증번호는 숫자이다: 문자 메시지를 자동으로 읽는 앱의 해시(OTP hash: FA+9qCX9VSu)는 공개된 값이다."""
    from . import android_storage as storage

    text = value.strip()
    return noun != OWN_NAME and sealed_named(name) and (_about_seal(name, text) or _SEAL_LABEL.fullmatch(text) is not None or _SEAL_DUMP.fullmatch(text) is not None and storage.sealed_key(name)
                                                        or noun == "otp" and re.fullmatch(r"[\d\s-]+", text) is None)


def _typed_sealed(noun: str, name: str, text: str) -> bool:
    """암호화하거나 해시했다는 이름에 적은 짧은 글을 사람이 정한 값으로 볼 수 있는지. 낱말은 대개 상태나 알고리즘의 이름이므로 기호가 있거나, 이름이 비밀값의 말로 끝나고(enc_password=482)
    숫자가 섞였을 때만 그렇다."""
    if noun == OWN_NAME or not sealed_named(name) or _SEALED_SIGN.search(text.rstrip("!?") if _ends_sealed(name) else text):          # password hash: ready!
        return True
    return not _ends_sealed(name) and (_SEALED_SAID.search(name) is not None or _TYPED_SHORT.fullmatch(text) is not None or re.fullmatch(r"(?=\d*[A-Za-z])(?=[A-Za-z]*\d)[A-Za-z\d]{8,}", text, re.A) is not None)


def _only_card(name: str) -> bool:
    """번호라는 말 없이 card 라고만 적은 이름인지 (card, card_hash). 화면의 카드일 수도 있어 카드번호의 모양일 때만 본다."""
    return [w for w in _sql_words(_SEALED_SAID.sub("", name)) if w not in _SQL_SEALED | _SQL_PLAIN and not w.isdigit()][-1:] in (["card"], ["crd"])


def _secret_columns(names: list[str], table: str) -> list[tuple[str, bool]]:
    """컬럼마다 (비밀값의 이름, 우편번호일 수 있는 행인지). 표의 이름과 옆의 컬럼으로 지도의 핀과 푸시·가상자산의 token 을 가려낸다."""
    nouns = [log_noun(name) for name in names]
    if any("".join(_sql_words(name)) in _PASS_USERS for name in names):
        nouns = ["pass" if _sql_words(name) == ["pass"] else noun for name, noun in zip(names, nouns)]
    if not any(nouns):
        return [("", False)] * len(names)
    of_table, *named = (set(_sql_words(name)) for name in (table, *names))
    spot = bool(of_table & _SQL_MAP) or any(words & _SQL_SPOT for words in named)
    postal = any(words & _SQL_POSTAL and not words & _NOT_POSTAL for words in (of_table, *named)) and not any(words & _SQL_ZIP and not noun for words, noun in zip(named, nouns))
    public = bool((of_table | {word.removesuffix("s") for word in of_table}) & (_PUSH_TOKENS | _ASSETS)) or any(words & (_ASSETS | {"platform"}) for words in named)
    return [("" if spot and words == {"pin"} or public and noun == "token" else noun, postal) for words, noun in zip(named, nouns)]


def _key_value(names: list[str]) -> tuple[int, int]:
    """이름과 값을 행마다 적는 표(key, value)에서 두 컬럼의 위치. 아니면 (-1, -1)."""
    low = [name.lower() for name in names]
    key, value = (next((i for i, name in enumerate(low) if name in known), -1) for known in (("key", "name", "k"), ("value", "val", "v")))
    return (key, value) if 0 <= key < value else (-1, -1)


def _other_pin(column: str, noun: str, value: str, postal: bool) -> bool:
    """pin·pincode 컬럼의 값이 비밀번호가 아니라 우편번호일 수 있는지. 주인이 붙은 pin(user_pin)은 우편번호로 쓰지 않는다."""
    if noun not in ("pin", "pincode") or not _SIX_DIGITS.fullmatch(value.strip()) or sealed_named(column):          # 우편번호는 암호화하지 않는다
        return False
    words = _sql_words(column)
    return postal and (noun == "pincode" or words == ["pin"]) or noun == "pincode" and not _PIN_OWNERS.intersection(words)


def _sql_next(text: str, at: int) -> tuple[str, int, int]:
    """at 부터 공백과 주석을 건너뛴 토큰 (글, 시작, 끝). 없으면 글은 빈 문자열."""
    while at < len(text):
        m = _SQL_TOKEN.match(text, at)
        if not _SQL_BLANK.match(m.group()):
            return m.group(), at, m.end()
        at = m.end()
    return "", len(text), len(text)


def _sql_value(text: str, at: int) -> tuple[str | None, int, int, int]:
    """at 에서 시작하는 값 1개: (따옴표로 묶은 글이나 정수 하나이면 그 글, 시작, 끝, 값을 끝낸 문자의 위치). 바인드 값·NULL·식의 글은 None, 닫히지 않은 따옴표의 위치는 -1."""
    depth = parts = 0
    literal: str | None = None
    token, start, end = _sql_next(text, at)
    span, here = (start, end), start
    while token:
        quote = token[0] in "'\""
        if quote and len(token) == 1:
            return None, *span, -1
        if depth == 0 and (token[0] in ",);" or _SQL_END.fullmatch(token)):
            return literal if parts == 1 else None, *span, here
        depth += (token == "(") - (token == ")")
        parts += 1
        span = (here + 1, end - 1) if quote and parts == 1 else (start, end)
        literal = token[1:-1].replace(token[0] * 2, token[0]) if quote else token if re.fullmatch(r"[0-9]+", token) else None
        token, here, end = _sql_next(text, end)
    return literal if parts == 1 and depth == 0 else None, *span, len(text)


def _sql_columns(text: str, at: int) -> tuple[list[str], str, int]:
    """INTO 뒤의 (컬럼 이름, 표의 이름, 첫 값 묶음의 괄호 위치). 컬럼 목록이나 VALUES 가 없으면 빈 목록."""
    token, start, end = _sql_next(text, at)
    for _ in range(7):
        if token == "(" or re.fullmatch(r"(?ai)|[,;)]|values|select|default", token):
            break
        token, start, end = _sql_next(text, end)
    if token != "(":
        return [], "", -1
    table, names, name = text[at:start], [], ""
    token, _, end = _sql_next(text, end)
    while token != ")":
        if token in ("", "(", ";"):
            return [], "", -1
        if token == ",":
            names.append(name)
        name = "" if token == "," else name + re.sub(r"[\s\"'`\[\]]", "", token)
        token, _, end = _sql_next(text, end)
    word, _, end = _sql_next(text, end)
    token, start, _ = _sql_next(text, end)
    return ([*names, name], table, start) if word.lower() == "values" and token == "(" else ([], "", -1)


def even_blanks(text: str) -> str:
    """드문 공백 문자를 빈칸이나 줄바꿈으로 바꾼 같은 길이의 글."""
    return text.translate(_EVEN_BLANK) if _ODD_BLANK.search(text) else text


def sql_columns(text: str) -> Iterator[tuple[str, str | None, int, int]]:
    """INSERT·REPLACE 문에서 비밀 이름의 컬럼에 적힌 (컬럼, 값, 시작, 끝). 따옴표로 묶은 글과 정수가 아닌 값(?, :이름, NULL, 식)은 None.

    컬럼 목록과 값의 수가 같은 행만 쓴다. 글이 행의 가운데에서 끝나면(잘린 로그 줄) 쉼표로 끝난 앞의 값까지만 쓴다. (key, value) 표에서는 key 에 적은 글이 컬럼의 이름이다.
    """
    text = text[:SQL_TOTAL]
    if "into" not in text and "INTO" not in text and "Into" not in text:
        return
    at = 0
    while m := _SQL_INTO.search(text, at):
        at, base, s = m.end(), m.start(), text[m.start():m.start() + SQL_MAX]
        names, table, opened = _sql_columns(s, at - base)
        kinds, (key_at, value_at) = _secret_columns(names, table), _key_value(names)
        said = {word for name in (table, *names) for word in _sql_words(name)}
        pinned = "" if "user" in said else "cert" if not (_PIN_TLS | {"pins"}).isdisjoint(said) else "host" if not _PIN_HOSTS.isdisjoint(said) else ""
        if key_at < 0 and not any(noun for noun, _ in kinds):
            continue
        while opened >= 0:
            row, stop = [], opened
            while not row or s[stop:stop + 1] == ",":
                *value, stop = _sql_value(s, stop + 1)
                row.append(value)
            cut = stop < 0 or stop >= len(s)
            at = base + (len(s) if cut else stop)
            if cut:
                row.pop()
            elif s[stop] != ")":
                break
            if len(row) < len(kinds) if cut else len(row) == len(kinds):
                for name, (noun, postal), (value, start, end) in zip(names, kinds, row):
                    if noun and (value is None or not _other_pin(name, noun, value, postal) and not (pinned and noun == "pin" and (_bare_pin(name) if pinned == "host" else _PIN_OWNERS.isdisjoint(_sql_words(name))) and _certificate_pin(f"pinning {name}", value.strip()))):
                        yield name, value, base + start, base + end
                if 0 <= key_at and value_at < len(row) and row[key_at][0] and (noun := log_noun(row[key_at][0])):
                    value, start, end = row[value_at]
                    if value is None or not _other_pin(row[key_at][0], noun, value, False):
                        yield row[key_at][0], value, base + start, base + end
            if cut:
                break
            token, start, end = _sql_next(s, stop + 1)
            if token == ",":
                token, start, _ = _sql_next(s, end)
            opened = start if token == "(" else -1


# 로그의 머리글. logcat 은 여러 줄 메시지의 줄마다 같은 머리글을 되풀이하고, 시스템 로그의 이어진 줄에는 머리글이 없다
_LOGCAT_HEAD = re.compile(r"\d\d-\d\d \d\d:\d\d:\d\d\.\d{3,6}\s+\d+\s+\d+ [A-Z][ /](?P<tag>.{0,100}?): ")
_SYSLOG_HEAD = re.compile(r"[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d")
_SQL_OPEN = re.compile(rf"{_SQL_INTO.pattern}|\b(?:insert(?:{_SQL_GAP}or(?:{_SQL_GAP}\w{{1,10}})?)?|replace)(?:\s|/\*(?:[^*]|\*(?!/)){{0,200}}\*/)*(?:--[^\n]{{0,200}}|/\*(?:[^*]|\*(?!/)){{0,200}})?$")


def sql_fields(lines: list[str]) -> dict[int, list[tuple[str, str | None, int, int]]]:
    """줄 번호마다 sql_columns 의 결과. 여러 줄로 나눠 적은 문장은 이어서 읽고, 값이 적힌 줄의 위치로 돌려준다."""
    found: dict[int, list[tuple[str, str | None, int, int]]] = {}
    lines, at = [even_blanks(line) for line in lines], 0
    while at < len(lines):
        first, low = at, lines[at].lower()
        at += 1
        if not ("insert" in low or "replace" in low) or not _SQL_OPEN.search(lines[first]):
            continue
        head = m.group() if (m := _LOGCAT_HEAD.match(lines[first])) else ""
        text, starts = lines[first], [0]
        limit = max(m.start() for m in _SQL_OPEN.finditer(lines[first])) + SQL_MAX          # 문장이 시작한 곳부터 센다
        while at < len(lines) and len(text) < limit and (lines[at].startswith(head) if head else not (LOGCAT_TS.match(lines[at]) or _SYSLOG_HEAD.match(lines[at]))):
            again = _SQL_INTO.search(lines[at], len(head))
            starts.append(len(text) + 1)
            text += "\n" + lines[at][len(head):again.start() if again else None]
            if again:          # 다음 문장이 시작하는 줄은 그 앞까지만 이 문장이고, 다시 첫 줄로 읽는다
                break
            at += 1
        for column, value, start, end in sql_columns(text):
            line = bisect.bisect_right(starts, start) - 1
            shift = len(head) - starts[line] if line else 0
            found.setdefault(first + line, []).append((column, value, start + shift, min(end + shift, len(lines[first + line]))))
    return found


def _cookie_secret(text: str) -> bool:
    """쿠키 문자열(`이름=값; Path=/`)에 세션·인증에 쓰는 임의의 값이 있는지."""
    from . import android_storage as storage

    for part in re.split(r";\s*", text):
        value = part.partition("=")[2]
        value = value if value.strip("=") else part                   # 이름 없이 값만 적은 쿠키. 끝의 = 는 base64 의 채움이다
        if storage.opaque(value) and not _PLAIN_COOKIE.match(part) and not _SQL_MASKED.search(value) and not storage.sealed_value(value) and not _PUBLIC_TOKEN.fullmatch(value):
            return True
    return False


def secret_literal(column: str, value: str | None, stored: bool = False) -> bool:
    """비밀 이름의 컬럼에 넣은 값이 평문 비밀값의 모양인지. 암호화하거나 해시했다는 이름에 적은 낱말은 대개 상태나 알고리즘의 이름이므로 숫자나 기호가 있는 값만 본다.
    stored: 앱이 저장한 파일의 값이면 낱말도 비밀값으로 본다."""
    noun, text = "pass" if _sql_words(column) == ["pass"] else log_noun(column), value or ""
    return not beside_seal(noun, column, text) and (_plain_secret(noun, text) or (stored or _typed_sealed(noun, column, text)) and _typed_secret(noun, text))


def column_note(column: str, value: str | None) -> str | None:
    """INSERT·REPLACE 문의 컬럼에 적은 값의 답: 평문 비밀값이면 빈 문자열, 암호문이나 해시로 보이면 그 까닭, 비밀값이 아니면 None."""
    noun = "pass" if _sql_words(column) == ["pass"] else log_noun(column)
    return sealed_note(noun, column, value or "") if secret_literal(column, value) else _protected(noun, column, value or "")


def _typed_secret(noun: str, value: str) -> bool:
    """사람이 정하는 값은 한 낱말이나 세 글자여도 비밀값이다 (password=admin, pwd=123). 절반 이상이 상태나 자리를 뜻하는 낱말이면 아니다 (not_set, passwordRequired)."""
    from . import android_storage as storage

    text, password = value.strip(), _PASSWORD_NAMES.search(noun) is not None
    if not password and noun not in ("secret", "secret key", "api key") or not storage.meaningful(text) or storage.hashed_value(text):
        return False
    if _TYPED_WORD.fullmatch(text):
        words = _sql_words(text)
        # secret 은 비밀 대화·메뉴의 이름에도 쓰는 말이다. 점으로 이은 글은 필드(user.password)나 파일의 이름일 수 있다
        named = "." in text and (storage._CLASS_NAME.fullmatch(text) or storage._LINK.search(text) or _secret_noun(text))
        return not named and (noun != "secret" or len(text) >= 8) and (password or text[:3].isalpha()) and sum(word in _STATE_WORDS for word in words) * 2 < len(words)
    if password and _TYPED_PHRASE.fullmatch(text):
        return not _STATE_WORDS.intersection(_sql_words(text))
    return password and _TYPED_SHORT.fullmatch(text) is not None


def _plain_secret(noun: str, value: str) -> bool:
    """이름이 noun 인 값이 평문 비밀값의 모양인지. 자리표시자, 상태를 뜻하는 낱말, 가린 값, 날짜, 해시·암호문은 아니다."""
    from . import android_storage as storage   # android_storage 가 이 모듈을 가져오므로 실행 시점에 연결한다

    text = value.strip()
    if noun == "cookie":
        return _cookie_secret(text)
    if noun in ("cvc", "cvv"):          # 세 자리 숫자는 아래의 규칙에서 짧은 값으로 빠진다
        return _SQL_NUMBERS[noun].fullmatch(text) is not None
    if _PEM_KEY.match(text):
        return True
    scheme = _AUTH_SCHEME.match(text) if _RANDOM_NAMES.search(noun) else None          # Authorization 머리글의 값: Basic aG9uZz…
    text = text[scheme.end():].strip() if scheme else text
    if scheme and scheme[0][:5].lower() == "basic" and len(text) >= 8 and storage.plain_text(storage.unbase64(text, short=True) or b""):          # 풀면 아이디:비밀번호 가 나온다. 짧으면 글자만으로도 이루어진다
        return True
    if not storage.meaningful(text) or not storage.looks_secret(text) or not storage.looks_secret(text.strip("[](){}<>")) \
            or not storage.looks_secret(_SQL_FORMAT.sub("", text)) or _SQL_HOLDER.fullmatch(text) or _SQL_MASKED.search(text) or _SQL_ABOUT.fullmatch(text) \
            or _SQL_DATE.match(text) or storage.sealed_value(text):
        return False
    if noun in _SQL_NUMBERS:
        return _SQL_NUMBERS[noun].fullmatch(text) is not None
    if not _RANDOM_NAMES.search(noun):
        return noun.endswith("passphrase") or not storage.hashed_value(text)          # SQLCipher 의 passphrase 는 16진수여도 키이다
    # 토큰·키는 임의의 16진수나 base64 가 곧 비밀값이다. 번호와 낱말로 된 이름은 다른 표의 식별자이다 (정수 기본키는 19자리까지 쓴다)
    chosen = noun == "secret" or noun.startswith("credential")          # 사람이 정하기도 하는 값
    if re.fullmatch(r"[0-9]+", text) and len(text) < (16 if chosen else 20) or storage._SLUG.fullmatch(text) or _PUBLIC_TOKEN.fullmatch(text):
        return False
    if not scheme and noun == "key" and _ANY_UUID.fullmatch(text):
        return False
    return chosen or storage.opaque(text) or scheme is not None and _TYPED_TOKEN.fullmatch(text) is not None or (noun not in _OPAQUE_NAMES or scheme is not None and len(text) >= 8) and not _SQL_ID.fullmatch(text)


# 로그에 `이름=값`, `"이름": "값"` 으로 적은 비밀값. 이름과 값은 위의 컬럼과 같은 규칙으로 판단한다. SENSITIVE_PATTERNS 의 `비밀번호`·`토큰/키` 는 이름 뒤의 아무 글자나
# 맞으므로(`password=?`, `비밀번호: 8자 이상`, `"password":null`) 가릴 자리를 찾는 데만 쓰고 판정에는 쓰지 않는다
_LOOSE_DESCS = ("비밀번호", "토큰/키")
# 이름 뒤의 구분자: =, :, ==, :=, ::, =>, ->. React Native 는 console.log('password:', 값) 을 따옴표째 적으므로 이름을 닫는 따옴표와 쉼표까지 구분자이다
_PAIR_AT = re.compile(r"(?::?={1,3}>?|::?)(?:[ \t]{0,8}[=\-]>|',(?=[ \t])(?![ \t]+[\w$]{1,40}[\"']?[ \t]?[:=]))?", re.A)
# 구분자 앞의 글을 뒤집어 읽는다: 이름과, 빈칸 하나로 이어진 앞의 낱말 2개까지(FCM token, api key). JSON 을 문자열로 담은 글에는 따옴표 앞에 \ 가 붙는다
_PAIR_NAME = re.compile(r"[ \t]{0,40}[\"']?\\{0,7}([\w가-힣.\-]{1,64})((?: [\w가-힣.\-]{1,30}){1,2})?", re.A)
_PAIR_OPEN, _PAIR_CLOSE = re.compile(r"[ \t,]*((?:\[(?![BC]@[0-9a-f]{1,8}(?![\w!@#$%^&*])))*)[ \t]*"), re.compile(r"[ \t]*(\]*)")
# 값을 감싼 글: Optional("…"), {"value": "…"}, TextFieldValue(text='…'), {length = 16, bytes = 0x…}
_PAIR_WRAP = re.compile(r"(?:(?:Optional|Some|Just)[(\[]|\((?=[\"'])|[@bu](?=[\"'])|&quot;|\{length = \d{1,9}, bytes = (?=0x)|(?:[A-Za-z_$][\w.#$]{0,60}\(){0,2}(?:[A-Za-z_$][\w.#$]{0,60})?[(\{][ \t]*[\"']?(?:value|val|text|string|input|current|new|raw|plain)[\"']?[ \t]*[:=][ \t]*(?![)}])┤?){0,3}", re.A)
_PAIR_CALL = re.compile(r"(?!(?:enc(?:rypted)?|cipher(?:text)?|(?:aes|rsa)[\w\-]{0,20}|vault|kms|keystore|keychain)\()[A-Za-z_$][\w.$]{0,60}\((?=[\"'])", re.A | re.I)          # 함수의 인자: Text("Password") 일 수도 있어 모양이 분명할 때만 본다
_PAIR_FIELDS = re.compile(r"[\w$.#]{0,64}[(\{][ \t]*\\{0,7}[\"']?[A-Za-z_$가-힣][\w$가-힣\-]{1,63}\\{0,7}[\"']?[ \t]*[:=]", re.A)          # 이름이 있는 객체: 안쪽의 이름으로 따로 본다
_PAIR_CHARS = re.compile(r"\[ ?(?:-?\d{1,3}|[!-~])(?:, ?(?:-?\d{1,3}|[!-~])){3,511} ?\]", re.A)          # 글자나 바이트의 배열을 그대로 출력한 글: [D, r, a], [48, 49, 50]
# 따옴표 없는 값에 이어 적은 글: `|이름=값`, 한글 조사(Dragon!fly1로)
_PAIR_HEAD = re.compile(r"(?:(?=[\x21-\x7e]*[A-Za-z])(?=[\x21-\x7e]*[0-9!@#$%^&*])[\x21-\x7e]{4,}|[0-9\-]{4,}(?![년월일자개회분초]))(?=[^\x20-\x7e…])")
_PAIR_TAIL = re.compile(r"[|/>\])}]+[\[(\{<]*(?=[\w가-힣.\-]{1,40}[:=][^=\s)\]}>|])", re.A)
# 따옴표 없는 비밀번호의 첫 네 글자 안에 있는 & , ; ' 는 값의 끝이 아니다: K&9dragon!x. 뒤에 이름과 값이 이어지면(pw=a&id=kim) 아니다
_PAIR_ODD = re.compile(r"(?=[!-~]{0,50}[A-Za-z])(?=[!-~]{0,50}[0-9])(?:[^\s,;&\"'=:]{1,3}[&']|(?=[!-~]{0,50}[!#$%^*?~])[^\s,;&\"'=:]{0,3}[,;])[^\s,;&\"'=:)\]}>|/]{4,40}(?=[)\]}>.]{0,3}(?:[\s,]|$))", re.A)
_PAIR_VALUE = re.compile(r"\"([^\"\\\n]*(?:\\.[^\"\\\n]*)*)\"?|'([^'\\\n]*(?:(?:\\.|'')[^'\\\n]*)*)'?|\\{1,7}\"([^\"\\\n]*)(?:\\{1,7}\")?|((?:(?:bearer|basic|token|kakaoak|apikey|api-key|oauth|jwt|key|firebase|session|ssws|client-id)[ \t]+)?[^\s\"',;&]{1,1024})", re.A | re.I)
_PAIR_BLANK = re.compile(r"[ \t]*")
_PAIR_COOKIE = re.compile(r"[^\"'\n]{1,4096}")          # Cookie 머리글은 줄 끝까지가 값이다
# 뒤에 다른 이름과 값이 이어지거나(password: admin user: kim) 누구의 값인지 적었으면(password: admin for user kim) 문장이 아니다
_PAIR_PROSE = re.compile(r" (?=\w)(?!(?:for|from|with|and|of) (?:the )?(?:user(?:name|_?id)?|id|e?mail|account|device)\b)(?![\w.\-]{1,40}[\"']? ?[:=])", re.A)
_PAIR_USER = re.compile(r"(?i)\b(?:user(?:name|_?id)?|login(?:_?id)?|email)[\"']?[ \t]*[:=]", re.A)          # 같은 줄에 있으면 pass 는 로그인 정보이다
# 객체를 그대로 출력한 글과 형의 이름: AppCompatEditText{8f3a2b1, com.example.Token@1a2b3c, [C@1a2b3c, getToken(, BadPaddingException
_PAIR_OBJECT = re.compile(r"\{|[\w$.]+\{(?:[0-9a-f]{5,8}$|\w+=)|(?:[a-z_]\w*\.)+[A-Z][\w$]*@[0-9a-f]{1,8}(?!\w)|\[[BC]@[0-9a-f]{1,8}(?![\w!@#$%^&*])|[A-Za-z_][\w.]*\(\)$|[A-Z]\w*[a-z0-9](?:Exception|Error|Layout|EditText|TextView|Fragment|Activity|ViewModel|LiveData|Validator)$|(?:errSec|kSec|kLA)[A-Z]\w+$", re.A)
_PAIR_CODE = re.compile(r"[A-Za-z_$][\w$.]*(?:[\[(]|@[0-9a-f]{1,8}$)", re.A)
_TYPED_WORD = re.compile(r"(?!(?:et|tv|ic|iv|bt|ll|rl|cl|cb|rb|rv|sp|sw|fl|id|ed)_|E_[A-Z]|[a-z]{2}[-_][A-Z]{2}$)(?=(?:[-_.]?[A-Za-z]){3})[A-Za-z]+(?:[-_.][A-Za-z]+)*[.!?]*")
# 띄어 쓴 비밀번호: 네 글자씩 나눈 앱 비밀번호, 지갑의 복구 문구, 숫자가 섞인 낱말이 있는 짧은 글(Dragon fly 2026!)
_TYPED_PHRASE = re.compile(r"[a-z]{4}(?: [a-z]{4}){3}|[a-z]{3,8}(?: [a-z]{3,8}){11,23}|(?=(?:[!-~]+ ){0,3}(?=[!-~]*[0-9])(?=[!-~]*[A-Za-z!@#$%^&*])[!-~]{4,}(?: |$))[!-~]+(?: [!-~]+){1,3}")
_TYPED_SHORT = re.compile(r"(?=.*[0-9])[A-Za-z0-9!@#$%^&]{3}")
_TYPED_TOKEN = re.compile(r"(?=.*[0-9])(?=.*[A-Za-z])[\w.+/~=\-]{4,}|[0-9]{8,64}", re.A)
_ISSUED_NAMES = re.compile(r"(?:access|refresh|auth|api|secret|private|client|login|session|oauth|id|bearer|jwt) (?:token|key|secret)|authorization")
_PASSWORD_NAMES = re.compile(r"pass|pw|비밀번호|패스워드|비번|암호")
_STATE_WORDS = set("undefined empty blank missing invalid valid wrong correct incorrect required optional needed provided entered typed set unset reset resetting not no yes ok okay on off enabled disabled changed unchanged "
                   "change changing updated updating update saved saving save stored loaded loading cleared removed deleted created expired expiring refreshed refreshing accepted rejected denied granted allowed blocked locked "
                   "unlocked success successful succeeded fail failed failure error match matches matched matching mismatch mismatched verified verify verification validated validation confirmed confirm submitted submit "
                   "completed complete cancelled canceled pending started finished done visible hidden shown show hide masked redacted protected encrypted decrypted hashed plain plaintext weak medium strong short long length "
                   "same different new old current previous available unavailable generated requested received sent forgotten forgot biometric fingerprint pattern numeric complexity policy default auto manual field text "
                   "input label hint title view edit button form screen dialog type value string number integer boolean object array please enter your here insert example placeholder is was and or the for to aes rsa sha bcrypt active inactive dummy "
                   "in progress err exists exist present absent focused unfocused blurred checked checking filled autofilled supplied sending clearing added encrypting decrypting expires expire passed waiting skipped ignored mandatory "
                   "necessary exceeded supported unsupported disallowed forbidden initialized initializing modified touched untouched clicked tapped pressed editable readonly secured insecure compromised breached leaked registered "
                   "unregistered configured remembered retry attempt attempts reused duplicated duplicate unconfirmed requesting request response processing idle validating verifying opened closed unmatched used unused min max minimum "
                   "maximum uppercase lowercase digits digit letter letters symbol symbols alphanumeric character characters quality complex high low regex exception timeout prompt must be at least than more between should cannot contain contains include includes "
                   "use with only filtered censored sensitive omitted".split())
# 로그의 태그가 비밀값의 이름이고 메시지가 값 하나뿐인 줄: Log.d("password", 값). Password 처럼 클래스 이름일 수 있는 태그의 비밀번호는 기호가 있을 때만 본다
_TAG_VALUE = re.compile(r"[ \t]*[\"']?((?:(?:bearer|basic|token|kakaoak|apikey|api-key|oauth|jwt|key|firebase|session|ssws|client-id)[ \t]+)?(?![\w.$\-]{1,80}(?:\(|[:=](?!=|$)))[^\s\"']{3,1024})[\"']?[ \t]*$", re.A | re.I)
_TAG_CLASS, _TAG_STRONG = re.compile(r"[A-Z]+[a-z]"), re.compile(r"[!@#$%^&*]")
# 카드사 앞자리와 검사 숫자(Luhn)가 맞는 열여섯 자리. 주문번호와 마이크로초 시각도 열여섯 자리이다
_CARD_RUN = re.compile(r"(?<![\w.\-])(?=4|5[1-5]|2[2-7]|35|6(?:011|2|4[4-9]|5)|94)\d{16}(?![\w\-]|\.\d)", re.A)


@functools.lru_cache(maxsize=4096)
def _pair_noun(before: str, name: str) -> str:
    """글에 적은 이름이 뜻하는 비밀값. before 는 띄어 쓴 앞의 낱말로, 이름의 일부(api key)이거나 뜻을 바꾸거나(FCM token) 관계없는 말이다."""
    if _sql_words(name)[-1:] == ["authorization"]:          # 머리글의 값은 UUID 여도 자격증명이다
        return "authorization"
    noun, words = log_noun(f"{before} {name}") if before else "", set(_sql_words(before))
    if noun == "pin" and words & (_SQL_MAP | _SQL_SPOT):
        return ""
    if noun or not before:
        return noun or log_noun(name)
    noun = log_noun(name)
    return "" if noun in _SQL_LOOSE | {"session", "pin"} or words & _SQL_SEALED and not _PASSWORD_NAMES.search(noun) else noun


for _cached in (_secret_noun, log_noun, _pair_noun):          # 지정한 이름이 바뀌면 다시 판단한다
    known.on_change(_cached.cache_clear)


def raw_pairs(line: str) -> Iterator[tuple[str, str, str, bool, int, int]]:
    """비밀 이름 뒤에 적힌 값 (비밀값의 이름, 이름, 값, 문장의 낱말일 수 있는지, 시작, 끝). 배열은 원소마다. 로그의 머리글에 있는 태그는 메시지가 값 하나뿐일 때만 이름으로 본다.
    암호화나 해시라는 말을 띄어 적었거나(Encrypt password, password hash) 두 낱말이어야 비밀값의 이름이면(card number, 비밀번호 확인) 앞의 말까지가 이름이다."""
    from . import android_storage as storage

    line = even_blanks(line)
    head = 0
    if m := _LOGCAT_HEAD.match(line):
        head, tag = m.end(), m["tag"].strip()
        noun = _pair_noun("", tag)
        if noun and (said := _TAG_VALUE.match(line, head)) and not (_TAG_CLASS.match(tag) and _PASSWORD_NAMES.search(noun) and not _TAG_STRONG.search(said[1])
                                                                 and not storage.hashed_value(said[1])):
            yield noun, tag, said[1], True, said.start(1), said.end(1)
    # 이름마다 읽은 값의 끝. `token=token=…` 을 되풀이한 줄에서 같은 글을 여러 번 읽지 않는다. 서로 다른 이름으로 되풀이한 줄은 읽은 글자 수(spent)로 막는다
    read: dict[str, int] = {}
    far = spent = 0
    pinned: bool | None = None          # 줄이 서버 인증서를 고정하는 이야기인지. 핀의 이름이 나올 때 한 번만 본다
    for sep in _PAIR_AT.finditer(line, head):
        at = sep.start()
        m = _PAIR_NAME.match(line[max(head, at - 190):at][::-1])
        if not m:
            continue
        name, before = m[1][::-1], (m[2] or "")[::-1].strip()
        noun = _pair_noun(before, name) or ("pass" if name.lower() == "pass" and _PAIR_USER.search(line, max(head, at - 200), at) else "")
        if not noun or at < (far if spent > 4 * len(line) + SQL_TOTAL else read.get(noun, 0)):
            continue
        if before and (sealed_named(f"{before} {name}") and "sql" not in _sql_words(before) or log_noun(name) != noun or storage.KIND_KO.search(f"{before} {name}")):          # SQLCipher 는 DB 의 이름이다
            name = f"{before} {name}"
        if noun == "pin" and _bare_pin(name):
            pinned = _PIN_LINE.search(line) is not None if pinned is None else pinned
            name = f"pinning {name}" if pinned else name
        sealed, more = noun != OWN_NAME and sealed_named(name), False
        start, at, depth = at - m.end(1), sep.end(), 0
        if listed := _PAIR_CHARS.match(line, _PAIR_BLANK.match(line, at).end()):
            yield noun, name, listed[0], False, start, listed.end()
            read[noun] = listed.end()
            continue
        for _ in range(16):
            opened = _PAIR_OPEN.match(line, at)
            depth += len(opened[1])
            begin = _PAIR_WRAP.match(line, opened.end()).end()
            if call := _PAIR_CALL.match(line, begin):
                begin = call.end()
            whole = noun == "cookie" and line[begin:begin + 1] not in ("'", '"')
            if not whole and _PAIR_FIELDS.match(line, begin):
                break
            shown = (_SEAL_DUMP.match(line, begin) or _SEAL_AMOUNT.match(line, begin)) if sealed else None          # 띄어 적은 바이트와 단위까지가 값이다
            odd = shown or (_PAIR_ODD.match(line, begin) if not whole and _PASSWORD_NAMES.search(noun) else None)
            found = odd or (_PAIR_COOKIE if whole else _PAIR_VALUE).match(line, begin)
            if not found or opened[0].strip(" \t[") and not depth and not more:
                break
            value, end = found[0 if odd else found.lastindex or 0], found.end()
            if not odd and found.lastindex == 4 and (cuts := [cut for cut in (_PAIR_HEAD.match(value), _PAIR_TAIL.search(value, 3)) if cut]) and not _joined_cipher(value):
                kept = value[:min(cut.end() if cut.re is _PAIR_HEAD else cut.start() for cut in cuts)].rstrip("([{<|/")
                value, end = kept, end - len(value) + len(kept)
            if not shown and (odd or found.lastindex in (None, 4)):          # 따옴표 없는 값 뒤의 닫는 괄호와 마침표는 값이 아니다: Login(id=kim, pw=…)
                for _ in range(16):
                    if not value or value[-1] != "." and (value[-1] not in ")]}>" or value.count(value[-1]) <= value.count("([{<"[")]}>".index(value[-1])])):
                        break
                    value, end = value[:-1], end - 1
            prose = call is not None or (odd or found.lastindex == 4) and sep[0][0] == ":" and _PAIR_PROSE.match(line, end) is not None
            yield noun, name, value[:SQL_MAX], prose, start, end
            spent, at = spent + end - at, end
            more = sealed and _SEAL_LABEL.fullmatch(value) is not None          # iv=…, data=…: 이어 적은 항목도 본다. 안쪽의 이름이 비밀값의 이름이면(password=…) 그 이름으로 다시 읽는다
            read[noun], far = begin if more else end, max(far, end)
            if depth:
                closed = _PAIR_CLOSE.match(line, at)
                depth, at = depth - len(closed[1]), closed.end()
            if depth <= 0 and not (more and _SEAL_NEXT.match(line, at)):
                break


_PIN_LINE = re.compile(r"(?i)certificate|trustkit|pinn(?:er|ing|ed)|spki|(?:backup|cert|server|leaf|expected|actual|x509)[ _-]?pin|pin mismatch|(?<![a-z])(?:ssl|tls|cert|domain|host(?:name)?|pins)(?![a-z])", re.A)


def _bare_pin(name: str) -> bool:
    """서버 인증서의 핀일 수도 있는 이름인지. 주인이나 해시라는 말을 붙인 이름(user pin, pin_hash)은 사용자의 PIN 이다. certificate pin hash 는 이름만으로 안다."""
    return (_PIN_OWNERS | _SQL_SEALED - {"sha", "md"}).isdisjoint(_sql_words(name))


def _joined_cipher(value: str) -> bool:
    """IV 와 암호문을 이어 적은 값인지. 그 안의 / 와 : 는 다음에 적은 이름과 구분자가 아니다."""
    from . import android_storage as storage

    return ":" in value and storage.cipher_shape(value)


def pair_secret(noun: str, name: str, value: str, prose: bool) -> bool:
    """raw_pairs 의 값이 평문 비밀값인지. 이름 바로 뒤에 적은 토큰은 짧거나 식별자와 비슷해도 비밀값이다 (access_token=abc123). 문장의 낱말일 수 있는 값은 모양이 분명할 때만 본다."""
    from . import android_storage as storage

    value = _unescaped(value)
    if _PAIR_CHARS.fullmatch(value):          # 지운 배열([0, 0, 0, 0])과 기계 학습의 token 번호는 아니다
        return noun not in _SQL_NUMBERS and noun not in ("token", "jwt", "bearer", "cookie", "session", "otp") and len(set(re.findall(r"[^\s,\[\]]+", value))) >= 3
    if _PAIR_OBJECT.match(value) or _RANDOM_NAMES.search(noun) and (_PAIR_CODE.match(value) or other_token(name)) or _other_pin(name, noun, value, False) or beside_seal(noun, name, value):
        return False
    return _plain_secret(noun, value) or not prose and _typed_sealed(noun, name, value) and (_typed_secret(noun, value) or _ISSUED_NAMES.fullmatch(noun) is not None and _TYPED_TOKEN.fullmatch(value) is not None
                                                       and storage.meaningful(value) and not _PUBLIC_TOKEN.fullmatch(value) and not _SQL_DATE.match(value) and not _SQL_MASKED.search(value)
                                                       and not _SQL_ABOUT.fullmatch(value) and (noun != "authorization" or len(value) >= 8))


def sealed_note(noun: str, name: str, value: str) -> str:
    """로그에 적은 비밀값이 평문이라고 볼 수 없는 까닭. 기기 파일의 판정(android_storage.unread)과 같고, 로그에는 상태와 코드도 적으므로 그 모양을 더 가린다. 평문이면 빈 문자열."""
    from . import android_storage as storage

    text = _unescaped(value)
    return storage.unread(name, text) or (CODE_NOTE if _seal_code(noun, name, text) else "")


_ESCAPED = re.compile(r"\\{1,7}(?:u00([2-7][0-9A-Fa-f])|(/))")


def _unescaped(value: str) -> str:
    """JSON 의 글에 적은 이스케이프를 푼 값: base64 의 = 와 / 는 \\u003d, \\/ 로, 끝의 줄바꿈은 \\n 으로 적힌다."""
    if "\\" not in value:
        return value
    end = len(value)
    while end > 1 and value[end - 1] in "nrt" and value[end - 2] == "\\":          # 끝에서부터 지운다. 정규식으로 찾으면 \\n 을 되풀이한 긴 글에서 느리다
        end = len(value[:end - 1].rstrip("\\"))
    return _ESCAPED.sub(lambda m: chr(int(m[1], 16)) if m[1] else m[2], value[:end])


def pair_note(noun: str, name: str, value: str, prose: bool) -> str | None:
    """raw_pairs 의 값의 답: 평문 비밀값이면 빈 문자열, 암호문이나 해시로 보이면 그 까닭, 비밀값이 아니면 None. 같은 글을 되풀이한 긴 줄은 한 번만 판단한다."""
    return (_short_note if len(value) <= 200 else _short_note.__wrapped__)(noun, name, value, prose)


@functools.lru_cache(maxsize=2048)
def _short_note(noun: str, name: str, value: str, prose: bool) -> str | None:
    if _app_print(noun, name, value):
        return None
    if pair_secret(noun, name, value, prose):
        return sealed_note(noun, name, value)
    return None if _PAIR_OBJECT.match(value) or _RANDOM_NAMES.search(noun) and other_token(name) else _protected(noun, name, _unescaped(value))


def _app_print(noun: str, name: str, value: str) -> bool:
    """API 키의 해시라고 적은 앱 서명의 SHA-1 인지 (kakao api key hash: 2jmj7l5r…=). 키 해시는 콘솔에 등록하는 공개된 값이다."""
    from . import android_storage as storage

    text = re.sub(r"[:\s]", "", value)
    return noun == "api key" and not _HASH_SAID.isdisjoint(_sql_words(name)) and storage._binary(text) == 20


def _protected(noun: str, name: str, value: str) -> str | None:
    """비밀번호·번호의 이름으로 적었지만 해시나 암호문이라 평문 규칙(_plain_secret)이 버린 값의 까닭. 알고리즘의 이름과 가린 값, 인증서를 고정하는
    해시(pin-sha256="…=", SSL pin), 번호 대신 쓰는 UUID 는 None."""
    from . import android_storage as storage

    text = value.strip()
    if len(text) < 5 or not noun or noun == "cookie" or _only_card(name):
        return None
    if (wrapped := noun != OWN_NAME and sealed_named(name)) and _SEAL_DUMP.fullmatch(text):
        return None if noun == "pin" and not _PIN_TLS.isdisjoint(_sql_words(name)) else storage.sealed_as(name)
    if noun in _OPAQUE_NAMES:          # 암호화된 토큰: iv=…, data=…
        note = storage.unread(name, (inside[1] or inside[2] or "").strip(" \t\"'")) if wrapped and (inside := _SEAL_LABEL.fullmatch(text)) else ""
        return note if note in storage.CLOSED_NOTES else None
    if wrapped and _about_seal(name, text) or noun in _SQL_NUMBERS and _RAW_UUID.fullmatch(text):
        return None
    if not (_SQL_ABOUT.fullmatch(text) or _SQL_MASKED.search(text) or _SQL_HOLDER.fullmatch(text) or _PUBLIC_TOKEN.fullmatch(text) or _ANY_UUID.fullmatch(text) or noun == "pin" and _certificate_pin(name, text)):
        note = storage.unread(name, value)
        if note in storage.CLOSED_NOTES and (note == storage.HASH_NOTE or storage.meaningful(text)):
            return note
    inside = _SEAL_LABEL.fullmatch(text) if wrapped else None
    return _protected(noun, name, (inside[1] or inside[2] or "").strip(" \t\"'")) if inside else None          # sha256=…, B64(…)


def _certificate_pin(name: str, text: str) -> bool:
    """서버 인증서를 고정하는 해시인지 (pin-sha256="…=", certificate pin, SSL pin). 사용자의 PIN 이 아니라 공개된 값이다."""
    from . import android_storage as storage

    words = _sql_words(name)
    return text.startswith("sha") or "sha" in words and text.endswith("=") or not _PIN_TLS.isdisjoint(words) and storage._binary(text) in (20, 32)


known.on_change(_short_note.cache_clear)


def pair_label(noun: str) -> str:
    """증적에 적는 값의 종류."""
    if noun in _SQL_NUMBERS:
        return next(label for form, label in ((r"card|카드", "카드번호"), (r"account|계좌", "계좌번호"), (r"rrn|jumin|ssn|주민", "주민등록번호"), ("", "PIN·인증번호")) if re.search(form, noun))
    if noun == OWN_NAME:
        return f"{OWN_NAME}의 값"
    return "토큰/키" if noun == "cookie" or _RANDOM_NAMES.search(noun) else "PIN·인증번호" if noun == "otp" else "비밀번호"


def _luhn(text: str) -> bool:
    return sum(n - 9 if n > 9 else n for n in (int(c) * (1 if i % 2 else 2) for i, c in enumerate(text))) % 10 == 0


RESIDENT, CARD = "주민등록번호", "카드번호"
RESIDENT_NOTE = "주민등록번호 형식, 법인등록번호·상품 번호일 수 있음"
CARD_NOTE, CARD_FORM = "카드번호 형식, 검증 숫자 불일치", "카드번호 형식, 카드사 앞자리 아님"
CARD_ALONE = "카드번호 형식, 다른 번호일 수 있음"          # 네 자리씩 나누지 않은 열여섯 자리는 주문번호와 마이크로초 시각도 같은 모양이다
_RESIDENT_WORDS, _RESIDENT_NOUNS = {"rrn", "jumin", "ssn", "resident"}, {"rrn", "jumin", "ssn", "주민번호", "주민등록번호"}
_RESIDENT_KO, _CARD_KO = re.compile(r"주민"), re.compile(r"카드(?:번호|[가-힣]?(?![가-힣]))")          # 카드로, 카드의. 카드뉴스는 아니다
_CARD_WORDS, _CARD_NOUNS = {"card", "cardno", "cardnumber", "pan"}, {"card no", "cardno", "cardnumber", "카드번호"}
_ANY_NUMBER = re.compile(r"\d{6}-\d{7}|(?:\d{4}[- ]){3}\d{4}")
_WORD = re.compile(r"[A-Za-z_가-힣][\w가-힣.\-]*")
_NUMBER_BEFORE, _NUMBER_AFTER = 120, 12         # 번호의 이름을 찾는 글자 수. 요청 전체를 한 줄에 적은 로그는 이름과 값이 떨어져 있다
_NUMBER_NAME = re.compile(r"[가-힣A-Za-z]{2,}번호")          # 무슨 번호인지 적은 말: 접수번호, 법인등록번호
_CLAUSE_END = re.compile(r"[.!?](?:\s|$)|[,;|·]\s*")
_MARKUP = re.compile(r"<[^<>]{0,200}>|\W|[\d_]")          # 번호 앞의 글에 이름이 없는지 볼 때 빼는 것
PHONE, PHONE_NOTE = "휴대폰번호", "휴대폰번호, 누구의 번호인지 확인"          # 고객센터와 매장의 번호도 모양이 같다
# 0 이나 국가번호 82 로 시작하고 묶음 사이에 -, 빈칸, . 을 적거나 붙여 적는다. PHONE_RX 는 글에서 찾는 규칙으로, 소수와 판 번호의 일부는 뺀다. 저장소·로그 점검과 후킹 스크립트가 같이 쓴다
_PHONE_FORM = re.compile(r"(?:(?:\+|00)?82[-. ]?(?:\(0\)|0)?[-. ]?|0)1[016789][-. ]?\d{3,4}[-. ]?\d{4}", re.A)
PHONE_RX = re.compile(rf"(?<!\w)(?<!\d\.){_PHONE_FORM.pattern}(?!\w|\.\d)", re.A)
DOUBT_NOTES = (RESIDENT_NOTE, CARD_NOTE, CARD_FORM, CARD_ALONE, PHONE_NOTE, CODE_NOTE)          # 값의 모양이나 이름만으로 정할 수 없는 까닭
# 기본 패턴 가운데 값의 모양만으로 알 수 있는 것. 한글에 붙은 번호(`번호900101-1234567`)도 후킹 스크립트와 같이 찾도록 ASCII 규칙으로 읽는다
_VALUE_RULES = [(PHONE_RX if p["desc"] == PHONE else re.compile(p["regex"], re.A), p["desc"]) for p in SENSITIVE_PATTERNS if p["desc"] not in _LOOSE_DESCS]
# 번호 바로 앞에 적은 이름(`phone=`, `"phone":"`, `user_`)과, 그 이름을 담은 객체의 이름(`"user":{`, `User(`)
_PHONE_NAME = re.compile(r"(?<![\w가-힣.\-])([A-Za-z_가-힣][\w가-힣.\-]{0,63}?)(?:[_\-]|\\?[\"']?\s*[:=]\s*\\?[\"']?)\Z", re.A)
_PHONE_OWNER = re.compile(r"([A-Za-z_][\w.\-]{0,63})(?:\\?[\"']?\s*[:=]\s*\\?[\"']?)?[\[{(]+[^\[\]{}()]*\Z", re.A)


def born(digits: str) -> date | None:
    """주민등록번호 앞 일곱 자리의 생년월일. 없는 날짜이거나 100년보다 전, 오늘 이후이면 None (법인등록번호와 상품 번호는 대개 여기서 걸러진다)."""
    try:
        day = date((2000 if digits[6] in "3478" else 1900) + int(digits[:2]), int(digits[2:4]), int(digits[4:6]))
    except ValueError:
        return None
    return day if date.today().year - 100 <= day.year and day <= date.today() else None


def _said(text: str, words: set[str], nouns: set[str], spoken: re.Pattern[str] | None) -> bool:
    return spoken is not None and spoken.search(text) is not None or any(words.intersection(name_tokens(w)) or _secret_noun(w) in nouns for w in _WORD.findall(text) if len(w) <= 100)


def _card_said(near: str) -> bool:
    """카드사 앞자리와 검증 숫자가 맞지 않는 번호를 바로 앞에서 카드번호라고 적었는지 (card_no=, 카드번호). cardList 안의 id 와 card_template_code 는 카드번호의 이름이 아니다."""
    words = [w for w in name_tokens(near[-60:]) if not w.isdigit()]
    while words and words[-1] in ("no", "num", "number", "value"):
        words.pop()
    return bool(words) and words[-1] in _CARD_WORDS or _said(near, set(), _CARD_NOUNS, _CARD_KO)


def number_kind(desc: str, number: str, near: str) -> tuple[str, bool]:
    """주민등록번호나 카드번호와 모양이 같은 번호의 (종류, 확실한지). 그런 번호일 수 없으면 ("", False).

    법인등록번호와 상품 번호도 여섯 자리와 일곱 자리이므로 이름이나 주변 글(near)이 주민등록번호를 뜻할 때만 확실하다. 생년월일로 읽을 수 없는 번호는 바로 앞의 말이 주민등록번호일
    때만 그렇게 본다. 네 자리씩 나눈 카드번호는 카드사 앞자리와 검증 숫자로도 알고, 붙여 적은 번호는 이름이 카드번호를 뜻할 때만 확실하다."""
    digits = re.sub(r"\D", "", number)
    if desc == RESIDENT:
        if born(digits):
            return (RESIDENT, True) if _said(near, _RESIDENT_WORDS, _RESIDENT_NOUNS, _RESIDENT_KO) else (RESIDENT_NOTE, False)
        return (RESIDENT, True) if _said(_CLAUSE_END.split(near.strip(" .,;:|"))[-1], _RESIDENT_WORDS - {"resident"}, _RESIDENT_NOUNS, None) else ("", False)
    if desc == CARD:
        known_card = _CARD_RUN.fullmatch(digits) and _luhn(digits)
        if number == digits:
            return (CARD, True) if known_card and _card_said(near) else (CARD_ALONE if known_card else "", False)
        return (CARD, True) if known_card or _card_said(near) else (CARD_NOTE if not _luhn(digits) else CARD_FORM, False)
    return desc, True


def around(line: str, start: int, end: int, desc: str = RESIDENT) -> str:
    """번호의 이름이 적혔을 만한 앞뒤의 글. 같은 줄에서 다른 번호까지만 보고(`주민등록번호 …, 법인등록번호 …` 의 앞 이름을 뒤 번호에 쓰지 않는다), 번호 바로 앞에 무슨 번호인지
    적었으면(`접수번호 …`) 그 말부터 본다. 줄에 번호만 있으면 윗줄까지 본다. 카드번호는 뒤의 글을 괄호로 이어 적었을 때만 본다 (`쿠폰 … 카드 할인과 중복 불가`)."""
    before = line[max(0, start - _NUMBER_BEFORE):start]
    upper, broken, own = before.rpartition("\n")
    before = own if not broken or _MARKUP.sub("", own) else f"{upper.rstrip().rpartition(chr(10))[2]} {own}"
    before = _ANY_NUMBER.split(before)[-1]
    after = _ANY_NUMBER.split(line[end:end + _NUMBER_AFTER].partition("\n")[0])[0]
    if named := [*_NUMBER_NAME.finditer(before)]:
        before, after = before[named[-1].start():], ""
    elif desc == CARD:
        before, after = before[-40:], after if re.match(r"\s?[(\[]", after) else ""
    return f"{after} {before}"


def _phone_digits(number: str) -> str:
    """휴대폰번호의 숫자. 국가번호 82 는 0 으로 바꾼다."""
    return re.sub(r"^(?:00)?820?(?=1)", "0", re.sub(r"\D", "", number))


@functools.lru_cache(maxsize=1)
def _known_phones() -> dict[str, known.Value]:
    """점검자가 등록하거나 표시한 휴대폰번호 (숫자 → 값)."""
    return {_phone_digits(v.value): v for v in known.values() if v.source != known.LEARNED and _PHONE_FORM.fullmatch(v.value)}


known.on_change(_known_phones.cache_clear)


def phone_kind(line: str, start: int, end: int, name: str = "") -> tuple[str, bool]:
    """휴대폰번호의 (종류, 사용자의 번호인지). 번호만으로는 고객센터의 번호와 구분할 수 없으므로 점검자가 등록한 번호이거나 이름이 사용자를 뜻할 때만 확실하다.

    name: 값의 이름(`user.phone`). 번호 바로 앞에 이름을 적었으면 그 이름부터 본다."""
    from . import android_storage as storage

    if (value := _known_phones().get(_phone_digits(line[start:end]))) is not None:
        return value.why, True
    head = m.end() if (m := _LOGCAT_HEAD.match(line)) else 0          # 로그의 태그는 번호의 이름이 아니다
    before = line[max(head, start - _NUMBER_BEFORE):start]
    if said := _PHONE_NAME.search(before):
        owner = _PHONE_OWNER.search(before)
        name = f"{owner[1] if owner else name}.{said[1]}"
    return (PHONE, True) if storage.user_number(name) else (PHONE_NOTE, False)


def value_spans(line: str) -> Iterator[tuple[str, int, int]]:
    """줄에서 이름 없이도 알 수 있는 민감 값의 (종류, 시작, 끝): 모양으로 아는 값과, 점검자가 등록했거나 통신에서 본 비밀값과 같은 값(known)."""
    yield from shaped_spans(line)
    yield from ((m.desc, m.start, m.end) for m in known_spans(line) if m.level == "fail")


def known_spans(line: str) -> list[known.Match]:
    """줄에서 아는 값과 같은 자리. logcat 머리글의 pid·tid·시각은 값이 아니다."""
    head = m.end() if (m := _LOGCAT_HEAD.match(line)) else 0
    return [m for m in known.find(line) if m.start >= head]


def shaped_spans(line: str, sure: bool = True) -> Iterator[tuple[str, int, int]]:
    """줄에서 모양으로 알 수 있는 민감 값의 (종류, 시작, 끝). sure=False 이면 모양은 같지만 다른 번호일 수도 있어 확인이 필요한 값."""
    from . import android_storage as storage

    line = even_blanks(line)
    for rx, desc in (*_VALUE_RULES, (_CARD_RUN, CARD)):
        for m in rx.finditer(line):
            start, end = m.span()
            if desc == PHONE:
                kind, certain = phone_kind(line, start, end)
            elif desc in (RESIDENT, CARD):
                kind, certain = number_kind(desc, m[0], around(line, start, end, desc))
                if rx is _CARD_RUN and storage.counted_name(line, start):
                    continue
            elif (opened := storage.public_from(line, start, end)) >= 0:
                kind, certain, start = storage.PUBLIC_NOTE, False, opened
            else:
                kind, certain = desc, True
            if kind and certain is sure:
                yield kind, start, end
    if not sure and "AIza" in line:
        yield from ((storage.PUBLIC_NOTE, m.start(), m.end()) for m in storage.GOOGLE_KEY_RX.finditer(line) if storage.provider_secret(m[0]))


def scan_sensitive(text: str, patterns: list[dict[str, str]] | None = None, max_hits: int = 30,
                   context: int | None = None, doubtful: bool = False, phones: bool = True) -> list[str]:
    """민감 패턴이 있는 줄 목록 (`[desc] <줄 원문>`). 한 줄에 여러 패턴이 맞으면 첫 패턴의 desc 를 붙인다.

    기본 패턴이면 이름과 값을 함께 보고(raw_pairs), INSERT·REPLACE 문의 비밀 컬럼에 적힌 평문 값도 찾는다 (patterns 를 지정한 항목은 그 패턴만 찾는다).
    context=None 이면 줄 전체를, 정수면 일치 구간 앞뒤 context 자만 남긴다 (DB 바이트·메모리처럼 앞뒤가 의미 없는 바이트인 입력용).
    doubtful: 모양은 같지만 다른 번호일 수 있는 값과 암호문·해시로 보이는 값도 찾는다 (취약으로 세지 않고 목록만 보여 주는 호출자용).
    phones=False: 누구의 번호인지 알 수 없는 휴대폰번호는 찾지 않는다 (alike_lines 로 따로 적는 호출자용).
    """
    compiled = [(re.compile(p["regex"]), p["desc"]) for p in patterns or ()]
    hits: list[str] = []
    lines = text.splitlines()
    fields = sql_fields(lines) if not patterns else {}
    for number, line in enumerate(lines):
        if patterns:
            found = [(desc, m.start(), m.end()) for rx, desc in compiled for m in rx.finditer(line) if m.end() > m.start()]
        else:
            found = [(f"{SQL_LABEL}: {column}", start, end) for column, value, start, end in fields.get(number, ())
                     if (note := column_note(column, value)) is not None and (doubtful or not note)]
            found += [(pair_label(noun), start, end) for noun, name, value, prose, start, end in raw_pairs(line)
                      if (note := pair_note(noun, name, value, prose)) is not None and (doubtful or not note)]
            found += value_spans(line)
            unsure = shaped_spans(line, sure=False) if doubtful or phones else ()
            found += [(PHONE if kind == PHONE_NOTE else kind, start, end) for kind, start, end in unsure if doubtful or kind == PHONE_NOTE]
        if not found:
            continue
        label, spans = found[0][0], [(start, end) for _, start, end in found]
        merged = _merge_spans(spans)
        if context is None:
            shown = show_line(line, *merged[0])
        else:
            pieces: list[str] = []
            last_end = -1
            for s, e in merged:
                ws, we = max(0, s - context), min(len(line), e + context)
                if pieces and ws <= last_end:
                    pieces[-1] += line[last_end:we]
                else:
                    pieces.append(line[ws:we])
                last_end = we
            shown = " … ".join(p.strip() for p in pieces)[:200]
        hits.append(f"[{label}] {shown}")
        if len(hits) >= max_hits:
            break
    return hits


# --- 민감 키/컬럼 이름 휴리스틱 (shared_prefs 키, SQLite 컬럼) ----------------------------

# 단독으로 자격증명·개인정보를 뜻하는 토큰 (name 토큰 중 하나라도 포함되면 strong)
_NAME_STRONG = {"password", "passwd", "passphrase", "pwd", "pw", "pass", "passcode", "pincode", "otp", "secret",
                "credential", "credentials", "cvv", "cvc", "ssn", "rrn", "jumin", "iban", "apikey", "privatekey",
                "secretkey", "authtoken", "accesstoken", "refreshtoken", "idtoken", "sessionid", "sessionkey",
                "sessiontoken", "cardno", "cardnumber", "accountno", "accountnumber", "userpw"}
_NAME_KO = re.compile(r"주민|계좌|비밀번호|패스워드|카드번호|인증토큰")
# 두 토큰이 함께 있어야 strong 인 조합
_STRONG_PAIRS = {
    "token": {"auth", "access", "refresh", "session", "bearer", "jwt", "oauth", "id", "login", "api", "secret"},
    "key": {"api", "private", "secret", "aes", "enc", "encryption", "master", "hmac", "sign", "signing", "rsa"},
    "session": {"id", "key", "token"},
}
# 두 토큰이 함께 있으면 weak (값 확인 필요) 인 조합
_WEAK_PAIRS = {
    "token": {"user", "account", "csrf", "xsrf"},
    "card": {"number", "no", "num", "cvv", "cvc", "pan", "credit", "debit", "holder", "expiry", "exp", "info", "data"},
    "account": {"number", "no", "num", "pw", "password", "pin", "bank", "iban", "swift"},
    "cookie": {"session", "auth", "login"},
    "resident": {"number", "no", "num", "registration"},
    "credit": {"card"},
}
# pin 이 UI 요소(지도 핀, 고정 탭 등)를 뜻하는 동반 토큰
_PIN_UI = {"map", "marker", "location", "icon", "color", "tab", "tabs", "widget", "board", "note", "notes", "pinned"}
# 푸시 등록 토큰 (자격증명 아님)
_PUSH_TOKENS = {"fcm", "gcm", "push", "device", "firebase", "apns", "notification", "registration", "reg", "messaging", "hms"}


def name_tokens(name: str) -> list[str]:
    """snake_case/camelCase/kebab-case 식별자를 소문자 토큰으로 분해 (숫자 경계 포함)."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return [t for t in re.split(r"[^A-Za-z0-9가-힣]+|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", s.lower()) if t]


@functools.lru_cache(maxsize=4096)
def other_token(name: str) -> bool:
    """자격증명이 아닌 토큰의 이름인지: 푸시 등록(fcm_token), 목록의 커서(nextPageToken), 요청 위조 방지(csrf_token), 작업 취소(cancellationToken).

    기기 파일, 로그, 소스 검색(source.grep), 후킹 스크립트가 같은 낱말을 쓴다. 무슨 토큰인지는 바로 앞의 낱말이 정한다: login_push_token 은 푸시 토큰이고 device_access_token 은
    자격증명이다. 바로 앞의 낱말로 알 수 없으면 인증을 뜻하는 낱말이 있는 이름을 자격증명으로 본다."""
    parts = name_tokens(name)
    words, mates, listed = set(parts), _STRONG_PAIRS["token"], _PUSH_TOKENS | _OTHER_TOKENS
    if known.named(name):
        return False

    def other(word: str) -> bool:
        return word in listed or any(len(base) >= 6 and word.startswith(base) for base in listed)

    at = max((i for i, w in enumerate(parts) if w in ("token", "tokens")), default=-1)
    if at < 0:
        return not words & mates and any(other(w.removesuffix("s").removesuffix("token")) for w in words if w.removesuffix("s").endswith("token"))
    if words & {"csrf", "xsrf"}:
        return True
    before = parts[at - 1] if at else ""
    if at > 1 and before == "id":                       # instance_id_token 은 설치 식별 토큰, google_id_token 은 자격증명
        before = parts[at - 2]
    if other(before) and not (mates - {"id"}).intersection(parts[at + 1:]):
        return True
    return not words & mates and any(other(w) for w in words - {"token", "tokens"})


known.on_change(other_token.cache_clear)


@functools.lru_cache(maxsize=4096)
def token_id(name: str) -> bool:
    """토큰 자체가 아니라 토큰을 가리키는 번호의 이름인지 (token_id, accessTokenId). id_token 은 토큰이다."""
    parts = [t for t in name_tokens(name) if not t.isdigit()]
    return len(parts) > 1 and parts[-1] == "id" and parts[-2].endswith("token") and not known.named(name)


known.on_change(token_id.cache_clear)


def _other_pass(name: str) -> bool:
    """비밀번호가 아니라 합격이나 탑승권을 뜻하는 pass 인지 (pass_rate, boarding_pass_id): 뒤에 비밀값의 이름에 쓰지 않는 낱말이 붙는다."""
    words = _SQL_MERGED.sub(lambda m: m.group().strip(), " ".join(w for w in name_tokens(name) if not w.isdigit())).split()
    return "pass" in words and not set(words[words.index("pass") + 1:]) <= _SQL_AFTER | _SQL_SEALED


def sensitive_name(name: str) -> str | None:
    """키/컬럼 이름의 민감도: 'strong'(자격증명·개인정보 확정적), 'weak'(값 확인 필요), None.

    토큰 단위로 비교하므로 shipping_address, spinner_index, discard_count, cardview_state, pinned_tabs, fcm_token,
    account_id 같은 이름은 민감으로 보지 않는다. 프로젝트가 지정한 이름(target.sensitive_names)은 strong 이다.
    """
    if known.named(name):
        return "strong"
    tokens = set(name_tokens(name))
    if not tokens:
        return None
    if _NAME_KO.search(name) or (strong := tokens & _NAME_STRONG) and not (strong == {"pass"} and _other_pass(name)):
        return "strong"
    if "pin" in tokens and not tokens & _PIN_UI:
        return "strong"
    if token_id(name):
        return "weak"
    other = {"token", "tokens"} if other_token(name) else set()          # session_csrf_token 의 session 은 비밀값의 이름이 아니다
    for base, mates in _STRONG_PAIRS.items():
        if base in tokens - other and tokens & mates - other:
            return "strong"
    if "token" in tokens:
        if tokens & _PUSH_TOKENS:
            return None
        if len(tokens) == 1 or tokens & _WEAK_PAIRS["token"]:
            return "weak"
    for base, mates in _WEAK_PAIRS.items():
        if base in tokens and tokens & mates:
            return "weak"
    return None


# --- 앱 데이터 디렉터리 접근 (run-as / adb root / su) -----------------------------------

def shell_uid(adb: Any) -> int | None:
    """adb shell 의 uid (`adb root` 상태면 0). 구형 toolbox `id` 출력(uid=2000(shell) ...)도 처리."""
    try:
        out = adb.shell("id -u").strip()
    except AdbError:
        return None
    if out.isdigit():
        return int(out)
    m = re.search(r"uid=(\d+)", out)
    return int(m.group(1)) if m else None


def data_dir_commands(pkg: str, script: str, root_shell: bool = False, user: int = 0) -> list[tuple[str, str]]:
    """앱 데이터 디렉터리(data_dir(pkg, user))에서 script 를 실행하는 명령 후보 [(명령, 접근 방식)].

    run-as(debuggable, 사용자가 0 이 아니면 `--user <u>`) → adb root 셸(uid 0) 직접 실행 → `su -c`(Magisk/SuperSU) →
    `su 0 sh -c`(AOSP su: userdebug 빌드·에뮬레이터, `-c` 미지원) 순. 스크립트는 shlex.quote 로 인용되어 내부 따옴표가
    바깥 따옴표를 깨지 않는다 (adb shell 은 인자를 공백으로 결합할 뿐 인용하지 않는다).
    """
    q = shell_quote(pkg)
    home = data_dir(pkg, user)
    inner = shell_quote(f"cd {home} && {script}")
    user_opt = f"--user {int(user)} " if user else ""
    cmds = [(f"run-as {q} {user_opt}sh -c {shell_quote(script)}", ACCESS_RUN_AS)]
    if root_shell:
        cmds.append((f"cd {home} && {script}", ACCESS_ADB_ROOT))
    cmds += [(f"su -c {inner}", ACCESS_SU_C), (f"su 0 sh -c {inner}", ACCESS_SU_0)]
    return cmds


def run_in_data_dir(adb: Any, pkg: str, script: str, timeout: int = 40, user: int = 0) -> tuple[str | None, str]:
    """run-as(debuggable), adb root 셸, su 로 앱 데이터 디렉터리(사용자 user)에서 셸 스크립트 실행.

    반환: (출력, 접근 방식) 또는 (None, 실패 사유). 성공 여부는 DATA_DIR_MARK 출력 여부로 판정한다.
    """
    script = f"echo {DATA_DIR_MARK}; {script}"
    reasons: list[str] = []
    run_as_cmd, run_as_how = data_dir_commands(pkg, script, user=user)[0]
    result = _try_data_dir(adb, run_as_cmd, run_as_how, timeout, reasons)
    if result is not None:
        return result, run_as_how
    # run-as 실패: adbd 가 root 로 동작 중이면 su 없이 직접 접근, 아니면 su 변형들을 순서대로 시도
    for cmd, how in data_dir_commands(pkg, script, root_shell=shell_uid(adb) == 0, user=user)[1:]:
        result = _try_data_dir(adb, cmd, how, timeout, reasons)
        if result is not None:
            return result, how
    return None, "; ".join(reasons) or "접근 실패"


def _try_data_dir(adb: Any, cmd: str, how: str, timeout: int, reasons: list[str]) -> str | None:
    try:
        out = adb.shell(cmd, timeout=timeout)
    except AdbError as e:
        reasons.append(f"{how}: {str(e)[:100]}")
        return None
    if DATA_DIR_MARK not in out:
        first = out.strip().splitlines()[0][:80] if out.strip() else "응답 없음"
        reasons.append(f"{how}: {first}")
        return None
    return out.split(DATA_DIR_MARK, 1)[1].lstrip("\r\n")


def read_failure_text(data: bytes, limit: int = READ_FAILURE_LIMIT) -> str | None:
    """exec-out 출력이 파일 내용이 아니라 기기 측 오류 문구이면 그 첫 줄(최대 120자), 정상 데이터면 None.

    `adb exec-out` 의 exec: 서비스는 종료 코드를 전달하지 않고 stderr 를 같은 스트림에 합치므로, `head: ...: Permission denied`,
    `sh: head -c 4096 ...: inaccessible or not found`(su -c 이중 인용), `run-as: package not debuggable` 같은 문구가
    데이터로 돌아온다. limit 바이트 이하의 짧은 출력에 도구 접두 또는 오류 어구가 있을 때만 실패로 본다.
    """
    if not data or len(data) > limit:
        return None
    if b"\x00" in data[:64]:
        return None  # 바이너리 헤더(SQLite 등) → 정상 데이터
    text = data.decode("utf-8", "replace")
    if not _READ_FAILURE_RX.search(text):
        return None
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    return first[:120]


def _head_unsupported(data: bytes) -> bool:
    """구형 toolbox `head` 가 `-c` 를 거부한 출력(`head: invalid option -- c` 등)인지."""
    failure = read_failure_text(data)
    if not failure:
        return False
    low = failure.lower()
    return low.startswith("head") and any(k in low for k in ("option", "usage", "invalid", "unknown", "illegal"))


def read_data_file(adb: Any, pkg: str, how: str, rel_path: str, timeout: int = 120,
                   max_bytes: int | None = None, user: int = 0) -> bytes:
    """exec-out 으로 앱 데이터 파일을 바이너리 그대로 읽기. max_bytes 지정 시 기기 측 `head -c` 로 전송량 제한.

    출력이 오류 문구인지는 호출자가 read_failure_text 로 판정한다 (exec-out 은 종료 코드를 전달하지 않음).
    """
    reader = ["head", "-c", str(int(max_bytes))] if max_bytes else ["cat"]
    data = adb.exec_out(_read_args(pkg, how, rel_path, reader, user), timeout=timeout)
    if max_bytes and (not data or _head_unsupported(data)):  # 구형 toolbox head 의 -c 미지원 대비
        data = adb.exec_out(_read_args(pkg, how, rel_path, ["cat"], user), timeout=timeout)
    return data


def _read_args(pkg: str, how: str, rel_path: str, reader: list[str], user: int = 0) -> list[str]:
    """`adb exec-out` 인자 목록. adb 클라이언트가 첫 인자 이후를 각각 작은따옴표로 인용하므로 원문 인자를 넘긴다.

    - run-as / adb root / `su 0`: 명령이 셸 없이 execvp 로 실행되므로 경로 원문 그대로 (공백·특수문자 포함 파일명 안전)
    - `su -c`: su 가 명령 문자열을 `sh -c` 로 실행하므로 문자열 안에서만 경로를 인용한다. 문자열 전체를 다시 인용하면
      기기 셸 해석 후 작은따옴표가 남아 `sh: head -c N ...: inaccessible or not found` 가 된다 (Magisk 기기 거짓 양호 원인).
    """
    full = f"{data_dir(pkg, user)}/{rel_path}"
    if how == ACCESS_RUN_AS:
        return ["run-as", pkg] + (["--user", str(int(user))] if user else []) + reader + [rel_path]
    if how == ACCESS_ADB_ROOT:
        return reader + [full]
    if how == ACCESS_SU_0:
        return ["su", "0"] + reader + [full]
    return ["su", "-c", " ".join(reader) + " " + shell_quote(full)]


# --- APK 추출·디컴파일 보조 함수 ---------------------------------------------

APKTOOL_HINT = "apktool 미설치 → https://apktool.org 배포본 설치 후 PATH 등록 (AndroidManifest.xml·res/xml 디코딩에 필요)"
JADX_HINT = "jadx 미설치 → https://github.com/skylot/jadx 릴리스 설치 후 PATH 등록 (Java 소스 복원·패턴 점검에 필요)"


def pull_apk(adb: Any, pkg: str, dest_dir: str | Path, user: int | None = None) -> list[str]:
    """`pm path [--user <u>] <pkg>` 의 base.apk 와 split APK 를 dest_dir 로 추출. 반환: 로컬 경로 목록 (미설치면 빈 목록).

    user 가 None 이면 adb 셸의 기본 사용자(0) 기준으로 조회한다 (업무 프로필·Secure Folder 설치 앱은 user 지정 필요).
    """
    user_opt = f"--user {int(user)} " if user is not None else ""
    out = adb.shell(f"pm path {user_opt}{shell_quote(pkg)}")
    remotes: list[str] = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("package:") and line.split(":", 1)[1].strip():
            remotes.append(line.split(":", 1)[1].strip())
    if not remotes:
        return []
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    pulled: list[str] = []
    used: set[str] = set()
    for remote in remotes:
        name = os.path.basename(remote) or "base.apk"
        if name in used:
            name = f"{len(used)}_{name}"
        used.add(name)
        local = dest / name
        adb.run(["pull", remote, str(local)], timeout=600)
        if not local.is_file():
            raise AdbError(f"APK 추출 실패: {remote} → {local}")
        pulled.append(str(local))
    return pulled


def _run_tool(cmd: list[str], timeout: int) -> tuple[bool, str]:
    ok, msg, _ = _run_tool_output(cmd, timeout)
    return ok, msg


def _run_tool_output(cmd: list[str], timeout: int) -> tuple[bool, str, str]:
    """외부 도구 실행 → (성공 여부, 안내 문구, stdout). 출력은 UTF-8 로 디코딩 (호스트 로케일 무관)."""
    try:
        out = run_captured(cmd, timeout=timeout, encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"{os.path.basename(cmd[0])} 실행 실패: {e}", ""
    if out.returncode != 0:
        tail = (out.stderr or out.stdout or "").strip().splitlines()[-3:]
        return False, f"{os.path.basename(cmd[0])} 종료 코드 {out.returncode}: {' / '.join(tail)[:300]}", out.stdout or ""
    return True, "ok", out.stdout or ""


CONFIG_SPLIT_RX = re.compile(r"^split_config\.")


def is_config_split(path: str | Path) -> bool:
    """ABI·언어·화면 밀도 split(split_config.*.apk): 코드·매니페스트 컴포넌트가 없어 디컴파일 대상에서 제외."""
    return CONFIG_SPLIT_RX.match(os.path.basename(str(path))) is not None


def base_apk(paths: list[str]) -> str | None:
    """추출 파일 중 base.apk (이름으로 식별, pm path 출력 순서에 의존하지 않음). 없으면 첫 파일."""
    for p in paths:
        if os.path.basename(p) == "base.apk":
            return p
    return paths[0] if paths else None


def list_packages(adb: Any, third_party: bool = True, user: int | None = None) -> list[dict[str, str]]:
    """`pm list packages -f [-3] [--user <u>]` → [{package, path}] (패키지명 순). 운영자가 target.package 를 고르는 용도."""
    opts = " -3" if third_party else ""
    if user is not None:
        opts += f" --user {int(user)}"
    out = adb.shell(f"pm list packages -f{opts}", timeout=60)
    rows: list[dict[str, str]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        body = line[len("package:"):]
        path, sep, name = body.rpartition("=")
        if not sep:
            name, path = body, ""
        if name.strip():
            rows.append({"package": name.strip(), "path": path.strip()})
    return sorted(rows, key=lambda r: r["package"])


def package_versions(adb: Any) -> dict[str, str]:
    """패키지별 versionName. `dumpsys package packages` 한 번을 grep 으로 줄여 읽는다 (패키지마다 dumpsys 를 돌리지 않음)."""
    try:
        out = adb.shell("dumpsys package packages 2>/dev/null | grep -E 'Package \\[|versionName=' || true", timeout=60)
    except AdbError:
        return {}
    versions: dict[str, str] = {}
    current: str | None = None
    for line in out.splitlines():
        m = re.match(r"\s*Package \[([^\]]+)\]", line)
        if m:
            current = m.group(1)
            continue
        m = re.match(r"\s*versionName=(\S*)", line)
        if m and current and current not in versions:
            versions[current] = m.group(1)
    return versions


def parse_version_info(dumpsys: str) -> dict[str, Any]:
    """`dumpsys package <pkg>` 의 versionName/versionCode/minSdk/targetSdk/debuggable."""
    info: dict[str, Any] = {"version_name": None, "version_code": None, "min_sdk": None, "target_sdk": None,
                            "debuggable": None}
    m = re.search(r"\bversionName=(\S+)", dumpsys)
    if m:
        info["version_name"] = m.group(1)
    for key, rx in (("version_code", r"\bversionCode=(\d+)"), ("min_sdk", r"\bminSdk=(\d+)"),
                    ("target_sdk", r"\btargetSdk=(\d+)")):
        m = re.search(rx, dumpsys)
        if m:
            info[key] = int(m.group(1))
    flags = parse_package_flags(dumpsys)
    if flags:
        info["debuggable"] = "DEBUGGABLE" in flags
    return info


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def apk_signer(apk: str | Path, timeout: int = 120) -> dict[str, Any] | None:
    """`apksigner verify --print-certs` 의 첫 서명자 (SHA-256 지문, DN, 서명 스킴). apksigner 가 없거나 실패하면 None."""
    tool = shutil.which("apksigner")
    if not tool:
        return None
    ok, msg, out = _run_tool_output([tool, "verify", "--print-certs", "--verbose", str(apk)], timeout)
    if not ok and "Signer #1" not in out:
        return {"error": msg[:200]}
    signer: dict[str, Any] = {"tool": "apksigner"}
    m = re.search(r"Signer #1 certificate SHA-256 digest:\s*([0-9a-fA-F]+)", out)
    if m:
        signer["sha256"] = m.group(1).lower()
    m = re.search(r"Signer #1 certificate DN:\s*(.+)", out)
    if m:
        signer["dn"] = m.group(1).strip()[:200]
    schemes = [f"v{n}" for n in ("1", "2", "3", "3.1", "4")
               if re.search(rf"Verified using v{re.escape(n)} scheme[^:]*:\s*true", out)]
    if schemes:
        signer["schemes"] = schemes
    return signer


def build_artifact(adb: Any, pkg: str, paths: list[str], user: int | None = None) -> dict[str, Any]:
    """추출한 APK 의 산출물 정보 (artifact.json 내용): 경로, sha256, 크기, 버전, SDK, 서명자, debuggable, 수집 시각.

    version/version_name/version_code/min_sdk/target_sdk/debuggable 은 `dumpsys package` 에서, 서명자는 apksigner 가 PATH 에
    있을 때만 채운다. 조회 실패는 notes 에 남기고 예외를 내지 않는다.
    """
    base = base_apk(paths)
    info: dict[str, Any] = {"package": pkg, "path": base, "sha256": None, "size": None, "version": None,
                            "version_name": None, "version_code": None, "min_sdk": None, "target_sdk": None,
                            "debuggable": None, "signer": None, "splits": [], "user": user,
                            "device": getattr(adb, "description", None) or "-", "collected_at": now_iso(), "notes": []}
    for p in paths:
        try:
            entry = {"path": p, "name": os.path.basename(p), "sha256": file_sha256(p), "size": os.path.getsize(p),
                     "config_split": is_config_split(p)}
        except OSError as e:
            info["notes"].append(f"{os.path.basename(p)}: 해시 계산 실패 ({e})")
            continue
        if p == base:
            info["sha256"], info["size"] = entry["sha256"], entry["size"]
        else:
            info["splits"].append(entry)
    try:
        dump = adb.shell(f"dumpsys package {shell_quote(pkg)}")
    except AdbError as e:
        info["notes"].append(f"dumpsys package 조회 실패 ({str(e)[:80]})")
    else:
        info.update(parse_version_info(dump))
        info["version"] = info["version_name"]
    if base:
        signer = apk_signer(base)
        if signer is None:
            info["notes"].append("apksigner 미설치 → 서명자 지문 미수집 (Android SDK build-tools 의 apksigner 를 PATH 에 등록)")
        else:
            info["signer"] = signer
    return info


def decompile(apk: str | Path, out_dir: str | Path, timeout: int = 900, label: str | None = None) -> dict[str, Any]:
    """apktool(매니페스트·리소스)과 jadx(Java 소스)로 APK 디컴파일.

    반환: {apk, out_dir, apktool{available, ok, dir, message}, jadx{available, ok, dir, message},
          manifest(<out>/apktool/AndroidManifest.xml), source_dir(<out>/jadx/sources), messages[], ok}.
    label 을 주면 출력 디렉터리가 apktool_<label>/jadx_<label> 이 되어 base.apk 와 feature split 을 한 부모 아래 나란히 둔다.
    도구가 없거나 실패해도 예외 대신 안내 문자열(messages)을 돌려준다.
    """
    apk_path = Path(apk)
    out_path = Path(out_dir)
    suffix = f"_{label}" if label else ""
    result: dict[str, Any] = {
        "apk": str(apk_path), "out_dir": str(out_path),
        "apktool": {"available": False, "ok": False, "dir": None, "message": ""},
        "jadx": {"available": False, "ok": False, "dir": None, "message": ""},
        "manifest": None, "source_dir": None, "messages": [], "ok": False,
    }
    if not apk_path.is_file():
        result["messages"].append(f"APK 파일 없음: {apk_path}")
        return result
    try:
        out_path.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        result["messages"].append(f"출력 디렉터리 생성 실패: {out_path}: {e}")
        return result

    apktool = shutil.which("apktool")
    if apktool:
        tool_dir = out_path / f"apktool{suffix}"
        ok, msg = _run_tool([apktool, "d", "-f", "-o", str(tool_dir), str(apk_path)], timeout)
        manifest = tool_dir / "AndroidManifest.xml"
        if ok and not manifest.is_file():
            ok, msg = False, f"apktool 출력에 AndroidManifest.xml 없음: {tool_dir}"
        if ok:
            msg = f"apktool 디코딩 완료: {tool_dir}"
            result["manifest"] = str(manifest)
        result["apktool"].update(available=True, ok=ok, dir=str(tool_dir) if ok else None, message=msg)
    else:
        result["apktool"]["message"] = APKTOOL_HINT
    result["messages"].append(result["apktool"]["message"])

    jadx = shutil.which("jadx")
    if jadx:
        tool_dir = out_path / f"jadx{suffix}"
        ok, msg = _run_tool([jadx, "-d", str(tool_dir), str(apk_path)], timeout)
        sources = tool_dir / "sources"
        if sources.is_dir():  # jadx 는 일부 클래스 실패 시 종료 코드 1 을 돌려주므로 결과물 존재 여부로 판단
            ok, msg = True, f"jadx 디컴파일 완료: {sources}"
        elif ok:
            ok, msg = False, f"jadx 출력에 sources 디렉터리 없음: {tool_dir}"
        if ok:
            result["source_dir"] = str(sources)
            jadx_manifest = tool_dir / "resources" / "AndroidManifest.xml"
            if not result["manifest"] and jadx_manifest.is_file():
                result["manifest"] = str(jadx_manifest)
        result["jadx"].update(available=True, ok=ok, dir=str(tool_dir) if ok else None, message=msg)
    else:
        result["jadx"]["message"] = JADX_HINT
    result["messages"].append(result["jadx"]["message"])

    if not result["source_dir"] and result["apktool"]["ok"]:
        result["source_dir"] = result["apktool"]["dir"]
    result["ok"] = bool(result["apktool"]["ok"] or result["jadx"]["ok"])
    return result


# --- 플러그인 ---------------------------------------------------------------

def _running(pid: int | None) -> str:
    return f"앱 프로세스: {'실행 중 (pid ' + str(pid) + ')' if pid else '미실행'}"


@register("adb.device_info", "기기 정보 수집 (정보성)", ("android",))
@_safe
def device_info(ctx: CheckContext, params: dict) -> Any:
    adb, r = _get_adb(ctx)
    if r:
        return r
    props = {}
    for p in ("ro.product.model", "ro.build.version.release", "ro.build.version.sdk", "ro.build.type", "ro.build.tags",
              "ro.debuggable"):
        try:
            props[p] = adb.shell(f"getprop {p}").strip()
        except AdbError:
            props[p] = "?"
    if all(v == "?" for v in props.values()):
        return errored("getprop 조회 실패 → adb shell 실행 가능 여부 확인")
    user, user_note = resolve_user(ctx, adb)
    pid = app_pid(adb, ctx.target.package, user)
    users = list_users(adb)
    ev = ([f"{k}={v}" for k, v in props.items()] + [_running(pid), f"Android 사용자: {user_note}"
          + (f" (기기 사용자 목록: {', '.join(map(str, users))})" if users else "")])
    return review("기기·앱 프로세스 정보 수집 완료 → 판정 없음 (점검 환경 기록)", ev, props=props, pid=pid, user=user,
                  users=users, backend=getattr(adb, "description", None) or "-")


@register("adb.debuggable", "런타임 패키지 플래그의 DEBUGGABLE 여부와 adb jdwp 디버거 연결 가능 여부", ("android",))
@_safe
def adb_debuggable(ctx: CheckContext, params: dict) -> Any:
    adb, r = _get_adb(ctx)
    if r:
        return r
    user, _ = resolve_user(ctx, adb)
    return _adb_debuggable(adb, ctx.target.package, user)


def _adb_debuggable(adb: Any, pkg: str, user: int = 0) -> Any:
    flags = package_flags(adb, pkg)
    pid = app_pid(adb, pkg, user)
    build = device_build_info(adb)
    device_dbg = device_is_debuggable(build)
    ev = [f"flags={' '.join(sorted(flags)) if flags else '(없음)'}", _running(pid),
          f"기기 빌드: ro.debuggable={build['ro.debuggable']}, ro.build.type={build['ro.build.type']}"]
    jdwp_pids: list[int] | None = None
    jdwp_fn = getattr(adb, "jdwp", None)
    if jdwp_fn is None:
        ev.append("adb jdwp: 백엔드 미지원")
    else:
        try:
            jdwp_pids = [int(p) for p in jdwp_fn()]
            ev.append(f"adb jdwp pid 목록: {', '.join(map(str, jdwp_pids)) if jdwp_pids else '(없음)'}")
        except Exception as e:  # noqa: BLE001 - jdwp 는 보조 지표이므로 실패해도 플래그 판정은 계속
            ev.append(f"adb jdwp 확인 실패: {str(e)[:100]}")
    jdwp_hit = bool(pid and jdwp_pids and pid in jdwp_pids)
    if jdwp_hit:
        ev.append(f"앱 pid {pid} 가 jdwp 목록에 포함 → JDWP 디버거 연결 가능")
    if "DEBUGGABLE" in flags and jdwp_hit:
        return failed("설치된 앱이 DEBUGGABLE 상태이며 adb jdwp 에 앱 pid 노출 → 디버거 연결·run-as 로 메모리·내부 데이터 접근 가능",
                      ev, jdwp=True, device_debuggable=device_dbg)
    if "DEBUGGABLE" in flags:
        return failed("설치된 앱이 DEBUGGABLE 상태 → run-as·디버거 연결로 내부 데이터 접근 가능", ev, jdwp=jdwp_hit,
                      device_debuggable=device_dbg)
    if jdwp_hit:
        if device_dbg is False:
            return failed("DEBUGGABLE 플래그 없이 user 빌드 기기의 adb jdwp 에 앱 pid 노출 → JDWP 디버거 연결로 런타임 조작 가능",
                          ev, jdwp=True, device_debuggable=False)
        if device_dbg is True:
            return review("기기가 debuggable 빌드(ro.debuggable=1, userdebug/eng)라 모든 앱 프로세스가 adb jdwp 에 노출, "
                          "앱 DEBUGGABLE 플래그 없음 → 기기 속성에 의한 노출이므로 user 빌드 기기에서 재점검",
                          ev, jdwp=True, device_debuggable=True)
        return review("앱 DEBUGGABLE 플래그 없이 adb jdwp 에 앱 pid 노출, 기기 빌드 속성 미확인 → ro.debuggable 확인 후 "
                      "user 빌드 기기에서 재점검", ev, jdwp=True, device_debuggable=None)
    if not flags:
        return review(f"패키지 {pkg} 의 flags 를 읽지 못함 → 설치 여부 확인", ev)
    return passed("DEBUGGABLE 플래그 없음, jdwp 미노출 → 디버거 연결 불가", ev, jdwp=False, device_debuggable=device_dbg)


def _backup_rules(ctx: CheckContext, device_sdk: str) -> tuple[str, str, list[str]]:
    """매니페스트에 선언되어 이 기기에 적용되는 백업 규칙: (규칙 이름과 값, 규칙이 있어도 환경설정이나 DB 가 통째로 나가는 까닭, 증적). fullBackupContent="true" 는 규칙이 없는 것과 같다.

    까닭은 적용될 수 있는 규칙을 모두 읽어 하나같이 범위를 좁히지 않을 때만 적는다: 좁히는 규칙이 있거나 파일을 읽지 못하면 무엇이 나가는지 사람이 확인한다."""
    from .android_manifest import ET, _bool, _load_rules, load_manifest

    info, _ = load_manifest(ctx)
    if info is None:
        return "", "", ["매니페스트를 읽지 못해 백업 규칙(fullBackupContent·dataExtractionRules) 선언 여부 미확인"]
    rules = [("fullBackupContent", info.full_backup_content)] if _bool(info.full_backup_content) is not True else []
    rules += [("dataExtractionRules", info.data_extraction_rules)] if not device_sdk.isdigit() or int(device_sdk) >= 31 else []
    rules, ev, opened = [(name, value) for name, value in rules if value], [], []
    for name, value in rules:
        found = None
        if _bool(value) is None:
            try:
                if (found := _load_rules(ctx, name, value, ev)) is None:
                    ev.append(f"{name}={value} 규칙 파일 미확인 → res/xml 수동 확인")
            except (ET.ParseError, OSError) as e:
                ev.append(f"{name}={value} 규칙 파일 분석 실패: {e}")
        sections = ("full-backup-content",) if name == "fullBackupContent" else ("cloud-backup", "device-transfer")
        opened += [_open_backup(found["sections"].get(section)) if found else "" for section in sections]
    return ", ".join(f"{name}={value}" for name, value in rules), ", ".join(dict.fromkeys(opened)) if all(opened) else "", ev


def _open_backup(section: dict[str, Any] | None) -> str:
    """백업 규칙 한 섹션이 범위를 좁히지 않는 까닭. 제외도 포함도 없거나, 환경설정·DB 도메인을 통째로 넣고 그 도메인에서 아무것도 빼지 않은 경우이다. 아니면 빈 문자열."""
    from .android_manifest import section_policy

    if section is None or section_policy(section)[0] == "all":
        return "제외 규칙 없음"
    less = {domain for domain, _path, _flags in section["excludes"]}
    whole = [domain for domain, path, flags in section["includes"] if not flags and path.strip().strip("/") in ("", ".") and domain not in less]
    kept = [domain for domain in whole if domain.removeprefix("device_") in ("sharedpref", "database")]
    return f"{'·'.join(dict.fromkeys(kept))} 전체 포함" if kept else ""


@register("adb.allow_backup", "런타임 패키지 플래그의 ALLOW_BACKUP 여부 (targetSdk 와 매니페스트의 백업 규칙 반영)", ("android",))
@_safe
def adb_allow_backup(ctx: CheckContext, params: dict) -> Any:
    adb, r = _get_adb(ctx)
    if r:
        return r
    flags, target_sdk = package_info(adb, ctx.target.package)
    if not flags:
        return review("패키지 flags 를 읽지 못함 → 설치 여부 확인")
    try:
        device_sdk = adb.shell("getprop ro.build.version.sdk").strip() or "?"
    except AdbError:
        device_sdk = "?"
    target_s = str(target_sdk) if target_sdk is not None else "?"
    ev = [f"flags={' '.join(sorted(flags))}", f"targetSdk={target_s}, 기기 SDK={device_sdk}"]
    debuggable = "DEBUGGABLE" in flags
    data = {"target_sdk": target_sdk, "debuggable": debuggable}
    if "ALLOW_BACKUP" not in flags:
        # Android 12 이상 기기는 targetSdk 31 이상 앱의 adb backup 허용 여부를 ALLOW_BACKUP 이 아니라 DEBUGGABLE 로 정하고, 기기 간 전송은 플래그를 무시한다
        if debuggable and (target_sdk is None or target_sdk >= 31) and not (device_sdk.isdigit() and int(device_sdk) < 31):
            known = target_sdk is not None and device_sdk.isdigit()
            return (failed if known else review)("ALLOW_BACKUP 플래그 없음, DEBUGGABLE 앱 → " + ("" if known else "Android 12 이상에서 targetSdk 31 이상이면 ")
                                                 + "ALLOW_BACKUP 과 무관하게 adb backup 으로 앱 데이터 추출 가능", ev, **data)
        if target_sdk is not None and target_sdk < 31:
            return passed("ALLOW_BACKUP 플래그 없음, targetSdk 31 미만 → adb backup·클라우드 백업·기기 간 전송 대상에서 제외", ev, **data)
        return supported("ALLOW_BACKUP 플래그 없음 → adb backup·클라우드 백업 대상에서 제외, "
                         + ("targetSdk 31 이상" if target_sdk is not None else "targetSdk 미확인(31 이상이면)")
                         + " 앱의 기기 간 전송(D2D)은 플래그와 무관하게 허용되므로 dataExtractionRules(manifest.allow_backup 결과)로 판정", ev, **data)
    if not debuggable and target_sdk is not None and target_sdk < 31:
        rules, opened, notes = _backup_rules(ctx, device_sdk)
        ev += notes
        if opened:
            return failed(f"ALLOW_BACKUP 활성(targetSdk={target_s}), 백업 규칙 {rules} 이 범위를 좁히지 않음({opened}) → adb backup 으로 앱 데이터 추출 가능", ev, **data)
        if rules:
            return review(f"ALLOW_BACKUP 활성(targetSdk={target_s}), 백업 규칙 {rules} 선언 → adb backup 에 포함되는 파일은 규칙의 범위로 정해짐, "
                          "manifest.allow_backup 결과의 제외 목록 확인", ev, **data)
    if debuggable or (target_sdk is not None and target_sdk < 31):
        why = ", ".join(w for w, on in ((f"targetSdk={target_s}", target_sdk is not None and target_sdk < 31), ("DEBUGGABLE", debuggable)) if on)
        return failed(f"ALLOW_BACKUP 활성({why}) → adb backup 으로 앱 데이터 추출 가능", ev, **data)
    if target_sdk is None:
        return review("ALLOW_BACKUP 활성, targetSdk 미확인 → targetSdk 31 미만 또는 debuggable 이면 adb backup 추출 가능, "
                      "백업 규칙 범위는 manifest.allow_backup 결과로 확인", ev, **data)
    return review("ALLOW_BACKUP 활성, targetSdk 31 이상 비디버그 앱 → adb backup 비대상, 클라우드 백업·D2D 전송 범위는 "
                  "dataExtractionRules(manifest.allow_backup 결과) 로 확인", ev, **data)


@register("adb.root_detection", "루팅 흔적과 앱 프로세스 실행 여부 수집 (루팅 탐지 동작의 확인 자료)", ("android",))
@_safe
def adb_root_detection(ctx: CheckContext, params: dict) -> Any:
    """실행 중인 프로세스는 탐지가 없다는 근거가 아니다: 경고 화면, 기능 제한, 서버 통지를 하는 앱도 프로세스는 남는다. 사실만 모으고 판정은 점검자가 한다."""
    adb, r = _get_adb(ctx)
    if r:
        return r
    ind = root_indicators(adb)
    pid = app_pid(adb, ctx.target.package, resolve_user(ctx, adb)[0])
    if not ind:
        return review("기기가 루팅되지 않아 탐지 동작을 확인할 수 없음 → 루팅 기기/에뮬레이터에서 재점검",
                      [f"앱 실행 여부: {'실행 중' if pid else '미실행'}"])
    ev = ind + [_running(pid)]
    if pid:
        return review("루팅 흔적이 있는 기기에서 앱 프로세스 실행 중 → 경고·차단·기능 제한이 있는지 첫 화면과 로그인·결제 화면에서 확인", ev)
    return review("루팅 기기에서 앱이 실행 중이지 않음 → 탐지로 종료된 것인지, 단순히 미실행인지 앱을 실행해 확인", ev)


@register("adb.frida_detection", "Frida/Xposed 등 동적 계측 도구의 흔적과 앱 프로세스 실행 여부 수집", ("android",))
@_safe
def adb_frida_detection(ctx: CheckContext, params: dict) -> Any:
    """기기에 도구가 있어도 앱에 붙이지 않았으면 탐지할 것이 없고, 탐지한 앱이 종료하지 않고 경고만 할 수도 있다. 사실만 모으고 판정은 점검자가 한다."""
    adb, r = _get_adb(ctx)
    if r:
        return r
    ind = frida_indicators(adb)
    pid = app_pid(adb, ctx.target.package, resolve_user(ctx, adb)[0])
    if not ind:
        return review("frida-server/Xposed 흔적 없음 → frida-server 실행 후 앱 동작을 확인",
                      [f"앱 실행 여부: {'실행 중' if pid else '미실행'}"])
    ev = ind + [_running(pid)]
    if pid:
        return review("동적 계측 도구가 있는 기기에서 앱 프로세스 실행 중 → 앱에 부착한 뒤 종료·경고·기능 제한이 있는지 확인", ev)
    return review("계측 도구 존재, 앱 미실행 → 앱을 실행해 종료 여부 확인", ev)


FLAG_SECURE = 0x2000
# API 27 이하: `fl=#81810100`(16진수), API 28 이상: `fl=LAYOUT_IN_SCREEN ... SECURE`(심볼릭, flags==0 이면 fl= 항목 생략)
_WINDOW_FLAGS = re.compile(r"\bfl=(#?(?:0x)?[0-9a-fA-F]+)(?![0-9A-Za-z_])|\bfl=([A-Z_][A-Z_ ]*)")


def _window_blocks(dump: str) -> list[str]:
    return re.split(r"\n(?=\s*Window #\d+)", dump)


def window_secure(block: str) -> bool | None:
    """창 블록(dumpsys window windows 의 Window #N 단락)의 FLAG_SECURE 여부. 해석 불가면 None."""
    m = _WINDOW_FLAGS.search(block)
    if m:
        if m.group(1):
            try:
                return bool(int(m.group(1).lstrip("#"), 16) & FLAG_SECURE)
            except ValueError:
                return None
        return "SECURE" in m.group(2).split()
    if "mAttrs=" in block:
        return False  # API 28 이상에서 flags==0 이면 fl= 자체가 출력되지 않음
    return None


_BASE_WINDOW_RX = re.compile(r"\bty=(?:BASE_APPLICATION|1)\b")
_HIDDEN_WINDOW_RX = re.compile(r"^\s*isVisible=false\b", re.M)
_FOCUSED_WINDOW_RX = re.compile(r"mCurrentFocus=Window\{([^}]*)\}")
WINDOW_TITLE_CHARS = 300


def _window_title(block: str) -> str:
    """증적에 적는 창 머리줄. 표시 없이 자르면 앱에 없는 액티비티 이름이 된다."""
    head = block.splitlines()[0].strip()
    return head if len(head) <= WINDOW_TITLE_CHARS else head[:WINDOW_TITLE_CHARS] + "…"


def _displayed_focus(adb: Any, pkg: str) -> str:
    """dumpsys window displays 의 포커스 창 (Android 10 부터 windows 출력에는 포커스 줄이 없다). 조회 실패면 빈 문자열."""
    try:
        titles = _FOCUSED_WINDOW_RX.findall(adb.shell("dumpsys window displays") or "")
    except AdbError:
        return ""
    return next((t for t in titles if pkg in t), titles[0] if titles else "").strip()


def _param_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


# 액티비티의 창 제목은 `패키지/클래스` 이다. Splash Screen·SurfaceView·팝업의 창은 제목의 모양이 달라 화면으로 세지 않는다
_SCREEN_RX = re.compile(r"Window\{\S+ \S+ ([\w.$]+)/([\w.$]+)(?: EXITING)?\}")
SCREENS_MAX = 200
# 입력 유형의 (종류, 변형): 문자·웹·숫자 비밀번호. 그대로 표시하는 비밀번호(0x90)는 추천 단어를 끄려고 다른 필드에도 쓰므로 근거가 아니다
_PASSWORD_INPUTS = {(1, 0x80), (1, 0xE0), (2, 0x10)}
_EDITOR_RX = re.compile(r"inputType=0x([0-9a-f]+) imeOptions=.*\n(?:.*\n){0,6}?\s*packageName=(\S+)")
_SERVED_VIEW_RX = re.compile(r"(?m)^\s*mServedView=[^\n{]*\{[^\n}]*?([\w.]+:id/\w+)")
_NO_VIEW_RX = re.compile(r"(?m)^\s*mServedView=null")          # 예비 연결을 적은 줄(mFallbackInputConnection=…{… mServedView=null})은 입력 중인 뷰가 아니다


def _screen_name(block: str) -> str:
    """창이 보여 주는 액티비티 (창 번호를 뺀 `패키지/클래스`). 액티비티의 창이 아니면 빈 문자열."""
    m = _SCREEN_RX.search(block.splitlines()[0]) if block else None
    return f"{m[1]}/{m[1] if m[2].startswith('.') else ''}{m[2]}" if m else ""


def _password_field(adb: Any, pkg: str, focus: str) -> str:
    """포커스 창이 비밀번호 입력 필드에서 입력을 받고 있으면 그 필드(입력 유형, 뷰 id). 아니거나 조회하지 못하면 빈 문자열.

    키보드 쪽 상태에는 앞 화면의 필드가 남으므로 앱 쪽 상태만 읽는다. 조회하는 사이에 포커스가 옮겨 갔으면 다른 화면의 필드일 수 있어 버린다."""
    try:
        for state in re.split(r"(?m)^(?=Input method \w+ state for )", adb.shell("dumpsys input_method", timeout=10) or ""):
            m = _EDITOR_RX.search(state) if state.startswith("Input method client state") and not _NO_VIEW_RX.search(state) else None
            kind = int(m[1], 16) if m and m[2] == pkg else 0
            if (kind & 0xF, kind & 0xFF0) in _PASSWORD_INPUTS:
                now = adb.shell("{ dumpsys window displays; dumpsys window windows; } 2>/dev/null | grep mCurrentFocus || true", timeout=10) or ""
                view = _SERVED_VIEW_RX.search(state)
                return f"inputType=0x{kind:x}" + (f", {view[1]}" if view else "") if focus in _FOCUSED_WINDOW_RX.findall(now) else ""
    except AdbError:
        pass
    return ""


def _screens(ctx: CheckContext) -> dict[str, dict[str, Any]]:
    """이 앱에서 지금까지 본 화면의 기록 (ctx.state): 액티비티 → secure(보호 여부, 모르면 None), first·last(본 시각), field(비밀번호 입력 필드),
    lapsed(보호된 뒤에 보호 없이 보임), bare_at(보호 없이 보인 마지막 시각)."""
    return {name: dict(row) for name, row in (ctx.state.get("screens") or {}).items() if name.startswith(f"{ctx.target.package}/")}


def _record_screens(screens: dict[str, dict[str, Any]], seen: dict[str, bool | None]) -> None:
    """이번에 본 화면을 기록에 더한다. 한 액티비티가 여러 화면을 보여 주는 앱에서 판정이 오가지 않도록, 보호된 뒤에 보호 없이 보인 화면은 보호되지 않은
    것으로 남긴다. 보호 없이 보였다가 나중에 보호된 화면은 고친 앱인지 다른 화면인지 알 수 없으므로 앞서 본 시각(bare_at)을 지우지 않는다."""
    now = now_iso()
    for name, secure in seen.items():
        row = screens.setdefault(name, {"secure": None, "first": now})
        row["last"] = now
        if secure is False:
            row.update(secure=False, lapsed=bool(row.get("lapsed") or row["secure"]), bare_at=now)
        elif secure and not row.get("lapsed"):
            row["secure"] = True
    while len(screens) > SCREENS_MAX:          # 보호된 화면, 비밀번호 입력 필드가 없는 화면, 오래전에 본 화면부터 지운다
        del screens[min(screens, key=lambda name: (screens[name]["secure"] is not True, "field" in screens[name], screens[name]["last"]))]


def _class_name(name: str) -> str:
    return re.split(r"[./]", name)[-1]


def _chosen_screen(name: str, params: dict) -> bool:
    """점검자가 params.sensitive_screens 에 적은 민감 화면인지. 클래스 이름(`PayActivity`)이나 패키지를 붙인 이름(`pay.PayActivity`)으로 적고 * 는 아무 글자."""
    chosen = params.get("sensitive_screens") or []
    forms = [str(form).strip().rpartition("/")[2].lstrip(".") for form in (chosen if isinstance(chosen, (list, tuple)) else [chosen])]
    return any(form and re.fullmatch(("(?:.*[./])?" if "." in form else "") + ".*".join(map(re.escape, form.split("*"))),
                                     name if "." in form else _class_name(name), re.I) for form in forms)


def _judge_screens(ctx: CheckContext, params: dict, screens: dict[str, dict[str, Any]], ev: list[str], lines: Iterable[tuple[str, str]] = (), now: str = "",
                   unnamed: bool = False, **data: Any) -> Any:
    """본 화면의 기록 전체로 판정한다. lines: 이번에 조회한 창의 (화면, 증적 줄), now: 지금 화면이 보호되어 있을 때의 관찰, unnamed: 어느 화면인지 모르는
    보호되지 않은 창이 보임."""
    from . import android_storage as storage   # android_storage 가 이 모듈을 가져오므로 실행 시점에 연결한다

    def short(names: list[str]) -> str:
        return storage.shorten([_class_name(name) for name in names], 5)

    reasons = {name: "점검자가 지정(sensitive_screens)" if _chosen_screen(name, params) else f"비밀번호 입력 필드 표시({row['field']})" if row.get("field") else ""
               for name, row in screens.items()}
    bare = [name for name, row in screens.items() if row["secure"] is False]
    exposed = [name for name in bare if reasons[name]]
    others = [name for name in bare if not reasons[name]]
    unread = [name for name, row in screens.items() if row["secure"] is None]
    mixed = [name for name, row in screens.items() if row["secure"] and row.get("bare_at")]
    kept = [name for name, row in screens.items() if row["secure"]]

    def shown(name: str, line: str) -> str:
        """취약의 근거는 민감 화면뿐이다. 나머지 화면의 줄은 점검자가 볼 정보로 적는다."""
        aside = exposed and name not in exposed and not line.startswith("정보") and not line.endswith("설정")
        return f"정보(민감 화면 여부 미확인): {line}" if aside else line

    ev = ev + [shown(name, line) for name, line in lines]
    if screens:
        ev.append(f"{since_line(ctx.state)} | 본 화면 {len(screens)}개 (FLAG_SECURE 설정 {len(kept)}개, 없음 {len(bare)}개, 해석 불가 {len(unread)}개)")
    ev += [f"정보(민감 화면의 근거): {name}: {reasons[name]}" for name in exposed]
    ev += [f"정보(보호가 유지되지 않음): {name}: FLAG_SECURE 설정 뒤에 없음 관측 → 없음으로 판정, 수정한 뒤에는 항목을 초기화하고 재점검"
           for name in bare if screens[name].get("lapsed")]
    ev += [f"정보(보호가 화면마다 다름): {name}: {screens[name]['bare_at'][:19].replace('T', ' ')} 에 FLAG_SECURE 없음, 뒤에 설정 관측 → 앱을 수정했으면 항목을 초기화하고 재점검"
           + (f", 앞서 {reasons[name]}" if reasons[name] else "") for name in mixed]
    ev += [shown(name, f"{screens[name]['last'][:19].replace('T', ' ')} {name} → {tag}") for names, tag in (
        (exposed, "FLAG_SECURE 없음"), (others, "FLAG_SECURE 없음"), (unread, "flags 해석 불가"), (kept, "FLAG_SECURE 설정")) for name in names]
    if exposed:
        return failed(f"민감 화면 {len(exposed)}개 FLAG_SECURE 미설정({short(exposed)}) → 스크린샷/화면 녹화/백그라운드 스냅샷 노출 가능"
                      + (f", 미설정 화면 {len(others)}개는 민감 여부 확인" if others else ""), ev, **data)
    if others:
        return review(f"FLAG_SECURE 미설정 화면 {len(others)}개({short(others)}) → 비밀번호·계좌·인증번호 등을 표시하는 화면이면 캡처·백그라운드 스냅샷 노출, "
                      "화면별 민감 여부 확인", ev, **data)
    if unread:
        return review(f"화면 {len(unread)}개의 flags 해석 불가({short(unread)}) → dumpsys window 출력 형식 확인 후 FLAG_SECURE 수동 판정", ev, **data)
    if mixed:
        return review(f"FLAG_SECURE 설정이 화면마다 다른 액티비티 {len(mixed)}개({short(mixed)}) → 보호 없이 보인 화면의 민감 여부 확인", ev, **data)
    if unnamed or not (now or screens):
        return review("보이는 창이 어느 화면(액티비티)인지 확인되지 않음 → 앱 화면을 연 뒤 재점검", ev, **data)
    return supported((now or "지금 보이는 앱 화면 없음 → 앞서 본 화면은 캡처·백그라운드 스냅샷 노출 차단")
                     + (f", 본 화면 {len(kept)}개 모두 FLAG_SECURE 설정" if kept else "") + ", 다른 민감 화면은 화면별 확인", ev, **data)


@register("adb.flag_secure", "포그라운드 앱 창(포커스·BASE_APPLICATION)의 FLAG_SECURE(화면 캡처 방지) 설정 여부", ("android",))
@_safe
def adb_flag_secure(ctx: CheckContext, params: dict) -> Any:
    """판정 대상은 포커스 창(mCurrentFocus)과 ty=BASE_APPLICATION 창 가운데 화면에 보이는 창. Splash Screen·Dialog·SurfaceView 자식 창은 자체
    flags 에 SECURE 가 없어도 캡처 차단과 무관하므로 정보로만 기록한다. 화면 캡처는 SECURE 창이 하나라도 보이면 차단되므로 판정 창 중
    하나라도 SECURE 면 지금 화면은 보호된 것으로 본다. 뒤에 쌓인 화면(isVisible=false)의 SECURE 는 지금 보이는 화면을 보호하지 않으므로 세지 않고, 앱
    창이 모두 가려져 있으면(앱이 백그라운드) 맨 위 창 하나로 판정한다.

    화면마다 보호 여부를 기록하고(ctx.state) 본 화면 전체로 판정한다: 보호되지 않은 화면이 민감 화면(params.sensitive_screens 에 적은 화면, 비밀번호
    입력 필드가 표시된 화면)이면 취약, 민감한지 모르는 화면이면 확인필요. params.strict_windows=true 이면 기록 없이 패키지의 모든 창을 개별
    판정한다 (하나라도 미설정이면 취약)."""
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    strict = _param_bool(params.get("strict_windows"), False)
    screens = {} if strict else _screens(ctx)
    dump = adb.shell("dumpsys window windows")
    blocks = [b for b in _window_blocks(dump) if b.strip() and pkg in b.splitlines()[0]]
    if not blocks:
        gap = "앱 창을 찾지 못함" if dump.strip() else "dumpsys window 출력 없음"
        if screens:
            return _judge_screens(ctx, params, screens, [f"정보: {gap} → 앞서 본 화면의 기록으로 판정"])
        return review(f"{gap} → 앱을 포그라운드로 실행한 뒤 재점검")
    focus = _FOCUSED_WINDOW_RX.search(dump)
    focus_id = focus.group(1).strip() if focus else ""
    # displays 의 포커스는 증적과 입력 필드 확인에만 쓴다: 보호된 대화 상자를 판정 창에 넣으면 그 뒤에 보이는 보호되지 않은 화면이 가려진다
    front = focus_id or _displayed_focus(adb, pkg)
    focused = front.split()[-1:]

    def judged_window(block: str) -> bool:
        head = block.splitlines()[0]
        return bool(focus_id and f"Window{{{focus_id}}}" in head) or _BASE_WINDOW_RX.search(block) is not None

    judged = blocks if strict else [b for b in blocks if judged_window(b)]
    others = [] if strict else [b for b in blocks if not judged_window(b)]
    if not judged:  # 포커스·BASE_APPLICATION 창을 식별하지 못하면 모든 앱 창을 판정 (신호를 잃지 않도록)
        judged, others = blocks, []
    hidden = [] if strict else [b for b in judged if _HIDDEN_WINDOW_RX.search(b)]
    away = bool(hidden) and len(hidden) == len(judged)
    if away:
        hidden = judged[1:]                                 # dumpsys 는 위에 있는 창부터 적는다
    judged = [b for b in judged if b not in hidden]
    results: list[str] = []
    secure_n = insecure = unparsed = 0
    for b in judged:
        secure = window_secure(b)
        if secure is None:
            unparsed += 1
            tag = "flags 해석 불가"
        elif secure:
            secure_n += 1
            tag = "FLAG_SECURE 설정"
        else:
            insecure += 1
            tag = "FLAG_SECURE 없음"
        results.append(f"{_window_title(b)} → {tag}")
    info_lines: list[str] = []
    for b in hidden + others:
        secure = window_secure(b)
        tag = "flags 해석 불가" if secure is None else ("FLAG_SECURE 설정" if secure else "FLAG_SECURE 없음")
        info_lines.append(f"정보(판정 제외{', 화면에 보이지 않음' if b in hidden else ''}): {_window_title(b)} → {tag}")
    basis = "모든 앱 창 개별 판정(strict_windows)" if strict else "포커스 창·BASE_APPLICATION 창 가운데 화면에 보이는 창(SECURE 창이 하나라도 있으면 캡처 차단)"
    if away:
        basis = "판정 대상 창이 모두 화면에 보이지 않아 맨 위 창으로 판정"
    scene = "앱의 맨 위 화면(전면에 없음)" if away else "현재 화면"
    ev = [f"현재 포커스: {focused[0] if focused else '?'}", f"판정 기준: {basis}"]
    data = {"windows": len(blocks), "judged": len(judged), "secure": secure_n, "insecure": insecure, "unparsed": unparsed,
            "hidden": len(hidden), "strict": strict}
    if strict:
        ev += results + info_lines
        if insecure:
            return failed(f"FLAG_SECURE 미설정 앱 창 {insecure}개(모든 창 개별 판정) → 스크린샷/화면 녹화/백그라운드 스냅샷 노출 가능",
                          ev, **data)
        if unparsed:
            return review(f"앱 창 {unparsed}개의 flags 해석 불가 → dumpsys window 출력 형식 확인 후 FLAG_SECURE 수동 판정", ev, **data)
        return supported("확인된 앱 창 모두 FLAG_SECURE 설정 → 현재 화면의 캡처·백그라운드 스냅샷 노출 차단, 다른 민감 화면은 화면별 확인", ev, **data)
    seen: dict[str, bool | None] = {}
    bases = [b for b in judged if _BASE_WINDOW_RX.search(b)]                # 대화 상자는 액티비티와 이름이 같으므로 화면의 보호 여부는 액티비티의 창으로 정한다
    for name, secure in ((_screen_name(b), window_secure(b)) for b in bases or judged):
        # 보호된 창과 함께 보이는 동안에는 보호되지 않은 화면도 캡처되지 않으므로 그 화면은 아직 기록하지 않는다
        if name.startswith(f"{pkg}/") and (secure and bases or not secure_n) and seen.get(name) is not False:
            seen[name] = secure
    top = next((b for b in blocks if front and f"Window{{{front}}}" in b.splitlines()[0]), "")
    name = _screen_name(top)
    if seen.get(name) is False and not window_secure(top) and not screens.get(name, {}).get("field") and not _chosen_screen(name, params):
        if field := _password_field(adb, pkg, front):
            screens[name] = {"secure": None, "first": now_iso(), **screens.get(name, {}), "field": field}
    _record_screens(screens, seen)
    ctx.state["screens"] = screens
    now = (f"포커스·BASE_APPLICATION 창 {len(judged)}개 중 FLAG_SECURE 설정 창 {secure_n}개 → {scene}의 캡처·백그라운드 스냅샷 노출 차단 "
           "(SECURE 창이 하나라도 있으면 캡처 차단)") if secure_n else ""
    return _judge_screens(ctx, params, screens, ev, [(_screen_name(b), line) for b, line in zip(judged, results)] + [("", line) for line in info_lines], now,
                          not secure_n and any(not _screen_name(b) for b in bases), **data)


def _log_found(params: dict, recent: list[str], total: int, note: str, ev: list[str], **data: Any) -> Any:
    """로그에서 찾은 줄이 있을 때의 결과. 항목이 패턴을 지정했으면 민감정보가 아니라 그 패턴의 일치이다 (StrictMode 로그, HTTP 로깅 출력 등)."""
    patterns = params.get("patterns")
    found = f"지정 패턴({found_names(recent) or searched_names(patterns)}) 일치" if patterns else "민감정보 추정 문자열"
    if params.get("evidence_only"):
        return review(f"로그에 {found} {total}건 ({note}) → 값의 용도와 전송 여부 확인", ev, total=total, **data)
    return failed(f"로그에 {found} {total}건 ({note}) → 로그 접근 가능한 앱·adb 로 {'해당 내용' if patterns else '민감정보'} 노출", ev, total=total, **data)


def _line_digest(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()[:32]


def alike_lines(lines: Iterable[str], hits: Iterable[str] = (), limit: int = 30) -> list[str]:
    """취약으로 확정할 수 없는 로그 줄 (`[까닭] <줄 원문>`): 아는 값과 같은 것(등록한 비밀번호의 해시, 이메일·이름, 우연히 같을 수 있는 짧은 숫자),
    이름 없이 적혀 주민등록번호나 카드번호인지 알 수 없는 번호, 비밀값의 이름으로 적은 암호문과 해시.

    hits: 이미 증적에 적은 줄."""
    done = {hit.partition("] ")[2] for hit in hits}
    out: list[str] = []
    lines = list(lines)
    fields = sql_fields(lines)
    for number, line in enumerate(lines):
        same = known_spans(line)
        found = [(m.desc, m.start, m.end) for m in same] or [*shaped_spans(line, sure=False), *_sealed_spans(line, fields.get(number, ()))]
        if not found or any(m.level == "fail" for m in same):
            continue
        if (shown := show_line(line, *found[0][1:])) not in done:
            out.append(f"[{found[0][0]}] {shown}")
        if len(out) >= limit:
            break
    return out


def _sealed_spans(line: str, fields: Iterable[tuple[str, str | None, int, int]]) -> Iterator[tuple[str, int, int]]:
    """줄에서 비밀값의 이름으로 적은 암호문과 해시의 (까닭, 시작, 끝)."""
    for column, value, start, end in fields:
        if why := column_note(column, value):
            yield why, start, end
    for noun, name, value, prose, start, end in raw_pairs(line):
        if why := pair_note(noun, name, value, prose):
            yield why, start, end


def _value_key(value: str) -> str:
    return _line_digest(value)[:16]


def _owner(hit: str) -> known.Value | None:
    """증적 한 줄(`[까닭] <줄 원문>`)이 이름이나 모양이 아니라 아는 값 때문에 찾은 것이면 그 값."""
    label, _, shown = hit[1:].partition("] ")
    return next((m.value for m in known_spans(shown) if m.desc == label), None) \
        or next((v for m in PHONE_RX.finditer(shown) if (v := _known_phones().get(_phone_digits(m[0]))) is not None and v.why == label), None)


def _count_owned(state: dict[str, Any], hits: list[str], alike: list[str]) -> None:
    """아는 값 때문에 찾은 줄과 건수를 값마다 적어 둔다. 그 값을 목록에서 빼면 누적에서도 지운다 (_drop_removed)."""
    owned = state.setdefault("owned", {})
    for n, hit in [(1, h) for h in hits] + [(0, h) for h in alike]:
        if (value := _owner(hit)) is not None:
            row = owned.setdefault(_value_key(value.value), {"source": value.source, "n": 0, "lines": []})
            row["marked"] = value.marked
            row["n"] += n
            row["lines"] = [*row["lines"], _line_digest(hit)][-60:]


def _judge_lines(lines: list[str]) -> tuple[list[str], list[str]]:
    hits = scan_sensitive("\n".join(lines), max_hits=len(lines), phones=False)
    return hits, alike_lines(lines, hits)


def _drop_removed(state: dict[str, Any], judge: Callable[[list[str]], tuple[list[str], list[str]]] = _judge_lines) -> None:
    """점검자가 목록에서 뺐거나 민감 표시를 바꾼 값으로 찾은 줄과 건수를 누적에서 지우고, 남겨 둔 줄은 지금 목록으로 다시 판정한다(judge → 취약한 줄, 확인할 줄).
    서버를 다시 켜서 아직 다시 배우지 못한 값의 줄은 남긴다."""
    if (refused := known.refused()) is None:
        return
    now, refused = {_value_key(v.value): v for v in known.values()}, {_value_key(v) for v in refused}
    owned, again = state.get("owned") or {}, []
    for key, row in list(owned.items()):
        value = now.get(key)
        if value is not None and value.marked == bool(row.get("marked")):
            row["source"] = value.source
        elif value is not None or row["source"] != known.LEARNED or key in refused:
            del owned[key]
            state["total_hits"] = max(0, int(state.get("total_hits", 0)) - row["n"])
            state["values"] = [k for k in state.get("values") or [] if k != key]          # 로그 버퍼에 남은 줄도 다시 살핀다
            for name in ("recent", "alike"):
                again += [hit.partition("] ")[2] for hit in state.get(name, []) if _line_digest(hit) in row["lines"]]
                state[name] = [hit for hit in state.get(name, []) if _line_digest(hit) not in row["lines"]]
    if again:
        hits, more = judge(list(dict.fromkeys(again)))
        state["total_hits"] = int(state.get("total_hits", 0)) + len(hits)
        state["recent"], state["alike"] = [*state.get("recent", []), *hits], [*state.get("alike", []), *more]
        _count_owned(state, hits, more)


def _past_lines(ctx: CheckContext, adb: Adb, pids: list[int], lines: list[str], count: int) -> list[str]:
    """새로 알게 된 값이 있으면 로그 버퍼에 남은 지난 줄 가운데 그 값이 든 줄. 이미 검색한 로그에도 방금 등록한 값이 있을 수 있다."""
    before, values = ctx.state.get("values") or [], [_value_key(v.value) for v in known.values()]
    ctx.state["values"] = list(dict.fromkeys([*values, *(ctx.state.get("owned") or {})]))          # 서버를 다시 켠 뒤 다시 배운 값의 줄은 이미 세었다
    fresh = set(values) - set(before)
    if not fresh or not ctx.state.get("last_ts"):
        return []
    past: list[str] = []
    for pid in pids:
        try:
            past += adb.logcat(["-d", "-v", "threadtime", "-t", str(count), f"--pid={pid}"]).splitlines()
        except AdbError:
            ctx.state["values"] = before          # 다음 점검에서 다시 읽는다
    new = set(lines)
    return [line for line in past if LOGCAT_TS.match(line) and line not in new and _first_seen(line, fresh)]


def _first_seen(line: str, fresh: set[str]) -> bool:
    """이미 센 줄이 아닌지: 줄을 취약이나 확인필요로 만드는 아는 값이 모두 새로 알게 된 값이다."""
    found = known_spans(line)
    keys = {_value_key(m.value.value) for m in found if m.level == "fail"} or {_value_key(m.value.value) for m in found}
    return bool(keys) and keys <= fresh


@register("adb.logcat_sensitive", "logcat 에서 민감정보 노출 모니터링 (주기 실행 권장)", ("android",))
@_safe
def adb_logcat_sensitive(ctx: CheckContext, params: dict) -> Any:
    """evidence_only: true 는 로그 노출 자체를 다른 항목에서 판정할 때 쓴다. 일치한 줄은 증적으로 두고 확인필요로 보고한다."""
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    since = since_line(ctx.state)   # 누적 수치의 기준 시각 (첫 실행에 기록, 초기화 시 재시작) → 모든 결과의 첫 증적 줄
    _drop_removed(ctx.state)
    total = int(ctx.state.get("total_hits", 0))
    recent = list(ctx.state.get("recent", []))
    alike = list(ctx.state.get("alike", []))        # 아는 값과 같지만 확정할 수 없는 줄
    scanned = int(ctx.state.get("scanned", 0))
    keep = int(params.get("keep", 30))
    patterns = params.get("patterns")
    user, user_note = resolve_user(ctx, adb)
    found = app_pids(adb, pkg, user)
    if found is None:
        return errored("프로세스 목록(ps/pidof) 조회 실패 → adb shell 실행 가능 여부 확인", [since])
    pids = found[:MAX_LOG_PIDS]
    if not pids:
        ev = [since, f"스캔 라인 {scanned}, 누적 탐지 {total}건 (앱 프로세스 미실행, 이번 조회 생략)"] + recent
        if total:
            return _log_found(params, recent, total, "신규 0건, 앱 미실행", ev + alike, new=0, pids=[])
        if alike:
            return review(f"{_ALIKE_LOG} {len(alike)}건 → 값의 뜻 수동 확인, 앱 미실행", ev + alike, new=0, total=0, alike=len(alike), pids=[])
        return review("앱 프로세스 미실행(pid 미확인) → 앱 실행 후 logcat 모니터링 재개", ev, new=0, total=0, pids=[])
    last_ts = ctx.state.get("last_ts")
    base = ["-d", "-v", "threadtime"] + (["-T", last_ts] if last_ts else ["-t", str(int(params.get("initial_lines", 500)))])
    # 배치 경계의 라인은 다시 출력된 것인지 비교하는 데만 쓰므로 해시로 보관한다 (상태 파일에 로그 원문을 남기지 않음)
    kept = [t if re.fullmatch(r"[0-9a-f]{32}", t) else _line_digest(t) for t in ctx.state.get("tail", [])]
    if kept:
        ctx.state["tail"] = kept
    lines: list[str] = []
    failures: list[str] = []
    for pid in pids:
        try:
            out = adb.logcat(base + [f"--pid={pid}"])
        except AdbError as e:
            failures.append(str(e))
            continue
        lines += [l for l in out.splitlines() if l and not l.startswith("---")]
    if failures and len(failures) == len(pids):
        return errored(failures[0], [since])
    if len(pids) > 1:
        lines.sort(key=lambda l: l[:18])
    # 직전 배치의 경계 라인 제거: logd 는 -T 시각 이상(≥)의 항목을 돌려주고 커서가 ms 단위라 마지막 ms 의 라인이 다시 출력됨
    if kept:
        lines = [l for l in lines if _line_digest(l) not in kept]
    if lines:
        m = LOGCAT_TS.match(lines[-1])
        if m:
            ts = m.group(1)
            new_tail = [_line_digest(l) for l in lines if l.startswith(ts)]
            if ts == last_ts:
                new_tail = kept + new_tail
            ctx.state["last_ts"] = ts
            ctx.state["tail"] = new_tail[-50:]
    past = [] if patterns else _past_lines(ctx, adb, pids, lines, max(2000, int(params.get("initial_lines", 500))))
    told = {hit.partition("] ")[2] for hit in recent}
    hits = [h for h in scan_sensitive("\n".join(past), max_hits=len(past), phones=False) if _owner(h) and h.partition("] ")[2] not in told] if past else []       # 이름이나 모양으로 찾은 줄은 처음 읽을 때 세었다
    hits += scan_sensitive("\n".join(lines), patterns, phones=False)
    if not patterns:
        more = alike_lines([*past, *lines], [*recent, *hits, *alike])
        _count_owned(ctx.state, hits, more)
        shown = {hit.partition("] ")[2] for hit in hits}
        alike = ([hit for hit in alike if hit.partition("] ")[2] not in shown] + more)[-keep:]
        ctx.state["alike"] = alike
    total += len(hits)
    ctx.state["total_hits"] = total
    recent = (recent + hits)[-keep:]
    ctx.state["recent"] = recent
    scanned += sum(1 for l in lines if LOGCAT_TS.match(l))      # 시각이 없는 줄은 logcat 의 오류·사용법 문구
    ctx.state["scanned"] = scanned
    ev = [since, f"스캔 라인 {scanned}, 누적 탐지 {total}건 (앱 pid={', '.join(map(str, pids))}, Android 사용자 {user_note})"] + recent + alike
    if total:
        return _log_found(params, recent, total, f"신규 {len(hits)}건", ev, new=len(hits), pids=pids)
    if alike:
        return review(f"{_ALIKE_LOG} {len(alike)}건 → 값의 뜻 수동 확인", ev, new=0, total=0, alike=len(alike), pids=pids)
    searched = f"지정 패턴({searched_names(patterns)})" if patterns else "민감 패턴"
    if failures:
        return review(f"앱 프로세스 {len(failures)}개의 로그 조회 실패 → 나머지 로그에는 {searched} 없음, 실패 원인 확인 후 재점검",
                      ev + [f"조회 실패: {f[:120]}" for f in failures], new=0, total=0, pids=pids)
    if lines and not any(LOGCAT_TS.match(l) for l in lines):
        return review("logcat 출력이 로그 형식이 아님 → 기기의 logcat 옵션(--pid) 지원·권한 확인", ev + [f"logcat 응답: {lines[0][:120]}"],
                      new=0, total=0, pids=pids)
    if not scanned:
        return review("앱 실행 중이나 로그 0라인 → 판정할 로그 없음, 로그인·조회 등 앱 기능 수행 후 재점검", ev, new=0, total=0, pids=pids)
    return supported(f"로그 {scanned}라인 스캔, {searched} 없음 → 관측한 구간에서 {'해당 로그' if patterns else '노출'} 미발견, "
                     "로그인·결제 등 민감 기능 수행 중의 로그로 확정", ev,
                     new=0, total=0, pids=pids)


_ALIKE_LOG = "로그에 등록하거나 통신에서 본 값의 해시·개인정보이거나 우연히 같을 수 있는 값, 이름 없이 적은 번호, 누구의 것인지 알 수 없는 휴대폰번호, 세션 구분 번호, 용도를 알 수 없는 토큰, 공개 키, 암호문·해시로 보이는 값"

# shared_prefs·files 를 텍스트로 훑어보는 스크립트 (POSIX sh, 외부 작은따옴표와 충돌하지 않도록 큰따옴표만 사용).
# 점검은 전체 파일을 바이너리 그대로 읽는 checks.android_storage 를 쓰며, 이 스크립트는 기기 셸 문법 시험과 시뮬레이션에 남긴다.
PREFS_SCRIPT = ('find shared_prefs files -type f -size -200k 2>/dev/null | head -40 | while read -r f; do '
                'echo "== $f"; head -c 20000 "$f"; echo; done')


def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return result, pos
        if shift > 63:
            break
    raise ValueError("varint 끝 없음")


def _pb_fields(buf: bytes) -> list[tuple[int, int, Any]]:
    """protobuf 메시지의 (필드 번호, 와이어 타입, 값) 목록 (varint → int, 64/32비트·length-delimited → bytes). 손상된 뒷부분은 버린다."""
    out: list[tuple[int, int, Any]] = []
    pos = 0
    try:
        while pos < len(buf):
            tag, pos = _varint(buf, pos)
            field, wt = tag >> 3, tag & 7
            if wt == 0:
                value, pos = _varint(buf, pos)
            elif wt == 1:
                value, pos = buf[pos:pos + 8], pos + 8
            elif wt == 5:
                value, pos = buf[pos:pos + 4], pos + 4
            elif wt == 2:
                length, pos = _varint(buf, pos)
                if length > len(buf) - pos:
                    break
                value, pos = buf[pos:pos + length], pos + length
            else:
                break
            out.append((field, wt, value))
    except (ValueError, IndexError):
        pass
    return out


def _signed(value: int) -> int:
    """protobuf int32·int64 의 varint 를 부호 있는 정수로 바꾼다 (음수는 2의 보수 64비트로 저장한다)."""
    return value - (1 << 64) if value >= 1 << 63 else value


def _datastore_value(buf: bytes) -> str:
    """DataStore Value 메시지(boolean=1, float=2, integer=3, long=4, string=5, string_set=6, double=7, bytes=8) → 문자열."""
    for field, wt, value in _pb_fields(buf):
        if field == 1 and wt == 0:
            return "true" if value else "false"
        if field == 2 and wt == 5 and len(value) == 4:
            return str(struct.unpack("<f", value)[0])
        if field in (3, 4) and wt == 0:
            return str(_signed(value))
        if field == 5 and wt == 2:
            return value.decode("utf-8", "replace")
        if field == 6 and wt == 2:
            return ", ".join(v.decode("utf-8", "replace") for f, w, v in _pb_fields(value) if f == 1 and w == 2)
        if field == 7 and wt == 1 and len(value) == 8:
            return str(struct.unpack("<d", value)[0])
        if field == 8 and wt == 2:
            return value.hex()
    return ""


def parse_datastore_preferences(data: bytes) -> list[tuple[str, str]]:
    """Jetpack DataStore Preferences(.preferences_pb, PreferenceMap{map<string, Value> preferences=1}) → [(키, 값 문자열)]."""
    pairs: list[tuple[str, str]] = []
    for field, wt, payload in _pb_fields(data):
        if field != 1 or wt != 2:
            continue
        key, value = "", ""
        for f, w, v in _pb_fields(payload):
            if f == 1 and w == 2:
                key = v.decode("utf-8", "replace")
            elif f == 2 and w == 2:
                value = _datastore_value(v)
        if key:
            pairs.append((key, value))
    return pairs


def datastore_items(data: bytes) -> list[tuple[str, str | bytes]]:
    """DataStore Preferences 의 [(키, 값)]. 글 집합은 항목마다 나누고, bytes 값은 바이트 그대로 돌려준다 (판정기가 내용을 해석한다)."""
    items: list[tuple[str, str | bytes]] = []
    for field, wt, payload in _pb_fields(data):
        if field != 1 or wt != 2:
            continue
        parts = {f: v for f, w, v in _pb_fields(payload) if w == 2}
        key = parts.get(1, b"").decode("utf-8", "replace")
        if not key:
            continue
        value = parts.get(2, b"")
        inner = next(((f, v) for f, w, v in _pb_fields(value) if w == 2 and f in (6, 8)), None)
        if inner is None:
            items.append((key, _datastore_value(value)))
        elif inner[0] == 8:
            items.append((key, inner[1]))
        else:
            items += [(key, v.decode("utf-8", "replace")) for f, w, v in _pb_fields(inner[1]) if f == 1 and w == 2]
    return items


@register("adb.prefs_plaintext", "앱 데이터 디렉터리 전체 파일(shared_prefs·files·cache·app_webview 등, SQLite 제외) 평문 민감정보", ("android",))
@_safe
def adb_prefs_plaintext(ctx: CheckContext, params: dict) -> Any:
    """params: patterns, max_bytes(파일당 읽기 상한, 16 MiB), max_total_bytes(1회 실행 읽기 상한, 64 MiB).

    /data/user/<u>/<pkg> 와 /data/user_de/<u>/<pkg> 의 모든 파일을 형식별로 해석한다. 읽지 못했거나 일부만 읽었거나 해석하지
    못한 파일이 하나라도 있으면 양호로 판정하지 않고, 미판정 파일과 사유를 증적에 남긴다.
    """
    from . import android_storage as storage   # android_storage 가 이 모듈을 가져오므로 실행 시점에 연결한다

    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    user, user_note = resolve_user(ctx, adb)
    listing, how = storage.list_app_data(adb, pkg, user)
    if listing is None:
        return review(f"앱 데이터 디렉터리 접근 불가({how}) → debuggable 빌드 또는 루팅 기기(su)에서 shared_prefs·files 수동 확인")
    storage.clear_leftovers()
    scan = storage.StorageScan(ctx, storage.Reader(adb, how, pkg, user), params, mode="content", seconds=60)
    scan.run(listing, relist=lambda: storage.list_app_data(adb, pkg, user)[0])
    names = [f.name for f in sorted(listing.files, key=storage._priority)]
    judged, unread = scan.of(storage.JUDGED, storage.ENCRYPTED), scan.of(storage.UNREAD)
    databases = [e.file.name for e in scan.of(storage.SQLITE)]
    datastore = [e.file.name for e in scan.entries if e.record["kind"] == "DataStore"]
    encrypted = [e.file.name for e in scan.entries if e.record["kind"] == "EncryptedSharedPreferences"]
    components = [e.file.name for e in scan.entries if e.record.get("framework")]
    closed = scan.link_keys()
    excluded = scan.of(storage.EXCLUDED)
    counts = [f"판정 {len(judged)}", f"빈 파일 {len(scan.of(storage.EMPTY))}", f"SQLite {len(databases)}" + (f"(WAL·저널 {scan.sides}개 별도)" if scan.sides else ""),
              f"대상 아님(미디어·코드) {len(excluded)}", f"미판정 {len(unread)}"]
    ev = [f"접근 방식: {how}, Android 사용자 {user_note}",
          f"파일 {len(names)}개({', '.join(counts)}, DataStore {len(datastore)}개): {storage.shorten(names, 12)}" if names
          else "파일 0개 (앱 데이터 디렉터리에 저장된 파일 없음)",
          scan.summary_line()]
    ev += scan.finding_lines() + scan.unread_lines(listing.problems)
    if encrypted:
        ev.append(f"EncryptedSharedPreferences {len(encrypted)}개(키·값 암호화 저장): {storage.shorten(encrypted)}")
    if components:
        ev.append(f"WebView·ART 구성 요소 {len(components)}개는 구조 해석 없이 문자열 검색으로 판정: {storage.shorten(components)}")
    internal = [e.file.name for e in scan.entries if e.record["notes"]]
    if internal:
        ev.append(f"WebView 내부 형식의 값이 있는 파일 {len(internal)}개는 해당 값을 문자열 검색으로 판정: {storage.shorten(internal)}")
    if databases:
        ev.append(f"SQLite 파일 {len(databases)}개는 adb.sqlite_scan 에서 판정: {storage.shorten(databases)}")
    if closed:
        ev.append(f"암호화 추정 DB {len(closed)}개: {storage.shorten(closed)} → " + (
            f"같은 앱 데이터의 '{storage.DB_KEY_NOTE}' 증적과 함께 판단" if scan.key_found()
            else "판정한 파일에 키 크기의 값 없음, 키의 출처(Keystore·코드·서버) 확인 필요"))
    # 기기 측 파일 경로는 device_files 에 둔다. data["files"] 는 evidence_dir 아래 증적 파일 전용(엔진이 /evidence/ 링크로 노출)
    data = {"hits": scan.count("fail", "hit"), "keys": scan.count("fail", "key"), "weak_keys": scan.count("review", "weak"),
            "personal": scan.count("review", "personal"), "device_files": names[:storage.LISTED_FILES],
            "device_file_count": len(names), "unread": len(unread) + len(listing.problems), "datastore": datastore,
            "access": how, "user": user}
    return storage.verdict(scan, listing, ev, data, place="내부 저장소",
                           clean="앱 데이터 디렉터리 파일 {n}개에 평문 민감정보 패턴 없음 → 평문 저장 미확인 (DB 는 adb.sqlite_scan 결과 참조)")


def devtools_sockets(proc_net_unix: str) -> list[tuple[str, int | None]]:
    """/proc/net/unix 내용에서 DevTools 원격 디버깅 소켓 (이름, pid 접미) 목록 (@webview_devtools_remote_<pid>, @chrome_devtools_remote)."""
    found: list[tuple[str, int | None]] = []
    for line in proc_net_unix.splitlines():
        m = DEVTOOLS_SOCKET_RX.search(line)
        if not m:
            continue
        entry = (m.group(1), int(m.group(2)) if m.group(2) else None)
        if entry not in found:
            found.append(entry)
    return found


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def fetch_json(url: str, timeout: float = 3.0) -> Any:
    """로컬 DevTools 엔드포인트(http://127.0.0.1:<port>/json) 조회. 호출자가 예외를 처리한다."""
    with urllib.request.urlopen(url, timeout=timeout) as resp:  # 루프백 주소 고정
        return json.loads(resp.read().decode("utf-8", "replace"))


def devtools_pages(adb: Any, socket_name: str, timeout: float = 3.0) -> tuple[list[dict[str, str]], str | None]:
    """`adb forward tcp:<빈 포트> localabstract:<socket>` 후 /json 의 페이지 목록(url, title)을 읽고 forward 를 제거한다.

    반환: (페이지 목록, 실패 사유). 페이지 조회는 보조 증적이므로 실패해도 소켓 노출 판정에는 영향을 주지 않는다.
    """
    port = _free_port()
    try:
        adb.run(["forward", f"tcp:{port}", f"localabstract:{socket_name}"], timeout=10)
    except AdbError as e:
        return [], f"adb forward 실패: {str(e)[:100]}"
    try:
        payload = fetch_json(f"http://127.0.0.1:{port}/json", timeout)
    except Exception as e:  # noqa: BLE001 - 네트워크·JSON 오류는 사유만 기록
        return [], f"DevTools /json 조회 실패: {type(e).__name__}: {str(e)[:80]}"
    finally:
        try:
            adb.run(["forward", "--remove", f"tcp:{port}"], timeout=10)
        except AdbError:
            pass
    pages: list[dict[str, str]] = []
    for item in payload if isinstance(payload, list) else []:
        if isinstance(item, dict):
            pages.append({"url": str(item.get("url", ""))[:200], "title": str(item.get("title", ""))[:120],
                          "type": str(item.get("type", ""))[:20]})
    return pages, None


@register("adb.webview_debug", "앱 프로세스의 WebView 원격 디버깅 소켓(@webview_devtools_remote_<pid>) 노출 여부", ("android",))
@_safe
def adb_webview_debug(ctx: CheckContext, params: dict) -> Any:
    """setWebContentsDebuggingEnabled(true) 가 남은 앱은 /proc/net/unix 에 @webview_devtools_remote_<pid> 추상 소켓을 연다.
    앱 pid 에 해당하는 소켓이 있으면 adb forward 로 DevTools /json 을 읽어 페이지 URL·제목을 증적에 남긴다. userdebug/eng 기기의 WebView 는 앱 설정과
    무관하게 소켓을 열므로 user 빌드 기기에서 본 소켓만 취약이고, 그 밖에는 확인필요이다."""
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    user, user_note = resolve_user(ctx, adb)
    pids = app_pids(adb, pkg, user)
    if pids is None:
        return errored("프로세스 목록(ps/pidof) 조회 실패 → adb shell 실행 가능 여부 확인")
    try:
        unix = adb.shell("cat /proc/net/unix 2>/dev/null")
    except AdbError as e:
        return errored(f"/proc/net/unix 조회 실패({str(e)[:80]}) → adb shell 실행 가능 여부 확인")
    sockets = devtools_sockets(unix)
    ev = [f"앱 pid: {', '.join(map(str, pids)) if pids else '미실행'} (Android 사용자 {user_note})"]
    if not pids:
        ev += [f"DevTools 소켓(다른 프로세스): @{name}" for name, _ in sockets]
        return review("앱 프로세스 미실행 → WebView 화면을 연 상태로 앱을 실행한 뒤 재점검", ev, sockets=[s for s, _ in sockets])
    owned = [(name, pid) for name, pid in sockets if pid in pids]
    others = [(name, pid) for name, pid in sockets if pid not in pids]
    if not unix.strip():
        ev.append("/proc/net/unix 출력 없음 → 조회 권한 확인")
    ev += [f"정보: 다른 프로세스의 DevTools 소켓 @{name}" + (f" (pid {pid})" if pid else " (pid 미표기, Chrome 등)")
           for name, pid in others]
    if not owned:
        if not unix.strip():
            return review("/proc/net/unix 를 읽지 못함 → chrome://inspect#devices 에서 앱 WebView 노출 여부 수동 확인", ev,
                          sockets=[s for s, _ in sockets], pids=pids)
        return supported("앱 pid 의 WebView 원격 디버깅 소켓 없음 → 조회 시점에 노출 미발견, 소켓은 WebView 를 띄운 뒤에 생기므로 WebView 화면에서 재확인",
                         ev, sockets=[s for s, _ in sockets], pids=pids)
    for name, pid in owned:
        ev.append(f"DevTools 소켓: @{name} (앱 pid {pid})")
        pages, why = devtools_pages(adb, name)
        if why:
            ev.append(f"  페이지 목록 미수집: {why} → chrome://inspect#devices 에서 확인")
        for page in pages[:10]:
            ev.append(f"  페이지: {page['title'] or '-'} ({page['url'] or '-'})" + (f" [{page['type']}]" if page["type"] else ""))
    names = ", ".join(f"@{n}" for n, _ in owned)
    build = device_build_info(adb)
    device_dbg = device_is_debuggable(build)
    ev.append(f"기기 빌드: ro.debuggable={build['ro.debuggable']}, ro.build.type={build['ro.build.type']}")
    data = {"sockets": [n for n, _ in owned], "pids": pids, "device_debuggable": device_dbg}
    if device_dbg is not False:
        why = "기기가 debuggable 빌드(userdebug/eng)라 앱 설정과 무관하게 열릴 수 있음" if device_dbg else "기기 빌드 속성 미확인"
        return review(f"WebView 원격 디버깅 소켓 {names} 노출, {why} → user 빌드 기기에서 재점검", ev, **data)
    return failed(f"WebView 원격 디버깅 소켓 {names} 노출 → chrome://inspect 로 WebView 콘텐츠·JavaScript 컨텍스트·쿠키 검사·조작 가능", ev, **data)
