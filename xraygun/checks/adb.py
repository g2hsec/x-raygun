"""adb 기반 동적 점검 (연결된 Android 기기/에뮬레이터)."""
from __future__ import annotations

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
from pathlib import Path
from typing import Any, Callable

from ..models import now_iso
from .base import CheckContext, errored, failed, mask, passed, register, review, skipped

SENSITIVE_PATTERNS: list[dict[str, str]] = [
    {"regex": r"(?i)(password|passwd|pwd|passphrase|비밀번호)[\"']?\s*[:=]\s*\S+", "desc": "비밀번호"},
    {"regex": r"(?i)(access[_-]?token|refresh[_-]?token|api[_-]?key|secret[_-]?key|authorization)[\"']?\s*[:=]\s*[\"']?"
              r"(?:(?:bearer|basic|token)\s+)?\S+", "desc": "토큰/키"},
    {"regex": r"Bearer\s+[A-Za-z0-9\-_\.=]{16,}", "desc": "Bearer 토큰"},
    # 헤더.클레임[.서명]: 서명 구간까지 한 구간으로 가린다 (서명만 남으면 토큰 조각이 증적에 남는다; flows.masking.mask_jwts 와 같은 범위)
    {"regex": r"eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}(?:\.[A-Za-z0-9\-_]*)?", "desc": "JWT"},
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
            out = subprocess.run(self._base() + ["get-state"], capture_output=True, text=True, timeout=10,
                                 encoding="utf-8", errors="replace")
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
            out = subprocess.run(self._base() + args, capture_output=True, text=True,
                                 timeout=timeout, encoding="utf-8", errors="replace")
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
            out = subprocess.run(self._base() + ["exec-out"] + args, capture_output=True, timeout=timeout)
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
            out = subprocess.run(self._base() + ["jdwp"], capture_output=True, timeout=timeout,
                                 encoding="utf-8", errors="replace")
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

def _safe(fn: Callable[[CheckContext, dict], Any]) -> Callable[[CheckContext, dict], Any]:
    """플러그인 내부 예외를 errored 결과로 변환 (엔진 밖으로 예외를 내보내지 않음)."""

    @functools.wraps(fn)
    def wrapper(ctx: CheckContext, params: dict) -> Any:
        try:
            return fn(ctx, params)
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
            if re.search(r"frida|gadget|xposed|lsposed|substrate", line, re.I):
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


# --- 민감값 마스킹·민감 패턴 스캔 ------------------------------------------------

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


def mask_match(text: str, keep_placeholders: bool = False) -> str:
    """정규식 일치 구간 마스킹. `key=value`/`key: Bearer value` 형태는 키와 접두어를 남기고 값만 가린다 (길이 유지).

    keep_placeholders=True 이면 값이 포맷 자리표시자(%@, %s, {0} 등)인 구간은 원문을 유지한다 (바이너리 문자열의
    `password=%@` 같은 포맷 문자열은 비밀값이 아니므로).
    """
    m = _KEY_VALUE.match(text)
    value = m.group("value") if m else text
    if keep_placeholders and _FORMAT_PLACEHOLDER_RX.match(value.strip()):
        return text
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


def scan_sensitive(text: str, patterns: list[dict[str, str]] | None = None, max_hits: int = 30,
                   context: int | None = None) -> list[str]:
    """민감 패턴이 있는 라인 목록 (`[desc] <마스킹된 라인>`).

    한 라인에서 모든 패턴의 모든 일치 구간을 마스킹하고 첫 패턴의 desc 를 붙인다.
    context=None 이면 마스킹된 라인 전체를, 정수면 일치 구간 앞뒤 context 자만 남긴다 (DB 바이트처럼 인접 데이터가
    또 다른 민감값일 수 있는 입력용).
    """
    compiled = [(re.compile(p["regex"]), p["desc"]) for p in (patterns or SENSITIVE_PATTERNS)]
    hits: list[str] = []
    for line in text.splitlines():
        spans: list[tuple[int, int]] = []
        label: str | None = None
        for rx, desc in compiled:
            for m in rx.finditer(line):
                if m.end() > m.start():
                    spans.append((m.start(), m.end()))
                    label = label or desc
        if not spans:
            continue
        merged = _merge_spans(spans)
        out: list[str] = []
        pos = 0
        for s, e in merged:
            out.append(line[pos:s])
            out.append(mask_match(line[s:e]))
            pos = e
        out.append(line[pos:])
        masked = "".join(out)
        if context is None:
            shown = masked.strip()[:200]
        else:
            pieces: list[str] = []
            last_end = -1
            for s, e in merged:
                ws, we = max(0, s - context), min(len(masked), e + context)
                if pieces and ws <= last_end:
                    pieces[-1] += masked[last_end:we]
                else:
                    pieces.append(masked[ws:we])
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


def sensitive_name(name: str) -> str | None:
    """키/컬럼 이름의 민감도: 'strong'(자격증명·개인정보 확정적), 'weak'(값 확인 필요), None.

    토큰 단위로 비교하므로 shipping_address, spinner_index, discard_count, cardview_state, pinned_tabs, fcm_token,
    account_id 같은 이름은 민감으로 보지 않는다.
    """
    tokens = set(name_tokens(name))
    if not tokens:
        return None
    if _NAME_KO.search(name) or tokens & _NAME_STRONG:
        return "strong"
    if "pin" in tokens and not tokens & _PIN_UI:
        return "strong"
    for base, mates in _STRONG_PAIRS.items():
        if base in tokens and tokens & mates:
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
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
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


@register("adb.allow_backup", "런타임 패키지 플래그의 ALLOW_BACKUP 여부 (targetSdk 반영)", ("android",))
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
    data = {"target_sdk": target_sdk, "debuggable": "DEBUGGABLE" in flags}
    if "ALLOW_BACKUP" not in flags:
        return passed("ALLOW_BACKUP 플래그 없음 → adb backup·클라우드 백업으로 앱 데이터 추출 불가", ev, **data)
    if "DEBUGGABLE" in flags or (target_sdk is not None and target_sdk < 31):
        why = ", ".join(w for w, on in ((f"targetSdk={target_s}", target_sdk is not None and target_sdk < 31),
                                         ("DEBUGGABLE", "DEBUGGABLE" in flags)) if on)
        return failed(f"ALLOW_BACKUP 활성({why}) → adb backup 으로 앱 데이터 추출 가능", ev, **data)
    if target_sdk is None:
        return review("ALLOW_BACKUP 활성, targetSdk 미확인 → targetSdk 31 미만 또는 debuggable 이면 adb backup 추출 가능, "
                      "백업 규칙 범위는 manifest.allow_backup 결과로 확인", ev, **data)
    return review("ALLOW_BACKUP 활성, targetSdk 31 이상 비디버그 앱 → adb backup 비대상, 클라우드 백업·D2D 전송 범위는 "
                  "dataExtractionRules(manifest.allow_backup 결과) 로 확인", ev, **data)


@register("adb.root_detection", "루팅 환경에서 앱이 정상 실행되는지 확인 (루팅 탐지 동작 여부)", ("android",))
@_safe
def adb_root_detection(ctx: CheckContext, params: dict) -> Any:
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
        return failed("루팅 흔적이 있는 기기에서 앱이 종료/차단 없이 실행 중 → 루팅 탐지 미흡 추정", ev)
    return review("루팅 기기에서 앱이 실행 중이지 않음 → 탐지로 종료된 것인지, 단순히 미실행인지 앱을 실행해 확인", ev)


@register("adb.frida_detection", "Frida/Xposed 등 동적 계측 도구 존재 시 앱 동작 여부", ("android",))
@_safe
def adb_frida_detection(ctx: CheckContext, params: dict) -> Any:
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
        return failed("동적 계측 도구가 활성화된 상태에서 앱이 정상 실행 중 → 계측 탐지 미흡 추정", ev)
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


def _param_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


@register("adb.flag_secure", "포그라운드 앱 창(포커스·BASE_APPLICATION)의 FLAG_SECURE(화면 캡처 방지) 설정 여부", ("android",))
@_safe
def adb_flag_secure(ctx: CheckContext, params: dict) -> Any:
    """판정 대상은 포커스 창(mCurrentFocus)과 ty=BASE_APPLICATION 창. Splash Screen·Dialog·SurfaceView 자식 창은 자체 flags 에
    SECURE 가 없어도 캡처 차단과 무관하므로 정보로만 기록한다. 화면 캡처는 SECURE 창이 하나라도 보이면 차단되므로 판정 창 중
    하나라도 SECURE 면 양호로 집계한다. params.strict_windows=true 이면 패키지의 모든 창을 개별 판정한다 (하나라도 미설정이면 취약)."""
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    strict = _param_bool(params.get("strict_windows"), False)
    dump = adb.shell("dumpsys window windows")
    if not dump.strip():
        return review("dumpsys window 출력 없음 → 앱을 포그라운드로 실행한 뒤 재점검")
    blocks = [b for b in _window_blocks(dump) if b.strip() and pkg in b.splitlines()[0]]
    if not blocks:
        return review("앱 창을 찾지 못함 → 앱을 포그라운드로 실행한 뒤 재점검")
    focus = re.search(r"mCurrentFocus=Window\{([^}]*)\}", dump)
    focus_id = focus.group(1).strip() if focus else ""
    focused = focus_id.split()[-1] if focus_id else ""

    def judged_window(block: str) -> bool:
        head = block.splitlines()[0]
        return bool(focus_id and f"Window{{{focus_id}}}" in head) or _BASE_WINDOW_RX.search(block) is not None

    judged = blocks if strict else [b for b in blocks if judged_window(b)]
    others = [] if strict else [b for b in blocks if not judged_window(b)]
    if not judged:  # 포커스·BASE_APPLICATION 창을 식별하지 못하면 모든 앱 창을 판정 (신호를 잃지 않도록)
        judged, others = blocks, []
    results: list[str] = []
    secure_n = insecure = unparsed = 0
    for b in judged:
        head = b.splitlines()[0].strip()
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
        results.append(f"{head[:90]} → {tag}")
    info_lines: list[str] = []
    for b in others:
        head = b.splitlines()[0].strip()
        secure = window_secure(b)
        tag = "flags 해석 불가" if secure is None else ("FLAG_SECURE 설정" if secure else "FLAG_SECURE 없음")
        info_lines.append(f"정보(판정 제외): {head[:90]} → {tag}")
    basis = "모든 앱 창 개별 판정(strict_windows)" if strict else "포커스 창·BASE_APPLICATION 창(SECURE 창이 하나라도 있으면 캡처 차단)"
    ev = [f"현재 포커스: {focused or '?'}", f"판정 기준: {basis}"] + results + info_lines
    data = {"windows": len(blocks), "judged": len(judged), "secure": secure_n, "insecure": insecure, "unparsed": unparsed,
            "strict": strict}
    if strict:
        if insecure:
            return failed(f"FLAG_SECURE 미설정 앱 창 {insecure}개(모든 창 개별 판정) → 스크린샷/화면 녹화/백그라운드 스냅샷 노출 가능",
                          ev, **data)
        if unparsed:
            return review(f"앱 창 {unparsed}개의 flags 해석 불가 → dumpsys window 출력 형식 확인 후 FLAG_SECURE 수동 판정", ev, **data)
        return passed("확인된 앱 창 모두 FLAG_SECURE 설정 → 화면 캡처·백그라운드 스냅샷 노출 차단", ev, **data)
    if secure_n:
        return passed(f"포커스·BASE_APPLICATION 창 {len(judged)}개 중 FLAG_SECURE 설정 창 {secure_n}개 → 화면 캡처·백그라운드 스냅샷 "
                      "노출 차단 (SECURE 창이 하나라도 있으면 캡처 차단)", ev, **data)
    if insecure:
        return failed(f"포커스·BASE_APPLICATION 창 {insecure}개 FLAG_SECURE 미설정 → 스크린샷/화면 녹화/백그라운드 스냅샷 노출 가능",
                      ev, **data)
    return review(f"앱 창 {unparsed}개의 flags 해석 불가 → dumpsys window 출력 형식 확인 후 FLAG_SECURE 수동 판정", ev, **data)


@register("adb.logcat_sensitive", "logcat 에서 민감정보 노출 모니터링 (주기 실행 권장)", ("android",))
@_safe
def adb_logcat_sensitive(ctx: CheckContext, params: dict) -> Any:
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    since = since_line(ctx.state)   # 누적 수치의 기준 시각 (첫 실행에 기록, 초기화 시 재시작) → 모든 결과의 첫 증적 줄
    total = int(ctx.state.get("total_hits", 0))
    recent = list(ctx.state.get("recent", []))
    scanned = int(ctx.state.get("scanned", 0))
    keep = int(params.get("keep", 30))
    user, user_note = resolve_user(ctx, adb)
    found = app_pids(adb, pkg, user)
    if found is None:
        return errored("프로세스 목록(ps/pidof) 조회 실패 → adb shell 실행 가능 여부 확인", [since])
    pids = found[:MAX_LOG_PIDS]
    if not pids:
        ev = [since, f"스캔 라인 {scanned}, 누적 탐지 {total}건 (앱 프로세스 미실행, 이번 조회 생략)"] + recent
        if total:
            return failed(f"로그에 민감정보 추정 문자열 {total}건 (신규 0건, 앱 미실행) → 로그 접근 가능한 앱·adb 로 민감정보 노출",
                          ev, new=0, total=total, pids=[])
        return review("앱 프로세스 미실행(pid 미확인) → 앱 실행 후 logcat 모니터링 재개", ev, new=0, total=0, pids=[])
    last_ts = ctx.state.get("last_ts")
    base = ["-d", "-v", "threadtime"] + (["-T", last_ts] if last_ts else ["-t", str(int(params.get("initial_lines", 500)))])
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
    tail = set(ctx.state.get("tail", []))
    if tail:
        lines = [l for l in lines if l not in tail]
    if lines:
        m = LOGCAT_TS.match(lines[-1])
        if m:
            ts = m.group(1)
            new_tail = [l for l in lines if l.startswith(ts)]
            if ts == last_ts:
                new_tail = list(ctx.state.get("tail", [])) + new_tail
            ctx.state["last_ts"] = ts
            ctx.state["tail"] = new_tail[-50:]
    hits = scan_sensitive("\n".join(lines), params.get("patterns"))
    total += len(hits)
    ctx.state["total_hits"] = total
    recent = (recent + hits)[-keep:]
    ctx.state["recent"] = recent
    scanned += len(lines)
    ctx.state["scanned"] = scanned
    ev = [since, f"스캔 라인 {scanned}, 누적 탐지 {total}건 (앱 pid={', '.join(map(str, pids))}, Android 사용자 {user_note})"] + recent
    if total:
        return failed(f"로그에 민감정보 추정 문자열 {total}건 (신규 {len(hits)}건) → 로그 접근 가능한 앱·adb 로 민감정보 노출",
                      ev, new=len(hits), total=total, pids=pids)
    return passed(f"로그 {scanned}라인 스캔, 민감 패턴 없음 → 현재 노출 없음", ev, new=0, total=0, pids=pids)


# shared_prefs·files 열람 스크립트 (POSIX sh, 외부 작은따옴표와 충돌하지 않도록 큰따옴표만 사용).
# find 로 하위 디렉터리(DataStore files/datastore/*.preferences_pb, SDK 하위 폴더)까지 재귀 수집, 200 KB 미만 파일 최대 40개.
PREFS_SCRIPT = ('find shared_prefs files -type f -size -200k 2>/dev/null | head -40 | while read -r f; do '
                'echo "== $f"; head -c 20000 "$f"; echo; done')
PREFS_MAX_FILES = 40
_PREF_ENTRY = re.compile(r'<(?P<tag>\w+)\s+(?P<attrs>[^>]*?)(?P<close>/>|>)(?P<text>[^<]*)(?P<end></\w+>)?')
_PRINTABLE_RX = re.compile(r"[^\x20-\x7e\uac00-\ud7a3\n]+")
DATASTORE_SUFFIXES = (".preferences_pb", ".pb")


def printable_lines(text: str) -> str:
    """텍스트에서 사람이 읽는 문자(ASCII 출력 문자·한글·줄바꿈)만 남기고 나머지는 줄바꿈으로 치환 (protobuf 등 바이너리 내용용)."""
    return _PRINTABLE_RX.sub("\n", text)


def pref_sections(content: str) -> list[tuple[str, str]]:
    """PREFS_SCRIPT 출력을 '== <경로>' 구분자로 나눈 [(파일 경로, 내용)] (구분자 이전의 잡음은 무시)."""
    sections: list[tuple[str, str]] = []
    name: str | None = None
    buf: list[str] = []
    for line in content.splitlines():
        if line.startswith("== "):
            if name is not None:
                sections.append((name, "\n".join(buf)))
            name, buf = line[3:].strip(), []
        elif name is not None:
            buf.append(line)
    if name is not None:
        sections.append((name, "\n".join(buf)))
    return sections


def is_datastore_file(name: str) -> bool:
    low = name.lower()
    return low.endswith(DATASTORE_SUFFIXES) or "/datastore/" in low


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


def _datastore_value(buf: bytes) -> str:
    """DataStore Value 메시지(boolean=1, float=2, integer=3, long=4, string=5, string_set=6, double=7, bytes=8) → 문자열."""
    for field, wt, value in _pb_fields(buf):
        if field == 1 and wt == 0:
            return "true" if value else "false"
        if field == 2 and wt == 5 and len(value) == 4:
            return str(struct.unpack("<f", value)[0])
        if field in (3, 4) and wt == 0:
            return str(value)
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


def datastore_pairs_from_text(body: str) -> list[tuple[str, str]]:
    """exec-out 으로 읽지 못한 DataStore 파일의 텍스트(adb shell 경유) 에서 키·값 추정: 평문 토큰 열에서 민감 키 다음 토큰을 값으로 본다.

    protobuf 의 길이·태그 바이트가 출력 문자(%, *, # 등)로 섞이므로 값 앞의 비영숫자 접두는 제거한다.
    """
    tokens = [t.strip() for t in printable_lines(body).split("\n") if re.search(r"[A-Za-z0-9가-힣]", t)]
    pairs: list[tuple[str, str]] = []
    for i, tok in enumerate(tokens):
        if len(tok) > 64 or sensitive_name(tok) is None:
            continue
        value = re.sub(r"^[^\w$@{\[\"'가-힣]+", "", tokens[i + 1]) if i + 1 < len(tokens) else ""
        if value:
            pairs.append((tok, value))
    return pairs


def datastore_key_hits(pairs_by_file: dict[str, list[tuple[str, str]]]) -> tuple[list[str], list[str]]:
    """DataStore 파일별 (키, 값) 에서 민감 추정 키 → (strong 목록, weak 목록). 값은 마스킹해 기록한다."""
    strong: list[str] = []
    weak: list[str] = []
    for name, pairs in pairs_by_file.items():
        for key, value in pairs:
            level = sensitive_name(key)
            if level is None or not value or value in ("true", "false"):
                continue
            line = f"{name}: {key} = {_mask_secret(value)}"[:160]
            (strong if level == "strong" else weak).append(line)
    return strong, weak


def read_datastore_files(adb: Any, pkg: str, how: str, names: list[str], sections: dict[str, str], user: int = 0,
                         max_files: int = 5) -> dict[str, list[tuple[str, str]]]:
    """DataStore 파일을 exec-out 으로 바이너리 그대로 읽어 protobuf 로 해석하고, 읽기 실패 시 텍스트 출력에서 추정한다."""
    result: dict[str, list[tuple[str, str]]] = {}
    for name in names[:max_files]:
        pairs: list[tuple[str, str]] = []
        try:
            raw = read_data_file(adb, pkg, how, name, max_bytes=20000, user=user)
        except AdbError:
            raw = b""
        if raw and not read_failure_text(raw):
            pairs = parse_datastore_preferences(raw)
        if not pairs:
            pairs = datastore_pairs_from_text(sections.get(name, ""))
        result[name] = pairs
    return result


def mask_pref_line(line: str) -> str:
    """shared_prefs XML 한 줄의 값(요소 본문, value 속성)만 마스킹."""
    line = re.sub(r">([^<]+)<", lambda m: ">" + _mask_secret(m.group(1)) + "<", line)
    return re.sub(r'value="([^"]+)"', lambda m: 'value="' + _mask_secret(m.group(1)) + '"', line)


def pref_key_hits(content: str) -> tuple[list[str], list[str]]:
    """shared_prefs 내용에서 민감 추정 키 (strong 목록, weak 목록). boolean 요소와 빈 값은 제외."""
    strong: list[str] = []
    weak: list[str] = []
    for raw in content.splitlines():
        line = raw.strip()
        if "name=" not in line:
            continue
        best: str | None = None
        for m in _PREF_ENTRY.finditer(line):
            name_m = re.search(r'name="([^"]*)"', m.group("attrs"))
            if not name_m or m.group("tag") == "boolean":
                continue
            value_m = re.search(r'value="([^"]*)"', m.group("attrs"))
            if m.group("close") == "/>":
                if not value_m or not value_m.group(1):
                    continue  # <string name="x" /> 또는 value="" : 빈 값
            elif not m.group("text").strip() and m.group("end"):
                continue  # <string name="x"></string>
            level = sensitive_name(name_m.group(1))
            if level == "strong" or (level == "weak" and best is None):
                best = level
        if best:
            (strong if best == "strong" else weak).append(mask_pref_line(line)[:160])
    return strong, weak


@register("adb.prefs_plaintext", "앱 내부 저장소(shared_prefs·files 재귀, DataStore 포함) 평문 민감정보", ("android",))
@_safe
def adb_prefs_plaintext(ctx: CheckContext, params: dict) -> Any:
    adb, r = _get_adb(ctx)
    if r:
        return r
    pkg = ctx.target.package
    user, user_note = resolve_user(ctx, adb)
    content, how = run_in_data_dir(adb, pkg, PREFS_SCRIPT, user=user)
    if content is None:
        return review(f"앱 데이터 디렉터리 접근 불가({how}) → debuggable 빌드 또는 루팅 기기(su)에서 shared_prefs·files 수동 확인")
    sections = pref_sections(content)
    files = [name for name, _ in sections]
    datastore = [name for name in files if is_datastore_file(name)]
    xml_text = "\n".join(body for name, body in sections if name.lower().endswith(".xml"))
    other_text = "\n".join(printable_lines(body) for name, body in sections
                            if not name.lower().endswith(".xml") and name not in datastore)
    # DataStore(.preferences_pb) 는 protobuf 이므로 exec-out 으로 바이너리 그대로 읽어 키·값으로 해석 (텍스트 출력은 길이 바이트가 섞임)
    ds_pairs = read_datastore_files(adb, pkg, how, datastore, dict(sections), user=user)
    ds_text = "\n".join(f"{k}={v}" for pairs in ds_pairs.values() for k, v in pairs)
    hits = scan_sensitive(xml_text + "\n" + other_text + "\n" + ds_text, params.get("patterns"))
    strong_keys, weak_keys = pref_key_hits(xml_text)
    ds_strong, ds_weak = datastore_key_hits(ds_pairs)
    strong_keys += ds_strong
    weak_keys += ds_weak
    shown = ", ".join(files[:12]) + (f" 외 {len(files) - 12}개" if len(files) > 12 else "")
    ev = ([f"접근 방식: {how}, Android 사용자 {user_note}",
           f"파일 {len(files)}개" + (f"(최대 {PREFS_MAX_FILES}개, DataStore {len(datastore)}개)" if datastore else f"(최대 {PREFS_MAX_FILES}개)")
           + (f": {shown}" if files else " (shared_prefs·files 에 200 KB 미만 파일 없음)")]
          + hits + [f"민감 키: {k}" for k in (strong_keys + weak_keys)[:20]])
    # 기기 측 파일 경로는 device_files 에 둔다. data["files"] 는 evidence_dir 아래 증적 파일 전용(엔진이 /evidence/ 링크로 노출)
    data = {"hits": len(hits), "keys": len(strong_keys), "weak_keys": len(weak_keys), "device_files": files[:PREFS_MAX_FILES],
            "datastore": datastore, "access": how, "user": user}
    if hits or strong_keys:
        return failed(f"내부 저장소에 평문 민감정보 추정 {len(hits) + len(strong_keys)}건 → 기기 접근(루팅·백업 추출) 시 "
                      "자격증명·개인정보 직접 노출", ev, **data)
    if weak_keys:
        return review(f"민감 추정 키 {len(weak_keys)}건, 값 패턴 미일치 → 저장 값의 민감성·암호화 여부 수동 확인", ev, **data)
    return passed("shared_prefs/files(DataStore 포함)에 평문 민감정보 패턴 없음 → 평문 저장 미확인 (DB 는 adb.sqlite_scan 결과 참조)",
                  ev, **data)


# --- adb.webview_debug ---------------------------------------------------------------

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
    앱 pid 에 해당하는 소켓이 있으면 취약으로 판정하고, adb forward 로 DevTools /json 을 읽어 페이지 URL·제목을 증적에 남긴다."""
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
        return passed("앱 pid 의 WebView 원격 디버깅 소켓 없음 → DevTools 로 WebView 콘텐츠 검사 불가 (WebView 화면 미표시 상태면 재점검)",
                      ev, sockets=[s for s, _ in sockets], pids=pids)
    for name, pid in owned:
        ev.append(f"DevTools 소켓: @{name} (앱 pid {pid})")
        pages, why = devtools_pages(adb, name)
        if why:
            ev.append(f"  페이지 목록 미수집: {why} → chrome://inspect#devices 에서 확인")
        for page in pages[:10]:
            ev.append(f"  페이지: {page['title'] or '-'} ({page['url'] or '-'})" + (f" [{page['type']}]" if page["type"] else ""))
    names = ", ".join(f"@{n}" for n, _ in owned)
    return failed(f"WebView 원격 디버깅 소켓 {names} 노출 → chrome://inspect 로 WebView 콘텐츠·JavaScript 컨텍스트·쿠키 검사·조작 가능",
                  ev, sockets=[n for n, _ in owned], pids=pids)
